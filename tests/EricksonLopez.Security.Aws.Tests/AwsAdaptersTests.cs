// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Aws.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Aws;
using EricksonLopez.Security.Aws.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;
using InvalidCiphertextException = Amazon.KeyManagementService.Model.InvalidCiphertextException;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;
using ResourceNotFoundException = Amazon.SecretsManager.Model.ResourceNotFoundException;
using Tag = Amazon.SecretsManager.Model.Tag;
using TagResourceRequest = Amazon.SecretsManager.Model.TagResourceRequest;
using TagResourceResponse = Amazon.SecretsManager.Model.TagResourceResponse;

public sealed class AwsAdaptersTests
{
    private sealed class MockAwsContext
    {
        private readonly byte[] _cmk = RandomNumberGenerator.GetBytes(32);

        public ConcurrentDictionary<string, (string SecretString, List<Tag> Tags)> Secrets { get; } = new(StringComparer.Ordinal);
        public IAmazonKeyManagementService KmsClient { get; }
        public IAmazonSecretsManager SecretsClient { get; }

        private static byte[] SerializeEncryptionContext(Dictionary<string, string>? ctx)
        {
            if (ctx is null || ctx.Count == 0)
            {
                return Array.Empty<byte>();
            }

            var canonical = string.Join("|", ctx.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}={kv.Value}"));
            return Encoding.UTF8.GetBytes(canonical);
        }

        public MockAwsContext()
        {
            KmsClient = Substitute.For<IAmazonKeyManagementService>();
            SecretsClient = Substitute.For<IAmazonSecretsManager>();

            KmsClient.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<EncryptRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();

                    var pt = req.Plaintext.ToArray();
                    var aad = SerializeEncryptionContext(req.EncryptionContext);
                    var nonce = RandomNumberGenerator.GetBytes(12);
                    var ctBytes = new byte[pt.Length];
                    var tag = new byte[16];
                    using (var aes = new AesGcm(_cmk, 16))
                    {
                        aes.Encrypt(nonce, pt, ctBytes, tag, aad);
                    }

                    var envelope = new byte[12 + 16 + ctBytes.Length];
                    Buffer.BlockCopy(nonce, 0, envelope, 0, 12);
                    Buffer.BlockCopy(tag, 0, envelope, 12, 16);
                    Buffer.BlockCopy(ctBytes, 0, envelope, 28, ctBytes.Length);
                    return Task.FromResult(new EncryptResponse { CiphertextBlob = new MemoryStream(envelope) });
                });

            KmsClient.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<DecryptRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();

                    var envelope = req.CiphertextBlob.ToArray();
                    if (envelope.Length <= 28)
                    {
                        throw new InvalidCiphertextException("Ciphertext too short.");
                    }

                    var aad = SerializeEncryptionContext(req.EncryptionContext);
                    var pt = new byte[envelope.Length - 28];
                    try
                    {
                        using var aes = new AesGcm(_cmk, 16);
                        aes.Decrypt(envelope.AsSpan(0, 12), envelope.AsSpan(28), envelope.AsSpan(12, 16), pt, aad);
                        return Task.FromResult(new DecryptResponse { Plaintext = new MemoryStream(pt) });
                    }
                    catch (CryptographicException)
                    {
                        throw new InvalidCiphertextException("EncryptionContext or ciphertext authentication failed.");
                    }
                });

            SecretsClient.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<GetSecretValueRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (Secrets.TryGetValue(req.SecretId, out var item))
                    {
                        return Task.FromResult(new GetSecretValueResponse { SecretString = item.SecretString });
                    }

                    throw new ResourceNotFoundException("Secret not found");
                });

            SecretsClient.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<PutSecretValueRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (Secrets.TryGetValue(req.SecretId, out var existing))
                    {
                        Secrets[req.SecretId] = (req.SecretString, existing.Tags);
                        return Task.FromResult(new PutSecretValueResponse());
                    }

                    throw new ResourceNotFoundException("Secret not found");
                });

            SecretsClient.CreateSecretAsync(Arg.Any<CreateSecretRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<CreateSecretRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    Secrets[req.Name] = (req.SecretString, req.Tags ?? new List<Tag>());
                    return Task.FromResult(new CreateSecretResponse());
                });

            SecretsClient.TagResourceAsync(Arg.Any<TagResourceRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<TagResourceRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (Secrets.TryGetValue(req.SecretId, out var existing))
                    {
                        var updatedTags = new List<Tag>(existing.Tags);
                        if (req.Tags != null)
                        {
                            foreach (var tag in req.Tags)
                            {
                                updatedTags.RemoveAll(t => string.Equals(t.Key, tag.Key, StringComparison.OrdinalIgnoreCase));
                                updatedTags.Add(tag);
                            }
                        }

                        Secrets[req.SecretId] = (existing.SecretString, updatedTags);
                    }

                    return Task.FromResult(new TagResourceResponse());
                });

            SecretsClient.ListSecretsAsync(Arg.Any<ListSecretsRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    var list = Secrets.Select(kv => new SecretListEntry
                    {
                        Name = kv.Key,
                        Tags = kv.Value.Tags,
                        CreatedDate = DateTime.UtcNow
                    }).ToList();
                    return Task.FromResult(new ListSecretsResponse { SecretList = list });
                });
        }
    }

    private static (IOptions<AwsSecurityOptions> Options, MockAwsContext Context) CreateOptionsWithContext(Action<AwsSecurityOptions>? configure = null)
    {
        var context = new MockAwsContext();
        var options = new AwsSecurityOptions
        {
            KmsKeyId = "arn:aws:kms:us-east-1:123456789012:key/test",
            KmsClient = context.KmsClient,
            SecretsManagerClient = context.SecretsClient
        };
        configure?.Invoke(options);
        return (Options.Create(options), context);
    }

    private static IOptions<AwsSecurityOptions> CreateOptions(Action<AwsSecurityOptions>? configure = null) =>
        CreateOptionsWithContext(configure).Options;

    [Fact]
    public void AwsSecurityOptions_PropertiesGetAndSet()
    {
        var options = new AwsSecurityOptions();
        options.Region.Should().Be("us-east-1");
        options.KmsKeyId.Should().BeNull();
        options.SecretPrefix.Should().Be(string.Empty);
        options.Credentials.Should().BeNull();
        options.SecretsManagerClient.Should().BeNull();
        options.KmsClient.Should().BeNull();

        options.Region = "eu-west-1";
        options.KmsKeyId = "arn:aws:kms:eu-west-1:12345:key/xyz";
        options.SecretPrefix = "app/";
        options.Region.Should().Be("eu-west-1");
        options.KmsKeyId.Should().Be("arn:aws:kms:eu-west-1:12345:key/xyz");
        options.SecretPrefix.Should().Be("app/");
    }

    [Fact]
    public void Aws_DefaultOptions_And_IndependentClientOwnershipOnDispose()
    {
        var defaultOptions = Options.Create(new AwsSecurityOptions());
        Assert.Throws<InvalidOperationException>(() => new AwsSecretsManagerSecretStore(defaultOptions));
        Assert.Throws<InvalidOperationException>(() => new AwsKmsKeyStore(defaultOptions));

        var whitespaceOptions = Options.Create(new AwsSecurityOptions { KmsKeyId = "   ", SecretPrefix = "   " });
        Assert.Throws<InvalidOperationException>(() => new AwsSecretsManagerSecretStore(whitespaceOptions));
        Assert.Throws<InvalidOperationException>(() => new AwsKmsKeyStore(whitespaceOptions));

        var creds = new BasicAWSCredentials("testAccess", "testSecret");
        using (var credKeyStore = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions { Credentials = creds })))
        using (var credSecretStore = new AwsSecretsManagerSecretStore(Options.Create(new AwsSecurityOptions { Credentials = creds })))
        {
            credKeyStore.Should().NotBeNull();
            credSecretStore.Should().NotBeNull();
        }

        // Mixed ownership Case 1: KmsClient injected, SecretsManagerClient owned -> kmsMock MUST NOT be disposed
        var kmsMock = Substitute.For<IAmazonKeyManagementService>();
        var singleKmsStore = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions
        {
            KmsClient = kmsMock,
            Credentials = creds
        }));
        singleKmsStore.Dispose();
        singleKmsStore.Dispose();
        kmsMock.DidNotReceive().Dispose();

        // Mixed ownership Case 2: SecretsManagerClient injected, KmsClient owned -> secretsMock MUST NOT be disposed
        var secretsMock = Substitute.For<IAmazonSecretsManager>();
        var singleSecretsStore = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions
        {
            SecretsManagerClient = secretsMock,
            Credentials = creds
        }));
        singleSecretsStore.Dispose();
        singleSecretsStore.Dispose();
        secretsMock.DidNotReceive().Dispose();

        // Both injected -> neither disposed
        var bothInjected = new AwsKmsKeyStore(kmsMock, secretsMock, Options.Create(new AwsSecurityOptions()));
        bothInjected.Dispose();
        kmsMock.DidNotReceive().Dispose();
        secretsMock.DidNotReceive().Dispose();
    }

    [Fact]
    public void Aws_Constructors_NullArgumentChecks()
    {
        var stubOptions = CreateOptions();

        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore((IOptions<AwsSecurityOptions>)null!));
        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore((IOptions<AwsSecurityOptions>)null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<AwsKmsKeyStore>.Instance));
        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore(stubOptions, null!));
        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore(null!, Substitute.For<IAmazonSecretsManager>(), stubOptions));
        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore(Substitute.For<IAmazonKeyManagementService>(), null!, stubOptions));
        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore(Substitute.For<IAmazonKeyManagementService>(), Substitute.For<IAmazonSecretsManager>(), null!));

        Assert.Throws<ArgumentNullException>(() => new AwsSecretsManagerSecretStore((IOptions<AwsSecurityOptions>)null!));
        Assert.Throws<ArgumentNullException>(() => new AwsSecretsManagerSecretStore((IOptions<AwsSecurityOptions>)null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<AwsSecretsManagerSecretStore>.Instance));
        Assert.Throws<ArgumentNullException>(() => new AwsSecretsManagerSecretStore(stubOptions, null!));
        Assert.Throws<ArgumentNullException>(() => new AwsSecretsManagerSecretStore((IAmazonSecretsManager)null!));
    }

    [Fact]
    public void AddAwsSecurity_RegistersServicesAndValidatesNullArguments()
    {
        IServiceCollection nullServices = null!;
        Assert.Throws<ArgumentNullException>(() => nullServices.AddAwsSecurity());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddAwsSecurity(_ => { }));
        Assert.Throws<ArgumentNullException>(() => new ServiceCollection().AddAwsSecurity(null!));

        var services = new ServiceCollection();
        services.AddSingleton(typeof(Microsoft.Extensions.Logging.ILogger<>), typeof(Microsoft.Extensions.Logging.Abstractions.NullLogger<>));
        services.AddAwsSecurity(o =>
        {
            o.KmsKeyId = "test-key";
            o.SecretPrefix = "app/";
        });

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IKeyStore>().Should().BeOfType<AwsKmsKeyStore>();
        provider.GetRequiredService<ISecretStore>().Should().BeOfType<AwsSecretsManagerSecretStore>();
    }

    [Fact]
    public async Task Aws_Stores_Dispose_GuardsPostDisposeCalls()
    {
        var options = CreateOptions(o => o.SecretPrefix = "prod/");
        var keyStore = new AwsKmsKeyStore(options);
        var secretStore = new AwsSecretsManagerSecretStore(options);

        var keyId = KeyIdentifier.Prefixed("aws-disp");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        (await keyStore.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();

        keyStore.Dispose();
        secretStore.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.SaveKeyAsync(key).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.GetKeyAsync(keyId, version).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.ListMetadataAsync().AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => secretStore.GetSecretAsync("sec").AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => secretStore.SetSecretAsync("sec", "val").AsTask());
    }

    [Fact]
    public void AwsSecretNameNormalizer_PreventsCollisionsAcrossSpecialCharacters()
    {
        var variants = new[]
        {
            "tenant_a",
            "tenant.a",
            "tenant:a",
            "tenant-a",
            "TENANT-A",
            "tenant--a",
            "tenant/a"
        };

        var normalized = variants.Select(AwsSecretNameNormalizer.NormalizeIdentifier).ToList();
        normalized.Distinct(StringComparer.Ordinal).Should().HaveCount(variants.Length);
        AwsSecretNameNormalizer.NormalizeIdentifier("tenant-a").Should().Be("tenant-a");
    }

    [Fact]
    public async Task AwsSecretsManagerSecretStore_SetAndGetSecret_RoundtripsAndDisambiguatesNames()
    {
        var options = CreateOptions(o => o.SecretPrefix = "prod/");
        using var secretStore = new AwsSecretsManagerSecretStore(options);

        (await secretStore.SetSecretAsync("tenant_a", "val-underscore")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant.a", "val-dot")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant-a", "val-hyphen")).IsSuccess.Should().BeTrue();

        (await secretStore.GetSecretAsync("tenant_a")).Value.UnsafeValue.Should().Be("val-underscore");
        (await secretStore.GetSecretAsync("tenant.a")).Value.UnsafeValue.Should().Be("val-dot");
        (await secretStore.GetSecretAsync("tenant-a")).Value.UnsafeValue.Should().Be("val-hyphen");

        (await secretStore.GetSecretAsync("")).IsFailure.Should().BeTrue();
        (await secretStore.GetSecretAsync("   ")).IsFailure.Should().BeTrue();
        (await secretStore.GetSecretAsync("missing")).Error.Code.Should().Be("Security.SecretNotFound");
        (await secretStore.SetSecretAsync("", "val")).IsFailure.Should().BeTrue();
        await Assert.ThrowsAsync<ArgumentNullException>(() => secretStore.SetSecretAsync("valid", null!).AsTask());
    }

    [Fact]
    public async Task AwsKmsKeyStore_SaveAndRetrieveKey_BindsEncryptionContextAndRejectsTamperedMetadata()
    {
        var (options, context) = CreateOptionsWithContext(o =>
        {
            o.Region = "us-east-1";
            o.KmsKeyId = "arn:aws:kms:us-east-1:123456789012:key/abc";
            o.SecretPrefix = "app/";
        });
        using var keyStore = new AwsKmsKeyStore(options);

        var keyId = new KeyIdentifier("aws-bound-key");
        var version = KeyVersion.Initial;
        var rawDek = RandomNumberGenerator.GetBytes(32);
        var rawBase64 = Convert.ToBase64String(rawDek);
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.FromSpan(rawDek));

        await Assert.ThrowsAsync<ArgumentNullException>(() => keyStore.SaveKeyAsync(null!).AsTask());

        var saveResult = await keyStore.SaveKeyAsync(key);
        saveResult.IsSuccess.Should().BeTrue();

        var secretName = "app/kms-keys/aws-bound-key/v1";
        context.Secrets.Should().ContainKey(secretName);
        context.Secrets[secretName].SecretString.Should().NotContain(rawBase64);

        var getResult = await keyStore.GetKeyAsync(keyId, version);
        getResult.IsSuccess.Should().BeTrue();
        getResult.Value.Metadata.KeyId.Should().Be(keyId);
        getResult.Value.Metadata.Version.Should().Be(version);
        getResult.Value.GetKeyBytes().ToArray().Should().Equal(rawDek);

        // Tampering with 'purpose' in Secrets Manager causes AWS KMS EncryptionContext mismatch -> AuthenticationTagMismatch!
        var existing = context.Secrets[secretName];
        context.Secrets[secretName] = (
            existing.SecretString.Replace("\"purpose\":\"Encryption\"", "\"purpose\":\"Signing\"", StringComparison.Ordinal),
            existing.Tags);

        var tamperedGet = await keyStore.GetKeyAsync(keyId, version);
        tamperedGet.IsFailure.Should().BeTrue();
        tamperedGet.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Fact]
    public async Task AwsKmsKeyStore_ListMetadata_UpdateStatus_AndFailClosedOnMissingOrCorruptedTags()
    {
        var (options, context) = CreateOptionsWithContext();
        using var keyStore = new AwsKmsKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("aws");
        var m1 = new KeyMetadata(keyId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var m2 = new KeyMetadata(keyId, new KeyVersion(2), KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", DateTimeOffset.UtcNow);
        var m3 = new KeyMetadata(keyId, new KeyVersion(3), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);

        await keyStore.SaveKeyAsync(new CryptographicKey(m1, SecretBuffer.CreateRandom(32)));
        await keyStore.SaveKeyAsync(new CryptographicKey(m2, SecretBuffer.CreateRandom(32)));
        await keyStore.SaveKeyAsync(new CryptographicKey(m3, SecretBuffer.CreateRandom(32)));

        var allList = (await keyStore.ListMetadataAsync()).Value;
        allList.Should().HaveCount(3);
        allList[0].Version.Value.Should().Be(3);
        allList[1].Version.Value.Should().Be(2);
        allList[2].Version.Value.Should().Be(1);

        var encList = (await keyStore.ListMetadataAsync(KeyPurpose.Encryption)).Value;
        encList.Should().HaveCount(2);

        // Retire leaves RevokedAtUtc null
        (await keyStore.UpdateStatusAsync(keyId, new KeyVersion(1), KeyStatus.Retired)).IsSuccess.Should().BeTrue();
        (await keyStore.GetKeyAsync(keyId, new KeyVersion(1))).Value.Metadata.Status.Should().Be(KeyStatus.Retired);

        // Revoke sets RevokedAtUtc
        (await keyStore.UpdateStatusAsync(keyId, new KeyVersion(1), KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        var revoked = (await keyStore.GetKeyAsync(keyId, new KeyVersion(1))).Value;
        revoked.Metadata.Status.Should().Be(KeyStatus.Revoked);
        revoked.Metadata.RevokedAtUtc.Should().NotBeNull();

        // Missing or corrupted tags in ListSecretsAsync fail closed instead of silently defaulting Status/Purpose
        context.Secrets["kms-keys/corrupted-no-tags/v1"] = ("{}", new List<Tag>());
        var corruptedList = await keyStore.ListMetadataAsync();
        corruptedList.IsFailure.Should().BeTrue();
        corruptedList.Error.Code.Should().Be("Security.InvalidCiphertext");
    }

    [Fact]
    public async Task AwsKmsKeyStore_GetKeyAsync_AndUpdateStatusAsync_MalformedMetadataFailsClosed()
    {
        var (options, context) = CreateOptionsWithContext();
        using var store = new AwsKmsKeyStore(options);

        var keyId = new KeyIdentifier("strict-aws-key");
        var version = KeyVersion.Initial;
        var secretName = "kms-keys/strict-aws-key/v1";

        var invalidPayloads = new[]
        {
            "not-json",
            "{\"key_id\":\"strict-aws-key\",\"version\":\"1\"}",
            "{\"key_bytes\":\"\",\"key_id\":\"strict-aws-key\",\"version\":\"1\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"wrong-id\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-aws-key\",\"version\":\"99\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-aws-key\",\"version\":\"1\",\"purpose\":\"InvalidPurpose\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"999\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"\",\"created_at\":\"2026-01-01T00:00:00Z\"}"
        };

        foreach (var badJson in invalidPayloads)
        {
            context.Secrets[secretName] = (badJson, new List<Tag>());
            (await store.GetKeyAsync(keyId, version)).Error.Code.Should().Be("Security.InvalidCiphertext");
            (await store.UpdateStatusAsync(keyId, version, KeyStatus.Retired)).Error.Code.Should().Be("Security.InvalidCiphertext");
        }

        // Verify KMS Decrypt was never called on malformed metadata
        await context.KmsClient.DidNotReceiveWithAnyArgs().DecryptAsync(default!, default);
    }

    [Fact]
    public async Task Aws_OutageErrors_TaggingFailure_AndCancellation_HandledProperly()
    {
        var kmsMock = Substitute.For<IAmazonKeyManagementService>();
        var secretsMock = Substitute.For<IAmazonSecretsManager>();
        var options = Options.Create(new AwsSecurityOptions
        {
            KmsClient = kmsMock,
            SecretsManagerClient = secretsMock,
            KmsKeyId = "arn:aws:kms:us-east-1:12345:key/test"
        });
        using var keyStore = new AwsKmsKeyStore(options);
        using var secretStore = new AwsSecretsManagerSecretStore(options);

        var keyId = new KeyIdentifier("aws-err");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        using (var cts = new CancellationTokenSource())
        {
            cts.Cancel();
            await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.GetSecretAsync("test", cts.Token).AsTask());
            await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.SetSecretAsync("test", "val", cts.Token).AsTask());
            await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.SaveKeyAsync(key, cts.Token).AsTask());
            await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.GetKeyAsync(keyId, version, cts.Token).AsTask());
            await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.ListMetadataAsync(cancellationToken: cts.Token).AsTask());
            await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired, cts.Token).AsTask());
        }

        // TagResourceAsync failure during UpdateStatusAsync fails closed so tags and JSON never diverge silently
        var validJson = AwsKmsKeyStore.SerializeKeyRecord(metadata, new byte[] { 1, 2, 3, 4 });
        secretsMock.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(new GetSecretValueResponse { SecretString = validJson });
        secretsMock.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(new PutSecretValueResponse());
        secretsMock.TagResourceAsync(Arg.Any<TagResourceRequest>(), Arg.Any<CancellationToken>())
            .Throws(new AmazonSecretsManagerException("Tag sync denied"));

        var tagFail = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        tagFail.IsFailure.Should().BeTrue();
        tagFail.Error.Description.Should().Contain("Tag sync denied");
    }

    [Fact]
    public void AwsKmsKeyStore_SerializeKeyRecord_ValidatesAllFields()
    {
        var now = DateTimeOffset.UtcNow;
        var meta = new KeyMetadata(KeyIdentifier.Prefixed("k"), new KeyVersion(5), KeyPurpose.Signing, KeyStatus.Retired, "HMAC-SHA512", now, now.AddDays(10), now.AddDays(1));
        var rawBytes = new byte[] { 1, 2, 3, 4 };
        var json = AwsKmsKeyStore.SerializeKeyRecord(meta, rawBytes);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        root.GetProperty("key_id").GetString().Should().Be(meta.KeyId.Value);
        root.GetProperty("version").GetString().Should().Be("5");
        root.GetProperty("purpose").GetString().Should().Be("Signing");
        root.GetProperty("status").GetString().Should().Be("Retired");
        root.GetProperty("algorithm").GetString().Should().Be("HMAC-SHA512");
        root.GetProperty("key_bytes").GetString().Should().Be(Convert.ToBase64String(rawBytes));
    }
}
