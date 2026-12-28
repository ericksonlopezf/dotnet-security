// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.GoogleCloud;
using EricksonLopez.Security.GoogleCloud.Internal;
using EricksonLopez.Security.Memory;
using Google.Api.Gax.ResourceNames;
using Google.Cloud.Kms.V1;
using Google.Cloud.SecretManager.V1;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;

public sealed class GoogleCloudAdaptersTests
{
    private sealed class MockPagedAsyncEnumerable<TResponse, TResource> : Google.Api.Gax.PagedAsyncEnumerable<TResponse, TResource>
    {
        private readonly IEnumerable<TResource> _items;

        public MockPagedAsyncEnumerable(IEnumerable<TResource> items)
        {
            _items = items;
        }

        public override async IAsyncEnumerator<TResource> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            foreach (var item in _items)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return item;
            }
        }
    }

    private sealed class MockGoogleCloudContext
    {
        private readonly byte[] _kek = RandomNumberGenerator.GetBytes(32);

        public System.Collections.Concurrent.ConcurrentDictionary<string, Secret> Secrets { get; } = new(StringComparer.Ordinal);
        public System.Collections.Concurrent.ConcurrentDictionary<string, string> SecretVersions { get; } = new(StringComparer.Ordinal);
        public KeyManagementServiceClient KmsClient { get; }
        public SecretManagerServiceClient SecretClient { get; }

        public MockGoogleCloudContext()
        {
            KmsClient = Substitute.For<KeyManagementServiceClient>();
            SecretClient = Substitute.For<SecretManagerServiceClient>();

            KmsClient.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<EncryptRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();

                    var pt = req.Plaintext.ToByteArray();
                    var aad = req.AdditionalAuthenticatedData.ToByteArray();
                    var nonce = RandomNumberGenerator.GetBytes(12);
                    var ctBytes = new byte[pt.Length];
                    var tag = new byte[16];
                    using (var aes = new AesGcm(_kek, 16))
                    {
                        aes.Encrypt(nonce, pt, ctBytes, tag, aad);
                    }

                    var envelope = new byte[12 + 16 + ctBytes.Length];
                    Buffer.BlockCopy(nonce, 0, envelope, 0, 12);
                    Buffer.BlockCopy(tag, 0, envelope, 12, 16);
                    Buffer.BlockCopy(ctBytes, 0, envelope, 28, ctBytes.Length);
                    return Task.FromResult(new EncryptResponse { Ciphertext = ByteString.CopyFrom(envelope) });
                });

            KmsClient.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var req = callInfo.Arg<DecryptRequest>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();

                    var envelope = req.Ciphertext.ToByteArray();
                    if (envelope.Length <= 28)
                    {
                        throw new RpcException(new Status(StatusCode.InvalidArgument, "Ciphertext too short"));
                    }

                    var aad = req.AdditionalAuthenticatedData.ToByteArray();
                    var pt = new byte[envelope.Length - 28];
                    try
                    {
                        using var aes = new AesGcm(_kek, 16);
                        aes.Decrypt(envelope.AsSpan(0, 12), envelope.AsSpan(28), envelope.AsSpan(12, 16), pt, aad);
                        return Task.FromResult(new DecryptResponse { Plaintext = ByteString.CopyFrom(pt) });
                    }
                    catch (CryptographicException)
                    {
                        throw new RpcException(new Status(StatusCode.InvalidArgument, "Decryption failed: AAD or tag mismatch."));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(pt);
                    }
                });

            SecretClient.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var name = callInfo.Arg<SecretVersionName>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (SecretVersions.TryGetValue(name.SecretId, out var val))
                    {
                        return Task.FromResult(new AccessSecretVersionResponse
                        {
                            Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(val) }
                        });
                    }

                    throw new RpcException(new Status(StatusCode.NotFound, $"Secret {name.SecretId} not found"));
                });

            SecretClient.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var name = callInfo.Arg<SecretName>();
                    var payload = callInfo.Arg<SecretPayload>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (!Secrets.ContainsKey(name.SecretId))
                    {
                        throw new RpcException(new Status(StatusCode.NotFound, $"Secret {name.SecretId} not found"));
                    }

                    SecretVersions[name.SecretId] = payload.Data.ToStringUtf8();
                    return Task.FromResult(new SecretVersion());
                });

            SecretClient.CreateSecretAsync(Arg.Any<ProjectName>(), Arg.Any<string>(), Arg.Any<Secret>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var project = callInfo.Arg<ProjectName>();
                    var secretId = callInfo.Arg<string>();
                    var secret = callInfo.Arg<Secret>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    var created = new Secret
                    {
                        SecretName = new SecretName(project.ProjectId, secretId),
                        Replication = secret.Replication,
                        CreateTime = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(DateTime.UtcNow)
                    };
                    foreach (var (k, v) in secret.Labels)
                    {
                        created.Labels[k] = v;
                    }

                    Secrets[secretId] = created;
                    return Task.FromResult(created);
                });

            SecretClient.GetSecretAsync(Arg.Any<SecretName>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var name = callInfo.Arg<SecretName>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (Secrets.TryGetValue(name.SecretId, out var secret))
                    {
                        return Task.FromResult(secret);
                    }

                    throw new RpcException(new Status(StatusCode.NotFound, $"Secret {name.SecretId} not found"));
                });

            SecretClient.UpdateSecretAsync(Arg.Any<Secret>(), Arg.Any<Google.Protobuf.WellKnownTypes.FieldMask>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var secret = callInfo.Arg<Secret>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (secret.SecretName?.SecretId != null && Secrets.TryGetValue(secret.SecretName.SecretId, out var existing))
                    {
                        foreach (var (k, v) in secret.Labels)
                        {
                            existing.Labels[k] = v;
                        }

                        return Task.FromResult(existing);
                    }

                    return Task.FromResult(secret);
                });

            SecretClient.ListSecretsAsync(Arg.Any<ProjectName>())
                .Returns(_ =>
                {
                    var list = Secrets.Values.ToList();
                    return new MockPagedAsyncEnumerable<ListSecretsResponse, Secret>(list);
                });
        }
    }

    private static (IOptions<GoogleCloudSecurityOptions> Options, MockGoogleCloudContext Context) CreateOptionsWithContext(Action<GoogleCloudSecurityOptions>? configure = null)
    {
        var context = new MockGoogleCloudContext();
        var options = new GoogleCloudSecurityOptions
        {
            ProjectId = "test-project-123",
            LocationId = "global",
            KeyRingId = "test-keyring",
            KmsCryptoKeyId = "test-cryptokey",
            KmsClient = context.KmsClient,
            SecretManagerClient = context.SecretClient
        };
        configure?.Invoke(options);
        return (Options.Create(options), context);
    }

    private static IOptions<GoogleCloudSecurityOptions> CreateOptions(Action<GoogleCloudSecurityOptions>? configure = null) =>
        CreateOptionsWithContext(configure).Options;

    [Fact]
    public void GoogleCloudSecurityOptions_DefaultAndCustomValues_GetAndSetExpectedly()
    {
        var options = new GoogleCloudSecurityOptions();
        options.ProjectId.Should().BeNull();
        options.LocationId.Should().Be("global");
        options.KeyRingId.Should().BeNull();
        options.SecretPrefix.Should().BeEmpty();
        options.KmsClient.Should().BeNull();
        options.SecretManagerClient.Should().BeNull();

        options.ProjectId = "my-gcp-project";
        options.LocationId = "us-east1";
        options.KeyRingId = "hsm-ring";
        options.CryptoKeyId = "kek-1";
        options.SecretPrefix = "myapp-";

        options.ProjectId.Should().Be("my-gcp-project");
        options.LocationId.Should().Be("us-east1");
        options.KeyRingId.Should().Be("hsm-ring");
        options.KmsCryptoKeyId.Should().Be("kek-1");
        options.CryptoKeyId.Should().Be("kek-1");
        options.SecretPrefix.Should().Be("myapp-");
    }

    [Fact]
    public void GoogleCloud_DefaultOptions_ThrowsInvalidOperationException_WhenClientsNotProvided()
    {
        var defaultOptions = Options.Create(new GoogleCloudSecurityOptions());
        var exSecret = Assert.Throws<InvalidOperationException>(() => new GoogleCloudSecretManagerStore(defaultOptions));
        exSecret.Message.Should().Contain("GoogleCloudSecretManagerStore requires a configured ProjectId");

        var exKey = Assert.Throws<InvalidOperationException>(() => new GoogleCloudKmsKeyStore(defaultOptions));
        exKey.Message.Should().Contain("GoogleCloudKmsKeyStore requires configured ProjectId");

        var whitespaceOptions = Options.Create(new GoogleCloudSecurityOptions { ProjectId = "   " });
        Assert.Throws<InvalidOperationException>(() => new GoogleCloudSecretManagerStore(whitespaceOptions));
        Assert.Throws<InvalidOperationException>(() => new GoogleCloudKmsKeyStore(whitespaceOptions));
    }

    [Fact]
    public void GoogleCloudSecretStore_NullArguments_ThrowArgumentNullException()
    {
        var options = CreateOptions();
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudSecretManagerStore((IOptions<GoogleCloudSecurityOptions>)null!));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudSecretManagerStore(null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<GoogleCloudSecretManagerStore>.Instance));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudSecretManagerStore(options, null!));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudSecretManagerStore(null!, options));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudSecretManagerStore(Substitute.For<SecretManagerServiceClient>(), null!));
    }

    [Fact]
    public void GoogleCloudKeyStore_NullOptions_ThrowsArgumentNullException()
    {
        var options = CreateOptions();
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyStore((IOptions<GoogleCloudSecurityOptions>)null!));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyStore(null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<GoogleCloudKmsKeyStore>.Instance));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyStore(options, null!));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyStore(null, null!, options));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyStore(null, Substitute.For<SecretManagerServiceClient>(), null!));
    }

    [Fact]
    public void AddGoogleCloudSecurity_RegistersServicesAndValidatesNullArguments()
    {
        IServiceCollection nullServices = null!;
        Assert.Throws<ArgumentNullException>(() => nullServices.AddGoogleCloudSecurity());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddGoogleCloudSecurity(_ => { }));
        Assert.Throws<ArgumentNullException>(() => new ServiceCollection().AddGoogleCloudSecurity(null!));

        var services = new ServiceCollection();
        services.AddSingleton(typeof(Microsoft.Extensions.Logging.ILogger<>), typeof(Microsoft.Extensions.Logging.Abstractions.NullLogger<>));
        var context = new MockGoogleCloudContext();
        services.AddGoogleCloudSecurity(o =>
        {
            o.ProjectId = "test-proj";
            o.KmsClient = context.KmsClient;
            o.SecretManagerClient = context.SecretClient;
        });

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IKeyStore>().Should().BeOfType<GoogleCloudKmsKeyStore>();
        provider.GetRequiredService<ISecretStore>().Should().BeOfType<GoogleCloudSecretManagerStore>();
    }

    [Fact]
    public async Task GoogleCloud_Stores_Dispose_ClearsResourcesAndGuardsPostDisposeCalls()
    {
        var options = CreateOptions();
        var keyStore = new GoogleCloudKmsKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("gcp-disp");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        (await keyStore.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();

        keyStore.Dispose();
        keyStore.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.SaveKeyAsync(key).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.GetKeyAsync(keyId, version).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.ListMetadataAsync().AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired).AsTask());
    }

    [Fact]
    public void GoogleCloudSecretNameNormalizer_PreventsNameCollisionsAcrossSpecialCharacters()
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

        var normalized = variants.Select(GoogleCloudSecretNameNormalizer.NormalizeIdentifier).ToList();
        normalized.Distinct(StringComparer.Ordinal).Should().HaveCount(variants.Length);
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("tenant-a").Should().Be("tenant-a");

        var longLabel = GoogleCloudSecretNameNormalizer.NormalizeLabelValue(new string('A', 100));
        longLabel.Length.Should().BeLessThanOrEqualTo(63);
    }

    [Fact]
    public async Task GoogleCloudSecretStore_SetAndGetSecret_RoundtripsAndDisambiguatesNames()
    {
        var options = CreateOptions(o => o.SecretPrefix = "gcp-");
        var secretStore = new GoogleCloudSecretManagerStore(options);

        (await secretStore.SetSecretAsync("tenant_a", "val-underscore")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant.a", "val-dot")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant-a", "val-hyphen")).IsSuccess.Should().BeTrue();

        (await secretStore.GetSecretAsync("tenant_a")).Value.UnsafeValue.Should().Be("val-underscore");
        (await secretStore.GetSecretAsync("tenant.a")).Value.UnsafeValue.Should().Be("val-dot");
        (await secretStore.GetSecretAsync("tenant-a")).Value.UnsafeValue.Should().Be("val-hyphen");

        await Assert.ThrowsAsync<ArgumentNullException>(() => secretStore.SetSecretAsync("valid", null!).AsTask());
    }

    [Fact]
    public async Task GoogleCloudSecretStore_MissingProjectIdOrEmptyNames_FailClosed()
    {
        var options = CreateOptions();
        var secretStore = new GoogleCloudSecretManagerStore(options);

        (await secretStore.GetSecretAsync("")).IsFailure.Should().BeTrue();
        (await secretStore.GetSecretAsync("   ")).IsFailure.Should().BeTrue();
        (await secretStore.GetSecretAsync("non_existent_key")).IsFailure.Should().BeTrue();
        (await secretStore.SetSecretAsync("", "some-val")).IsFailure.Should().BeTrue();
        (await secretStore.SetSecretAsync("   ", "some-val")).IsFailure.Should().BeTrue();

        var noProjectStore = new GoogleCloudSecretManagerStore(
            Substitute.For<SecretManagerServiceClient>(),
            Options.Create(new GoogleCloudSecurityOptions { ProjectId = null }));
        (await noProjectStore.GetSecretAsync("sec")).Error.Code.Should().Be("Security.InvalidCiphertext");
        (await noProjectStore.SetSecretAsync("sec", "val")).Error.Code.Should().Be("Security.InvalidCiphertext");
    }

    [Fact]
    public async Task GoogleCloudKeyStore_SaveAndRetrieveKey_EnforcesKmsEnvelopeAndAadBinding()
    {
        var (options, context) = CreateOptionsWithContext();
        using var keyStore = new GoogleCloudKmsKeyStore(options);

        var keyId = new KeyIdentifier("gcp-envelope-key");
        var version = KeyVersion.Initial;
        var rawDek = RandomNumberGenerator.GetBytes(32);
        var rawBase64 = Convert.ToBase64String(rawDek);
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Signing, KeyStatus.Active, "ECDSA-P256-SHA256", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.FromSpan(rawDek));

        await Assert.ThrowsAsync<ArgumentNullException>(() => keyStore.SaveKeyAsync(null!).AsTask());

        var saveResult = await keyStore.SaveKeyAsync(key);
        saveResult.IsSuccess.Should().BeTrue();

        // Stored secret in GCP Secret Manager MUST NOT contain raw plaintext Base64 DEK
        var secretId = "kms-key-gcp-envelope-key-v1";
        context.SecretVersions.Should().ContainKey(secretId);
        var storedJson = context.SecretVersions[secretId];
        storedJson.Should().NotContain(rawBase64);

        var getResult = await keyStore.GetKeyAsync(keyId, version);
        getResult.IsSuccess.Should().BeTrue();
        getResult.Value.Metadata.KeyId.Should().Be(keyId);
        getResult.Value.Metadata.Version.Should().Be(version);
        getResult.Value.Metadata.Purpose.Should().Be(KeyPurpose.Signing);
        getResult.Value.GetKeyBytes().ToArray().Should().Equal(rawDek);

        // Tampering with 'purpose' in Secret Manager JSON causes Cloud KMS AAD verification failure!
        context.SecretVersions[secretId] = storedJson.Replace("\"purpose\":\"Signing\"", "\"purpose\":\"Encryption\"", StringComparison.Ordinal);
        var tamperedGet = await keyStore.GetKeyAsync(keyId, version);
        tamperedGet.IsFailure.Should().BeTrue();
        tamperedGet.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Theory]
    [InlineData(false, "proj", "global", "ring", "")]
    [InlineData(false, "proj", "global", "", "crypto-key")]
    [InlineData(false, "proj", "", "ring", "crypto-key")]
    [InlineData(true, "proj", "global", "ring", "crypto-key")]
    public async Task GoogleCloudKeyStore_MissingOrPartialKmsConfig_FailsClosedWithoutPlaintextDowngrade(
        bool nullKmsClient,
        string projectId,
        string locationId,
        string keyRingId,
        string cryptoKeyId)
    {
        var sm = Substitute.For<SecretManagerServiceClient>();
        var kms = nullKmsClient ? null : Substitute.For<KeyManagementServiceClient>();

        var options = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = projectId,
            LocationId = locationId,
            KeyRingId = keyRingId,
            KmsCryptoKeyId = cryptoKeyId,
            SecretManagerClient = sm
        });

        using var store = new GoogleCloudKmsKeyStore(kms, sm, options);
        var key = new CryptographicKey(
            new KeyMetadata(KeyIdentifier.Prefixed("k1"), KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow),
            SecretBuffer.CreateRandom(32));

        var saveResult = await store.SaveKeyAsync(key);
        saveResult.IsFailure.Should().BeTrue();
        saveResult.Error.Code.Should().Be("Security.EncryptionFailed");

        var getResult = await store.GetKeyAsync(key.Metadata.KeyId, key.Metadata.Version);
        getResult.IsFailure.Should().BeTrue();
        getResult.Error.Code.Should().Be("Security.DecryptionFailed");

        // Secret Manager MUST NEVER be called when KMS wrapping configuration is incomplete
        await sm.DidNotReceiveWithAnyArgs().AddSecretVersionAsync(default(SecretName)!, default(SecretPayload)!, CancellationToken.None);
        await sm.DidNotReceiveWithAnyArgs().CreateSecretAsync(default(ProjectName)!, default!, default!, CancellationToken.None);
        await sm.DidNotReceiveWithAnyArgs().AccessSecretVersionAsync(default(SecretVersionName)!, CancellationToken.None);
    }

    [Fact]
    public async Task GoogleCloudKeyStore_ListMetadata_FiltersSortsAndFailsClosedOnCorruptedLabels()
    {
        var (options, context) = CreateOptionsWithContext();
        using var keyStore = new GoogleCloudKmsKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("gcp-hsm");
        var m1 = new KeyMetadata(keyId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var m2 = new KeyMetadata(keyId, new KeyVersion(2), KeyPurpose.Signing, KeyStatus.Active, "ECDSA-P256", DateTimeOffset.UtcNow);
        var m3 = new KeyMetadata(keyId, new KeyVersion(3), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);

        await keyStore.SaveKeyAsync(new CryptographicKey(m1, SecretBuffer.CreateRandom(32)));
        await keyStore.SaveKeyAsync(new CryptographicKey(m2, SecretBuffer.CreateRandom(32)));
        await keyStore.SaveKeyAsync(new CryptographicKey(m3, SecretBuffer.CreateRandom(32)));

        var allList = (await keyStore.ListMetadataAsync()).Value;
        allList.Should().HaveCount(3);
        allList[0].Version.Value.Should().Be(3);
        allList[1].Version.Value.Should().Be(2);
        allList[2].Version.Value.Should().Be(1);

        var signList = (await keyStore.ListMetadataAsync(KeyPurpose.Signing)).Value;
        signList.Should().HaveCount(1);
        signList[0].Purpose.Should().Be(KeyPurpose.Signing);

        // Corrupted label fails closed
        var badSecret = new Secret
        {
            SecretName = new SecretName("test-project-123", "kms-key-corrupted-v1")
        };
        badSecret.Labels["erickson-key-id"] = "corrupted";
        badSecret.Labels["erickson-version"] = "1";
        badSecret.Labels["erickson-purpose"] = "InvalidPurpose";
        badSecret.Labels["erickson-status"] = "active";
        context.Secrets["kms-key-corrupted-v1"] = badSecret;

        var corruptedList = await keyStore.ListMetadataAsync();
        corruptedList.IsFailure.Should().BeTrue();
        corruptedList.Error.Code.Should().Be("Security.InvalidCiphertext");
    }

    [Fact]
    public async Task GoogleCloudKeyStore_UpdateStatus_UpdatesCorrectlyAndPreservesRetiredState()
    {
        var options = CreateOptions();
        using var keyStore = new GoogleCloudKmsKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("gcp-ecf");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Signing, KeyStatus.Active, "RSA-2048", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        await keyStore.SaveKeyAsync(key);

        var retireResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired);
        retireResult.IsSuccess.Should().BeTrue();

        var retiredKey = (await keyStore.GetKeyAsync(keyId, version)).Value;
        retiredKey.Metadata.Status.Should().Be(KeyStatus.Retired);
        retiredKey.Metadata.RevokedAtUtc.Should().BeNull();

        var revokeResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        revokeResult.IsSuccess.Should().BeTrue();

        var revokedKey = (await keyStore.GetKeyAsync(keyId, version)).Value;
        revokedKey.Metadata.Status.Should().Be(KeyStatus.Revoked);
        revokedKey.Metadata.RevokedAtUtc.Should().NotBeNull();

        var missingKeyId = KeyIdentifier.Prefixed("unknown");
        var missingUpdate = await keyStore.UpdateStatusAsync(missingKeyId, KeyVersion.Initial, KeyStatus.Destroyed);
        missingUpdate.IsFailure.Should().BeTrue();
        missingUpdate.Error.Code.Should().Be("Security.KeyNotFound");
    }

    [Fact]
    public async Task GoogleCloudKeyStore_GetKeyAsync_MalformedOrMismatchedMetadata_FailsClosed()
    {
        var (options, context) = CreateOptionsWithContext();
        using var store = new GoogleCloudKmsKeyStore(options);

        var keyId = new KeyIdentifier("strict-key");
        var version = KeyVersion.Initial;
        var secretId = "kms-key-strict-key-v1";

        var invalidPayloads = new[]
        {
            "not-json",
            "{\"key_bytes\":12345,\"key_id\":\"strict-key\"}",
            "{\"key_bytes\":\"\",\"key_id\":\"strict-key\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"other-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-key\",\"version\":\"99\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-key\",\"version\":\"1\",\"purpose\":\"InvalidPurpose\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"999\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"   \",\"created_at\":\"2026-01-01T00:00:00Z\"}",
            "{\"key_bytes\":\"AQID\",\"key_id\":\"strict-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES-256-GCM\",\"created_at\":\"bad-date\"}"
        };

        foreach (var payload in invalidPayloads)
        {
            context.SecretVersions[secretId] = payload;
            var res = await store.GetKeyAsync(keyId, version);
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be("Security.InvalidCiphertext");
        }

        // Verify zero KMS Decrypt calls occurred on malformed/mismatched metadata
        await context.KmsClient.DidNotReceiveWithAnyArgs().DecryptAsync(default(DecryptRequest)!, CancellationToken.None);
    }

    [Fact]
    public async Task GoogleCloud_OutageAndCancellation_HandledProperly()
    {
        var (options, context) = CreateOptionsWithContext();
        var secretStore = new GoogleCloudSecretManagerStore(options);
        using var keyStore = new GoogleCloudKmsKeyStore(options);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var keyId = KeyIdentifier.Prefixed("gcp");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Signing, KeyStatus.Active, "ECDSA", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.GetSecretAsync("secret", cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.SetSecretAsync("secret", "val", cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.SaveKeyAsync(key, cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.GetKeyAsync(keyId, version, cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.ListMetadataAsync(cancellationToken: cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired, cts.Token).AsTask());

        (await keyStore.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        context.KmsClient.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Throws(new RpcException(new Status(StatusCode.Unavailable, "Cloud KMS unreachable")));
        context.KmsClient.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Throws(new RpcException(new Status(StatusCode.Unavailable, "Cloud KMS unreachable")));
        context.SecretClient.ListSecretsAsync(Arg.Any<ProjectName>())
            .Throws(new RpcException(new Status(StatusCode.Unavailable, "Cloud KMS unreachable")));

        (await keyStore.SaveKeyAsync(key)).Error.Description.Should().Contain("Cloud KMS unreachable");
        (await keyStore.GetKeyAsync(keyId, version)).Error.Description.Should().Contain("Cloud KMS unreachable");
        (await keyStore.ListMetadataAsync()).Error.Description.Should().Contain("Cloud KMS unreachable");
    }
}
