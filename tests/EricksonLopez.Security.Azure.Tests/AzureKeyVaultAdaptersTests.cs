// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Azure.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Azure;
using EricksonLopez.Security.Azure.Internal;
using EricksonLopez.Security.Memory;
using global::Azure;
using global::Azure.Security.KeyVault.Keys;
using global::Azure.Security.KeyVault.Keys.Cryptography;
using global::Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;

public sealed class AzureKeyVaultAdaptersTests
{
    private sealed class MockAzureContext
    {
        private readonly RSA _kek = RSA.Create(2048);

        public ConcurrentDictionary<string, KeyVaultSecret> Secrets { get; } = new(StringComparer.Ordinal);
        public SecretClient Client { get; }
        public CryptographyClient CryptoClient { get; }

        public MockAzureContext()
        {
            Client = Substitute.For<SecretClient>();
            CryptoClient = Substitute.For<CryptographyClient>();

            CryptoClient.WrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var alg = callInfo.ArgAt<KeyWrapAlgorithm>(0);
                    var plaintext = callInfo.ArgAt<byte[]>(1);
                    var ct = callInfo.ArgAt<CancellationToken>(2);
                    ct.ThrowIfCancellationRequested();
                    var wrapped = _kek.Encrypt(plaintext, RSAEncryptionPadding.OaepSHA256);
                    var wrapRes = CryptographyModelFactory.WrapResult("https://testvault.vault.azure.net/keys/master-kek/1", wrapped, alg);
                    return Task.FromResult(wrapRes);
                });

            CryptoClient.UnwrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var alg = callInfo.ArgAt<KeyWrapAlgorithm>(0);
                    var wrapped = callInfo.ArgAt<byte[]>(1);
                    var ct = callInfo.ArgAt<CancellationToken>(2);
                    ct.ThrowIfCancellationRequested();
                    var unwrapped = _kek.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
                    var unwrapRes = CryptographyModelFactory.UnwrapResult("https://testvault.vault.azure.net/keys/master-kek/1", unwrapped, alg);
                    return Task.FromResult(unwrapRes);
                });

            Client.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var name = callInfo.ArgAt<string>(0);
                    var ct = callInfo.ArgAt<CancellationToken>(2);
                    ct.ThrowIfCancellationRequested();
                    if (Secrets.TryGetValue(name, out var secret))
                    {
                        if (secret.Properties.Enabled == false)
                        {
                            throw new RequestFailedException(403, "Operation get is not allowed on a disabled secret.", "SecretDisabled", null);
                        }

                        return Task.FromResult(Response.FromValue(secret, Substitute.For<Response>()));
                    }

                    throw new RequestFailedException(404, "Secret not found");
                });

            Client.SetSecretAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var name = callInfo.ArgAt<string>(0);
                    var value = callInfo.ArgAt<string>(1);
                    var ct = callInfo.ArgAt<CancellationToken>(2);
                    ct.ThrowIfCancellationRequested();
                    var props = SecretModelFactory.SecretProperties(name: name, createdOn: DateTimeOffset.UtcNow);
                    props.Enabled = true;
                    var secret = SecretModelFactory.KeyVaultSecret(props, value);
                    Secrets[name] = secret;
                    return Task.FromResult(Response.FromValue(secret, Substitute.For<Response>()));
                });

            Client.SetSecretAsync(Arg.Any<KeyVaultSecret>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var secret = callInfo.Arg<KeyVaultSecret>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    Secrets[secret.Name] = secret;
                    return Task.FromResult(Response.FromValue(secret, Substitute.For<Response>()));
                });

            Client.UpdateSecretPropertiesAsync(Arg.Any<SecretProperties>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var props = callInfo.Arg<SecretProperties>();
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    if (Secrets.TryGetValue(props.Name, out var existing))
                    {
                        var tagSnapshot = props.Tags.ToArray();
                        existing.Properties.Tags.Clear();
                        foreach (var kvp in tagSnapshot)
                        {
                            existing.Properties.Tags[kvp.Key] = kvp.Value;
                        }

                        existing.Properties.Enabled = props.Enabled;
                        return Task.FromResult(Response.FromValue(existing.Properties, Substitute.For<Response>()));
                    }

                    throw new RequestFailedException(404, "Secret not found");
                });

            Client.GetPropertiesOfSecretsAsync(Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var ct = callInfo.Arg<CancellationToken>();
                    ct.ThrowIfCancellationRequested();
                    var list = Secrets.Values.Select(s => s.Properties).ToList();
                    var page = Page<SecretProperties>.FromValues(list, null, Substitute.For<Response>());
                    return AsyncPageable<SecretProperties>.FromPages(new[] { page });
                });

            Client.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
                .Returns(callInfo =>
                {
                    var name = callInfo.ArgAt<string>(0);
                    var ct = callInfo.ArgAt<CancellationToken>(1);
                    ct.ThrowIfCancellationRequested();
                    if (Secrets.TryGetValue(name, out var existing))
                    {
                        var page = Page<SecretProperties>.FromValues(new[] { existing.Properties }, null, Substitute.For<Response>());
                        return AsyncPageable<SecretProperties>.FromPages(new[] { page });
                    }

                    throw new RequestFailedException(404, "Secret not found");
                });
        }
    }

    private sealed class MockAeadKeyWrappingProvider : IKmsKeyWrappingProvider
    {
        private readonly byte[] _kek = RandomNumberGenerator.GetBytes(32);

        public ValueTask<Result<byte[]>> WrapKeyAsync(
            ReadOnlyMemory<byte> plaintextKey,
            ReadOnlyMemory<byte> associatedData = default,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = new byte[plaintextKey.Length];
            var tag = new byte[16];
            using var aes = new AesGcm(_kek, 16);
            aes.Encrypt(nonce, plaintextKey.Span, ciphertext, tag, associatedData.Span);

            var combined = new byte[12 + 16 + ciphertext.Length];
            Buffer.BlockCopy(nonce, 0, combined, 0, 12);
            Buffer.BlockCopy(tag, 0, combined, 12, 16);
            Buffer.BlockCopy(ciphertext, 0, combined, 28, ciphertext.Length);
            return ValueTask.FromResult(Result<byte[]>.Success(combined));
        }

        public ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(
            ReadOnlyMemory<byte> wrappedKey,
            ReadOnlyMemory<byte> associatedData = default,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (wrappedKey.Length <= 28)
            {
                return ValueTask.FromResult<Result<ISecretBuffer>>(SecurityError.InvalidCiphertext());
            }

            var span = wrappedKey.Span;
            var plaintext = new byte[span.Length - 28];
            try
            {
                using var aes = new AesGcm(_kek, 16);
                aes.Decrypt(span[..12], span[28..], span.Slice(12, 16), plaintext, associatedData.Span);
                return ValueTask.FromResult(Result<ISecretBuffer>.Success(SecretBuffer.FromSpan(plaintext)));
            }
            catch (CryptographicException)
            {
                return ValueTask.FromResult<Result<ISecretBuffer>>(SecurityError.AuthenticationTagMismatch());
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    private static (IOptions<AzureKeyVaultOptions> Options, MockAzureContext Context) CreateContextAndOptions(Action<AzureKeyVaultOptions>? configure = null)
    {
        var context = new MockAzureContext();
        var options = new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://testvault.vault.azure.net/"),
            SecretClient = context.Client,
            CryptographyClient = context.CryptoClient
        };
        configure?.Invoke(options);
        return (Options.Create(options), context);
    }

    private static IOptions<AzureKeyVaultOptions> CreateOptions(Action<AzureKeyVaultOptions>? configure = null) =>
        CreateContextAndOptions(configure).Options;

    [Fact]
    public void AzureKeyVaultOptions_PropertiesGetAndSet()
    {
        var options = new AzureKeyVaultOptions();
        options.VaultUri.Should().BeNull();
        options.SecretPrefix.Should().Be(string.Empty);
        options.KeyWrapAlgorithm.Should().Be(KeyWrapAlgorithm.RsaOaep256);

        var uri = new Uri("https://custom.vault.azure.net/");
        var kekUri = new Uri("https://custom.vault.azure.net/keys/master-kek");
        options.VaultUri = uri;
        options.SecretPrefix = "custom-";
        options.Credential = null;
        options.SecretClient = null;
        options.KeyClient = null;
        options.CryptographyClient = null;
        options.KeyEncryptionKeyId = kekUri;
        options.KeyEncryptionKeyName = "master-kek";
        options.KeyWrapAlgorithm = KeyWrapAlgorithm.A256KW;

        options.VaultUri.Should().Be(uri);
        options.SecretPrefix.Should().Be("custom-");
        options.Credential.Should().BeNull();
        options.SecretClient.Should().BeNull();
        options.KeyClient.Should().BeNull();
        options.CryptographyClient.Should().BeNull();
        options.KeyEncryptionKeyId.Should().Be(kekUri);
        options.KeyEncryptionKeyName.Should().Be("master-kek");
        options.KeyWrapAlgorithm.Should().Be(KeyWrapAlgorithm.A256KW);
    }

    [Fact]
    public void AzureKeyVault_NonHttpsOrRelativeUris_ThrowArgumentException()
    {
        var httpVault = Options.Create(new AzureKeyVaultOptions { VaultUri = new Uri("http://insecure.vault.azure.net/") });
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultSecretStore(httpVault));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(httpVault));

        var relativeVault = Options.Create(new AzureKeyVaultOptions { VaultUri = new Uri("/relative/vault", UriKind.Relative) });
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultSecretStore(relativeVault));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(relativeVault));

        var httpKek = Options.Create(new AzureKeyVaultOptions
        {
            SecretClient = Substitute.For<SecretClient>(),
            KeyEncryptionKeyId = new Uri("http://insecure.vault.azure.net/keys/kek")
        });
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(httpKek));
    }

    [Fact]
    public void AzureKeyVault_DefaultOptions_ThrowsInvalidOperationException_WhenClientsNotProvided()
    {
        var defaultOptions = Options.Create(new AzureKeyVaultOptions());
        var exSecret = Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultSecretStore(defaultOptions));
        exSecret.Message.Should().Be("AzureKeyVaultSecretStore requires either a configured VaultUri or a pre-configured SecretClient.");

        var exKey = Assert.Throws<InvalidOperationException>(() => new AzureKeyVaultKeyStore(defaultOptions));
        exKey.Message.Should().Be("AzureKeyVaultKeyStore requires either a configured VaultUri or a pre-configured SecretClient.");

        var mockClient = Substitute.For<SecretClient>();
        var clientOptions = Options.Create(new AzureKeyVaultOptions { SecretClient = mockClient });
        using var clientKeyStore = new AzureKeyVaultKeyStore(clientOptions);
        var clientSecretStore = new AzureKeyVaultSecretStore(clientOptions);
        clientKeyStore.Should().NotBeNull();
        clientSecretStore.Should().NotBeNull();

        var uriOptions = Options.Create(new AzureKeyVaultOptions { VaultUri = new Uri("https://testvault.vault.azure.net/") });
        using var uriKeyStore = new AzureKeyVaultKeyStore(uriOptions);
        var uriSecretStore = new AzureKeyVaultSecretStore(uriOptions);
        uriKeyStore.Should().NotBeNull();
        uriSecretStore.Should().NotBeNull();

        var credMock = Substitute.For<global::Azure.Core.TokenCredential>();
        var customCredOptions = Options.Create(new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://testvault.vault.azure.net/"),
            KeyEncryptionKeyName = "master-kek",
            Credential = credMock
        });
        using var customKeyStore = new AzureKeyVaultKeyStore(customCredOptions);
        var customSecretStore = new AzureKeyVaultSecretStore(customCredOptions);
        customKeyStore.Should().NotBeNull();
        customSecretStore.Should().NotBeNull();
    }

    [Fact]
    public void AzureKeyVault_Constructors_NullArgumentChecks()
    {
        var stubOptions = CreateOptions();
        var liveOptions = Options.Create(new AzureKeyVaultOptions { SecretClient = Substitute.For<SecretClient>() });

        Assert.Throws<ArgumentNullException>("secretClient", () => new AzureKeyVaultKeyStore(null!, Substitute.For<CryptographyClient>()));
        Assert.Throws<ArgumentNullException>("cryptographyClient", () => new AzureKeyVaultKeyStore(Substitute.For<SecretClient>(), (CryptographyClient)null!));
        Assert.Throws<ArgumentNullException>("keyWrappingProvider", () => new AzureKeyVaultKeyStore(Substitute.For<SecretClient>(), (IKmsKeyWrappingProvider)null!));
        Assert.Throws<ArgumentNullException>("secretClient", () => new AzureKeyVaultSecretStore((SecretClient)null!));

        var exKeyOpt = Assert.Throws<ArgumentNullException>("options", () => new AzureKeyVaultKeyStore((IOptions<AzureKeyVaultOptions>)null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<AzureKeyVaultKeyStore>.Instance));
        exKeyOpt.ParamName.Should().Be("options");

        var exKeyLog1 = Assert.Throws<ArgumentNullException>("logger", () => new AzureKeyVaultKeyStore(stubOptions, null!));
        exKeyLog1.ParamName.Should().Be("logger");

        var exKeyLog2 = Assert.Throws<ArgumentNullException>("logger", () => new AzureKeyVaultKeyStore(liveOptions, null!));
        exKeyLog2.ParamName.Should().Be("logger");

        var exSecOpt = Assert.Throws<ArgumentNullException>("options", () => new AzureKeyVaultSecretStore((IOptions<AzureKeyVaultOptions>)null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<AzureKeyVaultSecretStore>.Instance));
        exSecOpt.ParamName.Should().Be("options");

        var exSecLog1 = Assert.Throws<ArgumentNullException>("logger", () => new AzureKeyVaultSecretStore(stubOptions, null!));
        exSecLog1.ParamName.Should().Be("logger");

        var exSecLog2 = Assert.Throws<ArgumentNullException>("logger", () => new AzureKeyVaultSecretStore(liveOptions, null!));
        exSecLog2.ParamName.Should().Be("logger");
    }

    [Fact]
    public void AddAzureKeyVaultSecurity_RegistersServicesAndValidatesNullArguments()
    {
        IServiceCollection nullServices = null!;
        var exNull1 = Assert.Throws<ArgumentNullException>("services", () => nullServices.AddAzureKeyVaultSecurity());
        exNull1.ParamName.Should().Be("services");

        var exNull2 = Assert.Throws<ArgumentNullException>("services", () => nullServices.AddAzureKeyVaultSecurity(_ => { }));
        exNull2.ParamName.Should().Be("services");
        exNull2.StackTrace.Should().NotContain("OptionsServiceCollectionExtensions");

        var exNull3 = Assert.Throws<ArgumentNullException>("configure", () => new ServiceCollection().AddAzureKeyVaultSecurity(null!));
        exNull3.ParamName.Should().Be("configure");

        var services = new ServiceCollection();
        services.AddSingleton(typeof(Microsoft.Extensions.Logging.ILogger<>), typeof(Microsoft.Extensions.Logging.Abstractions.NullLogger<>));
        services.AddAzureKeyVaultSecurity(o => o.SecretClient = Substitute.For<SecretClient>());

        using var provider = services.BuildServiceProvider();
        var keyStore = provider.GetRequiredService<IKeyStore>();
        var secretStore = provider.GetRequiredService<ISecretStore>();

        keyStore.Should().NotBeNull().And.BeOfType<AzureKeyVaultKeyStore>();
        secretStore.Should().NotBeNull().And.BeOfType<AzureKeyVaultSecretStore>();
    }

    [Fact]
    public async Task AzureKeyVault_Stores_Dispose_ClearsResourcesAndGuardsPostDisposeCalls()
    {
        var options = CreateOptions();
        var keyStore = new AzureKeyVaultKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("az-disp");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        var saveResult = await keyStore.SaveKeyAsync(key);
        saveResult.IsSuccess.Should().BeTrue();

        keyStore.Dispose();
        keyStore.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.GetKeyAsync(keyId, version).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.SaveKeyAsync(key).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.ListMetadataAsync().AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired).AsTask());
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_ZeroPlaintextDek_EnforcesEnvelopeWrappingAndRejectsMissingKek()
    {
        // 1. Missing KEK fails closed without touching SecretClient
        var bareSecretClient = Substitute.For<SecretClient>();
        using var unconfiguredStore = new AzureKeyVaultKeyStore(bareSecretClient);

        var keyId = new KeyIdentifier("azure-envelope-key");
        var version = KeyVersion.Initial;
        var rawDek = RandomNumberGenerator.GetBytes(32);
        var rawBase64 = Convert.ToBase64String(rawDek);
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.FromSpan(rawDek));

        var missingWrapSave = await unconfiguredStore.SaveKeyAsync(key);
        missingWrapSave.IsFailure.Should().BeTrue();
        missingWrapSave.Error.Code.Should().Be("Security.EncryptionFailed");
        await bareSecretClient.DidNotReceive().SetSecretAsync(Arg.Any<KeyVaultSecret>(), Arg.Any<CancellationToken>());

        var missingWrapGet = await unconfiguredStore.GetKeyAsync(keyId, version);
        missingWrapGet.IsFailure.Should().BeTrue();
        missingWrapGet.Error.Code.Should().Be("Security.DecryptionFailed");
        await bareSecretClient.DidNotReceive().GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>());

        // 2. With CryptographyClient (RSA-OAEP-256), stored secret value NEVER equals raw Base64 DEK
        var (options, context) = CreateContextAndOptions(o => o.SecretPrefix = "prod-");
        using var wrappedStore = new AzureKeyVaultKeyStore(options);

        var saveResult = await wrappedStore.SaveKeyAsync(key);
        saveResult.IsSuccess.Should().BeTrue();

        context.Secrets.Should().ContainKey("prod-key-azure-envelope-key-v1");
        var persistedSecret = context.Secrets["prod-key-azure-envelope-key-v1"];
        persistedSecret.Value.Should().NotBe(rawBase64);
        Convert.FromBase64String(persistedSecret.Value).Should().NotEqual(rawDek);
        persistedSecret.Properties.Tags["WrapAlgorithm"].Should().Be(KeyWrapAlgorithm.RsaOaep256.ToString());
        persistedSecret.Properties.Tags.Should().ContainKey("EnvelopeBinding");

        var roundtrip = await wrappedStore.GetKeyAsync(keyId, version);
        roundtrip.IsSuccess.Should().BeTrue();
        roundtrip.Value.GetKeyBytes().ToArray().Should().Equal(rawDek);

        // 3. Tampering with Purpose tag invalidates cryptographic EnvelopeBinding
        persistedSecret.Properties.Tags["Purpose"] = "Signing";
        var tamperedPurpose = await wrappedStore.GetKeyAsync(keyId, version);
        tamperedPurpose.IsFailure.Should().BeTrue();
        tamperedPurpose.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Restore Purpose, tamper with WrapAlgorithm tag (downgrade attempt to RSA1_5)
        persistedSecret.Properties.Tags["Purpose"] = "Encryption";
        persistedSecret.Properties.Tags["WrapAlgorithm"] = KeyWrapAlgorithm.Rsa15.ToString();
        var downgradedAlg = await wrappedStore.GetKeyAsync(keyId, version);
        downgradedAlg.IsFailure.Should().BeTrue();
        downgradedAlg.Error.Code.Should().Be("Security.InvalidCiphertext");
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_WithKeyWrappingProvider_RoundtripsAndRejectsTamperedMetadata()
    {
        var context = new MockAzureContext();
        var provider = new MockAeadKeyWrappingProvider();
        using var store = new AzureKeyVaultKeyStore(context.Client, provider);

        var keyId = new KeyIdentifier("provider-wrapped-key");
        var version = KeyVersion.Initial;
        var rawDek = RandomNumberGenerator.GetBytes(32);
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.FromSpan(rawDek));

        (await store.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();

        var persisted = context.Secrets["key-provider-wrapped-key-v1"];
        persisted.Value.Should().NotBe(Convert.ToBase64String(rawDek));
        persisted.Properties.Tags["WrapAlgorithm"].Should().Be(AzureKeyVaultKeyStore.ProviderWrapAlgorithmTag);

        var getOk = await store.GetKeyAsync(keyId, version);
        getOk.IsSuccess.Should().BeTrue();
        getOk.Value.GetKeyBytes().ToArray().Should().Equal(rawDek);

        // Tampering with AlgorithmId causes AEAD AAD mismatch during provider unwrap
        persisted.Properties.Tags["AlgorithmId"] = "CHACHA20-POLY1305";
        var tampered = await store.GetKeyAsync(keyId, version);
        tampered.IsFailure.Should().BeTrue();
        tampered.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Fact]
    public void AzureSecretNameNormalizer_DisambiguatesCollidingNonAlphanumericIdentifiers()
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

        var normalized = variants.Select(AzureSecretNameNormalizer.NormalizeIdentifier).ToList();
        normalized.Distinct(StringComparer.Ordinal).Should().HaveCount(variants.Length);
        normalized.Should().AllSatisfy(name => name.Should().MatchRegex("^[a-z0-9-]+$"));
        AzureSecretNameNormalizer.NormalizeIdentifier("tenant-a").Should().Be("tenant-a");
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_SetAndGetSecret_RoundtripsAndPreventsNameCollisions()
    {
        var options = CreateOptions(o => o.SecretPrefix = "test-");
        var secretStore = new AzureKeyVaultSecretStore(options);

        (await secretStore.SetSecretAsync("tenant_a", "val-underscore")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant.a", "val-dot")).IsSuccess.Should().BeTrue();
        (await secretStore.SetSecretAsync("tenant-a", "val-hyphen")).IsSuccess.Should().BeTrue();

        (await secretStore.GetSecretAsync("tenant_a")).Value.UnsafeValue.Should().Be("val-underscore");
        (await secretStore.GetSecretAsync("tenant.a")).Value.UnsafeValue.Should().Be("val-dot");
        (await secretStore.GetSecretAsync("tenant-a")).Value.UnsafeValue.Should().Be("val-hyphen");
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_DisabledSecret_ReturnsPolicyViolationNotInvalidCiphertext()
    {
        var (options, context) = CreateContextAndOptions();
        var secretStore = new AzureKeyVaultSecretStore(options);

        (await secretStore.SetSecretAsync("disabled-secret", "top-secret")).IsSuccess.Should().BeTrue();
        context.Secrets["disabled-secret"].Properties.Enabled = false;

        var result = await secretStore.GetSecretAsync("disabled-secret");
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_InvalidAndMissingSecrets_ReturnFailure()
    {
        var options = CreateOptions();
        var secretStore = new AzureKeyVaultSecretStore(options);

        var emptyGet1 = await secretStore.GetSecretAsync("");
        emptyGet1.IsFailure.Should().BeTrue();
        emptyGet1.Error.Description.Should().Be("The secret 'Empty secret name.' was not found.");

        var emptyGet2 = await secretStore.GetSecretAsync("   ");
        emptyGet2.IsFailure.Should().BeTrue();
        emptyGet2.Error.Description.Should().Be("The secret 'Empty secret name.' was not found.");

        (await secretStore.GetSecretAsync("non_existent")).IsFailure.Should().BeTrue();

        var emptySet1 = await secretStore.SetSecretAsync("", "val");
        emptySet1.IsFailure.Should().BeTrue();
        emptySet1.Error.Description.Should().Be("The secret 'Empty secret name.' was not found.");

        var emptySet2 = await secretStore.SetSecretAsync("   ", "val");
        emptySet2.IsFailure.Should().BeTrue();
        emptySet2.Error.Description.Should().Be("The secret 'Empty secret name.' was not found.");
    }

    [Fact]
    public void AzureKeyVaultSecretStore_NullOptions_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultSecretStore((IOptions<AzureKeyVaultOptions>)null!));
    }

    [Fact]
    public void AzureKeyVaultKeyStore_NullOptions_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultKeyStore((IOptions<AzureKeyVaultOptions>)null!));
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_SaveAndRetrieveKey_RoundtripsSuccessfully()
    {
        var options = CreateOptions();
        using var keyStore = new AzureKeyVaultKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("azure");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var buffer = SecretBuffer.CreateRandom(32);
        var key = new CryptographicKey(metadata, buffer);

        await Assert.ThrowsAsync<ArgumentNullException>(() => keyStore.SaveKeyAsync(null!).AsTask());

        var saveResult = await keyStore.SaveKeyAsync(key);
        saveResult.IsSuccess.Should().BeTrue();

        var getResult = await keyStore.GetKeyAsync(keyId, version);
        getResult.IsSuccess.Should().BeTrue();
        getResult.Value.Metadata.KeyId.Should().Be(keyId);
        getResult.Value.Metadata.Version.Should().Be(version);
        getResult.Value.Metadata.Status.Should().Be(KeyStatus.Active);

        var missingKeyId = KeyIdentifier.Prefixed("missing");
        var missingResult = await keyStore.GetKeyAsync(missingKeyId, KeyVersion.Initial);
        missingResult.IsFailure.Should().BeTrue();
        missingResult.Error.Code.Should().Be("Security.KeyNotFound");
        missingResult.Error.Description.Should().Contain(missingKeyId.ToString());
        missingResult.Error.Description.Should().Contain(KeyVersion.Initial.ToString());
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_ListMetadata_FiltersAndSortsCorrectly()
    {
        var options = CreateOptions();
        using var keyStore = new AzureKeyVaultKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("azure");
        var v1 = new KeyVersion(1);
        var v2 = new KeyVersion(2);
        var v3 = new KeyVersion(3);

        var m1 = new KeyMetadata(keyId, v1, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var m2 = new KeyMetadata(keyId, v2, KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", DateTimeOffset.UtcNow);
        var m3 = new KeyMetadata(keyId, v3, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);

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
        encList.All(m => m.Purpose == KeyPurpose.Encryption).Should().BeTrue();
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_UpdateStatus_RevokeDisablesSecret_GetKeyReturnsKeyRevoked_AndReactivateSucceeds()
    {
        var options = CreateOptions();
        using var keyStore = new AzureKeyVaultKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("azure");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        await keyStore.SaveKeyAsync(key);

        // Update to Revoked -> disables secret in Azure Key Vault
        var revokeResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        revokeResult.IsSuccess.Should().BeTrue();

        // Real Azure Key Vault returns 403 SecretDisabled on GetSecretAsync; store maps to KeyRevoked
        var getRevoked = await keyStore.GetKeyAsync(keyId, version);
        getRevoked.IsFailure.Should().BeTrue();
        getRevoked.Error.Code.Should().Be("Security.KeyRevoked");

        // Metadata remains inspectable via ListMetadataAsync (GetPropertiesOfSecretsAsync does not read disabled secret value)
        var listed = (await keyStore.ListMetadataAsync()).Value;
        listed.Should().ContainSingle();
        listed[0].Status.Should().Be(KeyStatus.Revoked);
        listed[0].RevokedAtUtc.Should().NotBeNull();

        // INV-05: Reverse or post-terminal transitions from Revoked are strictly forbidden
        var reactivateResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Active);
        reactivateResult.IsFailure.Should().BeTrue();
        reactivateResult.Error.Code.Should().Be("Security.InvalidKeyTransition");

        var destroyAfterRevokeResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Destroyed);
        destroyAfterRevokeResult.IsFailure.Should().BeTrue();
        destroyAfterRevokeResult.Error.Code.Should().Be("Security.InvalidKeyTransition");

        // Idempotent transition on an already-disabled secret (Revoked -> Revoked) succeeds via GetPropertiesOfSecretVersionsAsync
        var idempotentRevokeResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        idempotentRevokeResult.IsSuccess.Should().BeTrue();

        var listedRevoked = (await keyStore.ListMetadataAsync()).Value;
        listedRevoked.Should().ContainSingle();
        listedRevoked[0].Status.Should().Be(KeyStatus.Revoked);

        // Update non-existing key returns KeyNotFound
        var missingKeyId = KeyIdentifier.Prefixed("missing");
        var missingUpdate = await keyStore.UpdateStatusAsync(missingKeyId, KeyVersion.Initial, KeyStatus.Destroyed);
        missingUpdate.IsFailure.Should().BeTrue();
        missingUpdate.Error.Code.Should().Be("Security.KeyNotFound");
    }

    [Fact]
    public void AddAzureKeyVaultSecurity_RegistersServicesInContainer()
    {
        var services = new ServiceCollection();

        services.AddAzureKeyVaultSecurity(options =>
        {
            options.VaultUri = new Uri("https://test.vault.azure.net/");
            options.SecretPrefix = "app-";
        });

        using var provider = services.BuildServiceProvider();

        provider.GetService<IKeyStore>().Should().NotBeNull();
        provider.GetService<ISecretStore>().Should().NotBeNull();
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_UpdateStatus_ToRetired_LeavesEnabledAndAllowsDecryption()
    {
        var options = CreateOptions(o => o.VaultUri = new Uri("https://test.vault.azure.net/"));
        using var keyStore = new AzureKeyVaultKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("az");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        await keyStore.SaveKeyAsync(key);

        var retireResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired);
        retireResult.IsSuccess.Should().BeTrue();

        var retiredKey = (await keyStore.GetKeyAsync(keyId, version)).Value;
        retiredKey.Metadata.Status.Should().Be(KeyStatus.Retired);
        retiredKey.Metadata.RevokedAtUtc.Should().BeNull();
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_OverwritingExistingSecret_UpdatesSuccessfully()
    {
        var options = CreateOptions(o => o.VaultUri = new Uri("https://test.vault.azure.net/"));
        var secretStore = new AzureKeyVaultSecretStore(options);

        await secretStore.SetSecretAsync("Token", "InitialValue");
        var first = await secretStore.GetSecretAsync("Token");
        first.Value.UnsafeValue.Should().Be("InitialValue");

        await secretStore.SetSecretAsync("Token", "UpdatedValue");
        var second = await secretStore.GetSecretAsync("Token");
        second.Value.UnsafeValue.Should().Be("UpdatedValue");
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_WhenClientThrows_ReturnsFailure()
    {
        var secretClient = Substitute.For<SecretClient>();
        var options = Options.Create(new AzureKeyVaultOptions { SecretClient = secretClient });
        var secretStore = new AzureKeyVaultSecretStore(options);

        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(500, "Azure Key Vault outage"));

        var getResult = await secretStore.GetSecretAsync("secret");
        getResult.IsFailure.Should().BeTrue();
        getResult.Error.Description.Should().Contain("Azure Key Vault outage");

        secretClient.SetSecretAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(500, "Azure Key Vault outage"));

        var setResult = await secretStore.SetSecretAsync("secret", "new-val");
        setResult.IsFailure.Should().BeTrue();
        setResult.Error.Description.Should().Contain("Azure Key Vault outage");
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_WhenClientThrows_ReturnsFailure()
    {
        var secretClient = Substitute.For<SecretClient>();
        var cryptoClient = new MockAzureContext().CryptoClient;
        var options = Options.Create(new AzureKeyVaultOptions
        {
            SecretClient = secretClient,
            CryptographyClient = cryptoClient
        });
        using var keyStore = new AzureKeyVaultKeyStore(options);

        var keyId = KeyIdentifier.Prefixed("az");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        secretClient.SetSecretAsync(Arg.Any<KeyVaultSecret>(), Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(500, "Azure KMS down"));

        var saveResult = await keyStore.SaveKeyAsync(key);
        saveResult.IsFailure.Should().BeTrue();
        saveResult.Error.Description.Should().Contain("Azure KMS down");

        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(500, "Azure KMS down"));

        var getResult = await keyStore.GetKeyAsync(keyId, version);
        getResult.IsFailure.Should().BeTrue();
        getResult.Error.Description.Should().Contain("Azure KMS down");

        secretClient.GetPropertiesOfSecretsAsync(Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(500, "Azure KMS down"));

        var listResult = await keyStore.ListMetadataAsync();
        listResult.IsFailure.Should().BeTrue();
        listResult.Error.Description.Should().Contain("Azure KMS down");

        secretClient.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(500, "Azure KMS down"));

        var updateResult = await keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        updateResult.IsFailure.Should().BeTrue();
        updateResult.Error.Description.Should().Contain("Azure KMS down");
    }

    [Fact]
    public async Task AzureKeyVault_CancelledToken_ThrowsOperationCanceledException()
    {
        var options = CreateOptions();
        var secretStore = new AzureKeyVaultSecretStore(options);
        using var keyStore = new AzureKeyVaultKeyStore(options);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var keyId = KeyIdentifier.Prefixed("az");
        var version = KeyVersion.Initial;
        var metadata = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        var key = new CryptographicKey(metadata, SecretBuffer.CreateRandom(32));

        await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.GetSecretAsync("test", cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => secretStore.SetSecretAsync("test", "val", cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.SaveKeyAsync(key, cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.GetKeyAsync(keyId, version, cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.ListMetadataAsync(cancellationToken: cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Retired, cts.Token).AsTask());
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_LiveClient_GetSecret_SuccessAndFailures()
    {
        var secretClient = Substitute.For<SecretClient>();
        var options = Options.Create(new AzureKeyVaultOptions
        {
            SecretPrefix = "app-",
            SecretClient = secretClient
        });
        var store = new AzureKeyVaultSecretStore(options);

        var expectedDisambiguatedName = store.NormalizeKey("db.password");
        var props = SecretModelFactory.SecretProperties(name: expectedDisambiguatedName);
        var secret = SecretModelFactory.KeyVaultSecret(props, "db-pass-123");
        var response = Response.FromValue(secret, Substitute.For<Response>());

        secretClient.GetSecretAsync(Arg.Is<string>(s => s == expectedDisambiguatedName), Arg.Is<string?>(v => v == null), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(response));

        var result = await store.GetSecretAsync("db.password");
        result.IsSuccess.Should().BeTrue();
        result.Value.UnsafeValue.Should().Be("db-pass-123");

        secretClient.GetSecretAsync(Arg.Is<string>(s => s == "app-missing"), Arg.Is<string?>(v => v == null), Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(404, "Not found"));

        var notFoundResult = await store.GetSecretAsync("missing");
        notFoundResult.IsFailure.Should().BeTrue();
        notFoundResult.Error.Code.Should().Be("Security.SecretNotFound");

        secretClient.GetSecretAsync(Arg.Is<string>(s => s == "app-error"), Arg.Is<string?>(v => v == null), Arg.Any<CancellationToken>())
            .Throws(new RequestFailedException(500, "Internal Server Error"));

        var errorResult = await store.GetSecretAsync("error");
        errorResult.IsFailure.Should().BeTrue();
        errorResult.Error.Description.Should().Contain("Azure Key Vault request failed with status 500: Internal Server Error");
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_LiveClient_ListMetadata_SuccessFilteringAndFailClosedOnCorruptedTags()
    {
        var secretClient = Substitute.For<SecretClient>();
        var options = Options.Create(new AzureKeyVaultOptions
        {
            SecretClient = secretClient
        });
        using var store = new AzureKeyVaultKeyStore(options);

        var now = DateTimeOffset.UtcNow;

        var p1 = SecretModelFactory.SecretProperties(name: "key1", createdOn: now);
        p1.Enabled = true;
        p1.Tags["KeyId"] = "k1";
        p1.Tags["Version"] = "1";
        p1.Tags["Purpose"] = "Encryption";
        p1.Tags["Status"] = "Active";
        p1.Tags["AlgorithmId"] = "AES-256-GCM";

        var p2 = SecretModelFactory.SecretProperties(name: "key2", createdOn: now);
        p2.Enabled = true;
        p2.Tags["KeyId"] = "k1";
        p2.Tags["Version"] = "2";
        p2.Tags["Purpose"] = "Signing";
        p2.Tags["Status"] = "Active";
        p2.Tags["AlgorithmId"] = "HMAC-SHA256";

        var p3 = SecretModelFactory.SecretProperties(name: "key3", createdOn: now);
        p3.Enabled = true;
        p3.Tags["KeyId"] = "k1";
        p3.Tags["Version"] = "3";
        p3.Tags["Purpose"] = "Encryption";
        p3.Tags["Status"] = "Retired";
        p3.Tags["AlgorithmId"] = "AES-256-GCM";

        var p4 = SecretModelFactory.SecretProperties(name: "nonkey");
        p4.Enabled = true;
        p4.Tags["Other"] = "value";

        var p5OnlyKeyId = SecretModelFactory.SecretProperties(name: "keyIdOnly");
        p5OnlyKeyId.Enabled = true;
        p5OnlyKeyId.Tags["KeyId"] = "k1";

        var p6OnlyVersion = SecretModelFactory.SecretProperties(name: "versionOnly");
        p6OnlyVersion.Enabled = true;
        p6OnlyVersion.Tags["Version"] = "4";

        var page = Page<SecretProperties>.FromValues(new[] { p1, p2, p3, p4, p5OnlyKeyId, p6OnlyVersion }, null, Substitute.For<Response>());
        var asyncPageable = AsyncPageable<SecretProperties>.FromPages(new[] { page });

        secretClient.GetPropertiesOfSecretsAsync(Arg.Any<CancellationToken>())
            .Returns(asyncPageable);

        var filteredResult = await store.ListMetadataAsync(KeyPurpose.Encryption);
        filteredResult.IsSuccess.Should().BeTrue();
        filteredResult.Value.Count.Should().Be(2);
        filteredResult.Value[0].Version.Value.Should().Be(3);
        filteredResult.Value[1].Version.Value.Should().Be(1);

        var allResult = await store.ListMetadataAsync();
        allResult.IsSuccess.Should().BeTrue();
        allResult.Value.Count.Should().Be(3);

        // Corrupted metadata tag fails closed instead of silently defaulting Status or Purpose
        var corrupted = SecretModelFactory.SecretProperties(name: "corrupted", createdOn: now);
        corrupted.Tags["KeyId"] = "k1";
        corrupted.Tags["Version"] = "5";
        corrupted.Tags["Purpose"] = "InvalidPurpose";
        corrupted.Tags["Status"] = "Active";
        corrupted.Tags["AlgorithmId"] = "AES-256-GCM";

        var corruptedPage = Page<SecretProperties>.FromValues(new[] { corrupted }, null, Substitute.For<Response>());
        secretClient.GetPropertiesOfSecretsAsync(Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages(new[] { corruptedPage }));

        var corruptedResult = await store.ListMetadataAsync();
        corruptedResult.IsFailure.Should().BeTrue();
        corruptedResult.Error.Code.Should().Be("Security.InvalidCiphertext");
    }
}
