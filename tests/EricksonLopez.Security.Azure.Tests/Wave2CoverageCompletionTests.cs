// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Azure.Tests;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Azure.Internal;
using EricksonLopez.Security.Memory;
using global::Azure;
using global::Azure.Security.KeyVault.Keys;
using global::Azure.Security.KeyVault.Keys.Cryptography;
using global::Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;

public sealed class Wave2CoverageCompletionTests
{
    private sealed class ConfigurableWrappingProvider : IKmsKeyWrappingProvider
    {
        public Func<Result<byte[]>> WrapHandler { get; set; } = () => Result<byte[]>.Success([1, 2, 3, 4]);

        public Func<Result<ISecretBuffer>> UnwrapHandler { get; set; } = () => Result<ISecretBuffer>.Success(SecretBuffer.FromSpan(new byte[32]));

        public ValueTask<Result<byte[]>> WrapKeyAsync(
            ReadOnlyMemory<byte> plaintextKey,
            ReadOnlyMemory<byte> associatedData = default,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(WrapHandler());

        public ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(
            ReadOnlyMemory<byte> wrappedKey,
            ReadOnlyMemory<byte> associatedData = default,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(UnwrapHandler());
    }

    private static CryptographicKey CreateTestKey(
        string id = "az-key",
        int version = 1,
        KeyStatus status = KeyStatus.Active,
        DateTimeOffset? expiresAt = null,
        DateTimeOffset? revokedAt = null)
    {
        var meta = new KeyMetadata(
            new KeyIdentifier(id),
            new KeyVersion(version),
            KeyPurpose.Encryption,
            status,
            "AES-256-GCM",
            DateTimeOffset.UtcNow,
            expiresAt,
            revokedAt);
        return new CryptographicKey(meta, SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32)));
    }

    [Fact]
    public void Constructors_And_AzureSecretNameNormalizer_AllEdgeBranches_AreCovered()
    {
        var secretClient = Substitute.For<SecretClient>();
        var cryptoClient = Substitute.For<CryptographyClient>();
        var keyClient = Substitute.For<KeyClient>();
        keyClient.GetCryptographyClient("my-kek").Returns(cryptoClient);

        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultKeyStore(null!, cryptoClient));
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultKeyStore(secretClient, (CryptographyClient)null!));
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultSecretStore((SecretClient)null!));

        using var ks1 = new AzureKeyVaultKeyStore(secretClient, cryptoClient, options: null);
        using var ks2 = new AzureKeyVaultKeyStore(secretClient, cryptoClient, Options.Create(new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://vault.azure.net/")
        }));

        // ResolveCryptographyClient via KeyClient + KeyEncryptionKeyName, and custom TokenCredential branches
        var customCred = Substitute.For<global::Azure.Core.TokenCredential>();
        using var ks3 = new AzureKeyVaultKeyStore(secretClient, Options.Create(new AzureKeyVaultOptions
        {
            KeyEncryptionKeyName = "  my-kek  ",
            KeyClient = keyClient
        }));
        keyClient.Received(1).GetCryptographyClient("my-kek");

        using var ks4 = new AzureKeyVaultKeyStore(secretClient, Options.Create(new AzureKeyVaultOptions
        {
            KeyEncryptionKeyId = new Uri("https://vault.azure.net/keys/kek/1"),
            Credential = customCred
        }));
        using var ks4DefaultCred = new AzureKeyVaultKeyStore(secretClient, Options.Create(new AzureKeyVaultOptions
        {
            KeyEncryptionKeyId = new Uri("https://vault.azure.net/keys/kek/1")
        }));
        using var ks5 = new AzureKeyVaultKeyStore(secretClient, Options.Create(new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://vault.azure.net/"),
            KeyEncryptionKeyName = "kek-by-vault",
            Credential = customCred
        }));
        using var ks5DefaultCred = new AzureKeyVaultKeyStore(secretClient, Options.Create(new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://vault.azure.net/"),
            KeyEncryptionKeyName = "kek-by-vault"
        }));
        using var ks6 = new AzureKeyVaultKeyStore(secretClient, new ConfigurableWrappingProvider(), Options.Create(new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://vault.azure.net/")
        }));

        var ss1 = new AzureKeyVaultSecretStore(secretClient, options: null);
        var ss2 = new AzureKeyVaultSecretStore(secretClient, Options.Create(new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://vault.azure.net/"),
            SecretPrefix = "pfx-"
        }));
        ss1.NormalizeKey("simple").Should().Be("simple");
        ss2.NormalizeKey("simple").Should().Be("pfx-simple");

        // AzureSecretNameNormalizer branches: digits, chars < '0', between '9' and 'a', > 'z', trailing non-alnum, symbol-only
        AzureSecretNameNormalizer.NormalizeIdentifier("abc09").Should().Be("abc09");
        AzureSecretNameNormalizer.NormalizeIdentifier("abc!@_~09").Should().StartWith("abc-09--");
        AzureSecretNameNormalizer.NormalizeIdentifier("abc~").Should().StartWith("abc--");
        AzureSecretNameNormalizer.NormalizeIdentifier("abc!").Should().StartWith("abc--");
        AzureSecretNameNormalizer.NormalizeIdentifier("abc!!!").Should().StartWith("abc--");
        AzureSecretNameNormalizer.NormalizeIdentifier("$$$").Should().StartWith("id--");
        AzureSecretNameNormalizer.NormalizeIdentifier("-leading").Should().StartWith("leading--");
        AzureSecretNameNormalizer.NormalizeIdentifier("trailing-").Should().StartWith("trailing--");
        AzureSecretNameNormalizer.NormalizeIdentifier("double--hyphen").Should().StartWith("double-hyphen--");
        AzureSecretNameNormalizer.NormalizeIdentifier(new string('a', 70)).Should().StartWith(new string('a', 64) + "--");
    }

    [Fact]
    public async Task SaveKeyAsync_And_GetKeyAsync_ProviderAndCryptoClientErrorGuards_AreCovered()
    {
        var secretClient = Substitute.For<SecretClient>();
        var cryptoClient = Substitute.For<CryptographyClient>();
        var provider = new ConfigurableWrappingProvider();

        // 1. Provider WrapKeyAsync failure & empty wrapped material
        using (var providerStore = new AzureKeyVaultKeyStore(secretClient, provider))
        {
            provider.WrapHandler = () => SecurityError.EncryptionFailed("provider wrap fail");
            using var k1 = CreateTestKey();
            var r1 = await providerStore.SaveKeyAsync(k1);
            r1.IsFailure.Should().BeTrue();
            r1.Error.Code.Should().Be("Security.EncryptionFailed");

            provider.WrapHandler = () => Result<byte[]>.Success([]);
            var r2 = await providerStore.SaveKeyAsync(k1);
            r2.IsFailure.Should().BeTrue();
            r2.Error.Description.Should().Contain("empty wrapped key material");

            provider.WrapHandler = () => Result<byte[]>.Success(null!);
            (await providerStore.SaveKeyAsync(k1)).IsFailure.Should().BeTrue();
        }

        // 2. CryptographyClient WrapKeyAsync empty EncryptedKey + SaveKeyAsync with ExpiresAtUtc and RevokedAtUtc
        KeyVaultSecret? capturedSecret = null;
        secretClient.SetSecretAsync(Arg.Any<KeyVaultSecret>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capturedSecret = ci.Arg<KeyVaultSecret>();
                return Task.FromResult(Response.FromValue(capturedSecret, Substitute.For<Response>()));
            });

        using (var cryptoStore = new AzureKeyVaultKeyStore(secretClient, cryptoClient))
        {
            cryptoClient.WrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
                .Returns(Task.FromResult<WrapResult>(null!));
            using var kEmpty = CreateTestKey();
            (await cryptoStore.SaveKeyAsync(kEmpty)).Error.Description.Should().Contain("empty wrapped key material");

            cryptoClient.WrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(CryptographyModelFactory.WrapResult("https://v.vault.azure.net/keys/k/1", [], KeyWrapAlgorithm.RsaOaep256)));
            (await cryptoStore.SaveKeyAsync(kEmpty)).Error.Description.Should().Contain("empty wrapped key material");

            cryptoClient.WrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(CryptographyModelFactory.WrapResult("https://v.vault.azure.net/keys/k/1", [1, 2, 3, 4], KeyWrapAlgorithm.RsaOaep256)));

            var exp = DateTimeOffset.UtcNow.AddDays(10);
            var rev = DateTimeOffset.UtcNow;
            using var kFull = CreateTestKey(status: KeyStatus.Revoked, expiresAt: exp, revokedAt: rev);
            (await cryptoStore.SaveKeyAsync(kFull)).IsSuccess.Should().BeTrue();
            capturedSecret.Should().NotBeNull();
            capturedSecret!.Properties.Tags.Should().ContainKey("ExpiresAtUtc");
            capturedSecret.Properties.Tags.Should().ContainKey("RevokedAtUtc");
            capturedSecret.Properties.Enabled.Should().BeFalse();
        }
    }

    [Fact]
    public async Task GetKeyAsync_CorruptedSecretRecords_ReturnExpectedValidationFailures()
    {
        var secretClient = Substitute.For<SecretClient>();
        var cryptoClient = Substitute.For<CryptographyClient>();
        var provider = new ConfigurableWrappingProvider();

        static KeyVaultSecret MakeValidTaggedSecret(string value, string? wrapAlg = "RSA-OAEP-256", string? binding = null)
        {
            var s = new KeyVaultSecret("key-az-key-v1", value);
            s.Properties.Tags["KeyId"] = "az-key";
            s.Properties.Tags["Version"] = "1";
            s.Properties.Tags["Purpose"] = KeyPurpose.Encryption.ToString();
            s.Properties.Tags["Status"] = KeyStatus.Active.ToString();
            s.Properties.Tags["AlgorithmId"] = "AES-256-GCM";
            s.Properties.Tags["CreatedAtUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
            if (wrapAlg is not null)
            {
                s.Properties.Tags["WrapAlgorithm"] = wrapAlg;
            }

            if (binding is not null)
            {
                s.Properties.Tags["EnvelopeBinding"] = binding;
            }

            return s;
        }

        var keyId = new KeyIdentifier("az-key");
        var ver = new KeyVersion(1);
        var valid32ByteB64 = Convert.ToBase64String(new byte[32]);

        using var cryptoStore = new AzureKeyVaultKeyStore(secretClient, cryptoClient);

        // 1. Empty secret.Value
        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(new KeyVaultSecret("key-az-key-v1", "   "), Substitute.For<Response>())));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.InvalidCiphertext");

        // 2. Invalid metadata tag (CreatedAtUtc malformed)
        var badMetaSecret = MakeValidTaggedSecret("AAAA", binding: valid32ByteB64);
        badMetaSecret.Properties.Tags["CreatedAtUtc"] = "not-a-timestamp";
        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(badMetaSecret, Substitute.For<Response>())));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("CreatedAtUtc");

        // 3. Missing WrapAlgorithm or EnvelopeBinding
        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(MakeValidTaggedSecret("AAAA", wrapAlg: null, binding: valid32ByteB64), Substitute.For<Response>())));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("missing required envelope wrapping");

        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(MakeValidTaggedSecret("AAAA", wrapAlg: "RSA-OAEP-256", binding: "  "), Substitute.For<Response>())));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("missing required envelope wrapping");

        // 4. Malformed Base64
        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(MakeValidTaggedSecret("%%%not-base64%%%", binding: valid32ByteB64), Substitute.For<Response>())));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("malformed Base64");

        // 5. Invalid envelope dimensions (binding != 32 bytes)
        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(MakeValidTaggedSecret("AAAA", binding: "AAAA"), Substitute.For<Response>())));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("invalid envelope payload dimensions");

        // 6. CryptographyClient UnwrapKeyAsync returns null or empty key
        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(MakeValidTaggedSecret("AAAA", binding: valid32ByteB64), Substitute.For<Response>())));
        cryptoClient.UnwrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<UnwrapResult>(null!));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.DecryptionFailed");

        cryptoClient.UnwrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(CryptographyModelFactory.UnwrapResult("https://v.vault.azure.net/keys/k/1", [], KeyWrapAlgorithm.RsaOaep256)));
        (await cryptoStore.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.DecryptionFailed");

        // TryParseMetadataFromProperties edge branches: Version=0, whitespace Purpose/Status/AlgorithmId/ExpiresAtUtc/RevokedAtUtc, numeric Status
        static SecretProperties MakeBaseProps()
        {
            var p = SecretModelFactory.SecretProperties(name: "key-az-key-v1", createdOn: DateTimeOffset.UtcNow);
            p.Tags["KeyId"] = "az-key";
            p.Tags["Version"] = "1";
            p.Tags["Purpose"] = KeyPurpose.Encryption.ToString();
            p.Tags["Status"] = KeyStatus.Active.ToString();
            p.Tags["AlgorithmId"] = "AES-256-GCM";
            return p;
        }

        var pVerZero = MakeBaseProps();
        pVerZero.Tags["Version"] = "0";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pVerZero, null, null, out _, out _).Should().BeFalse();

        var pPurposeWs = MakeBaseProps();
        pPurposeWs.Tags["Purpose"] = "   ";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pPurposeWs, null, null, out _, out _).Should().BeFalse();

        var pStatusWs = MakeBaseProps();
        pStatusWs.Tags["Status"] = "   ";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pStatusWs, null, null, out _, out _).Should().BeFalse();

        var pStatusNum = MakeBaseProps();
        pStatusNum.Tags["Status"] = "1";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pStatusNum, null, null, out _, out _).Should().BeFalse();

        var pAlgWs = MakeBaseProps();
        pAlgWs.Tags["AlgorithmId"] = "   ";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pAlgWs, null, null, out _, out _).Should().BeFalse();

        var pOptionalWs = MakeBaseProps();
        pOptionalWs.Tags["ExpiresAtUtc"] = "   ";
        pOptionalWs.Tags["RevokedAtUtc"] = "   ";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pOptionalWs, null, null, out _, out _).Should().BeTrue();

        // 7. Provider wrap algorithm mismatch & provider envelope binding mismatch
        using var providerStore = new AzureKeyVaultKeyStore(secretClient, provider);
        (await providerStore.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("does not match configured KeyWrappingProvider");

        secretClient.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(
                MakeValidTaggedSecret("AAAA", wrapAlg: AzureKeyVaultKeyStore.ProviderWrapAlgorithmTag, binding: valid32ByteB64),
                Substitute.For<Response>())));
        provider.UnwrapHandler = () => Result<ISecretBuffer>.Success(SecretBuffer.FromSpan(new byte[32]));
        (await providerStore.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Fact]
    public async Task UpdateStatusAsync_VersionOrdering_EmptyVersions_MalformedTags_And_StateTransitions_AreCovered()
    {
        var secretClient = Substitute.For<SecretClient>();
        var cryptoClient = Substitute.For<CryptographyClient>();
        using var store = new AzureKeyVaultKeyStore(secretClient, cryptoClient);

        var keyId = new KeyIdentifier("az-key");
        var ver = new KeyVersion(1);

        // 1. Undefined enum status
        var undefRes = await store.UpdateStatusAsync(keyId, ver, (KeyStatus)999);
        undefRes.IsFailure.Should().BeTrue();
        undefRes.Error.Code.Should().Be("Security.PolicyViolation");

        // 2. Empty versions list -> KeyNotFound
        var emptyPage = Page<SecretProperties>.FromValues([], null, Substitute.For<Response>());
        secretClient.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages([emptyPage]));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Code.Should().Be("Security.KeyNotFound");

        // 3. Malformed metadata in latest version + all UpdatedOn/CreatedOn/null fallback ordering combinations
        var tBase = DateTimeOffset.UtcNow;
        var noDates1 = SecretModelFactory.SecretProperties(name: "key-az-key-v1");
        var createdNewer = SecretModelFactory.SecretProperties(name: "key-az-key-v1", createdOn: tBase.AddHours(-1));
        var createdOlder = SecretModelFactory.SecretProperties(name: "key-az-key-v1", createdOn: tBase.AddHours(-2));
        var updatedNewest = SecretModelFactory.SecretProperties(name: "key-az-key-v1", updatedOn: tBase);
        var noDates2 = SecretModelFactory.SecretProperties(name: "key-az-key-v1");
        var multiPage = Page<SecretProperties>.FromValues([noDates1, createdNewer, createdOlder, updatedNewest, noDates2], null, Substitute.For<Response>());
        secretClient.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages([multiPage]));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Code.Should().Be("Security.InvalidCiphertext");

        // 4. Retired -> Active (invalid), Retired -> Revoked (valid), Retired -> Destroyed (valid), Destroyed -> Active (invalid)
        static SecretProperties MakePropsWithStatus(KeyStatus status)
        {
            var p = SecretModelFactory.SecretProperties(name: "key-az-key-v1", createdOn: DateTimeOffset.UtcNow);
            p.Tags["KeyId"] = "az-key";
            p.Tags["Version"] = "1";
            p.Tags["Purpose"] = KeyPurpose.Encryption.ToString();
            p.Tags["Status"] = status.ToString();
            p.Tags["AlgorithmId"] = "AES-256-GCM";
            return p;
        }

        secretClient.UpdateSecretPropertiesAsync(Arg.Any<SecretProperties>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult(Response.FromValue(ci.Arg<SecretProperties>(), Substitute.For<Response>())));

        secretClient.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(_ => AsyncPageable<SecretProperties>.FromPages([
                Page<SecretProperties>.FromValues([MakePropsWithStatus(KeyStatus.Retired)], null, Substitute.For<Response>())
            ]));

        var retiredToActive = await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active);
        retiredToActive.IsFailure.Should().BeTrue();
        retiredToActive.Error.Code.Should().Be("Security.InvalidKeyTransition");

        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Destroyed)).IsSuccess.Should().BeTrue();

        secretClient.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(_ => AsyncPageable<SecretProperties>.FromPages([
                Page<SecretProperties>.FromValues([MakePropsWithStatus(KeyStatus.Destroyed)], null, Substitute.For<Response>())
            ]));

        var destroyedToActive = await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active);
        destroyedToActive.IsFailure.Should().BeTrue();
        destroyedToActive.Error.Code.Should().Be("Security.InvalidKeyTransition");
    }
}
