// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Azure.Tests;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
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
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;

public sealed class AzureMutationKillTests
{
    [Fact]
    public async Task AzureKeyVaultKeyStore_ConstructorsCancellationAndWrapperErrors_KillSurvivingMutants()
    {
        var sc = Substitute.For<SecretClient>();
        var cc = Substitute.For<CryptographyClient>();
        var kwp = Substitute.For<IKmsKeyWrappingProvider>();
        var httpUriOpts = Options.Create(new AzureKeyVaultOptions { VaultUri = new Uri("http://bad.vault.azure.net/") });
        var httpKekOpts = Options.Create(new AzureKeyVaultOptions { KeyEncryptionKeyId = new Uri("http://bad.vault.azure.net/keys/k") });

        // All 3 public SecretClient constructors validate arguments and HTTPS URIs
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultKeyStore((SecretClient)null!));
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultKeyStore((SecretClient)null!, cc));
        Assert.Throws<ArgumentNullException>(() => new AzureKeyVaultKeyStore((SecretClient)null!, kwp));

        var ex1 = Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(sc, httpUriOpts));
        ex1.Message.Should().Contain("absolute HTTPS URI");
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(sc, httpKekOpts));

        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(sc, cc, httpUriOpts));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(sc, cc, httpKekOpts));

        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(sc, kwp, httpUriOpts));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyStore(sc, kwp, httpKekOpts));

        // Explicit options passed to (sc, cc, opts) and (sc, kwp, opts) are honored (not replaced with new AzureKeyVaultOptions())
        cc.WrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
            .Returns(CryptographyModelFactory.WrapResult("k", new byte[] { 1, 2, 3 }, KeyWrapAlgorithm.RsaOaep));
        var customCcOpts = Options.Create(new AzureKeyVaultOptions { KeyWrapAlgorithm = KeyWrapAlgorithm.RsaOaep, SecretPrefix = "p-" });
        using var ccStore = new AzureKeyVaultKeyStore(sc, cc, customCcOpts);

        var keyId = new KeyIdentifier("azure-mut-key");
        var meta = new KeyMetadata(keyId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(7), DateTimeOffset.UtcNow.AddMinutes(-1));
        using var key = new CryptographicKey(meta, SecretBuffer.CreateRandom(32));

        KeyVaultSecret? capturedSecret = null;
        sc.SetSecretAsync(Arg.Any<KeyVaultSecret>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capturedSecret = ci.Arg<KeyVaultSecret>();
                return Task.FromResult(Response.FromValue(capturedSecret, Substitute.For<Response>()));
            });

        var saveCc = await ccStore.SaveKeyAsync(key);
        saveCc.IsSuccess.Should().BeTrue();
        await cc.Received(1).WrapKeyAsync(KeyWrapAlgorithm.RsaOaep, Arg.Any<byte[]>(), Arg.Any<CancellationToken>());
        capturedSecret!.Name.Should().StartWith("p-");
        capturedSecret.Properties.Tags["CreatedAtUtc"].Should().Be(meta.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture));
        capturedSecret.Properties.Tags["ExpiresAtUtc"].Should().Be(meta.ExpiresAtUtc!.Value.ToString("O", CultureInfo.InvariantCulture));
        capturedSecret.Properties.Tags["RevokedAtUtc"].Should().Be(meta.RevokedAtUtc!.Value.ToString("O", CultureInfo.InvariantCulture));

        var fakeKwp = new FakeKmsWrapper();
        var customKwpOpts = Options.Create(new AzureKeyVaultOptions { SecretPrefix = "kwp-" });
        using var kwpStore = new AzureKeyVaultKeyStore(sc, fakeKwp, customKwpOpts);
        (await kwpStore.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        capturedSecret!.Name.Should().StartWith("kwp-");

        // Pre-cancelled token throws OperationCanceledException BEFORE touching SecretClient
        sc.ClearReceivedCalls();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await ccStore.SaveKeyAsync(key, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await ccStore.GetKeyAsync(keyId, new KeyVersion(1), cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await ccStore.ListMetadataAsync(null, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await ccStore.UpdateStatusAsync(keyId, new KeyVersion(1), KeyStatus.Retired, cts.Token));
        sc.ReceivedCalls().Should().BeEmpty();

        // Unconfigured wrapper failure messages on SaveKeyAsync and GetKeyAsync
        using var noWrapStore = new AzureKeyVaultKeyStore(sc);
        var noWrapSave = await noWrapStore.SaveKeyAsync(key);
        noWrapSave.IsFailure.Should().BeTrue();
        noWrapSave.Error.Description.Should().Contain("CryptographyClient");
        var noWrapGet = await noWrapStore.GetKeyAsync(keyId, new KeyVersion(1));
        noWrapGet.IsFailure.Should().BeTrue();
        noWrapGet.Error.Description.Should().Contain("CryptographyClient");

        // Empty unwrapped key from CryptographyClient
        var validProps = SecretModelFactory.SecretProperties(name: capturedSecret.Name, createdOn: meta.CreatedAtUtc);
        foreach (var kvp in capturedSecret.Properties.Tags)
        {
            validProps.Tags[kvp.Key] = kvp.Value;
        }
        validProps.Tags["WrapAlgorithm"] = KeyWrapAlgorithm.RsaOaep.ToString();
        var emptyUnwrapSecret = SecretModelFactory.KeyVaultSecret(validProps, Convert.ToBase64String(new byte[] { 1, 2, 3 }));
        sc.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(Response.FromValue(emptyUnwrapSecret, Substitute.For<Response>())));
        cc.UnwrapKeyAsync(Arg.Any<KeyWrapAlgorithm>(), Arg.Any<byte[]>(), Arg.Any<CancellationToken>())
            .Returns(CryptographyModelFactory.UnwrapResult("k", Array.Empty<byte>(), KeyWrapAlgorithm.RsaOaep));
        var emptyUnwrapRes = await ccStore.GetKeyAsync(keyId, new KeyVersion(1));
        emptyUnwrapRes.IsFailure.Should().BeTrue();
        emptyUnwrapRes.Error.Description.Should().Contain("empty unwrapped key material");

        // 403 WITHOUT ErrorCode="SecretDisabled" must NOT be classified as KeyRevoked (kills && -> ||)
        sc.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns<Task<Response<KeyVaultSecret>>>(_ => throw new RequestFailedException(403, "AccessDenied", "Forbidden", null));
        var forbiddenRes = await ccStore.GetKeyAsync(keyId, new KeyVersion(1));
        forbiddenRes.IsFailure.Should().BeTrue();
        forbiddenRes.Error.Code.Should().NotBe("Security.KeyRevoked");

        sc.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns<Task<Response<KeyVaultSecret>>>(_ => throw new RequestFailedException(403, "Disabled", "SecretDisabled", null));
        var revokedRes = await ccStore.GetKeyAsync(keyId, new KeyVersion(1));
        revokedRes.IsFailure.Should().BeTrue();
        revokedRes.Error.Code.Should().Be("Security.KeyRevoked");
        revokedRes.Error.Description.Should().Contain("disabled or revoked");
    }

    [Fact]
    public async Task AzureKeyVaultKeyStore_UpdateStatusVersionOrderingAndErrors_KillSurvivingMutants()
    {
        var sc = Substitute.For<SecretClient>();
        var cc = Substitute.For<CryptographyClient>();
        using var store = new AzureKeyVaultKeyStore(sc, cc);
        var keyId = new KeyIdentifier("order-key");
        var version = new KeyVersion(2);

        // Invalid enum value returns descriptive policy violation
        var badEnum = await store.UpdateStatusAsync(keyId, version, (KeyStatus)99);
        badEnum.IsFailure.Should().BeTrue();
        badEnum.Error.Description.Should().Contain("InvalidKeyStatus");
        badEnum.Error.Description.Should().Contain("99");

        // Empty version list returns KeyNotFound with keyId:version
        sc.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages(new[] { Page<SecretProperties>.FromValues(Array.Empty<SecretProperties>(), null, Substitute.For<Response>()) }));
        var emptyVers = await store.UpdateStatusAsync(keyId, version, KeyStatus.Retired);
        emptyVers.IsFailure.Should().BeTrue();
        emptyVers.Error.Description.Should().Contain($"{keyId}:{version}");

        // 404 returns KeyNotFound with keyId:version
        sc.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<AsyncPageable<SecretProperties>>(_ => throw new RequestFailedException(404, "NotFound"));
        var notFoundVers = await store.UpdateStatusAsync(keyId, version, KeyStatus.Retired);
        notFoundVers.IsFailure.Should().BeTrue();
        notFoundVers.Error.Description.Should().Contain($"{keyId}:{version}");

        // Multi-version ordering: candidate with UpdatedOn=T1, then UpdatedOn=T3 (latest!), then UpdatedOn=null/CreatedOn=T2, then UpdatedOn=T3 (equal)
        var t1 = DateTimeOffset.UtcNow.AddMinutes(-30);
        var t2 = DateTimeOffset.UtcNow.AddMinutes(-20);
        var t3 = DateTimeOffset.UtcNow.AddMinutes(-10);

        SecretProperties MakeProps(string verId, DateTimeOffset? created, DateTimeOffset? updated, string? revokedAtTag = null)
        {
            var p = SecretModelFactory.SecretProperties(name: "k", version: verId, createdOn: created, updatedOn: updated);
            p.Tags["KeyId"] = keyId.Value;
            p.Tags["Version"] = "2";
            p.Tags["Purpose"] = KeyPurpose.Encryption.ToString();
            p.Tags["Status"] = KeyStatus.Active.ToString();
            p.Tags["AlgorithmId"] = "AES-256-GCM";
            p.Tags["CreatedAtUtc"] = t1.ToString("O", CultureInfo.InvariantCulture);
            if (revokedAtTag is not null)
            {
                p.Tags["RevokedAtUtc"] = revokedAtTag;
            }
            return p;
        }

        // Order: first has latest UpdatedOn=T3 (CreatedOn=T1), second has CreatedOn=T2 (UpdatedOn=T2, < T3),
        // third has UpdatedOn=null (CreatedOn=T4 > T3!) -> picks v3-null-updated; and test keeping v_t3 when candidate is older
        var t4 = DateTimeOffset.UtcNow.AddMinutes(-5);
        var vFirstNewest = MakeProps("v-first-t3", t1, t3, revokedAtTag: t2.ToString("O", CultureInfo.InvariantCulture));
        var vOlderT2 = MakeProps("v-older-t2", t2, t2);
        var vNullUpdatedLatest = MakeProps("v-null-updated-t4", t4, null, revokedAtTag: t2.ToString("O", CultureInfo.InvariantCulture));

        SecretProperties? updatedProps = null;
        sc.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages(new[] { Page<SecretProperties>.FromValues(new[] { vFirstNewest, vOlderT2 }, null, Substitute.For<Response>()) }));
        sc.UpdateSecretPropertiesAsync(Arg.Any<SecretProperties>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                updatedProps = ci.Arg<SecretProperties>();
                return Task.FromResult(Response.FromValue(updatedProps, Substitute.For<Response>()));
            });

        (await store.UpdateStatusAsync(keyId, version, KeyStatus.Retired)).IsSuccess.Should().BeTrue();
        updatedProps!.Version.Should().Be("v-first-t3");

        // Now candidate with UpdatedOn=null & CreatedOn=T4 (> T3) wins over vFirstNewest
        sc.GetPropertiesOfSecretVersionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages(new[] { Page<SecretProperties>.FromValues(new[] { vFirstNewest, vNullUpdatedLatest }, null, Substitute.For<Response>()) }));
        var revRes = await store.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        revRes.IsSuccess.Should().BeTrue();
        updatedProps!.Version.Should().Be("v-null-updated-t4");
        // Existing RevokedAtUtc (t2) is preserved instead of overwritten by UtcNow
        updatedProps.Tags["RevokedAtUtc"].Should().Be(t2.ToString("O", CultureInfo.InvariantCulture));
    }

    [Fact]
    public void AzureKeyVaultKeyStore_TryParseMetadataFromProperties_ValidatesAllTagErrors()
    {
        var created = DateTimeOffset.UtcNow.AddHours(-1);

        static SecretProperties BaseProps(DateTimeOffset createdAt)
        {
            var p = SecretModelFactory.SecretProperties(name: "k");
            p.Tags["KeyId"] = "k1";
            p.Tags["Version"] = "1";
            p.Tags["Purpose"] = KeyPurpose.Encryption.ToString();
            p.Tags["Status"] = KeyStatus.Active.ToString();
            p.Tags["AlgorithmId"] = "AES-256-GCM";
            p.Tags["CreatedAtUtc"] = createdAt.ToString("O", CultureInfo.InvariantCulture);
            return p;
        }

        Assert.Throws<ArgumentNullException>(() =>
            AzureKeyVaultKeyStore.TryParseMetadataFromProperties(null!, null, null, out _, out _));

        // 1. Missing or whitespace KeyId returns missing KeyId error
        var pBadKeyId = BaseProps(created);
        pBadKeyId.Tags["KeyId"] = "   ";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pBadKeyId, null, null, out _, out var err1).Should().BeFalse();
        err1.Should().Contain("'KeyId'");

        // 2. Mismatched KeyId
        var pMisKey = BaseProps(created);
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pMisKey, new KeyIdentifier("other"), null, out _, out var err2).Should().BeFalse();
        err2.Should().Contain("does not match requested KeyId");

        // 3. Invalid Version
        var pBadVer = BaseProps(created);
        pBadVer.Tags["Version"] = "0";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pBadVer, null, null, out _, out var err3).Should().BeFalse();
        err3.Should().Contain("invalid 'Version'");

        // 4. Mismatched Version
        var pMisVer = BaseProps(created);
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pMisVer, null, new KeyVersion(9), out _, out var err4).Should().BeFalse();
        err4.Should().Contain("does not match requested Version");

        // 5. Invalid Purpose (numeric, non-enum, and lowercase case-sensitive)
        var pNumPurp = BaseProps(created);
        pNumPurp.Tags["Purpose"] = "0";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pNumPurp, null, null, out _, out _).Should().BeFalse();

        var pLowerPurp = BaseProps(created);
        pLowerPurp.Tags["Purpose"] = "encryption";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pLowerPurp, null, null, out _, out _).Should().BeFalse();

        var pBadPurp = BaseProps(created);
        pBadPurp.Tags["Purpose"] = "NotAPurpose";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pBadPurp, null, null, out _, out _).Should().BeFalse();

        // 6. Invalid Status (lowercase case-sensitive and non-enum)
        var pLowerStat = BaseProps(created);
        pLowerStat.Tags["Status"] = "active";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pLowerStat, null, null, out _, out _).Should().BeFalse();

        var pBadStat = BaseProps(created);
        pBadStat.Tags["Status"] = "BogusStatus";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pBadStat, null, null, out _, out var err6).Should().BeFalse();
        err6.Should().Contain("invalid 'Status'");

        // 7. Missing AlgorithmId
        var pNoAlg = BaseProps(created);
        pNoAlg.Tags.Remove("AlgorithmId");
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pNoAlg, null, null, out _, out var err7).Should().BeFalse();
        err7.Should().Contain("'AlgorithmId'");

        // 8. Missing CreatedAtUtc with null CreatedOn
        var pNoCreated = BaseProps(created);
        pNoCreated.Tags.Remove("CreatedAtUtc");
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pNoCreated, null, null, out _, out var err8).Should().BeFalse();
        err8.Should().Contain("'CreatedAtUtc'");

        // 9. Malformed ExpiresAtUtc
        var pBadExp = BaseProps(created);
        pBadExp.Tags["ExpiresAtUtc"] = "not-a-date";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pBadExp, null, null, out _, out var err9).Should().BeFalse();
        err9.Should().Contain("'ExpiresAtUtc'");

        // 10. Malformed RevokedAtUtc
        var pBadRev = BaseProps(created);
        pBadRev.Tags["RevokedAtUtc"] = "not-a-date";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(pBadRev, null, null, out _, out var err10).Should().BeFalse();
        err10.Should().Contain("'RevokedAtUtc'");
    }

    [Fact]
    public async Task AzureKeyVaultSecretStore_CancellationsForbiddenAndMessages_KillSurvivingMutants()
    {
        var sc = Substitute.For<SecretClient>();

        var exBadUri = Assert.Throws<ArgumentException>(() =>
            new AzureKeyVaultSecretStore(sc, Options.Create(new AzureKeyVaultOptions { VaultUri = new Uri("http://bad.vault.azure.net/") })));
        exBadUri.Message.Should().Contain("absolute HTTPS URI");

        var store = new AzureKeyVaultSecretStore(sc);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.GetSecretAsync("s", cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.SetSecretAsync("s", "v", cts.Token));
        sc.ReceivedCalls().Should().BeEmpty();

        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.SetSecretAsync("s", null!));

        // 403 WITHOUT SecretDisabled -> NOT AzureKeyVaultSecretDisabled
        sc.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns<Task<Response<KeyVaultSecret>>>(_ => throw new RequestFailedException(403, "Forbidden", "Forbidden", null));
        var resForbidden = await store.GetSecretAsync("my-secret");
        resForbidden.IsFailure.Should().BeTrue();
        resForbidden.Error.Description.Should().NotContain("AzureKeyVaultSecretDisabled");

        // 403 WITH SecretDisabled -> AzureKeyVaultSecretDisabled with secretName
        sc.GetSecretAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns<Task<Response<KeyVaultSecret>>>(_ => throw new RequestFailedException(403, "Disabled", "SecretDisabled", null));
        var resDisabled = await store.GetSecretAsync("my-secret");
        resDisabled.IsFailure.Should().BeTrue();
        resDisabled.Error.Description.Should().Contain("AzureKeyVaultSecretDisabled");
        resDisabled.Error.Description.Should().Contain("my-secret");
    }

    [Fact]
    public void AzureSecretNameNormalizer_BoundariesAndSlugLength_KillSurvivingMutants()
    {
        Assert.Throws<ArgumentException>(() => AzureSecretNameNormalizer.NormalizeIdentifier("   "));

        // Exact 64-char lowercase slug returns itself without '--' hash suffix (vs >= 64)
        var exact64 = new string('a', 64);
        AzureSecretNameNormalizer.NormalizeIdentifier(exact64).Should().Be(exact64);

        var over65 = new string('a', 65);
        AzureSecretNameNormalizer.NormalizeIdentifier(over65).Should().Contain("--");

        // Boundary characters a, z, 0, 9, A, Z, uppercase followed by separator, and trailing hyphen strip
        var mixed = AzureSecretNameNormalizer.NormalizeIdentifier("AZaz09__--");
        mixed.Should().StartWith("azaz09--");
        mixed.Should().NotStartWith("azaz09---");

        AzureSecretNameNormalizer.NormalizeIdentifier("A_B").Should().StartWith("a-b--");

        // Long input > 64 chars with non-alphanumeric triggers Math.Min capacity safely and truncates before '--'
        var longMixed = new string('Z', 100);
        var normalizedLong = AzureSecretNameNormalizer.NormalizeIdentifier(longMixed);
        normalizedLong.Should().StartWith(new string('z', 64) + "--");
    }

    private sealed class FakeKmsWrapper : IKmsKeyWrappingProvider
    {
        public string ProviderName => "fake";
        public string KeyIdentifier => "fake-key";

        public ValueTask<Result<byte[]>> WrapKeyAsync(ReadOnlyMemory<byte> plaintextKey, ReadOnlyMemory<byte> associatedData, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(Result<byte[]>.Success(new byte[] { 9, 8 }));

        public ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(ReadOnlyMemory<byte> wrappedKey, ReadOnlyMemory<byte> associatedData, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(Result<ISecretBuffer>.Success(SecretBuffer.CreateRandom(32)));
    }
}
