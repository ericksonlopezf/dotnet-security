// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Azure.Tests;

using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Azure;
using global::Azure.Core;
using global::Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class AzureKeyVaultKeyStoreMetadataParserTests
{
    private sealed class ThrowingTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => throw new InvalidOperationException("ThrowingTokenCredential invoked");

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => throw new InvalidOperationException("ThrowingTokenCredential invoked");
    }

    [Fact]
    public async Task KeyStore_VaultUriConstructor_WithKekName_UsesConfiguredCredential()
    {
        var options = new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://custom-vault.vault.azure.net/"),
            KeyEncryptionKeyName = "master-kek",
            Credential = new ThrowingTokenCredential()
        };

        using var store = new AzureKeyVaultKeyStore(Options.Create(options));
        var act = async () => await store.GetKeyAsync(KeyIdentifier.Prefixed("k1"), KeyVersion.Initial);
        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("ThrowingTokenCredential invoked");
    }

    [Fact]
    public async Task KeyStore_KeyEncryptionKeyIdConstructor_UsesConfiguredCredential()
    {
        var options = new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://custom-vault.vault.azure.net/"),
            KeyEncryptionKeyId = new Uri("https://custom-vault.vault.azure.net/keys/master-kek"),
            Credential = new ThrowingTokenCredential()
        };

        using var store = new AzureKeyVaultKeyStore(Options.Create(options));
        var act = async () => await store.GetKeyAsync(KeyIdentifier.Prefixed("k1"), KeyVersion.Initial);
        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("ThrowingTokenCredential invoked");
    }

    [Fact]
    public async Task SecretStore_VaultUriConstructor_UsesConfiguredCredential()
    {
        var options = new AzureKeyVaultOptions
        {
            VaultUri = new Uri("https://custom-vault.vault.azure.net/"),
            Credential = new ThrowingTokenCredential()
        };

        var store = new AzureKeyVaultSecretStore(Options.Create(options));
        var act = async () => await store.GetSecretAsync("s1");
        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("ThrowingTokenCredential invoked");
    }

    [Fact]
    public void TryParseMetadataFromProperties_AllTagsPresent_MapsPropertiesAccurately()
    {
        var props = SecretModelFactory.SecretProperties(name: "test-secret");
        var fixedCreated = new DateTimeOffset(2020, 5, 10, 12, 0, 0, TimeSpan.Zero);
        var fixedExpires = new DateTimeOffset(2030, 5, 10, 12, 0, 0, TimeSpan.Zero);
        var fixedRevoked = new DateTimeOffset(2021, 5, 10, 12, 0, 0, TimeSpan.Zero);
        props.Enabled = true;
        props.Tags["KeyId"] = "custom-key";
        props.Tags["Version"] = "42";
        props.Tags["Purpose"] = "Signing";
        props.Tags["Status"] = "Destroyed";
        props.Tags["AlgorithmId"] = "Ed25519";
        props.Tags["CreatedAtUtc"] = fixedCreated.ToString("O");
        props.Tags["ExpiresAtUtc"] = fixedExpires.ToString("O");
        props.Tags["RevokedAtUtc"] = fixedRevoked.ToString("O");

        var ok = AzureKeyVaultKeyStore.TryParseMetadataFromProperties(
            props,
            new KeyIdentifier("custom-key"),
            new KeyVersion(42),
            out var meta,
            out var error);

        ok.Should().BeTrue();
        error.Should().BeEmpty();
        meta.KeyId.Value.Should().Be("custom-key");
        meta.Version.Value.Should().Be(42);
        meta.Purpose.Should().Be(KeyPurpose.Signing);
        meta.Status.Should().Be(KeyStatus.Destroyed);
        meta.AlgorithmId.Should().Be("Ed25519");
        meta.CreatedAtUtc.Should().Be(fixedCreated);
        meta.ExpiresAtUtc.Should().Be(fixedExpires);
        meta.RevokedAtUtc.Should().Be(fixedRevoked);
    }

    [Fact]
    public void TryParseMetadataFromProperties_MissingOrCorruptedTags_FailClosed()
    {
        var created = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

        SecretProperties CreateValidProps()
        {
            var p = SecretModelFactory.SecretProperties(name: "valid", createdOn: created);
            p.Tags["KeyId"] = "valid-key";
            p.Tags["Version"] = "1";
            p.Tags["Purpose"] = "Encryption";
            p.Tags["Status"] = "Active";
            p.Tags["AlgorithmId"] = "AES-256-GCM";
            return p;
        }

        // 1. Missing KeyId
        var missingKeyId = CreateValidProps();
        missingKeyId.Tags.Remove("KeyId");
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(missingKeyId, null, null, out _, out _).Should().BeFalse();

        // 2. Mismatched KeyId
        var mismatchKeyId = CreateValidProps();
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(mismatchKeyId, new KeyIdentifier("other-key"), null, out _, out _).Should().BeFalse();

        // 3. Invalid Version
        var badVersion = CreateValidProps();
        badVersion.Tags["Version"] = "not-int";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(badVersion, null, null, out _, out _).Should().BeFalse();

        // 4. Mismatched Version
        var mismatchVersion = CreateValidProps();
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(mismatchVersion, null, new KeyVersion(2), out _, out _).Should().BeFalse();

        // 5. Missing or numeric undefined Purpose
        var badPurpose = CreateValidProps();
        badPurpose.Tags["Purpose"] = "999";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(badPurpose, null, null, out _, out _).Should().BeFalse();

        // 6. Missing or numeric undefined Status
        var badStatus = CreateValidProps();
        badStatus.Tags.Remove("Status");
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(badStatus, null, null, out _, out _).Should().BeFalse();

        // 7. Missing AlgorithmId
        var badAlg = CreateValidProps();
        badAlg.Tags["AlgorithmId"] = "   ";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(badAlg, null, null, out _, out _).Should().BeFalse();

        // 8. Missing CreatedAtUtc and CreatedOn
        var noCreated = SecretModelFactory.SecretProperties(name: "no-created");
        noCreated.Tags["KeyId"] = "valid-key";
        noCreated.Tags["Version"] = "1";
        noCreated.Tags["Purpose"] = "Encryption";
        noCreated.Tags["Status"] = "Active";
        noCreated.Tags["AlgorithmId"] = "AES-256-GCM";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(noCreated, null, null, out _, out _).Should().BeFalse();

        // 9. Malformed ExpiresAtUtc / RevokedAtUtc
        var badExpires = CreateValidProps();
        badExpires.Tags["ExpiresAtUtc"] = "not-a-date";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(badExpires, null, null, out _, out _).Should().BeFalse();

        var badRevoked = CreateValidProps();
        badRevoked.Tags["RevokedAtUtc"] = "not-a-date";
        AzureKeyVaultKeyStore.TryParseMetadataFromProperties(badRevoked, null, null, out _, out _).Should().BeFalse();
    }
}
