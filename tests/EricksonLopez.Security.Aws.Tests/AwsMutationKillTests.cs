// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Aws.Tests;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Aws;
using EricksonLopez.Security.Aws.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;
using ResourceNotFoundException = Amazon.SecretsManager.Model.ResourceNotFoundException;
using Tag = Amazon.SecretsManager.Model.Tag;
using TagResourceRequest = Amazon.SecretsManager.Model.TagResourceRequest;
using TagResourceResponse = Amazon.SecretsManager.Model.TagResourceResponse;

public sealed class AwsMutationKillTests
{
    [Fact]
    public async Task AwsKmsKeyStore_ConstructorsDisposeContextsTagsAndErrors_KillSurvivingMutants()
    {
        var kms = Substitute.For<IAmazonKeyManagementService>();
        var sm = Substitute.For<IAmazonSecretsManager>();

        // Missing configuration throws InvalidOperationException with message
        Assert.Throws<InvalidOperationException>(() =>
            new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions()), NullLogger<AwsKmsKeyStore>.Instance))
            .Message.Should().Contain("KmsKeyId");

        // Pre-configured SDK clients are NOT disposed when store is disposed twice
        using (var unowned = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions { KmsClient = kms, SecretsManagerClient = sm })))
        {
            unowned.Dispose();
            unowned.Dispose();
        }
        kms.DidNotReceive().Dispose();
        sm.DidNotReceive().Dispose();

        // Credentials-based construction creates owned clients with explicit BasicAWSCredentials and safely disposes twice
        var ownedKeyId = new KeyIdentifier("aws-mut-key");
        var ownedVersion = new KeyVersion(2);
        var ownedCred = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions
        {
            KmsKeyId = "alias/test",
            Credentials = new BasicAWSCredentials("AKIA_TEST", "SECRET_TEST")
        }));
        var ownedInnerKms = (IAmazonKeyManagementService)typeof(AwsKmsKeyStore)
            .GetField("_kmsClient", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(ownedCred)!;
        var ownedInnerSm = (IAmazonSecretsManager)typeof(AwsKmsKeyStore)
            .GetField("_secretsManagerClient", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(ownedCred)!;
        var kmsCredProp = typeof(AmazonServiceClient).GetProperty("Credentials", BindingFlags.Instance | BindingFlags.NonPublic);
        kmsCredProp?.GetValue(ownedInnerKms).Should().BeOfType<BasicAWSCredentials>();
        kmsCredProp?.GetValue(ownedInnerSm).Should().BeOfType<BasicAWSCredentials>();
        ownedCred.Dispose();
        ownedCred.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedInnerKms.EncryptAsync(new EncryptRequest { KeyId = "k", Plaintext = new MemoryStream(new byte[1]) }));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedInnerSm.GetSecretValueAsync(new GetSecretValueRequest { SecretId = "s" }));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await ownedCred.GetKeyAsync(ownedKeyId, ownedVersion));

        // KmsKeyId-only (null Credentials) and single-injected-client construction must not throw InvalidOperationException
        using (var kmsKeyIdOnly = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions { KmsKeyId = "alias/test" })))
        {
            kmsKeyIdOnly.Should().NotBeNull();
        }
        using (var onlyKmsClient = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions { KmsClient = kms })))
        {
            onlyKmsClient.Should().NotBeNull();
        }
        using (var onlySmClient = new AwsKmsKeyStore(Options.Create(new AwsSecurityOptions { SecretsManagerClient = sm })))
        {
            onlySmClient.Should().NotBeNull();
        }

        // 3-arg constructor does not own injected clients either
        using (var directCtor = new AwsKmsKeyStore(kms, sm, Options.Create(new AwsSecurityOptions())))
        {
            directCtor.Dispose();
        }
        kms.DidNotReceive().Dispose();
        sm.DidNotReceive().Dispose();

        // BuildEncryptionContext + SerializeKeyRecord + SaveKeyAsync TagResource/CreateSecret KmsKeyId tests
        var keyId = new KeyIdentifier("aws-mut-key");
        var version = new KeyVersion(2);
        var created = DateTimeOffset.UtcNow.AddHours(-2);
        var exp = created.AddDays(10);
        var rev = created.AddMinutes(5);
        var meta = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", created, exp, rev);

        var ctx = AwsKmsKeyStore.BuildEncryptionContext(meta);
        ctx["key_id"].Should().Be("aws-mut-key");
        ctx["key_version"].Should().Be("2");
        ctx["key_purpose"].Should().Be("Encryption");
        ctx["algorithm_id"].Should().Be("AES-256-GCM");

        var json = AwsKmsKeyStore.SerializeKeyRecord(meta, new byte[] { 1, 2, 3 });
        using (var doc = JsonDocument.Parse(json))
        {
            doc.RootElement.GetProperty("created_at").GetString().Should().Be(created.ToString("O", CultureInfo.InvariantCulture));
            doc.RootElement.GetProperty("expires_at").GetString().Should().Be(exp.ToString("O", CultureInfo.InvariantCulture));
            doc.RootElement.GetProperty("revoked_at").GetString().Should().Be(rev.ToString("O", CultureInfo.InvariantCulture));
        }

        // Empty KMS ciphertext returns explicit EncryptionFailed message
        using var storeWhiteKek = new AwsKmsKeyStore(kms, sm, Options.Create(new AwsSecurityOptions { KmsKeyId = "   ", SecretPrefix = "p-" }));
        using var key = new CryptographicKey(meta, SecretBuffer.CreateRandom(32));
        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { CiphertextBlob = new MemoryStream() }));
        (await storeWhiteKek.SaveKeyAsync(key)).Error.Description.Should().Contain("empty ciphertext blob");

        // Encrypt & CreateSecret verify KmsKeyId is null for whitespace KmsKeyId, and non-null for configured KmsKeyId, plus TagResourceRequest tags
        EncryptRequest? capEncrypt = null;
        CreateSecretRequest? capCreate = null;
        TagResourceRequest? capTag = null;
        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capEncrypt = ci.Arg<EncryptRequest>();
                capEncrypt.Plaintext.CanWrite.Should().BeFalse();
                capEncrypt.Plaintext.TryGetBuffer(out _).Should().BeTrue();
                return Task.FromResult(new EncryptResponse { CiphertextBlob = new MemoryStream(new byte[] { 5, 6, 7 }) });
            });
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<PutSecretValueResponse>>(_ => throw new ResourceNotFoundException("missing"));
        sm.CreateSecretAsync(Arg.Any<CreateSecretRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capCreate = ci.Arg<CreateSecretRequest>();
                return Task.FromResult(new CreateSecretResponse());
            });
        sm.TagResourceAsync(Arg.Any<TagResourceRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capTag = ci.Arg<TagResourceRequest>();
                return Task.FromResult(new TagResourceResponse());
            });

        // TagResourceRequest asserted on existing secret path too
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new PutSecretValueResponse()));
        (await storeWhiteKek.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        capEncrypt!.KeyId.Should().Be("   ");
        capTag!.SecretId.Should().StartWith("p-kms-keys/");
        capTag.Tags.Should().Contain(t => t.Key == "CreatedAtUtc" && t.Value == created.ToString("O", CultureInfo.InvariantCulture));
        capTag.Tags.Should().Contain(t => t.Key == "ExpiresAtUtc" && t.Value == exp.ToString("O", CultureInfo.InvariantCulture));
        capTag.Tags.Should().Contain(t => t.Key == "RevokedAtUtc" && t.Value == rev.ToString("O", CultureInfo.InvariantCulture));

        // Now ResourceNotFoundException triggers CreateSecret with null KmsKeyId for whitespace, then non-null for valid KmsKeyId
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<PutSecretValueResponse>>(_ => throw new ResourceNotFoundException("missing"));
        (await storeWhiteKek.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        capCreate!.KmsKeyId.Should().BeNull();

        using var storeWithKek = new AwsKmsKeyStore(kms, sm, Options.Create(new AwsSecurityOptions { KmsKeyId = "alias/cmk-1" }));
        (await storeWithKek.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        capCreate!.KmsKeyId.Should().Be("alias/cmk-1");
        DecryptRequest? capDecrypt = null;
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = json }));
        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capDecrypt = ci.Arg<DecryptRequest>();
                capDecrypt.CiphertextBlob.CanWrite.Should().BeFalse();
                capDecrypt.CiphertextBlob.TryGetBuffer(out _).Should().BeTrue();
                return Task.FromResult(new DecryptResponse { Plaintext = new MemoryStream(new byte[32]) });
            });
        (await storeWithKek.GetKeyAsync(keyId, version)).IsSuccess.Should().BeTrue();
        capDecrypt!.KeyId.Should().Be("alias/cmk-1");

        // Whitespace KmsKeyId passes null on DecryptRequest
        (await storeWhiteKek.GetKeyAsync(keyId, version)).IsSuccess.Should().BeTrue();
        capDecrypt!.KeyId.Should().BeNull();

        // Empty SecretString -> KeyNotFound with keyId:version
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = "   " }));
        (await storeWithKek.GetKeyAsync(keyId, version)).Error.Description.Should().Contain($"{keyId}:{version}");

        // Empty Decrypt Plaintext -> DecryptionFailed message
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = json }));
        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new DecryptResponse { Plaintext = new MemoryStream() }));
        (await storeWithKek.GetKeyAsync(keyId, version)).Error.Description.Should().Contain("empty decrypted key payload");

        // GetKeyAsync ResourceNotFoundException includes keyId:version
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<GetSecretValueResponse>>(_ => throw new ResourceNotFoundException("missing"));
        (await storeWithKek.GetKeyAsync(keyId, version)).Error.Description.Should().Contain($"{keyId}:{version}");

        // ListMetadataAsync validates Filter + NextToken empty string terminates loop (vs != "")
        ListSecretsRequest? capListReq = null;
        sm.ListSecretsAsync(Arg.Any<ListSecretsRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capListReq = ci.Arg<ListSecretsRequest>();
                return Task.FromResult(new ListSecretsResponse
                {
                    SecretList = new List<SecretListEntry>(),
                    NextToken = string.Empty // non-null empty string stops loop!
                });
            });
        (await storeWhiteKek.ListMetadataAsync()).IsSuccess.Should().BeTrue();
        capListReq!.Filters.Should().ContainSingle(f => f.Key == FilterNameStringType.Name && f.Values.Contains("p-kms-keys/"));

        // UpdateStatusAsync invalid enum, empty SecretString, ResourceNotFoundException, RevokedAtUtc preserve vs UtcNow
        (await storeWithKek.UpdateStatusAsync(keyId, version, (KeyStatus)99)).Error.Description.Should().Contain("InvalidKeyStatus").And.Contain("99");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = "   " }));
        (await storeWithKek.UpdateStatusAsync(keyId, version, KeyStatus.Retired)).Error.Description.Should().Contain($"{keyId}:{version}");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<GetSecretValueResponse>>(_ => throw new ResourceNotFoundException("missing"));
        (await storeWithKek.UpdateStatusAsync(keyId, version, KeyStatus.Retired)).Error.Description.Should().Contain($"{keyId}:{version}");

        // Preserve existing RevokedAtUtc vs default UtcNow when null
        string? putUpdated = null;
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                putUpdated = ci.Arg<PutSecretValueRequest>().SecretString;
                return Task.FromResult(new PutSecretValueResponse());
            });
        var metaActiveWithRev = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", created, null, rev);
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = AwsKmsKeyStore.SerializeKeyRecord(metaActiveWithRev, new byte[] { 1 }) }));
        (await storeWithKek.UpdateStatusAsync(keyId, version, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        using (var dRev = JsonDocument.Parse(putUpdated!))
        {
            dRev.RootElement.GetProperty("revoked_at").GetString().Should().Be(rev.ToString("O", CultureInfo.InvariantCulture));
        }

        // Retired status keeps existing RevokedAtUtc (null) rather than setting UtcNow
        var metaActiveNoRev = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", created);
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = AwsKmsKeyStore.SerializeKeyRecord(metaActiveNoRev, new byte[] { 1 }) }));
        (await storeWithKek.UpdateStatusAsync(keyId, version, KeyStatus.Retired)).IsSuccess.Should().BeTrue();
        using (var dRet = JsonDocument.Parse(putUpdated!))
        {
            dRet.RootElement.TryGetProperty("revoked_at", out _).Should().BeFalse();
        }
    }

    [Fact]
    public void AwsKmsKeyStore_TryParseKeyRecordAndTags_ValidateCaseSensitivityAndErrors()
    {
        var keyId = new KeyIdentifier("k1");
        var version = new KeyVersion(1);
        var created = DateTimeOffset.UtcNow.AddHours(-1);
        var meta = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", created);
        var validJson = AwsKmsKeyStore.SerializeKeyRecord(meta, new byte[] { 1, 2, 3 });

        AwsKmsKeyStore.TryParseKeyRecord(validJson.Replace("\"Encryption\"", "\"encryption\""), keyId, version, out _, out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseKeyRecord(validJson.Replace("\"Active\"", "\"active\""), keyId, version, out _, out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseKeyRecord(validJson, keyId, version, out _, out _, out var okJsonErr).Should().BeTrue();
        okJsonErr.Should().BeEmpty();

        static SecretListEntry MakeTagEntry(DateTimeOffset c) => new()
        {
            Name = "sec-1",
            Tags = new List<Tag>
            {
                new() { Key = string.Empty, Value = "ignored-empty-key" },
                new() { Key = "KeyId", Value = "k1" },
                new() { Key = "Version", Value = "1" },
                new() { Key = "Purpose", Value = "Encryption" },
                new() { Key = "Status", Value = "Active" },
                new() { Key = "AlgorithmId", Value = "AES-256-GCM" },
                new() { Key = "CreatedAtUtc", Value = c.ToString("O", CultureInfo.InvariantCulture) }
            }
        };

        // Empty tag key / null tag value are ignored safely without throwing ArgumentNullException or overwriting existing valid tag
        var eValidWithNullVal = MakeTagEntry(created);
        eValidWithNullVal.Tags.Add(new Tag { Key = "KeyId", Value = null });
        eValidWithNullVal.Tags.Add(new Tag { Key = "OptionalNull", Value = null });
        AwsKmsKeyStore.TryParseMetadataFromTags(eValidWithNullVal, out var parsedMeta, out var okTagErr).Should().BeTrue();
        parsedMeta.KeyId.Value.Should().Be("k1");
        okTagErr.Should().BeEmpty();

        var eMissKeyId = MakeTagEntry(created);
        eMissKeyId.Tags.RemoveAll(t => t.Key == "KeyId");
        AwsKmsKeyStore.TryParseMetadataFromTags(eMissKeyId, out _, out var e1).Should().BeFalse();
        e1.Should().Contain("'KeyId' tag");

        var eBadVer = MakeTagEntry(created);
        eBadVer.Tags.First(t => t.Key == "Version").Value = "0";
        AwsKmsKeyStore.TryParseMetadataFromTags(eBadVer, out _, out var e2).Should().BeFalse();
        e2.Should().Contain("'Version' tag");

        var eLowerPurp = MakeTagEntry(created);
        eLowerPurp.Tags.First(t => t.Key == "Purpose").Value = "encryption";
        AwsKmsKeyStore.TryParseMetadataFromTags(eLowerPurp, out _, out var e3).Should().BeFalse();
        e3.Should().Contain("'Purpose' tag");

        var eLowerStat = MakeTagEntry(created);
        eLowerStat.Tags.First(t => t.Key == "Status").Value = "active";
        AwsKmsKeyStore.TryParseMetadataFromTags(eLowerStat, out _, out var e4).Should().BeFalse();
        e4.Should().Contain("'Status' tag");

        var eNoAlg = MakeTagEntry(created);
        eNoAlg.Tags.RemoveAll(t => t.Key == "AlgorithmId");
        AwsKmsKeyStore.TryParseMetadataFromTags(eNoAlg, out _, out var e5).Should().BeFalse();
        e5.Should().Contain("'AlgorithmId' tag");

        var eBadCreated = MakeTagEntry(created);
        eBadCreated.Tags.First(t => t.Key == "CreatedAtUtc").Value = "bad";
        AwsKmsKeyStore.TryParseMetadataFromTags(eBadCreated, out _, out var e6).Should().BeFalse();
        e6.Should().Contain("'CreatedAtUtc' tag");

        var eNoCreated = MakeTagEntry(created);
        eNoCreated.Tags.RemoveAll(t => t.Key == "CreatedAtUtc");
        eNoCreated.CreatedDate = null;
        AwsKmsKeyStore.TryParseMetadataFromTags(eNoCreated, out _, out var e7).Should().BeFalse();
        e7.Should().Contain("'CreatedAtUtc' metadata");

        var eBadExp = MakeTagEntry(created);
        eBadExp.Tags.Add(new Tag { Key = "ExpiresAtUtc", Value = "bad" });
        AwsKmsKeyStore.TryParseMetadataFromTags(eBadExp, out _, out var e8).Should().BeFalse();
        e8.Should().Contain("'ExpiresAtUtc' tag");

        var eBadRev = MakeTagEntry(created);
        eBadRev.Tags.Add(new Tag { Key = "RevokedAtUtc", Value = "bad" });
        AwsKmsKeyStore.TryParseMetadataFromTags(eBadRev, out _, out var e9).Should().BeFalse();
        e9.Should().Contain("'RevokedAtUtc' tag");
    }

    [Fact]
    public async Task AwsSecretsManagerSecretStore_ExtensionsAndNormalizer_KillSurvivingMutants()
    {
        var sm = Substitute.For<IAmazonSecretsManager>();

        Assert.Throws<InvalidOperationException>(() =>
            new AwsSecretsManagerSecretStore(Options.Create(new AwsSecurityOptions()), NullLogger<AwsSecretsManagerSecretStore>.Instance))
            .Message.Should().Contain("SecretPrefix");

        using (var unowned = new AwsSecretsManagerSecretStore(Options.Create(new AwsSecurityOptions { SecretsManagerClient = sm })))
        {
            unowned.Dispose();
            unowned.Dispose();
        }
        sm.DidNotReceive().Dispose();

        using (var directSm = new AwsSecretsManagerSecretStore(sm))
        {
            directSm.Dispose();
        }
        sm.DidNotReceive().Dispose();

        var ownedCred = new AwsSecretsManagerSecretStore(Options.Create(new AwsSecurityOptions
        {
            SecretPrefix = "p-",
            Credentials = new BasicAWSCredentials("AKIA_TEST", "SECRET_TEST")
        }));
        var ownedSmInner = (IAmazonSecretsManager)typeof(AwsSecretsManagerSecretStore)
            .GetField("_secretsManagerClient", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(ownedCred)!;
        typeof(AmazonServiceClient).GetProperty("Credentials", BindingFlags.Instance | BindingFlags.NonPublic)
            ?.GetValue(ownedSmInner).Should().BeOfType<BasicAWSCredentials>();
        ownedCred.Dispose();
        ownedCred.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ownedSmInner.GetSecretValueAsync(new GetSecretValueRequest { SecretId = "s" }));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await ownedCred.GetSecretAsync("s"));

        // Prefix-only (null Credentials) must also construct cleanly without null-credentials overload failure
        using (var prefixOnly = new AwsSecretsManagerSecretStore(Options.Create(new AwsSecurityOptions { SecretPrefix = "p-" })))
        {
            prefixOnly.Should().NotBeNull();
        }

        // CreateSecret KmsKeyId whitespace -> null, configured -> value
        CreateSecretRequest? capCreate = null;
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<PutSecretValueResponse>>(_ => throw new ResourceNotFoundException("missing"));
        sm.CreateSecretAsync(Arg.Any<CreateSecretRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capCreate = ci.Arg<CreateSecretRequest>();
                return Task.FromResult(new CreateSecretResponse());
            });

        using var storeWhite = new AwsSecretsManagerSecretStore(sm, Options.Create(new AwsSecurityOptions { KmsKeyId = "   " }));
        (await storeWhite.GetSecretAsync("   ")).Error.Description.Should().Contain("Empty secret name.");
        (await storeWhite.SetSecretAsync("   ", "val")).Error.Description.Should().Contain("Empty secret name.");
        (await storeWhite.SetSecretAsync("s1", "val")).IsSuccess.Should().BeTrue();
        capCreate!.KmsKeyId.Should().BeNull();

        using var storeKey = new AwsSecretsManagerSecretStore(sm, Options.Create(new AwsSecurityOptions { KmsKeyId = "alias/k" }));
        (await storeKey.SetSecretAsync("s1", "val")).IsSuccess.Should().BeTrue();
        capCreate!.KmsKeyId.Should().Be("alias/k");

        // Extensions null checks
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => ((IServiceCollection)null!).AddAwsSecurity(_ => { }));
        Assert.Throws<ArgumentNullException>(() => services.AddAwsSecurity(null!)).ParamName.Should().Be("configure");

        // Normalizer boundaries
        Assert.Throws<ArgumentException>(() => AwsSecretNameNormalizer.NormalizeIdentifier("   "));
        var exact64A = new string('a', 64);
        var exact64Z = new string('z', 64);
        var exact640 = new string('0', 64);
        var exact649 = new string('9', 64);
        AwsSecretNameNormalizer.NormalizeIdentifier(exact64A).Should().Be(exact64A);
        AwsSecretNameNormalizer.NormalizeIdentifier(exact64Z).Should().Be(exact64Z);
        AwsSecretNameNormalizer.NormalizeIdentifier(exact640).Should().Be(exact640);
        AwsSecretNameNormalizer.NormalizeIdentifier(exact649).Should().Be(exact649);
        AwsSecretNameNormalizer.NormalizeIdentifier(new string('A', 65)).Should().StartWith(new string('a', 64) + "--");
        AwsSecretNameNormalizer.NormalizeIdentifier("A_Z__--").Should().StartWith("a-z--").And.NotStartWith("a-z---");
        AwsSecretNameNormalizer.NormalizeIdentifier("z_0_9").Should().StartWith("z-0-9--");
    }
}
