// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Aws.Tests;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Aws.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;
using ResourceNotFoundException = Amazon.SecretsManager.Model.ResourceNotFoundException;
using Tag = Amazon.SecretsManager.Model.Tag;
using TagResourceRequest = Amazon.SecretsManager.Model.TagResourceRequest;
using TagResourceResponse = Amazon.SecretsManager.Model.TagResourceResponse;

public sealed class Wave2CoverageCompletionTests
{
    private static IOptions<AwsSecurityOptions> MakeOptions(
        IAmazonKeyManagementService? kms = null,
        IAmazonSecretsManager? sm = null,
        string kmsKeyId = "alias/test-cmk") =>
        Options.Create(new AwsSecurityOptions
        {
            Region = "us-east-1",
            KmsKeyId = kmsKeyId,
            SecretPrefix = "pfx/",
            KmsClient = kms,
            SecretsManagerClient = sm
        });

    private static CryptographicKey CreateKey(
        string id = "aws-key",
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
    public void Normalizer_Constructors_And_IdempotentDispose_CoverAllBranches()
    {
        AwsSecretNameNormalizer.NormalizeIdentifier("abc09").Should().Be("abc09");
        AwsSecretNameNormalizer.NormalizeIdentifier("abc!def").Should().StartWith("abc-def--");
        AwsSecretNameNormalizer.NormalizeIdentifier("abc_def").Should().StartWith("abc-def--");
        AwsSecretNameNormalizer.NormalizeIdentifier("abc~def").Should().StartWith("abc-def--");
        AwsSecretNameNormalizer.NormalizeIdentifier("abc!!!").Should().StartWith("abc--");
        AwsSecretNameNormalizer.NormalizeIdentifier("$$$").Should().StartWith("id--");
        AwsSecretNameNormalizer.NormalizeIdentifier("-lead").Should().StartWith("lead--");
        AwsSecretNameNormalizer.NormalizeIdentifier("trail-").Should().StartWith("trail--");
        AwsSecretNameNormalizer.NormalizeIdentifier("two--hyphens").Should().StartWith("two-hyphens--");
        AwsSecretNameNormalizer.NormalizeIdentifier(new string('a', 70)).Should().StartWith(new string('a', 64) + "--");

        var kms = Substitute.For<IAmazonKeyManagementService>();
        var sm = Substitute.For<IAmazonSecretsManager>();
        var opts = MakeOptions(kms, sm);

        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore(null!, sm, opts));
        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore(kms, null!, opts));
        Assert.Throws<ArgumentNullException>(() => new AwsKmsKeyStore(kms, sm, null!));

        using (var ks = new AwsKmsKeyStore(kms, sm, opts))
        {
            ks.Dispose();
            ks.Dispose();
        }

        Assert.Throws<ArgumentNullException>(() => new AwsSecretsManagerSecretStore((IAmazonSecretsManager)null!));
        using (var ss1 = new AwsSecretsManagerSecretStore(sm, options: null))
        using (var ss2 = new AwsSecretsManagerSecretStore(sm, opts))
        {
            ss1.NormalizeKey("sec").Should().Be("sec");
            ss2.NormalizeKey("sec").Should().Be("pfx/sec");
            ss1.Dispose();
            ss1.Dispose();
        }

        var isValidTransition = typeof(AwsKmsKeyStore).GetMethod("IsValidStatusTransition", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isValidTransition.Invoke(null, [(KeyStatus)999, KeyStatus.Active])!).Should().BeFalse();
    }

    [Fact]
    public async Task SecretStore_AllErrorAndOverwriteBranches_AreCovered()
    {
        var sm = Substitute.For<IAmazonSecretsManager>();
        using var store = new AwsSecretsManagerSecretStore(sm, MakeOptions(sm: sm, kmsKeyId: ""));

        // GetSecretAsync with null SecretString -> empty string
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = null }));
        var nullSec = await store.GetSecretAsync("my-sec");
        nullSec.IsSuccess.Should().BeTrue();
        nullSec.Value.UnsafeValue.Should().BeEmpty();

        // GetSecretAsync with generic AmazonSecretsManagerException
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("throttled"));
        (await store.GetSecretAsync("my-sec")).Error.Code.Should().Be("Security.InvalidCiphertext");

        // SetSecretAsync existing secret fast-path (PutSecretValueAsync succeeds)
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new PutSecretValueResponse()));
        (await store.SetSecretAsync("my-sec", "v1")).IsSuccess.Should().BeTrue();

        // SetSecretAsync generic AmazonSecretsManagerException on Put
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("put failed"));
        (await store.SetSecretAsync("my-sec", "v1")).Error.Description.Should().Contain("update failed");

        // SetSecretAsync ResourceNotFoundException on Put + CreateSecretAsync with null KmsKeyId succeeds, then fails
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new ResourceNotFoundException("missing"));
        sm.CreateSecretAsync(Arg.Any<CreateSecretRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new CreateSecretResponse()));
        (await store.SetSecretAsync("my-sec", "v1")).IsSuccess.Should().BeTrue();

        sm.CreateSecretAsync(Arg.Any<CreateSecretRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("create denied"));
        (await store.SetSecretAsync("my-sec", "v1")).Error.Description.Should().Contain("create failed");
    }

    [Fact]
    public async Task KmsKeyStore_SaveGetListUpdate_AllErrorAndLifecycleBranches_AreCovered()
    {
        var kms = Substitute.For<IAmazonKeyManagementService>();
        var sm = Substitute.For<IAmazonSecretsManager>();
        using var store = new AwsKmsKeyStore(kms, sm, MakeOptions(kms, sm, kmsKeyId: ""));
        var keyId = new KeyIdentifier("aws-key");
        var ver = new KeyVersion(1);

        // 1. SaveKeyAsync: null/empty CiphertextBlob, existing secret overwrite (Put + TagResource), CreateSecret failure, Put failure, KMS failure
        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<EncryptResponse>(null!));
        using (var k0 = CreateKey())
        {
            (await store.SaveKeyAsync(k0)).Error.Code.Should().Be("Security.EncryptionFailed");
        }

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { CiphertextBlob = new MemoryStream() }));
        using (var k1 = CreateKey())
        {
            (await store.SaveKeyAsync(k1)).Error.Code.Should().Be("Security.EncryptionFailed");
        }

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(_ => Task.FromResult(new EncryptResponse { CiphertextBlob = new MemoryStream([1, 2, 3, 4]) }));
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new PutSecretValueResponse()));
        sm.TagResourceAsync(Arg.Any<TagResourceRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new TagResourceResponse()));

        using (var kWithDates = CreateKey(
            status: KeyStatus.Revoked,
            expiresAt: DateTimeOffset.UtcNow.AddDays(10),
            revokedAt: DateTimeOffset.UtcNow))
        {
            (await store.SaveKeyAsync(kWithDates)).IsSuccess.Should().BeTrue();
        }

        // Create fallback with empty KmsKeyId + Create failure
        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new ResourceNotFoundException("missing"));
        sm.CreateSecretAsync(Arg.Any<CreateSecretRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new CreateSecretResponse()));
        using (var kCreateNullKms = CreateKey())
        {
            (await store.SaveKeyAsync(kCreateNullKms)).IsSuccess.Should().BeTrue();
        }

        sm.CreateSecretAsync(Arg.Any<CreateSecretRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("create denied"));
        using (var kCreateFail = CreateKey())
        {
            (await store.SaveKeyAsync(kCreateFail)).Error.Description.Should().Contain("create failed");
        }

        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("put denied"));
        using (var kPutFail = CreateKey())
        {
            (await store.SaveKeyAsync(kPutFail)).Error.Description.Should().Contain("save failed");
        }

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonKeyManagementServiceException("kms down"));
        using (var kKmsFail = CreateKey())
        {
            (await store.SaveKeyAsync(kKmsFail)).Error.Description.Should().Contain("encrypt failed");
        }

        // 2. GetKeyAsync: whitespace SecretString, malformed JSON, ResourceNotFound, SecretsManagerException, KmsException, empty Plaintext, publiclyVisible MemoryStream
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = "  " }));
        (await store.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.KeyNotFound");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = "{bad-json" }));
        (await store.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("malformed JSON");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new ResourceNotFoundException("missing"));
        (await store.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.KeyNotFound");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("sm fail"));
        (await store.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("retrieve failed");

        var validMeta = new KeyMetadata(
            keyId,
            ver,
            KeyPurpose.Encryption,
            KeyStatus.Active,
            "AES-256-GCM",
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(3),
            DateTimeOffset.UtcNow);
        var validJson = AwsKmsKeyStore.SerializeKeyRecord(validMeta, [9, 8, 7, 6]);

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = validJson }));

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<DecryptResponse>(null!));
        (await store.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.DecryptionFailed");

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new DecryptResponse { Plaintext = new MemoryStream() }));
        (await store.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.DecryptionFailed");

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonKeyManagementServiceException("kms decrypt err"));
        (await store.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("retrieve/decrypt failed");

        var rawDekBuf = new byte[32];
        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new DecryptResponse
            {
                Plaintext = new MemoryStream(rawDekBuf, 0, rawDekBuf.Length, writable: true, publiclyVisible: true)
            }));
        var okKey = await store.GetKeyAsync(keyId, ver);
        okKey.IsSuccess.Should().BeTrue();
        okKey.Value.Dispose();

        // 3. ListMetadataAsync: null response, multi-page pagination, null SecretList, non-matching names, purpose mismatch, tag error, exception
        sm.ListSecretsAsync(Arg.Any<ListSecretsRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<ListSecretsResponse>(null!));
        (await store.ListMetadataAsync()).Value.Should().BeEmpty();

        var emptyKey = string.Empty;
        var validEntry = new SecretListEntry
        {
            Name = "pfx/kms-keys/aws-key/v1",
            CreatedDate = DateTime.UtcNow,
            Tags =
            [
                new Tag { Key = emptyKey, Value = "ignored" },
                new Tag { Key = "NullVal", Value = null },
                new Tag { Key = "KeyId", Value = "aws-key" },
                new Tag { Key = "Version", Value = "1" },
                new Tag { Key = "Purpose", Value = "Signing" },
                new Tag { Key = "Status", Value = "Active" },
                new Tag { Key = "AlgorithmId", Value = "RSA" }
            ]
        };

        sm.ListSecretsAsync(Arg.Any<ListSecretsRequest>(), Arg.Any<CancellationToken>())
            .Returns(
                Task.FromResult(new ListSecretsResponse
                {
                    NextToken = "page-2",
                    SecretList = null
                }),
                Task.FromResult(new ListSecretsResponse
                {
                    NextToken = null,
                    SecretList =
                    [
                        new SecretListEntry { Name = null },
                        new SecretListEntry { Name = "other/secret" },
                        validEntry
                    ]
                }));
        var filtered = await store.ListMetadataAsync(KeyPurpose.Encryption);
        filtered.IsSuccess.Should().BeTrue();
        filtered.Value.Should().BeEmpty();

        sm.ListSecretsAsync(Arg.Any<ListSecretsRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new ListSecretsResponse
            {
                SecretList = [new SecretListEntry { Name = "pfx/kms-keys/bad/v1", Tags = [] }]
            }));
        (await store.ListMetadataAsync()).Error.Code.Should().Be("Security.InvalidCiphertext");

        sm.ListSecretsAsync(Arg.Any<ListSecretsRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("list err"));
        (await store.ListMetadataAsync()).Error.Description.Should().Contain("list failed");

        // 4. UpdateStatusAsync: undefined status, whitespace SecretString, malformed JSON, parse failure, ResourceNotFound, SecretsManagerException, transitions
        (await store.UpdateStatusAsync(keyId, ver, (KeyStatus)999)).Error.Code.Should().Be("Security.PolicyViolation");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = emptyKey }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Code.Should().Be("Security.KeyNotFound");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = "{bad" }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Description.Should().Contain("malformed JSON");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = "[]" }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Code.Should().Be("Security.InvalidCiphertext");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new ResourceNotFoundException("missing"));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Code.Should().Be("Security.KeyNotFound");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new AmazonSecretsManagerException("sm update err"));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Description.Should().Contain("update failed");

        sm.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new PutSecretValueResponse()));
        sm.TagResourceAsync(Arg.Any<TagResourceRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new TagResourceResponse()));

        string MakeStatusJson(KeyStatus st, DateTimeOffset? rev = null) =>
            AwsKmsKeyStore.SerializeKeyRecord(
                new KeyMetadata(keyId, ver, KeyPurpose.Encryption, st, "AES-256-GCM", DateTimeOffset.UtcNow, null, rev),
                [1, 2, 3]);

        // Active -> Active (idempotent) & Active -> Revoked with pre-existing RevokedAtUtc
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = MakeStatusJson(KeyStatus.Active, DateTimeOffset.UtcNow) }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).IsSuccess.Should().BeTrue();
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();

        // Retired -> Active (invalid), Retired -> Revoked (valid), Retired -> Destroyed (valid)
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = MakeStatusJson(KeyStatus.Retired) }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).Error.Code.Should().Be("Security.InvalidKeyTransition");
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Destroyed)).IsSuccess.Should().BeTrue();

        // Revoked -> Active (invalid) & Destroyed -> Active (invalid)
        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = MakeStatusJson(KeyStatus.Revoked) }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).Error.Code.Should().Be("Security.InvalidKeyTransition");

        sm.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse { SecretString = MakeStatusJson(KeyStatus.Destroyed) }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).Error.Code.Should().Be("Security.InvalidKeyTransition");
    }

    [Fact]
    public void TryParseKeyRecord_And_TryParseMetadataFromTags_AllBranches_AreCovered()
    {
        var keyId = new KeyIdentifier("aws-key");
        var ver = new KeyVersion(1);
        var nowStr = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);

        string[] invalidJsonPayloads =
        [
            "[]",
            "{}",
            "{\"key_bytes\":123}",
            "{\"key_bytes\":\"   \"}",
            "{\"key_bytes\":\"%%%bad-b64%%%\"}",
            "{\"key_bytes\":\"AAAA\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":123}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"   \"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"wrong-id\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"0\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"2\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"  \"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"1\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Bogus\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"  \"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"1\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Bogus\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"  \"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"bad\"}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":123}}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":\"bad\"}}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"revoked_at\":123}}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"revoked_at\":\"bad\"}}"
        ];

        foreach (var payload in invalidJsonPayloads)
        {
            AwsKmsKeyStore.TryParseKeyRecord(payload, keyId, ver, out _, out _, out var err).Should().BeFalse(payload);
            err.Should().NotBeNullOrWhiteSpace();
        }

        var nullOptionals = $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"aws-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":null,\"revoked_at\":null}}";
        AwsKmsKeyStore.TryParseKeyRecord(nullOptionals, keyId, ver, out _, out _, out _).Should().BeTrue();

        // TryParseMetadataFromTags all branches
        static SecretListEntry MakeEntry(Action<Dictionary<string, string>>? mutate = null, DateTime? createdDate = null)
        {
            var dict = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["KeyId"] = "aws-key",
                ["Version"] = "1",
                ["Purpose"] = "Encryption",
                ["Status"] = "Active",
                ["AlgorithmId"] = "AES-256-GCM",
                ["CreatedAtUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture)
            };
            mutate?.Invoke(dict);
            var list = new List<Tag>();
            foreach (var (k, v) in dict)
            {
                list.Add(new Tag { Key = k, Value = v });
            }

            return new SecretListEntry { Name = "s", CreatedDate = createdDate, Tags = list };
        }

        AwsKmsKeyStore.TryParseMetadataFromTags(new SecretListEntry { Name = "s", Tags = null }, out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(new SecretListEntry { Name = "s", Tags = [] }, out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d.Remove("KeyId")), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["KeyId"] = "  "), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d.Remove("Version")), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Version"] = "abc"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Version"] = "0"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d.Remove("Purpose")), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Purpose"] = "  "), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Purpose"] = "1"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Purpose"] = "Bogus"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d.Remove("Status")), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Status"] = "  "), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Status"] = "1"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["Status"] = "Bogus"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d.Remove("AlgorithmId")), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["AlgorithmId"] = "  "), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["CreatedAtUtc"] = "bad"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["CreatedAtUtc"] = "  ", createdDate: null), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d.Remove("CreatedAtUtc"), createdDate: DateTime.UtcNow), out _, out _).Should().BeTrue();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["ExpiresAtUtc"] = "bad"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d => d["RevokedAtUtc"] = "bad"), out _, out _).Should().BeFalse();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d =>
        {
            d["ExpiresAtUtc"] = "   ";
            d["RevokedAtUtc"] = "   ";
        }), out _, out _).Should().BeTrue();
        AwsKmsKeyStore.TryParseMetadataFromTags(MakeEntry(d =>
        {
            d["ExpiresAtUtc"] = nowStr;
            d["RevokedAtUtc"] = nowStr;
        }), out var fullMeta, out _).Should().BeTrue();
        fullMeta.ExpiresAtUtc.Should().NotBeNull();
        fullMeta.RevokedAtUtc.Should().NotBeNull();
    }
}
