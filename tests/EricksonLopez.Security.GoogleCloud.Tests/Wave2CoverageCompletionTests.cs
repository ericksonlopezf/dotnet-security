// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud.Tests;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.GoogleCloud.Internal;
using EricksonLopez.Security.Memory;
using Google.Api.Gax;
using Google.Api.Gax.ResourceNames;
using Google.Cloud.Kms.V1;
using Google.Cloud.SecretManager.V1;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;

public sealed class Wave2CoverageCompletionTests
{
    private sealed class FakePagedSecrets : PagedAsyncEnumerable<ListSecretsResponse, Secret>
    {
        private readonly IEnumerable<Secret> _items;
        private readonly RpcException? _throwOnMoveNext;

        public FakePagedSecrets(IEnumerable<Secret> items, RpcException? throwOnMoveNext = null)
        {
            _items = items;
            _throwOnMoveNext = throwOnMoveNext;
        }

        public override async IAsyncEnumerator<Secret> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            if (_throwOnMoveNext is not null)
            {
                throw _throwOnMoveNext;
            }

            foreach (var item in _items)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return item;
            }
        }
    }

    private static IOptions<GoogleCloudSecurityOptions> MakeOptions(
        KeyManagementServiceClient? kms = null,
        SecretManagerServiceClient? sm = null,
        string projectId = "proj-1",
        string locationId = "us-central1",
        string keyRingId = "ring-1",
        string cryptoKeyId = "kek-1") =>
        Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = projectId,
            LocationId = locationId,
            KeyRingId = keyRingId,
            KmsCryptoKeyId = cryptoKeyId,
            SecretPrefix = "pfx-",
            KmsClient = kms,
            SecretManagerClient = sm
        });

    private static CryptographicKey CreateKey(
        string id = "gcp-key",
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
    public void Normalizer_And_Constructors_CoverAllBranches()
    {
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("abc09").Should().Be("abc09");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("abc!def").Should().StartWith("abc-def--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("abc_def").Should().StartWith("abc-def--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("abc~def").Should().StartWith("abc-def--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("abc!!!").Should().StartWith("abc--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("$$$").Should().StartWith("id--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("a!@_~09").Should().StartWith("a-09--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("-lead").Should().StartWith("lead--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("trail-").Should().StartWith("trail--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier("two--hyphens").Should().StartWith("two-hyphens--");
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier(new string('a', 70)).Should().StartWith(new string('a', 64) + "--");

        GoogleCloudSecretNameNormalizer.NormalizeLabelValue("label-01").Should().Be("label-01");
        GoogleCloudSecretNameNormalizer.NormalizeLabelValue("Upper_Label!").Should().StartWith("upper-label--");
        GoogleCloudSecretNameNormalizer.NormalizeLabelValue(new string('b', 70)).Length.Should().Be(63);

        var kms = Substitute.For<KeyManagementServiceClient>();
        var sm = Substitute.For<SecretManagerServiceClient>();
        var opts = MakeOptions(kms, sm);

        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyWrappingProvider(null!, opts));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyWrappingProvider(kms, null!));
        var provider = new GoogleCloudKmsKeyWrappingProvider(kms, opts);
        provider.Should().NotBeNull();

        Assert.Throws<ArgumentNullException>(() => new GoogleCloudSecretManagerStore(null!, opts));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudSecretManagerStore(sm, null!));
        var secretStore = new GoogleCloudSecretManagerStore(sm, opts);
        secretStore.Should().NotBeNull();

        // Explicit TimeProvider branches & DI extension branches
        using var storeWithTp1 = new GoogleCloudKmsKeyStore(kms, sm, opts, timeProvider: TimeProvider.System);
        using var storeWithTp2 = new GoogleCloudKmsKeyStore(opts, NullLogger<GoogleCloudKmsKeyStore>.Instance, timeProvider: TimeProvider.System);

        var sc1 = new ServiceCollection();
        sc1.AddGoogleCloudKmsKeyWrapping();
        var sc2 = new ServiceCollection();
        sc2.AddGoogleCloudKmsKeyWrapping(o =>
        {
            o.ProjectId = "p";
            o.KmsClient = kms;
        });
        using var sp2 = sc2.BuildServiceProvider();
        sp2.GetRequiredService<IKmsKeyWrappingProvider>().Should().NotBeNull();

        // Default client creation via temporary local authorized_user ADC JSON file (no network call)
        var tempAdcPath = Path.Combine(Path.GetTempPath(), $"fake-gcp-adc-{Guid.NewGuid():N}.json");
        var previousAdc = Environment.GetEnvironmentVariable("GOOGLE_APPLICATION_CREDENTIALS");
        try
        {
            File.WriteAllText(
                tempAdcPath,
                "{\"type\":\"authorized_user\",\"client_id\":\"test.apps.googleusercontent.com\",\"client_secret\":\"test-secret\",\"refresh_token\":\"test-refresh\"}");
            Environment.SetEnvironmentVariable("GOOGLE_APPLICATION_CREDENTIALS", tempAdcPath);

            var adcOptions = Options.Create(new GoogleCloudSecurityOptions { ProjectId = "adc-test-project" });
            using var adcKeyStore = new GoogleCloudKmsKeyStore(adcOptions);
            var adcSecretStore = new GoogleCloudSecretManagerStore(adcOptions);
            var adcWrappingProvider = new GoogleCloudKmsKeyWrappingProvider(adcOptions);
            adcKeyStore.Should().NotBeNull();
            adcSecretStore.Should().NotBeNull();
            adcWrappingProvider.Should().NotBeNull();
        }
        finally
        {
            Environment.SetEnvironmentVariable("GOOGLE_APPLICATION_CREDENTIALS", previousAdc);
            if (File.Exists(tempAdcPath))
            {
                File.Delete(tempAdcPath);
            }
        }

        // Defense-in-depth default switch arm in IsValidStatusTransition
        var isValidTransition = typeof(GoogleCloudKmsKeyStore).GetMethod("IsValidStatusTransition", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)isValidTransition.Invoke(null, [(KeyStatus)999, KeyStatus.Active])!).Should().BeFalse();
    }

    [Fact]
    public async Task KeyWrappingProvider_And_SecretManagerStore_EdgeAndErrorPaths_AreCovered()
    {
        var kms = Substitute.For<KeyManagementServiceClient>();
        var sm = Substitute.For<SecretManagerServiceClient>();
        var opts = MakeOptions(kms, sm);

        // Missing individual KMS config fields in GoogleCloudKmsKeyWrappingProvider
        (await new GoogleCloudKmsKeyWrappingProvider(kms, MakeOptions(kms, sm, projectId: "")).WrapKeyAsync(new byte[] { 1 })).IsFailure.Should().BeTrue();
        (await new GoogleCloudKmsKeyWrappingProvider(kms, MakeOptions(kms, sm, locationId: "")).WrapKeyAsync(new byte[] { 1 })).IsFailure.Should().BeTrue();
        (await new GoogleCloudKmsKeyWrappingProvider(kms, MakeOptions(kms, sm, keyRingId: "")).WrapKeyAsync(new byte[] { 1 })).IsFailure.Should().BeTrue();
        (await new GoogleCloudKmsKeyWrappingProvider(kms, MakeOptions(kms, sm, cryptoKeyId: "")).WrapKeyAsync(new byte[] { 1 })).IsFailure.Should().BeTrue();

        var provider = new GoogleCloudKmsKeyWrappingProvider(kms, opts);

        // WrapKeyAsync returning null / empty Ciphertext
        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<EncryptResponse>(null!));
        (await provider.WrapKeyAsync(new byte[] { 1, 2, 3 })).Error.Code.Should().Be("Security.EncryptionFailed");

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.Empty }));
        (await provider.WrapKeyAsync(new byte[] { 1, 2, 3 }, new byte[] { 9 })).Error.Code.Should().Be("Security.EncryptionFailed");

        // UnwrapKeyAsync returning null / empty Plaintext
        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<DecryptResponse>(null!));
        (await provider.UnwrapKeyAsync(new byte[] { 1, 2, 3 })).Error.Code.Should().Be("Security.DecryptionFailed");

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new DecryptResponse { Plaintext = ByteString.Empty }));
        (await provider.UnwrapKeyAsync(new byte[] { 1, 2, 3 }, new byte[] { 9 })).Error.Code.Should().Be("Security.DecryptionFailed");

        // SecretManagerStore error & existing-secret paths
        var secretStore = new GoogleCloudSecretManagerStore(sm, opts);

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.Unavailable, "backend down")));
        (await secretStore.GetSecretAsync("my-sec")).Error.Code.Should().Be("Security.InvalidCiphertext");

        // Existing secret (AddSecretVersionAsync succeeds directly)
        sm.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new SecretVersion()));
        (await secretStore.SetSecretAsync("my-sec", "val")).IsSuccess.Should().BeTrue();

        // AddSecretVersionAsync throws Unavailable (non-NotFound)
        sm.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.Unavailable, "unavailable")));
        (await secretStore.SetSecretAsync("my-sec", "val")).Error.Code.Should().Be("Security.InvalidCiphertext");

        // AddSecretVersionAsync throws NotFound AND CreateSecretAsync throws PermissionDenied
        sm.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.NotFound, "missing")));
        sm.CreateSecretAsync(Arg.Any<ProjectName>(), Arg.Any<string>(), Arg.Any<Secret>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.PermissionDenied, "denied")));
        (await secretStore.SetSecretAsync("my-sec", "val")).Error.Description.Should().Contain("create failed");

        // Missing ProjectId guards on SecretManagerStore
        var noProjSecretStore = new GoogleCloudSecretManagerStore(sm, MakeOptions(kms, sm, projectId: ""));
        (await noProjSecretStore.GetSecretAsync("my-sec")).Error.Code.Should().Be("Security.InvalidCiphertext");
        (await noProjSecretStore.SetSecretAsync("my-sec", "val")).Error.Code.Should().Be("Security.InvalidCiphertext");
    }

    [Fact]
    public async Task KmsKeyStore_SaveGetListUpdate_ErrorAndEdgeBranches_AreCovered()
    {
        var kms = Substitute.For<KeyManagementServiceClient>();
        var sm = Substitute.For<SecretManagerServiceClient>();
        var keyId = new KeyIdentifier("gcp-key");
        var ver = new KeyVersion(1);

        // 1. Missing ProjectId & KMS config fields across SaveKeyAsync, GetKeyAsync, ListMetadataAsync, UpdateStatusAsync
        using (var noProjStore = new GoogleCloudKmsKeyStore(kms, sm, MakeOptions(kms, sm, projectId: "")))
        {
            using var k = CreateKey();
            (await noProjStore.SaveKeyAsync(k)).Error.Code.Should().Be("Security.EncryptionFailed");
            (await noProjStore.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.DecryptionFailed");
            (await noProjStore.ListMetadataAsync()).Error.Code.Should().Be("Security.InvalidCiphertext");
            (await noProjStore.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Code.Should().Be("Security.InvalidCiphertext");
        }

        using (var noKmsClientStore = new GoogleCloudKmsKeyStore(null, sm, MakeOptions(null, sm)))
        using (var noLocStore = new GoogleCloudKmsKeyStore(kms, sm, MakeOptions(kms, sm, locationId: "")))
        using (var noRingStore = new GoogleCloudKmsKeyStore(kms, sm, MakeOptions(kms, sm, keyRingId: "")))
        using (var noKeyStore = new GoogleCloudKmsKeyStore(kms, sm, MakeOptions(kms, sm, cryptoKeyId: "")))
        {
            using var k = CreateKey();
            (await noKmsClientStore.SaveKeyAsync(k)).Error.Code.Should().Be("Security.EncryptionFailed");
            (await noLocStore.SaveKeyAsync(k)).Error.Code.Should().Be("Security.EncryptionFailed");
            (await noRingStore.SaveKeyAsync(k)).Error.Code.Should().Be("Security.EncryptionFailed");
            (await noKeyStore.SaveKeyAsync(k)).Error.Code.Should().Be("Security.EncryptionFailed");
        }

        using var store = new GoogleCloudKmsKeyStore(kms, sm, MakeOptions(kms, sm));

        // 2. SaveKeyAsync: null/empty EncryptResponse, existing secret fast-path (with ExpiresAtUtc & RevokedAtUtc), and CreateSecret failure
        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<EncryptResponse>(null!));
        using (var k0 = CreateKey())
        {
            (await store.SaveKeyAsync(k0)).Error.Code.Should().Be("Security.EncryptionFailed");
        }

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.Empty }));
        using (var k1 = CreateKey())
        {
            (await store.SaveKeyAsync(k1)).Error.Code.Should().Be("Security.EncryptionFailed");
        }

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.CopyFrom([1, 2, 3, 4]) }));
        sm.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new SecretVersion()));
        using (var kWithDates = CreateKey(
            status: KeyStatus.Revoked,
            expiresAt: DateTimeOffset.UtcNow.AddDays(7),
            revokedAt: DateTimeOffset.UtcNow))
        {
            (await store.SaveKeyAsync(kWithDates)).IsSuccess.Should().BeTrue();
        }

        sm.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.NotFound, "missing")));
        sm.CreateSecretAsync(Arg.Any<ProjectName>(), Arg.Any<string>(), Arg.Any<Secret>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.PermissionDenied, "denied")));
        using (var kFailCreate = CreateKey())
        {
            (await store.SaveKeyAsync(kFailCreate)).Error.Description.Should().Contain("create failed");
        }

        // Non-RpcException during CreateSecretAsync exits inner catch cleanly through finally
        sm.CreateSecretAsync(Arg.Any<ProjectName>(), Arg.Any<string>(), Arg.Any<Secret>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new OperationCanceledException());
        using (var kCancelCreate = CreateKey())
        {
            await Assert.ThrowsAsync<OperationCanceledException>(() => store.SaveKeyAsync(kCancelCreate).AsTask());
        }

        sm.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.Internal, "internal")));
        using (var kFailSave = CreateKey())
        {
            (await store.SaveKeyAsync(kFailSave)).Error.Description.Should().Contain("save failed");
        }

        // 3. GetKeyAsync: NotFound, Unavailable, malformed JSON, empty DecryptResponse, Decrypt non-InvalidArgument RpcException
        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.NotFound, "missing")));
        (await store.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.KeyNotFound");

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.Unavailable, "down")));
        (await store.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("retrieve failed");

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8("{not-json") }
            }));
        (await store.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("malformed JSON");

        var validMeta = new KeyMetadata(
            keyId,
            ver,
            KeyPurpose.Encryption,
            KeyStatus.Active,
            "AES-256-GCM",
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(5),
            DateTimeOffset.UtcNow);
        var validRecordJson = GoogleCloudKmsKeyStore.SerializeKeyRecord(validMeta, [10, 20, 30, 40]);

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(validRecordJson) }
            }));

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<DecryptResponse>(null!));
        (await store.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.DecryptionFailed");

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new DecryptResponse { Plaintext = ByteString.Empty }));
        (await store.GetKeyAsync(keyId, ver)).Error.Code.Should().Be("Security.DecryptionFailed");

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.Unavailable, "kms unavailable")));
        (await store.GetKeyAsync(keyId, ver)).Error.Description.Should().Contain("decryption failed");

        // 4. ListMetadataAsync: null SecretName, non-matching prefix, purpose filter mismatch, null CreateTime, corrupted labels, RpcException
        var matchingNullTime = new Secret
        {
            SecretName = new SecretName("proj-1", "pfx-kms-key-gcp-key-v1")
        };
        matchingNullTime.Labels["erickson-key-id"] = "gcp-key";
        matchingNullTime.Labels["erickson-version"] = "1";
        matchingNullTime.Labels["erickson-purpose"] = "encryption";
        matchingNullTime.Labels["erickson-status"] = "active";

        var otherPurpose = new Secret
        {
            SecretName = new SecretName("proj-1", "pfx-kms-key-sign-key-v2")
        };
        otherPurpose.Labels["erickson-key-id"] = "sign-key";
        otherPurpose.Labels["erickson-version"] = "2";
        otherPurpose.Labels["erickson-purpose"] = "signing";
        otherPurpose.Labels["erickson-status"] = "active";

        sm.ListSecretsAsync(Arg.Any<ProjectName>())
            .Returns(new FakePagedSecrets([
                new Secret(), // SecretName == null
                new Secret { SecretName = new SecretName("proj-1", "unrelated-secret") },
                matchingNullTime,
                otherPurpose
            ]));

        var filteredList = await store.ListMetadataAsync(KeyPurpose.Encryption);
        filteredList.IsSuccess.Should().BeTrue();
        filteredList.Value.Should().ContainSingle();

        sm.ListSecretsAsync(Arg.Any<ProjectName>())
            .Returns(new FakePagedSecrets([], new RpcException(new Status(StatusCode.Internal, "list fail"))));
        (await store.ListMetadataAsync()).Error.Description.Should().Contain("list failed");

        // 5. UpdateStatusAsync: undefined status, malformed JSON, parse failure, invalid transitions, label sync RpcException & null secret, non-NotFound RpcException
        (await store.UpdateStatusAsync(keyId, ver, (KeyStatus)999)).Error.Code.Should().Be("Security.PolicyViolation");

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8("{malformed") }
            }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Description.Should().Contain("malformed JSON");

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8("[]") }
            }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Code.Should().Be("Security.InvalidCiphertext");

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.Unavailable, "unavailable")));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Retired)).Error.Description.Should().Contain("status update failed");

        // Same status idempotent + label sync GetSecretAsync throwing RpcException (swallowed) and returning null
        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(validRecordJson) }
            }));
        sm.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new SecretVersion()));
        sm.GetSecretAsync(Arg.Any<SecretName>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new RpcException(new Status(StatusCode.PermissionDenied, "no label read")));

        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).IsSuccess.Should().BeTrue();

        sm.GetSecretAsync(Arg.Any<SecretName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<Secret>(null!));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();

        // Retired -> Active (invalid), Retired -> Revoked (valid), Retired -> Destroyed (valid), Revoked -> Active (invalid), Destroyed -> Active (invalid)
        string MakeStatusJson(KeyStatus st) =>
            GoogleCloudKmsKeyStore.SerializeKeyRecord(
                new KeyMetadata(keyId, ver, KeyPurpose.Encryption, st, "AES-256-GCM", DateTimeOffset.UtcNow),
                [1, 2, 3]);

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(MakeStatusJson(KeyStatus.Retired)) }
            }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).Error.Code.Should().Be("Security.InvalidKeyTransition");
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Destroyed)).IsSuccess.Should().BeTrue();

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(MakeStatusJson(KeyStatus.Revoked)) }
            }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).Error.Code.Should().Be("Security.InvalidKeyTransition");

        sm.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(MakeStatusJson(KeyStatus.Destroyed)) }
            }));
        (await store.UpdateStatusAsync(keyId, ver, KeyStatus.Active)).Error.Code.Should().Be("Security.InvalidKeyTransition");
    }

    [Fact]
    public void TryParseKeyRecord_AllMalformedFieldBranches_ReturnFalse()
    {
        var keyId = new KeyIdentifier("gcp-key");
        var ver = new KeyVersion(1);
        var nowStr = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);

        string[] invalidPayloads =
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
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"0\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"2\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"  \"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"1\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Bogus\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"  \"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"1\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Bogus\"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"  \"}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":1}",
            "{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"bad\"}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":123}}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":\"bad\"}}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"revoked_at\":123}}",
            $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"revoked_at\":\"bad\"}}"
        ];

        foreach (var payload in invalidPayloads)
        {
            GoogleCloudKmsKeyStore.TryParseKeyRecord(payload, keyId, ver, out _, out _, out var err).Should().BeFalse(payload);
            err.Should().NotBeNullOrWhiteSpace();
        }

        // Valid payload with explicit JSON null expires_at and revoked_at
        var nullOptionals = $"{{\"key_bytes\":\"AAAA\",\"key_id\":\"gcp-key\",\"version\":\"1\",\"purpose\":\"Encryption\",\"status\":\"Active\",\"algorithm\":\"AES\",\"created_at\":\"{nowStr}\",\"expires_at\":null,\"revoked_at\":null}}";
        GoogleCloudKmsKeyStore.TryParseKeyRecord(nullOptionals, keyId, ver, out var parsedMeta, out _, out _).Should().BeTrue();
        parsedMeta.ExpiresAtUtc.Should().BeNull();
        parsedMeta.RevokedAtUtc.Should().BeNull();
    }
}
