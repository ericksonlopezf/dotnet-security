// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud.Tests;

using System;
using System.Collections.Generic;
using System.Globalization;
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
using Google.Api.Gax;
using Google.Api.Gax.ResourceNames;
using Google.Cloud.Kms.V1;
using Google.Cloud.SecretManager.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;

public sealed class GoogleCloudMutationKillTests
{
    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }
    private sealed class ListSecretsMockPageable(IEnumerable<Secret> items) : PagedAsyncEnumerable<ListSecretsResponse, Secret>
    {
        public override async IAsyncEnumerator<Secret> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            foreach (var item in items)
            {
                yield return item;
            }
        }
    }

    [Fact]
    public async Task GoogleCloudKmsKeyStore_TimeProviderCancellationLabelsAndErrors_KillSurvivingMutants()
    {
        var kms = Substitute.For<KeyManagementServiceClient>();
        var sc = Substitute.For<SecretManagerServiceClient>();
        var fixedNow = DateTimeOffset.Parse("2026-06-15T12:00:00Z", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
        var fakeTime = new FixedTimeProvider(fixedNow);

        var opts = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "proj-1",
            LocationId = "global",
            KeyRingId = "kr-1",
            KmsCryptoKeyId = "kek-1",
            SecretPrefix = "gc-"
        });

        using var store = new GoogleCloudKmsKeyStore(kms, sc, opts, NullLogger<GoogleCloudKmsKeyStore>.Instance, fakeTime);

        // Also exercise (opts, logger, timeProvider) constructor when pre-configured clients are supplied
        var optsWithClients = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "proj-1",
            LocationId = "global",
            KeyRingId = "kr-1",
            KmsCryptoKeyId = "kek-1",
            KmsClient = kms,
            SecretManagerClient = sc
        });
        using var storeViaOpts = new GoogleCloudKmsKeyStore(optsWithClients, NullLogger<GoogleCloudKmsKeyStore>.Instance, fakeTime);

        // SerializeKeyRecord emits created_at, expires_at, revoked_at
        var keyId = new KeyIdentifier("gcp-mut-key");
        var version = new KeyVersion(1);
        var exp = fixedNow.AddDays(30);
        var rev = fixedNow.AddDays(-1);
        var meta = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", fixedNow, exp, rev);
        var json = GoogleCloudKmsKeyStore.SerializeKeyRecord(meta, new byte[] { 1, 2, 3 });
        using (var doc = JsonDocument.Parse(json))
        {
            doc.RootElement.GetProperty("created_at").GetString().Should().Be(fixedNow.ToString("O", CultureInfo.InvariantCulture));
            doc.RootElement.GetProperty("expires_at").GetString().Should().Be(exp.ToString("O", CultureInfo.InvariantCulture));
            doc.RootElement.GetProperty("revoked_at").GetString().Should().Be(rev.ToString("O", CultureInfo.InvariantCulture));
        }

        // Pre-cancelled CancellationToken throws BEFORE invoking clients
        using var key = new CryptographicKey(meta, SecretBuffer.CreateRandom(32));
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.SaveKeyAsync(key, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.GetKeyAsync(keyId, version, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.ListMetadataAsync(null, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.UpdateStatusAsync(keyId, version, KeyStatus.Retired, cts.Token));
        kms.ReceivedCalls().Should().BeEmpty();
        sc.ReceivedCalls().Should().BeEmpty();

        // Missing ProjectId error messages on SaveKeyAsync & GetKeyAsync
        using var noProjStore = new GoogleCloudKmsKeyStore(kms, sc, Options.Create(new GoogleCloudSecurityOptions()));
        var saveNoProj = await noProjStore.SaveKeyAsync(key);
        saveNoProj.Error.Description.Should().Contain("ProjectId is required");
        var getNoProj = await noProjStore.GetKeyAsync(keyId, version);
        getNoProj.Error.Description.Should().Contain("ProjectId is required");

        // Missing KmsCryptoKeyId produces explicit KMS config error
        using var noKekStore = new GoogleCloudKmsKeyStore(kms, sc, Options.Create(new GoogleCloudSecurityOptions { ProjectId = "p" }));
        var saveNoKek = await noKekStore.SaveKeyAsync(key);
        saveNoKek.Error.Description.Should().Contain("plaintext DEK storage without KMS envelope wrapping is prohibited");

        // Empty Encrypt ciphertext payload
        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.Empty }));
        var emptyCtRes = await store.SaveKeyAsync(key);
        emptyCtRes.Error.Description.Should().Contain("empty ciphertext payload");

        // SaveKeyAsync creates Secret with Automatic replication when AddSecretVersion throws NotFound
        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.CopyFrom(new byte[] { 9, 8, 7 }) }));
        Secret? createdSecret = null;
        var addCalls = 0;
        sc.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                addCalls++;
                if (addCalls == 1)
                {
                    throw new RpcException(new Status(StatusCode.NotFound, "not found"));
                }
                return Task.FromResult(new SecretVersion());
            });
        sc.CreateSecretAsync(Arg.Any<ProjectName>(), Arg.Any<string>(), Arg.Any<Secret>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                createdSecret = ci.ArgAt<Secret>(2);
                return Task.FromResult(createdSecret);
            });
        (await store.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        createdSecret!.Replication.Automatic.Should().NotBeNull();

        // Empty Decrypt plaintext payload
        var storedPayload = GoogleCloudKmsKeyStore.SerializeKeyRecord(meta, new byte[] { 9, 8, 7 });
        sc.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse { Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(storedPayload) } }));
        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new DecryptResponse { Plaintext = ByteString.Empty }));
        var emptyPtRes = await store.GetKeyAsync(keyId, version);
        emptyPtRes.Error.Description.Should().Contain("empty unwrapped key payload");

        // GetKeyAsync NotFound includes keyId:version
        sc.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns<Task<AccessSecretVersionResponse>>(_ => throw new RpcException(new Status(StatusCode.NotFound, "missing")));
        (await store.GetKeyAsync(keyId, version)).Error.Description.Should().Contain($"{keyId}:{version}");

        // ListMetadataAsync uses _timeProvider.GetUtcNow() when Secret.CreateTime is null and sets AES-256-GCM
        var listSecret = new Secret
        {
            SecretName = new SecretName("proj-1", "kms-key-k1-v1"),
            CreateTime = null
        };
        listSecret.Labels["erickson-key-id"] = "k1";
        listSecret.Labels["erickson-version"] = "1";
        listSecret.Labels["erickson-purpose"] = "encryption";
        listSecret.Labels["erickson-status"] = "active";
        sc.ListSecretsAsync(Arg.Any<ProjectName>()).Returns(new ListSecretsMockPageable(new[] { listSecret }));
        var listRes = await storeViaOpts.ListMetadataAsync();
        listRes.IsSuccess.Should().BeTrue();
        listRes.Value.Should().ContainSingle();
        listRes.Value[0].AlgorithmId.Should().Be("AES-256-GCM");
        listRes.Value[0].CreatedAtUtc.Should().Be(fixedNow);

        // Non-null Secret.CreateTime takes precedence over _timeProvider.GetUtcNow()
        var explicitCreated = fixedNow.AddDays(-7);
        listSecret.CreateTime = Timestamp.FromDateTimeOffset(explicitCreated);
        var listResWithTime = await storeViaOpts.ListMetadataAsync();
        listResWithTime.Value[0].CreatedAtUtc.Should().Be(explicitCreated);

        // UpdateStatusAsync invalid enum, NotFound, FieldMask + label update, and RevokedAtUtc ?? _timeProvider
        var badStatus = await store.UpdateStatusAsync(keyId, version, (KeyStatus)99);
        badStatus.Error.Description.Should().Contain("InvalidKeyStatus").And.Contain("99");

        (await store.UpdateStatusAsync(keyId, version, KeyStatus.Retired)).Error.Description.Should().Contain($"{keyId}:{version}");

        var metaNoRevoked = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", fixedNow);
        var noRevJson = GoogleCloudKmsKeyStore.SerializeKeyRecord(metaNoRevoked, new byte[] { 1, 2, 3 });
        string? savedUpdatedJson = null;
        sc.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse { Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(noRevJson) } }));
        sc.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                savedUpdatedJson = ci.ArgAt<SecretPayload>(1).Data.ToStringUtf8();
                return Task.FromResult(new SecretVersion());
            });
        var fetchedSecret = new Secret { SecretName = new SecretName("proj-1", "s1") };
        FieldMask? capturedMask = null;
        Secret? capturedUpdatedSecret = null;
        sc.GetSecretAsync(Arg.Any<SecretName>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult(fetchedSecret));
        sc.UpdateSecretAsync(Arg.Any<Secret>(), Arg.Any<FieldMask>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                capturedUpdatedSecret = ci.ArgAt<Secret>(0);
                capturedMask = ci.ArgAt<FieldMask>(1);
                return Task.FromResult(capturedUpdatedSecret);
            });

        (await store.UpdateStatusAsync(keyId, version, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        capturedUpdatedSecret!.Labels["erickson-status"].Should().Be("revoked");
        capturedMask!.Paths.Should().Contain("labels");
        using (var docRev = JsonDocument.Parse(savedUpdatedJson!))
        {
            docRev.RootElement.GetProperty("revoked_at").GetString().Should().Be(fixedNow.ToString("O", CultureInfo.InvariantCulture));
        }

        // Preserve existing RevokedAtUtc when already set
        var existingRevoked = fixedNow.AddDays(-5);
        var metaActiveWithRev = new KeyMetadata(keyId, version, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", fixedNow, null, existingRevoked);
        sc.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse { Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(GoogleCloudKmsKeyStore.SerializeKeyRecord(metaActiveWithRev, new byte[] { 1 })) } }));
        (await store.UpdateStatusAsync(keyId, version, KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        using (var docRev2 = JsonDocument.Parse(savedUpdatedJson!))
        {
            docRev2.RootElement.GetProperty("revoked_at").GetString().Should().Be(existingRevoked.ToString("O", CultureInfo.InvariantCulture));
        }

        // TryParseKeyRecord edge cases: empty key_bytes (""), case-sensitive Purpose/Status rejection, empty error on success
        var emptyKeyBytesJson = noRevJson.Replace(Convert.ToBase64String(new byte[] { 1, 2, 3 }), string.Empty, StringComparison.Ordinal);
        GoogleCloudKmsKeyStore.TryParseKeyRecord(emptyKeyBytesJson, keyId, version, out _, out _, out var errEmptyBytes).Should().BeFalse();
        errEmptyBytes.Should().Contain("cryptographic key bytes");

        var lowerPurposeJson = noRevJson.Replace("\"Encryption\"", "\"encryption\"", StringComparison.Ordinal);
        GoogleCloudKmsKeyStore.TryParseKeyRecord(lowerPurposeJson, keyId, version, out _, out _, out _).Should().BeFalse();

        var lowerStatusJson = noRevJson.Replace("\"Active\"", "\"active\"", StringComparison.Ordinal);
        GoogleCloudKmsKeyStore.TryParseKeyRecord(lowerStatusJson, keyId, version, out _, out _, out _).Should().BeFalse();

        GoogleCloudKmsKeyStore.TryParseKeyRecord(noRevJson, keyId, version, out _, out _, out var okErr).Should().BeTrue();
        okErr.Should().BeEmpty();

        // Ephemeral ByteString buffers are scrubbed after SaveKeyAsync and GetKeyAsync
        EncryptRequest? capturedSaveEncryptReq = null;
        kms.EncryptAsync(Arg.Do<EncryptRequest>(r => capturedSaveEncryptReq = r), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.CopyFrom(new byte[] { 9, 8, 7 }) }));
        (await store.SaveKeyAsync(key)).IsSuccess.Should().BeTrue();
        capturedSaveEncryptReq!.Plaintext.ToByteArray().Should().Equal(new byte[32]);

        var getDecryptResp = new DecryptResponse { Plaintext = ByteString.CopyFrom(new byte[] { 10, 20, 30, 40 }) };
        sc.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse { Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(storedPayload) } }));
        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(getDecryptResp));
        var gotKey = await store.GetKeyAsync(keyId, version);
        gotKey.IsSuccess.Should().BeTrue();
        gotKey.Value.Dispose();
        getDecryptResp.Plaintext.ToByteArray().Should().Equal(new byte[4]);
    }

    [Fact]
    public async Task GoogleCloudKmsKeyWrappingProvider_CancellationsAndErrors_KillSurvivingMutants()
    {
        var kms = Substitute.For<KeyManagementServiceClient>();
        var invalidOpts = Options.Create(new GoogleCloudSecurityOptions());
        var providerMissing = new GoogleCloudKmsKeyWrappingProvider(kms, invalidOpts);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await providerMissing.WrapKeyAsync(new byte[] { 1 }, default, cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await providerMissing.UnwrapKeyAsync(new byte[] { 1 }, default, cts.Token));

        var wrapMissing = await providerMissing.WrapKeyAsync(new byte[] { 1 });
        wrapMissing.Error.Description.Should().Contain("must all be configured");

        var unwrapMissing = await providerMissing.UnwrapKeyAsync(new byte[] { 1 });
        unwrapMissing.Error.Description.Should().Contain("must all be configured");

        Assert.Throws<InvalidOperationException>(() =>
            new GoogleCloudKmsKeyWrappingProvider(Options.Create(new GoogleCloudSecurityOptions()), NullLogger<GoogleCloudKmsKeyWrappingProvider>.Instance))
            .Message.Should().Contain("ProjectId");

        var validOpts = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "p",
            LocationId = "global",
            KeyRingId = "kr",
            KmsCryptoKeyId = "k"
        });
        var provider = new GoogleCloudKmsKeyWrappingProvider(kms, validOpts);

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.Empty }));
        (await provider.WrapKeyAsync(new byte[] { 1 })).Error.Description.Should().Contain("empty ciphertext");

        kms.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<EncryptResponse>>(_ => throw new RpcException(new Status(StatusCode.PermissionDenied, "denied")));
        (await provider.WrapKeyAsync(new byte[] { 1 })).Error.Description.Should().Contain("PermissionDenied");

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new DecryptResponse { Plaintext = ByteString.Empty }));
        (await provider.UnwrapKeyAsync(new byte[] { 1 })).Error.Description.Should().Contain("empty unwrapped");

        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<DecryptResponse>>(_ => throw new RpcException(new Status(StatusCode.PermissionDenied, "denied")));
        (await provider.UnwrapKeyAsync(new byte[] { 1 })).Error.Description.Should().Contain("PermissionDenied");

        // Verify ephemeral ByteString buffers are scrubbed after WrapKeyAsync and UnwrapKeyAsync
        EncryptRequest? capturedWrapReq = null;
        kms.EncryptAsync(Arg.Do<EncryptRequest>(r => capturedWrapReq = r), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new EncryptResponse { Ciphertext = ByteString.CopyFrom(new byte[] { 7, 8, 9 }) }));
        var wrapOk = await provider.WrapKeyAsync(new byte[] { 11, 22, 33, 44 });
        wrapOk.IsSuccess.Should().BeTrue();
        capturedWrapReq!.Plaintext.ToByteArray().Should().Equal(new byte[4]);

        var unwrapResponse = new DecryptResponse { Plaintext = ByteString.CopyFrom(new byte[] { 55, 66, 77, 88 }) };
        kms.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(unwrapResponse));
        var unwrapOk = await provider.UnwrapKeyAsync(new byte[] { 7, 8, 9 });
        unwrapOk.IsSuccess.Should().BeTrue();
        using (unwrapOk.Value)
        {
            unwrapOk.Value.Span.ToArray().Should().Equal(new byte[] { 55, 66, 77, 88 });
        }

        unwrapResponse.Plaintext.ToByteArray().Should().Equal(new byte[4]);
    }

    [Fact]
    public async Task GoogleCloudSecretManagerStore_ExtensionsAndNormalizer_KillSurvivingMutants()
    {
        var sc = Substitute.For<SecretManagerServiceClient>();
        var store = new GoogleCloudSecretManagerStore(sc, Options.Create(new GoogleCloudSecurityOptions { ProjectId = "p" }));

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.GetSecretAsync("s", cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.SetSecretAsync("s", "v", cts.Token));
        sc.ReceivedCalls().Should().BeEmpty();

        (await store.GetSecretAsync("   ")).Error.Description.Should().Contain("Empty secret name");
        (await store.SetSecretAsync("   ", "v")).Error.Description.Should().Contain("Empty secret name");
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.SetSecretAsync("s", null!));

        Secret? created = null;
        var addCount = 0;
        sc.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                addCount++;
                if (addCount == 1)
                {
                    throw new RpcException(new Status(StatusCode.NotFound, "not found"));
                }
                return Task.FromResult(new SecretVersion());
            });
        sc.CreateSecretAsync(Arg.Any<ProjectName>(), Arg.Any<string>(), Arg.Any<Secret>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                created = ci.ArgAt<Secret>(2);
                return Task.FromResult(created);
            });
        (await store.SetSecretAsync("s1", "val")).IsSuccess.Should().BeTrue();
        created!.Replication.Automatic.Should().NotBeNull();

        // ServiceCollection extensions null checks & registration verification
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => ((IServiceCollection)null!).AddGoogleCloudSecurity(_ => { }));
        var nullCfgEx = Assert.Throws<ArgumentNullException>(() => services.AddGoogleCloudSecurity((Action<GoogleCloudSecurityOptions>)null!));
        nullCfgEx.ParamName.Should().Be("configure");
        Assert.Throws<ArgumentNullException>(() => ((IServiceCollection)null!).AddGoogleCloudSecurity());

        services.AddGoogleCloudSecurity(o =>
        {
            o.ProjectId = "p";
            o.KmsClient = Substitute.For<KeyManagementServiceClient>();
            o.SecretManagerClient = sc;
        });
        services.Should().Contain(sd => sd.ServiceType == typeof(IKmsKeyWrappingProvider));

        var bareServices = new ServiceCollection();
        bareServices.AddGoogleCloudSecurity();
        bareServices.Should().Contain(sd => sd.ServiceType == typeof(IConfigureOptions<GoogleCloudSecurityOptions>));

        // AddGoogleCloudKmsKeyWrapping without configure delegate must still register IOptions<> infrastructure
        var wrappingOnlyServices = new ServiceCollection();
        wrappingOnlyServices.AddGoogleCloudKmsKeyWrapping();
        using (var sp = wrappingOnlyServices.BuildServiceProvider())
        {
            sp.GetRequiredService<IOptions<GoogleCloudSecurityOptions>>().Value.Should().NotBeNull();
        }

        // SetSecretAsync null secretValue throws ArgumentNullException with parameter name 'secretValue'
        var nullSecretEx = await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.SetSecretAsync("s", null!));
        nullSecretEx.ParamName.Should().Be("secretValue");

        // Normalizer boundaries
        Assert.Throws<ArgumentException>(() => GoogleCloudSecretNameNormalizer.NormalizeIdentifier("   "));
        Assert.Throws<ArgumentException>(() => GoogleCloudSecretNameNormalizer.NormalizeLabelValue("   "));

        var exact64 = new string('a', 64);
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier(exact64).Should().Be(exact64);
        GoogleCloudSecretNameNormalizer.NormalizeIdentifier(new string('z', 64)).Should().Be(new string('z', 64));
        GoogleCloudSecretNameNormalizer.NormalizeLabelValue(new string('a', 63)).Should().Be(new string('a', 63));
        GoogleCloudSecretNameNormalizer.NormalizeLabelValue(new string('Z', 64)).Should().Contain("--");

        var mixed = GoogleCloudSecretNameNormalizer.NormalizeIdentifier("A_Z__a_z_0_9--");
        mixed.Should().StartWith("a-z-a-z-0-9--");
        mixed.Should().NotStartWith("a-z-a-z-0-9---");
    }
}
