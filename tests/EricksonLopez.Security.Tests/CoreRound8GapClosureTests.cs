// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreRound8GapClosureTests
{
    private static readonly Lazy<(RSAParameters Priv, string PubPem, string PrivPem)> LazyRsa8192 = new(() =>
    {
        using var rsa = RSA.Create(8192);
        return (
            rsa.ExportParameters(includePrivateParameters: true),
            rsa.ExportSubjectPublicKeyInfoPem(),
            rsa.ExportPkcs8PrivateKeyPem());
    });

    private sealed class MutableTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _now = startUtc;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class LocalTestNotifier : IKeyRevocationNotifier
    {
        private readonly List<Action<KeyIdentifier, KeyVersion, KeyPurpose>> _handlers = [];

        public void Raise(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose)
        {
            foreach (var handler in _handlers.ToArray())
            {
                handler(keyId, version, purpose);
            }
        }

        public ValueTask NotifyRevokedAsync(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose, CancellationToken cancellationToken = default)
        {
            Raise(keyId, version, purpose);
            return ValueTask.CompletedTask;
        }

        public IDisposable Subscribe(Action<KeyIdentifier, KeyVersion, KeyPurpose> handler)
        {
            _handlers.Add(handler);
            return new Subscription(() => _handlers.Remove(handler));
        }

        private sealed class Subscription(Action unsubscribe) : IDisposable
        {
            public void Dispose() => unsubscribe();
        }
    }

    private sealed class InterceptingKeyStore(IKeyStore inner) : IKeyStore
    {
        public Action? OnAfterGetKey { get; set; }
        public int GetKeyCalls { get; private set; }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            inner.SaveKeyAsync(key, cancellationToken);

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
        {
            GetKeyCalls++;
            var result = await inner.GetKeyAsync(keyId, version, cancellationToken).ConfigureAwait(false);
            OnAfterGetKey?.Invoke();
            return result;
        }

        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default) =>
            inner.ListMetadataAsync(purpose, cancellationToken);

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus status, CancellationToken cancellationToken = default) =>
            inner.UpdateStatusAsync(keyId, version, status, cancellationToken);
    }

    private sealed class SpyKeyRing : IKeyRing
    {
        public int InvalidateKeyCalls { get; private set; }
        public int InvalidateActiveKeyCalls { get; private set; }
        public KeyIdentifier? LastInvalidatedKeyId { get; private set; }
        public KeyVersion? LastInvalidatedVersion { get; private set; }
        public KeyPurpose? LastInvalidatedPurpose { get; private set; }

        public Result<CryptographicKey> GetActiveKey(KeyPurpose purpose) => throw new NotImplementedException();
        public ValueTask<Result<CryptographicKey>> GetActiveKeyAsync(KeyPurpose purpose, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Result<CryptographicKey> GetKey(KeyIdentifier keyId, KeyVersion version) => throw new NotImplementedException();
        public ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();

        public void InvalidateKey(KeyIdentifier keyId, KeyVersion version)
        {
            InvalidateKeyCalls++;
            LastInvalidatedKeyId = keyId;
            LastInvalidatedVersion = version;
        }

        public void InvalidateActiveKey(KeyPurpose purpose)
        {
            InvalidateActiveKeyCalls++;
            LastInvalidatedPurpose = purpose;
        }

        public void InvalidateAll()
        {
        }
    }

    private sealed class TrackingReplayHttpContent(byte[] bytes, long? declaredLength = null, bool throwOnOpenStream = false) : HttpContent
    {
        public int StreamOpenCalls { get; private set; }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(bytes, 0, bytes.Length);

        protected override Task<Stream> CreateContentReadStreamAsync()
        {
            StreamOpenCalls++;
            if (throwOnOpenStream)
            {
                throw new InvalidOperationException("Stream should not have been opened.");
            }

            return Task.FromResult<Stream>(new MemoryStream(bytes));
        }

        protected override bool TryComputeLength(out long length)
        {
            if (declaredLength.HasValue)
            {
                length = declaredLength.Value;
                return true;
            }

            length = 0;
            return false;
        }
    }

    private sealed class TrackingDisposeStream(byte[] payload) : MemoryStream(payload)
    {
        public bool WasDisposed { get; private set; }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                WasDisposed = true;
            }

            base.Dispose(disposing);
        }
    }

    private sealed class DelegatingStubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }

    private static byte[] MakeBytes(int length, byte fill)
    {
        var bytes = new byte[length];
        Array.Fill(bytes, fill);
        return bytes;
    }

    private static byte[] BuildMinimalValidPng(byte[]? iendPayload = null, bool includeIdat = true)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A]);

        byte[] ihdrData = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdrData.AsSpan(0, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(ihdrData.AsSpan(4, 4), 1);
        ihdrData[8] = 8;
        ihdrData[9] = 2;
        WritePngChunk(ms, "IHDR"u8, ihdrData);

        if (includeIdat)
        {
            WritePngChunk(ms, "IDAT"u8, [0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
        }
        else
        {
            WritePngChunk(ms, "tEXt"u8, "comment\0no-idat-padding"u8);
        }

        WritePngChunk(ms, "IEND"u8, iendPayload ?? []);
        return ms.ToArray();
    }

    private static void WritePngChunk(Stream ms, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        ms.Write(len);
        ms.Write(tag);
        ms.Write(data);
        ms.Write([0x00, 0x00, 0x00, 0x00]);
    }

    private static byte[] BuildMinimalWebPVp8X(uint canvasWidthMinus1 = 0, uint canvasHeightMinus1 = 0)
    {
        var bytes = new byte[44];
        "RIFF"u8.CopyTo(bytes.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4), (uint)(bytes.Length - 8));
        "WEBP"u8.CopyTo(bytes.AsSpan(8, 4));
        "VP8X"u8.CopyTo(bytes.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(16, 4), 10u);
        bytes[24] = (byte)(canvasWidthMinus1 & 0xFF);
        bytes[25] = (byte)((canvasWidthMinus1 >> 8) & 0xFF);
        bytes[26] = (byte)((canvasWidthMinus1 >> 16) & 0xFF);
        bytes[27] = (byte)(canvasHeightMinus1 & 0xFF);
        bytes[28] = (byte)((canvasHeightMinus1 >> 8) & 0xFF);
        bytes[29] = (byte)((canvasHeightMinus1 >> 16) & 0xFF);
        "VP8L"u8.CopyTo(bytes.AsSpan(30, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(34, 4), 5u);
        bytes[38] = 0x2F;
        return bytes;
    }

    [Fact]
    public void SecurityServiceCollectionExtensions_NullArguments_ThrowWithExactParamNames()
    {
        IServiceCollection services = new ServiceCollection();

        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddSecurityCore(null!))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddKeyManagement(null!))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddPasswordSecurity(null!))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddTokenSecurity(null!))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddSecretProtection(null!))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddEricksonLopezSecurity(null!))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddVersionedSecretProtection(null!, _ => { }))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => services.AddVersionedSecretProtection(null!))
            .ParamName.Should().Be("configure");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddVersionedCredentialHmac(null!, _ => { }))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => services.AddVersionedCredentialHmac(null!))
            .ParamName.Should().Be("configure");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddDistributedKeyRevocationNotifier(null!, (_, _, _, _) => ValueTask.CompletedTask))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => services.AddDistributedKeyRevocationNotifier((Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask>)null!))
            .ParamName.Should().Be("publishHandler");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddRsaKeyRing(null!, _ => throw new InvalidOperationException()))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => services.AddRsaKeyRing(null!))
            .ParamName.Should().Be("factory");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddLocalKmsKeyWrapping(null!, MakeBytes(32, 0x11)))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddRsaKeyEnvelopeProtector(null!))
            .ParamName.Should().Be("services");
    }

    [Fact]
    public void RsaKeyRingProvider_WhenDisposed_ThrowsObjectDisposedExceptionWithProviderName()
    {
        using var rsa = RSA.Create(2048);
        var provider = new RsaKeyRingProvider("k1", rsa.ExportPkcs8PrivateKeyPem());
        provider.Dispose();

        Assert.Throws<ObjectDisposedException>(() => _ = provider.GetActiveSigningKey())
            .ObjectName.Should().Contain(nameof(RsaKeyRingProvider));
        Assert.Throws<ObjectDisposedException>(() => provider.SignDataSha256("abc"u8))
            .ObjectName.Should().Contain(nameof(RsaKeyRingProvider));
        Assert.Throws<ObjectDisposedException>(() => provider.RotateSigningKey("k2", rsa.ExportParameters(true)))
            .ObjectName.Should().Contain(nameof(RsaKeyRingProvider));
    }

    [Fact]
    public async Task RsaKeyRing_MaxSupported8192Bits_AndCountProperties_Succeed()
    {
        var (priv, pubPem, privPem) = LazyRsa8192.Value;
        using var ring = new RsaKeyRing("k8192", privPem);
        ring.ValidationKeyCount.Should().Be(1);

        var sig = ring.SignDataSha256("max-key-payload"u8);
        ring.VerifyDataSha256("max-key-payload"u8, sig, "k8192").Should().BeTrue();

        using var ring2 = new RsaKeyRing("k8192-p", priv);
        ring2.RegisterPublicValidationKeyPem("pub-8192", pubPem);
        ring2.ValidationKeyCount.Should().Be(2);
        ring2.RemoveValidationKey("pub-8192").Should().BeTrue();
        ring2.ValidationKeyCount.Should().Be(1);

        using var kek = new LocalAesGcmKmsKeyWrappingProvider(MakeBytes(32, 0x3A));
        var protector = new RsaKeyEnvelopeProtector(kek);
        var gen = await protector.GenerateAndWrapKeyAsync("k8192-env", 8192);
        gen.IsSuccess.Should().BeTrue();

        using var ephemeral = RsaKeyRing.CreateEphemeral("eph-8192", 8192);
        ephemeral.ActiveKeyId.Should().Be("eph-8192");
    }

    [Fact]
    public void RsaKeyRingProvider_CachedSigningHandleCount_PrunesRetiredHandleUponRotation()
    {
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        using var provider = new RsaKeyRingProvider("k1", rsa1.ExportPkcs8PrivateKeyPem());

        provider.CachedSigningHandleCount.Should().Be(0);
        _ = provider.SignDataSha256("p1"u8);
        provider.CachedSigningHandleCount.Should().Be(1);

        provider.RotateSigningKey("k2", rsa2.ExportParameters(includePrivateParameters: true));
        provider.CachedSigningHandleCount.Should().Be(0);

        _ = provider.SignDataSha256("p2"u8);
        provider.CachedSigningHandleCount.Should().Be(1);
    }

    [Fact]
    public void EncryptionEngines_ExactMaxRecommendedPayloadBytes_SucceedsAcrossAllEngines()
    {
        var key = MakeBytes(32, 0x51);
        var aad = "aad-256m"u8;
        var maxPayload = new byte[AesGcmEncryptionEngine.MaxRecommendedPayloadBytes];

        var aesResult = AesGcmEncryptionEngine.Shared.Encrypt(maxPayload, key, aad);
        aesResult.IsSuccess.Should().BeTrue();

        var chachaResult = ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(maxPayload, key, aad);
        chachaResult.IsSuccess.Should().BeTrue();

        var hkdf = new HkdfAesGcmEncryptionEngine(requireAssociatedData: true);
        var hkdfEncResult = hkdf.Encrypt(maxPayload, key, aad);
        hkdfEncResult.IsSuccess.Should().BeTrue();

        var packedResult = hkdf.EncryptWithAssociatedData(maxPayload, key, aad);
        packedResult.IsSuccess.Should().BeTrue();

        var decResult = hkdf.DecryptWithAssociatedData(packedResult.Value, key, aad);
        decResult.IsSuccess.Should().BeTrue();
        decResult.Value.Length.Should().Be(AesGcmEncryptionEngine.MaxRecommendedPayloadBytes);
    }

    [Fact]
    public void EncryptionEngines_WithTelemetryListeners_EmitActivitiesAndMetrics()
    {
        var activities = new List<Activity>();
        long encryptMeasurements = 0;

        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => activities.Add(activity),
        };
        ActivitySource.AddActivityListener(activityListener);

        using var meterListener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == SecurityMeter.MeterName)
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        meterListener.SetMeasurementEventCallback<long>((instrument, measurement, _, _) =>
        {
            if (instrument.Name == SecurityMeter.EncryptTotal.Name)
            {
                Interlocked.Add(ref encryptMeasurements, measurement);
            }
        });
        meterListener.Start();

        var key = MakeBytes(32, 0x42);
        var plain = "telemetry-payload"u8;
        var aad = "telemetry-aad"u8;
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> cipher = stackalloc byte[plain.Length];
        Span<byte> tag = stackalloc byte[16];

        AesGcmEncryptionEngine.Shared.Encrypt(plain, key, nonce, cipher, tag, aad).IsSuccess.Should().BeTrue();
        AesGcmEncryptionEngine.Shared.Encrypt(plain, key, aad).IsSuccess.Should().BeTrue();
        ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(plain, key, nonce, cipher, tag, aad).IsSuccess.Should().BeTrue();
        ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(plain, key, aad).IsSuccess.Should().BeTrue();

        activities.Should().Contain(a => a.OperationName == SecurityActivitySource.EncryptOperation);
        activities.Should().Contain(a => Equals(a.GetTagItem(SecurityActivitySource.TagAlgorithm), "aes-256-gcm"));
        activities.Should().Contain(a => Equals(a.GetTagItem(SecurityActivitySource.TagAlgorithm), "chacha20-poly1305"));
        encryptMeasurements.Should().BeGreaterThanOrEqualTo(4);
    }

    [Fact]
    public async Task KeyRing_InvalidationAndRevocationEdgeCases_BehaveAsContracted()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 18, 0, 0, 0, TimeSpan.Zero));
        var store = new InMemoryKeyStore();
        var notifier = new LocalTestNotifier();
        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2), TimeProvider = clock }, notifier);

        var idSign = new KeyIdentifier("sign-key");
        var idOther = new KeyIdentifier("other-key");
        var v1 = new KeyVersion(1);
        var now = clock.GetUtcNow();

        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(idSign, v1, KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", now, now.AddHours(2)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x11))));
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(idOther, v1, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", now, now.AddHours(2)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x22))));

        // Populate _activeKeyCache[Signing] and _keyCache.
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        (await ring.GetKeyAsync(idSign, v1)).Value.Dispose();
        (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();

        // Notify revocation for idOther on Signing purpose -> evicts Signing (idSign) and idOther (Encryption).
        notifier.Raise(idOther, v1, KeyPurpose.Signing);
        ring.ActiveKeyCacheCount.Should().Be(0);

        // Re-populate Signing & Encryption caches (after expired tombstone or re-seed) and test InvalidateActiveKey(idSign) isolates idSign.
        clock.Advance(TimeSpan.FromMinutes(4).Add(TimeSpan.FromSeconds(1)));
        ring.PruneKeyCache(clock.GetUtcNow());
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        ring.ActiveKeyCacheCount.Should().Be(2);
        ring.InvalidateActiveKey(idSign);
        ring.ActiveKeyCacheCount.Should().Be(1);

        // Revoke via notifier -> Tombstone TTL = 4m (CacheTtl * 2) expires at +4m01s, whereas default 5m wouldn't!
        notifier.Raise(idSign, v1, KeyPurpose.Signing);
        clock.Advance(TimeSpan.FromMinutes(4).Add(TimeSpan.FromSeconds(1)));
        ring.PruneKeyCache(clock.GetUtcNow());
        (await ring.GetKeyAsync(idSign, v1)).Value.Dispose();

        // Test InvalidateKey(id, (KeyVersion?)v1) vs (KeyVersion?)null
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        ring.InvalidateKey(idSign, (KeyVersion?)v1);
        ring.InvalidateKey(idOther, (KeyVersion?)null);

        // Verify key disposed when revoked during OnAfterGetKey.
        var interceptStore = new InterceptingKeyStore(store);
        var spyNotifier = new LocalTestNotifier();
        using var ring2 = new KeyRing(interceptStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2), TimeProvider = clock }, spyNotifier);
        interceptStore.OnAfterGetKey = () =>
        {
            interceptStore.OnAfterGetKey = null;
            spyNotifier.Raise(idSign, v1, KeyPurpose.Signing);
        };
        var revokedDuringResolve = await ring2.GetKeyAsync(idSign, v1);
        revokedDuringResolve.IsFailure.Should().BeTrue();
        revokedDuringResolve.Error.Code.Should().Be("Security.KeyRevoked");

        // Verify two distinct keys sharing Version=1 both get evicted if expired.
        var expA = new KeyIdentifier("exp-a");
        var expB = new KeyIdentifier("exp-b");
        var expNow = clock.GetUtcNow();
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(expA, v1, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", expNow, expNow.AddSeconds(10)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x33))));
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(expB, v1, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", expNow, expNow.AddSeconds(10)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x44))));
        (await ring2.GetKeyAsync(expA, v1)).Value.Dispose();
        (await ring2.GetKeyAsync(expB, v1)).Value.Dispose();
        clock.Advance(TimeSpan.FromSeconds(15));
        ring2.PruneKeyCache(clock.GetUtcNow());

        // Exact tombstone capacity boundary: MaxCacheCapacity=4 with 4 tombstones triggers pruning and evicts tomb-1.
        var countStore = new InterceptingKeyStore(new InMemoryKeyStore());
        using var tinyRing = new KeyRing(countStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(10), TimeProvider = clock }, null);
        tinyRing.MaxCacheCapacity = 4;
        for (int i = 1; i <= 4; i++)
        {
            var kid = new KeyIdentifier($"tomb-{i}");
            await countStore.SaveKeyAsync(new CryptographicKey(
                new KeyMetadata(kid, new KeyVersion(i), KeyPurpose.Encryption, KeyStatus.Revoked, "AES-256-GCM", expNow, null),
                SecretBuffer.FromSpan(MakeBytes(32, (byte)(0x60 + i)))));
            (await tinyRing.GetKeyAsync(kid, new KeyVersion(i))).IsFailure.Should().BeTrue();
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        int callsBeforePruneCheck = countStore.GetKeyCalls;
        tinyRing.PruneKeyCache(clock.GetUtcNow()); // Count == 4 == MaxCacheCapacity -> must prune 4 - 3 = 1 oldest tombstone!
        (await tinyRing.GetKeyAsync(new KeyIdentifier("tomb-1"), new KeyVersion(1))).IsFailure.Should().BeTrue();
        countStore.GetKeyCalls.Should().Be(callsBeforePruneCheck + 1);
    }

    [Fact]
    public async Task KeyLifecycleManager_SpyKeyRingAndTelemetryOnAuditFailure_InvokeInvalidationAndActivities()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 18, 0, 0, 0, TimeSpan.Zero));
        var store = new InMemoryKeyStore();
        var spyRing = new SpyKeyRing();
        var activities = new List<string>();

        using var listener = new ActivityListener
        {
            ShouldListenTo = s => s.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = a => activities.Add(a.OperationName),
        };
        ActivitySource.AddActivityListener(listener);

        var preId = new KeyIdentifier("pre-sign");
        var now = clock.GetUtcNow();
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(preId, new KeyVersion(1), KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", now.AddHours(-2), now.AddHours(-1)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x77))));

        using var manager = new KeyLifecycleManager(
            store,
            eventPublisher: _ => throw new InvalidOperationException("Audit sink down"),
            failOnAuditFailure: false,
            revocationNotifier: null,
            keyRing: spyRing,
            timeProvider: clock);

        var gen = await manager.GenerateAndActivateKeyAsync(KeyPurpose.Signing, "HMAC-SHA256", TimeSpan.FromHours(1));
        gen.IsSuccess.Should().BeTrue();
        gen.Value.Dispose();
        spyRing.InvalidateActiveKeyCalls.Should().BeGreaterThanOrEqualTo(1);
        spyRing.LastInvalidatedPurpose.Should().Be(KeyPurpose.Signing);

        var rot = await manager.RotateKeyAsync(KeyPurpose.Signing, TimeSpan.FromHours(1));
        rot.IsSuccess.Should().BeTrue();
        var rotId = rot.Value.Metadata.KeyId;
        var rotVer = rot.Value.Metadata.Version;
        rot.Value.Dispose();

        var rev = await manager.RevokeKeyAsync(rotId, rotVer, "Compromised");
        rev.IsSuccess.Should().BeTrue();
        spyRing.InvalidateKeyCalls.Should().Be(1);
        spyRing.LastInvalidatedKeyId.Should().Be(rotId);
        spyRing.LastInvalidatedVersion.Should().Be(rotVer);
        activities.Should().Contain("KeyLifecycleEventFailed");
    }

    [Fact]
    public void BinaryImageInspector_MalformedSubcases_ReturnExactValidationMessages()
    {
        var policy = new ImageSecurityPolicy();

        // PNG: IEND with non-zero payload length
        var nonEmptyIendPng = BuildMinimalValidPng(iendPayload: [0x01], includeIdat: true);
        var r1 = BinaryImageInspector.Inspect(nonEmptyIendPng, policy);
        r1.IsFailure.Should().BeTrue();
        r1.Error.Message.Should().Be("PNG IEND chunk must have zero data length.");

        // PNG: Missing IDAT before IEND
        var noIdatPng = BuildMinimalValidPng(iendPayload: [], includeIdat: false);
        var r2 = BinaryImageInspector.Inspect(noIdatPng, policy);
        r2.IsFailure.Should().BeTrue();
        r2.Error.Message.Should().Be("PNG stream is missing IDAT image data before IEND.");

        // PNG: Truncated chunk header after IDAT (7 bytes after IDAT instead of IEND)
        byte[] validPng = BuildMinimalValidPng(iendPayload: [], includeIdat: true);
        using var msTrunc = new MemoryStream();
        msTrunc.Write(validPng, 0, validPng.Length - 12);
        msTrunc.Write([0x00, 0x00, 0x00, 0x00, 0x41, 0x42, 0x43]);
        var r3 = BinaryImageInspector.Inspect(msTrunc.ToArray(), policy);
        r3.IsFailure.Should().BeTrue();
        r3.Error.Message.Should().Be("PNG chunk header is truncated.");

        // GIF: Minimal where extension sub-block swallows 0x3B
        byte[] gifSwallowingTrailer =
        [
            (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a',
            0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x21, 0xFE, 0x02, 0x41, 0x3B
        ];
        var r4 = BinaryImageInspector.Inspect(gifSwallowingTrailer, policy);
        r4.IsFailure.Should().BeTrue();
        r4.Error.Message.Should().Be("GIF extension sub-blocks are truncated.");

        // GIF: Valid 15+ byte GIF with block size exceeding remaining bytes
        byte[] gifBadBlock =
        [
            (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a',
            0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x21, 0xFE, 0x05, 0x41, 0x42, 0x3B
        ];
        var r5 = BinaryImageInspector.Inspect(gifBadBlock, policy);
        r5.IsFailure.Should().BeTrue();
        r5.Error.Message.Should().Be("GIF extension sub-blocks are truncated.");

        // GIF: Exact 15 bytes with empty block reaching offset == data.Length
        byte[] gifNoTrailer15 =
        [
            (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a',
            0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x21, 0x3B
        ];
        BinaryImageInspector.Inspect(gifNoTrailer15, policy).IsFailure.Should().BeTrue();

        // WebP: VP8X with length < 30
        var webpTrunc = new byte[29];
        "RIFF"u8.CopyTo(webpTrunc.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpTrunc.AsSpan(4, 4), (uint)(webpTrunc.Length - 8));
        "WEBP"u8.CopyTo(webpTrunc.AsSpan(8, 4));
        "VP8X"u8.CopyTo(webpTrunc.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpTrunc.AsSpan(16, 4), 10u);
        var r6 = BinaryImageInspector.Inspect(webpTrunc, policy);
        r6.IsFailure.Should().BeTrue();
        r6.Error.Message.Should().Be("WebP primary chunk length exceeds RIFF container.");

        // WebP: trailing 4-byte chunk header after valid VP8X+VP8L
        var webpTrailingHeader = BuildMinimalWebPVp8X();
        Array.Resize(ref webpTrailingHeader, webpTrailingHeader.Length + 4);
        BinaryPrimitives.WriteUInt32LittleEndian(webpTrailingHeader.AsSpan(4, 4), (uint)(webpTrailingHeader.Length - 8));
        var r7 = BinaryImageInspector.Inspect(webpTrailingHeader, policy);
        r7.IsFailure.Should().BeTrue();
        r7.Error.Message.Should().Be("WebP RIFF chunk header is truncated.");
    }

    [Fact]
    public void BinaryImageInspector_EmbeddedPeEdgeCases_RejectedFailClosed()
    {
        var policy = new ImageSecurityPolicy();

        // mzPos exactly at data.Length - 64 with lowercase "this program" inside 64 bytes
        var pngBase = BuildMinimalValidPng();
        byte[] payloadExact64 = new byte[pngBase.Length + 80];
        pngBase.CopyTo(payloadExact64, 0);
        int mzPos = payloadExact64.Length - 64;
        payloadExact64[mzPos] = (byte)'M';
        payloadExact64[mzPos + 1] = (byte)'Z';
        "this program cannot be run"u8.CopyTo(payloadExact64.AsSpan(mzPos + 4));
        BinaryImageInspector.Inspect(payloadExact64, policy).IsFailure.Should().BeTrue();

        // Exact boundary peOffset == 4096 with "PE\0\0"
        byte[] payload4096 = new byte[5000];
        pngBase.CopyTo(payload4096, 0);
        int pos = 100;
        payload4096[pos] = (byte)'M';
        payload4096[pos + 1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(payload4096.AsSpan(pos + 0x3C, 4), 4096u);
        payload4096[pos + 4096] = (byte)'P';
        payload4096[pos + 4097] = (byte)'E';
        payload4096[pos + 4098] = 0;
        payload4096[pos + 4099] = 0;
        BinaryImageInspector.Inspect(payload4096, policy).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task ApiKeyGeneratorAndValidator_LifetimeAndSecretSegmentBoundaries_Enforced()
    {
        var pepper = MakeBytes(32, 0x29);
        using var hasher = new HmacSha256TokenHasher(pepper);
        var generator = new ApiKeyGenerator(hasher);
        var store = new InMemoryApiKeyStore();
        var validator = new ApiKeyValidator(store, hasher);

        var customLifetime = TimeSpan.FromDays(7);
        var issued = generator.GenerateApiKey("owner-1", "key-7d", lifetime: customLifetime);
        (issued.Key.ExpiresAtUtc!.Value - issued.Key.CreatedAtUtc).Should().BeCloseTo(customLifetime, TimeSpan.FromSeconds(5));

        var (bufKey, buf) = generator.GenerateApiKeySecretBuffer("owner-1", "key-buf-7d", lifetime: customLifetime);
        using (buf)
        {
            (bufKey.ExpiresAtUtc!.Value - bufKey.CreatedAtUtc).Should().BeCloseTo(customLifetime, TimeSpan.FromSeconds(5));
        }

        // Control/non-ASCII/whitespace inside SECRET segment (after last '_') must fail structural check
        (await validator.ValidateApiKeyAsync("ek_live_abcd1234_secret\u00E9")).IsFailure.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("ek_live_abcd1234_secret\x7F")).IsFailure.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("ek_live_abcd1234_secret part")).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void HmacSha256TokenHasher_EmptyVerifyAndBufferThresholdAndInvalidHex_Enforced()
    {
        var pepper = MakeBytes(32, 0x33);
        using var hasher = new HmacSha256TokenHasher(pepper);

        var hmacEmptyBytes = HMACSHA256.HashData((ReadOnlySpan<byte>)pepper, ReadOnlySpan<byte>.Empty);
        var hmacEmptyHex = Convert.ToHexString(hmacEmptyBytes).ToLowerInvariant();
        hasher.VerifyToken("", hmacEmptyHex).Should().BeFalse();

        // Exact 256 vs 257 byte boundary
        string tok256 = new('a', 256);
        string tok257 = new('b', 257);
        string h256 = hasher.HashToken(tok256);
        string h257 = hasher.HashToken(tok257);
        hasher.VerifyToken(tok256, h256).Should().BeTrue();
        hasher.VerifyToken(tok257, h257).Should().BeTrue();

        // Upper/lower hex equivalence + duplicate invalid nibbles ("zzzz") killing ^= accumulator mutant
        hasher.VerifyToken(tok256, h256.ToUpperInvariant()).Should().BeTrue();
        string dupInvalid = "zzzz" + h256[4..];
        hasher.VerifyToken(tok256, dupInvalid).Should().BeFalse();
        string boundaryInvalidSlash = "/:@G`g" + h256[6..];
        hasher.VerifyToken(tok256, boundaryInvalidSlash).Should().BeFalse();
    }

    [Fact]
    public void ServiceCredentialEvaluatorAndVersionedHmac_EdgeCases_Enforced()
    {
        var p1 = MakeBytes(32, 0x11);
        var p2 = MakeBytes(32, 0x22);
        var hmacOpts = new VersionedCredentialHmacOptions { ActivePepperVersion = 1 };
        hmacOpts.PepperKeys[1] = p1;
        hmacOpts.PepperKeys[2] = p2;
        using var hmac = new VersionedCredentialHmacService(hmacOpts);
        hmac.ActivePepperVersion.Should().Be(1);

        var evaluator = new ServiceCredentialEvaluator(hmac);
        string secret32 = new('A', 32);
        string valid44 = $"sk_12345678_{secret32}"; // 2 + 1 + 8 + 1 + 32 = 44 chars minimum valid length
        string computed44 = hmac.ComputeHmac("service-credential", valid44);

        var rec44 = new ServiceCredentialRecord(
            CredentialId: "svc-44",
            PrincipalId: "principal-44",
            KeyPrefix: "sk_12345678",
            SecretHmacHex: computed44,
            PepperVersion: 1,
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddHours(1),
            IsRevoked: false,
            AllowedCidrs: ["192.168.1.0/24"]);

        evaluator.Evaluate(valid44, rec44, "192.168.1.10").IsSuccess.Should().BeTrue();

        // Exact MaxRawApiKeyLengthChars (512) with leading whitespace succeeds (kills >= 512 mutant)
        string padded512 = new string(' ', 512 - valid44.Length) + valid44;
        padded512.Length.Should().Be(512);
        evaluator.Evaluate(padded512, rec44, "192.168.1.10").IsSuccess.Should().BeTrue();

        // Disallowed IPv4-mapped IPv6 against IPv4 CIDR must reject (kills || mutant on L159)
        var ipRejected = evaluator.Evaluate(valid44, rec44, "::ffff:10.0.0.5");
        ipRejected.IsFailure.Should().BeTrue();
        ipRejected.Error.Code.Should().Be("Security.ClientIpNotAllowed");

        // 9-char segment before '_' in 3-segment form must fail (kills L75 || mutant)
        string badNine = $"sk_live_123456789_{secret32}";
        evaluator.Evaluate(badNine, candidate: null).Error.Code.Should().Be("Security.InvalidToken");

        // VerifyBackupCode throws ObjectDisposedException after Dispose
        hmac.Dispose();
        Assert.Throws<ObjectDisposedException>(() => hmac.VerifyBackupCode("code-12345", new string('0', 64)));
    }

    [Fact]
    public void VersionedSecretProtectorOptions_HexVsBase64Decoding_DistinguishedAccurately()
    {
        var opts = new VersionedSecretProtectorOptions();
        string hex64 = new('a', 64);
        opts.AddMasterKeyFromEncoded(1, hex64);
        opts.MasterKeys[1].Should().Equal(Convert.FromHexString(hex64));

        // 64 non-hex valid Base64 chars must NOT take hex path
        string b64_64 = new('z', 64);
        opts.AddMasterKeyFromEncoded(2, b64_64);
        opts.MasterKeys[2].Should().Equal(Convert.FromBase64String(b64_64)[..32]);
    }

    [Fact]
    public void BinarySecurityEnvelopeSerializer_NonUtf8KeyId_FailsDeserialization()
    {
        var env = new SecurityEnvelope(
            FormatVersion: SecurityEnvelope.CurrentFormatVersion,
            Algorithm: AeadAlgorithm.Aes256Gcm,
            KeyId: new KeyIdentifier("valid-id"),
            KeyVersion: new KeyVersion(1),
            Nonce: MakeBytes(12, 0x20),
            Tag: MakeBytes(16, 0x30),
            Ciphertext: MakeBytes(4, 0x10));

        byte[] serialized = BinarySecurityEnvelopeSerializer.Shared.Serialize(env);
        int idx = serialized.AsSpan().IndexOf("valid-id"u8);
        idx.Should().BeGreaterThanOrEqualTo(0);
        serialized[idx] = 0xFF;

        BinarySecurityEnvelopeSerializer.Shared.Deserialize(serialized).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void PasswordHashers_LegacyAndCompositeEdgeFormats_Enforced()
    {
        var argon = new Argon2idPasswordHasher();
        var legacy = new LegacyPbkdf2PasswordHasher();

        // Argon2id rejecting legacy hash without failing on valid Argon2id
        string legHash = legacy.HashPassword("StrongP@ss123!");
        argon.VerifyPassword("StrongP@ss123!", legHash).Should().Be(PasswordVerificationResult.Failed);

        // Composite recognizing legacy PBKDF2 with unpadded base64 spoofed t=120000
        var composite = new CompositePasswordHasher(argon, [legacy]);
        byte[] salt = MakeBytes(16, 0x11);
        byte[] derived48 = Rfc2898DeriveBytes.Pbkdf2("StrongP@ss123!"u8, salt, 120_000, HashAlgorithmName.SHA512, 48);
        string unpaddedDigest = Convert.ToBase64String(derived48);
        unpaddedDigest.EndsWith('=').Should().BeFalse();
        string spoofedArgon = $"$argon2id$v=19$m=65536,t=120000,p=4${Convert.ToBase64String(salt)}${unpaddedDigest}";
        composite.VerifyPassword("StrongP@ss123!", spoofedArgon).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
    }

    [Fact]
    public async Task MakerCheckerGrantValidator_MaxLengthTrimAndValidateOverloads_Succeed()
    {
        using var validator = new MakerCheckerGrantValidator(MakeBytes(32, 0x88));
        var approver = Guid.NewGuid();
        var actor = Guid.NewGuid();
        var company = Guid.NewGuid();

        var issued = validator.IssueGrant(approver, actor, company, "transfer:approve");
        issued.IsSuccess.Should().BeTrue();
        string validToken = issued.Value;

        // Exact MaxTokenLengthChars (2048) with leading/trailing spaces succeeds!
        string paddedMax = " " + validToken + new string(' ', MakerCheckerGrantValidator.MaxTokenLengthChars - 1 - validToken.Length);
        paddedMax.Length.Should().Be(MakerCheckerGrantValidator.MaxTokenLengthChars);

        var ok = await validator.ValidateAsync(paddedMax, actor, company, "transfer:approve");
        ok.IsSuccess.Should().BeTrue();

        // Validate overload without Guid actor/approver (both Guid.Empty) succeeds and does not self-approve-reject!
        var issued2 = validator.IssueGrant("maker-1", "checker-1", "transfer:approve");
        issued2.IsSuccess.Should().BeTrue();
        var okStringMaker = await validator.ValidateAsync(issued2.Value, "maker-1", "transfer:approve");
        okStringMaker.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task ConcurrentTokenRefreshHttpHandler_SequentialRefreshesAndBufferingLimitsAndDispose_WorkCorrectly()
    {
        int refreshCount = 0;
        string currentToken = "tok-0";
        var inner = new DelegatingStubHandler((req, _) =>
        {
            string? auth = req.Headers.Authorization?.Parameter;
            if (auth is not null && auth != "tok-0" && auth != "tok-1-stale" && auth == currentToken)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
        });

        using var handlerZeroBuffer = new ConcurrentTokenRefreshHttpHandler(
            getAccessTokenAsync: _ => new ValueTask<string?>(currentToken),
            refreshTokenProvider: null,
            refreshWithTokenAsync: async (_, _) =>
            {
                await Task.Yield();
                int n = Interlocked.Increment(ref refreshCount);
                currentToken = $"tok-{n}";
                return true;
            },
            maxBufferedContentBytes: 0)
        {
            InnerHandler = inner,
        };

        using var client = new HttpClient(handlerZeroBuffer);

        // Two sequential 401 requests: both must trigger fresh refresh (refreshCount goes 1 then 2).
        var resp1 = await client.GetAsync("https://example.test/r1");
        resp1.StatusCode.Should().Be(HttpStatusCode.OK);
        refreshCount.Should().Be(1);

        currentToken = "tok-1-stale";
        var resp2 = await client.GetAsync("https://example.test/r2");
        resp2.StatusCode.Should().Be(HttpStatusCode.OK);
        refreshCount.Should().Be(2);

        // Synchronous ValueTask refresh completion must ALSO allow subsequent refreshes without retaining stale completed task.
        int syncRefreshCount = 0;
        string syncTok = "s-0";
        using var syncHandler = new ConcurrentTokenRefreshHttpHandler(
            getAccessTokenAsync: _ => new ValueTask<string?>(syncTok),
            refreshTokenProvider: null,
            refreshWithTokenAsync: (_, _) =>
            {
                int n = Interlocked.Increment(ref syncRefreshCount);
                syncTok = $"s-{n}";
                return new ValueTask<bool>(true);
            })
        {
            InnerHandler = new DelegatingStubHandler((req, _) =>
            {
                string? auth = req.Headers.Authorization?.Parameter;
                return Task.FromResult(new HttpResponseMessage(
                    auth is not null && auth != "s-0" && auth != "s-1-stale" && auth == syncTok
                        ? HttpStatusCode.OK
                        : HttpStatusCode.Unauthorized));
            }),
        };
        using var syncClient = new HttpClient(syncHandler);
        (await syncClient.GetAsync("https://example.test/sr1")).StatusCode.Should().Be(HttpStatusCode.OK);
        syncTok = "s-1-stale";
        (await syncClient.GetAsync("https://example.test/sr2")).StatusCode.Should().Be(HttpStatusCode.OK);
        syncRefreshCount.Should().Be(2);

        // maxBufferedContentBytes == 0 with empty unknown-length content must NOT replay -> returns 401
        currentToken = "tok-0";
        var noLenContent = new TrackingReplayHttpContent([]);
        using var reqNoLen = new HttpRequestMessage(HttpMethod.Post, "https://example.test/nolimit") { Content = noLenContent };
        var respNoLen = await client.SendAsync(reqNoLen);
        respNoLen.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        noLenContent.StreamOpenCalls.Should().Be(0);

        // DeclaredLength > maxBufferedContentBytes must short-circuit BEFORE opening content stream!
        using var handler50 = new ConcurrentTokenRefreshHttpHandler(
            getAccessTokenAsync: _ => new ValueTask<string?>("tok-0"),
            refreshTokenProvider: null,
            refreshWithTokenAsync: (_, _) => new ValueTask<bool>(true),
            maxBufferedContentBytes: 50)
        {
            InnerHandler = new DelegatingStubHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized))),
        };
        using var client50 = new HttpClient(handler50);

        var oversizedContent = new TrackingReplayHttpContent(new byte[100], declaredLength: 100, throwOnOpenStream: true);
        using var reqOversized = new HttpRequestMessage(HttpMethod.Post, "https://example.test/oversized") { Content = oversizedContent };
        var respOversized = await client50.SendAsync(reqOversized);
        respOversized.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        oversizedContent.StreamOpenCalls.Should().Be(0);

        // ConcatenatedReadStream passthrough when stream length > _maxBufferedContentBytes with multi-read + Dispose
        var passthroughBody = new byte[120];
        RandomNumberGenerator.Fill(passthroughBody);
        var streamTracking = new TrackingDisposeStream(passthroughBody);
        byte[]? echoed = null;
        using var handlerSmall = new ConcurrentTokenRefreshHttpHandler(
            getAccessTokenAsync: _ => new ValueTask<string?>("tok-0"),
            refreshTokenProvider: null,
            refreshWithTokenAsync: (_, _) => new ValueTask<bool>(true),
            maxBufferedContentBytes: 40)
        {
            InnerHandler = new DelegatingStubHandler(async (req, ct) =>
            {
                if (req.Content is not null)
                {
                    await using var s = await req.Content.ReadAsStreamAsync(ct);
                    byte[] tmp = new byte[10];
                    using var collected = new MemoryStream();
                    int read;
                    while ((read = await s.ReadAsync(tmp, ct)) > 0)
                    {
                        collected.Write(tmp, 0, read);
                    }

                    echoed = collected.ToArray();
                }

                return new HttpResponseMessage(HttpStatusCode.OK);
            }),
        };

        using var clientSmall = new HttpClient(handlerSmall);
        using var reqStream = new HttpRequestMessage(HttpMethod.Post, "https://example.test/stream")
        {
            Content = new StreamContent(streamTracking),
        };
        (await clientSmall.SendAsync(reqStream)).StatusCode.Should().Be(HttpStatusCode.OK);
        echoed.Should().Equal(passthroughBody);
        streamTracking.WasDisposed.Should().BeTrue();
    }
}
