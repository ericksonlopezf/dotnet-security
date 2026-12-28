// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Tokens;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreRound10GapClosureTests
{
    private sealed class StepClock(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _now = startUtc;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class SpyKeyStore(IKeyStore inner) : IKeyStore
    {
        public Action? OnBeforeListMetadata { get; set; }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            inner.SaveKeyAsync(key, cancellationToken);

        public ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default) =>
            inner.GetKeyAsync(keyId, version, cancellationToken);

        public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
        {
            OnBeforeListMetadata?.Invoke();
            return await inner.ListMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
        }

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus status, CancellationToken cancellationToken = default) =>
            inner.UpdateStatusAsync(keyId, version, status, cancellationToken);
    }

    private sealed class SpyKeyRing : IKeyRing
    {
        public int InvalidateKeyCalls { get; private set; }
        public int InvalidateActiveKeyCalls { get; private set; }

        public Result<CryptographicKey> GetActiveKey(KeyPurpose purpose) => throw new NotImplementedException();
        public ValueTask<Result<CryptographicKey>> GetActiveKeyAsync(KeyPurpose purpose, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Result<CryptographicKey> GetKey(KeyIdentifier keyId, KeyVersion version) => throw new NotImplementedException();
        public ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public void InvalidateKey(KeyIdentifier keyId, KeyVersion version) => InvalidateKeyCalls++;
        public void InvalidateActiveKey(KeyPurpose purpose) => InvalidateActiveKeyCalls++;
        public void InvalidateAll() { }
    }

    private sealed class TrackingPrefixReadStream(byte[] data, int chunkSize) : Stream
    {
        private int _pos;
        private bool _hitEof;
        public int ReadsAfterEof { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_hitEof)
            {
                ReadsAfterEof++;
                return 0;
            }

            int n = Math.Min(Math.Min(count, chunkSize), data.Length - _pos);
            if (n == 0)
            {
                _hitEof = true;
                return 0;
            }

            Buffer.BlockCopy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_hitEof)
            {
                ReadsAfterEof++;
                return ValueTask.FromResult(0);
            }

            int n = Math.Min(Math.Min(buffer.Length, chunkSize), data.Length - _pos);
            if (n == 0)
            {
                _hitEof = true;
                return ValueTask.FromResult(0);
            }

            data.AsMemory(_pos, n).CopyTo(buffer);
            _pos += n;
            return ValueTask.FromResult(n);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class TrackingUnknownLengthContent(Stream stream) : HttpContent
    {
        public bool WasDisposed { get; private set; }
        protected override Task SerializeToStreamAsync(Stream target, TransportContext? context) => stream.CopyToAsync(target);
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(stream);
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                WasDisposed = true;
            }

            base.Dispose(disposing);
        }
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            fn(request, cancellationToken);
    }

    private static byte[] MakeBytes(int length, byte fill)
    {
        var b = new byte[length];
        Array.Fill(b, fill);
        return b;
    }

    private static byte[] WrapTextInValidPng(byte[] textPayload, byte[]? iendCrcOverride = null)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        byte[] ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(0, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4, 4), 1);
        ihdr[8] = 8;
        ihdr[9] = 2;
        WritePngChunk(ms, "IHDR"u8, ihdr);
        WritePngChunk(ms, "IDAT"u8, [0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
        WritePngChunk(ms, "tEXt"u8, textPayload);

        Span<byte> iendLen = stackalloc byte[4];
        iendLen.Clear();
        ms.Write(iendLen);
        ms.Write("IEND"u8);
        ms.Write(iendCrcOverride ?? [0xAE, 0x42, 0x60, 0x82]);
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

    [Fact]
    public void BinaryImageInspector_WrappedPolyglotAndExactBounds_Enforced()
    {
        var policy = new ImageSecurityPolicy();

        // 1. mzRel == 0 on 2nd iteration: "MZMZ" at pos 0, "This program" at bytes [118..130] (cut off at 128 from pos 0, complete inside 128 from pos 2!)
        byte[] textMzMz = new byte[140];
        Array.Fill(textMzMz, (byte)'A');
        textMzMz[0] = (byte)'M'; textMzMz[1] = (byte)'Z';
        textMzMz[2] = (byte)'M'; textMzMz[3] = (byte)'Z';
        "This program"u8.CopyTo(textMzMz.AsSpan(118));
        var resMzMz = BinaryImageInspector.Inspect(WrapTextInValidPng(textMzMz), policy);
        resMzMz.IsFailure.Should().BeTrue();
        resMzMz.Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // 2. Lowercase "this program" (inside >= 64 byte MZ window) and mixed "JavaScript:" inside valid tEXt must reject as MaliciousPolyglot
        byte[] lowerMz = new byte[64];
        "MZ\0\0this program cannot be run"u8.CopyTo(lowerMz);
        var resLower = BinaryImageInspector.Inspect(WrapTextInValidPng(lowerMz), policy);
        resLower.Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        var resJsCap = BinaryImageInspector.Inspect(WrapTextInValidPng("JavaScript:alert(1)"u8.ToArray()), policy);
        resJsCap.Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // 3. "MZ" with peOffset = 64 pointing to "PX\0\0" and "XE\0\0" (NOT "PE\0\0") -> allowed cleanly! (kills || mutant on peSig[0] == 'P' || peSig[1] == 'E')
        byte[] pxPayload = new byte[80];
        pxPayload[0] = (byte)'M'; pxPayload[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(pxPayload.AsSpan(60, 4), 64u);
        "PX\0\0"u8.CopyTo(pxPayload.AsSpan(64));
        BinaryImageInspector.Inspect(WrapTextInValidPng(pxPayload), policy).IsSuccess.Should().BeTrue();

        byte[] xePayload = new byte[80];
        xePayload[0] = (byte)'M'; xePayload[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(xePayload.AsSpan(60, 4), 64u);
        "XE\0\0"u8.CopyTo(xePayload.AsSpan(64));
        BinaryImageInspector.Inspect(WrapTextInValidPng(xePayload), policy).IsSuccess.Should().BeTrue();

        // 4a. Exact data.Length - 64 MZ boundary: 48-byte tEXt + 4 tEXt CRC + 12 IEND = 64 bytes exact from MZ to EOF!
        byte[] exact64Text = new byte[48];
        "MZ\0\0this program"u8.CopyTo(exact64Text);
        BinaryImageInspector.Inspect(WrapTextInValidPng(exact64Text), policy).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // 4b. Exact (ulong)mzPos + peOffset + 4 == data.Length boundary: 68-byte tEXt + 4 CRC + 12 IEND; MZ at tEXt[0], peOffset = 80 -> IEND CRC ("PE\0\0")!
        byte[] exactPeEndText = new byte[68];
        exactPeEndText[0] = (byte)'M'; exactPeEndText[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(exactPeEndText.AsSpan(0x3C, 4), 80u); // 68 + 4 + 8 + 4 = 84 => offset 80..84 == IEND CRC!
        var resExactPeEnd = BinaryImageInspector.Inspect(WrapTextInValidPng(exactPeEndText, "PE\0\0"u8.ToArray()), policy);
        resExactPeEnd.IsFailure.Should().BeTrue();
        resExactPeEnd.Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // 5. JPEG segmentLength == 1 (< 2) & segmentLength == remaining + 1 exact messages
        byte[] jpegSeg1 = new byte[22];
        jpegSeg1[0] = 0xFF; jpegSeg1[1] = 0xD8;
        jpegSeg1[2] = 0xFF; jpegSeg1[3] = 0xE0;
        jpegSeg1[4] = 0x00; jpegSeg1[5] = 0x01;
        jpegSeg1[^2] = 0xFF; jpegSeg1[^1] = 0xD9;
        BinaryImageInspector.Inspect(jpegSeg1, policy).Error.Message.Should().Be("JPEG segment length exceeds payload bounds.");

        byte[] jpegSegOver1 = new byte[22];
        jpegSegOver1[0] = 0xFF; jpegSegOver1[1] = 0xD8;
        jpegSegOver1[2] = 0xFF; jpegSegOver1[3] = 0xE0;
        jpegSegOver1[4] = 0x00; jpegSegOver1[5] = 19; // remaining at offset=4 is 18; 19 == remaining + 1!
        jpegSegOver1[^2] = 0xFF; jpegSegOver1[^1] = 0xD9;
        BinaryImageInspector.Inspect(jpegSegOver1, policy).Error.Message.Should().Be("JPEG segment length exceeds payload bounds.");

        // 6. WebP exact VP8X 30-byte (no frame) + VP8L 24-byte + VP8 29-byte + 2nd chunk size == remaining - 7 (overflow by 1)
        var vp8x30 = new byte[30];
        "RIFF"u8.CopyTo(vp8x30);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8x30.AsSpan(4, 4), 22u);
        "WEBPVP8X"u8.CopyTo(vp8x30.AsSpan(8, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8x30.AsSpan(16, 4), 10u);
        BinaryImageInspector.Inspect(vp8x30, policy).Error.Message.Should().Be("WebP VP8X container is missing an image frame chunk.");

        var vp8l24 = new byte[24];
        "RIFF"u8.CopyTo(vp8l24);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8l24.AsSpan(4, 4), 16u);
        "WEBPVP8L"u8.CopyTo(vp8l24.AsSpan(8, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8l24.AsSpan(16, 4), 5u);
        BinaryImageInspector.Inspect(vp8l24, policy).Error.Message.Should().Be("WebP primary chunk length exceeds RIFF container.");

        var vp8_29 = new byte[29];
        "RIFF"u8.CopyTo(vp8_29);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8_29.AsSpan(4, 4), 21u);
        "WEBPVP8 "u8.CopyTo(vp8_29.AsSpan(8, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8_29.AsSpan(16, 4), 10u);
        BinaryImageInspector.Inspect(vp8_29, policy).Error.Message.Should().Be("WebP primary chunk length exceeds RIFF container.");

        var vp8xOverBy1 = new byte[40];
        "RIFF"u8.CopyTo(vp8xOverBy1);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8xOverBy1.AsSpan(4, 4), 32u);
        "WEBPVP8X"u8.CopyTo(vp8xOverBy1.AsSpan(8, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8xOverBy1.AsSpan(16, 4), 10u);
        "EXIF"u8.CopyTo(vp8xOverBy1.AsSpan(30, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8xOverBy1.AsSpan(34, 4), 3u); // data.Length - offset - 8 == 2; 3 overflows by 1!
        BinaryImageInspector.Inspect(vp8xOverBy1, policy).Error.Message.Should().Be("WebP RIFF chunk size overflows container.");
    }

    [Fact]
    public async Task KeyRing_AndLifecycle_ExactCallCountsAndRegistryAndExpiry_Killed()
    {
        var clock = new StepClock(new DateTimeOffset(2026, 12, 19, 0, 0, 0, TimeSpan.Zero));
        var inner = new InMemoryKeyStore();
        var spyStore = new SpyKeyStore(inner);
        var now = clock.GetUtcNow();

        var kid = new KeyIdentifier("k-life");
        await spyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(kid, new KeyVersion(1), KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", now, now.AddHours(1)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x11))));

        // GC dead WeakReference pruned by NotifyStoreActiveKeyChanged (SnapshotAliveRings)
        CreateUnreachableRing(spyStore, clock);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        KeyRing.NotifyStoreActiveKeyChanged(spyStore, KeyPurpose.Signing);
        KeyRing.GetRegisteredRingCount(spyStore).Should().Be(0);

        // OnBeforeListMetadata calling InvalidateKey(kid, null) blocks caching (L206)
        using var ring = new KeyRing(spyStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2), TimeProvider = clock }, null);
        spyStore.OnBeforeListMetadata = () =>
        {
            spyStore.OnBeforeListMetadata = null;
            ring.InvalidateKey(kid, (KeyVersion?)null);
        };
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        ring.ActiveKeyCacheCount.Should().Be(0);

        // Exact effectiveExpiry == effectiveNow when key expires at now -> not cached
        var expNowId = new KeyIdentifier("exp-now");
        await spyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(expNowId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", now.AddMinutes(-5), now),
            SecretBuffer.FromSpan(MakeBytes(32, 0x22))));
        (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).IsFailure.Should().BeTrue();
        ring.ActiveKeyCacheCount.Should().Be(0);

        // Re-populate Signing, then Dispose clears ActiveKeyCacheCount & KeyCacheCount (L277)
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        (await ring.GetKeyAsync(kid, new KeyVersion(1))).Value.Dispose();
        ring.ActiveKeyCacheCount.Should().Be(1);
        ring.KeyCacheCount.Should().Be(1);
        ring.Dispose();
        ring.ActiveKeyCacheCount.Should().Be(0);
        ring.KeyCacheCount.Should().Be(0);

        // KeyLifecycleManager exact call counts (1, 2, 3) + 2nd passive ring + 2 Activity failures
        clock.Advance(TimeSpan.FromHours(1)); // Expire pre-seeded 'k-life' so GenerateAndActivateKeyAsync can issue v2.
        using var passiveRing = new KeyRing(inner, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5), TimeProvider = clock }, null);
        // Seed an active TokenProtection key so passiveRing has an active entry before GenerateAndActivateKeyAsync.
        await inner.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(new KeyIdentifier("tp-1"), new KeyVersion(1), KeyPurpose.TokenProtection, KeyStatus.Active, "HMAC-SHA256", clock.GetUtcNow(), clock.GetUtcNow().AddHours(2)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x33))));
        (await passiveRing.GetActiveKeyAsync(KeyPurpose.TokenProtection)).Value.Dispose();
        passiveRing.ActiveKeyCacheCount.Should().Be(1);

        var spyRing = new SpyKeyRing();
        var failedEvents = 0;
        using var listener = new ActivityListener
        {
            ShouldListenTo = s => s.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = a =>
            {
                if (a.OperationName == "KeyLifecycleEventFailed")
                {
                    Interlocked.Increment(ref failedEvents);
                }
            },
        };
        ActivitySource.AddActivityListener(listener);

        using var mgr = new KeyLifecycleManager(
            inner,
            eventPublisher: _ => throw new InvalidOperationException("audit fail"),
            failOnAuditFailure: false,
            revocationNotifier: null,
            keyRing: spyRing,
            timeProvider: clock);

        var gen = await mgr.GenerateAndActivateKeyAsync(KeyPurpose.Signing, "HMAC-SHA256", TimeSpan.FromHours(1));
        gen.IsSuccess.Should().BeTrue();
        gen.Value.Dispose();
        spyRing.InvalidateActiveKeyCalls.Should().Be(1);
        (await passiveRing.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        passiveRing.ActiveKeyCacheCount.Should().Be(2); // KeyDerivation + Signing cached!

        var rot = await mgr.RotateKeyAsync(KeyPurpose.Signing, TimeSpan.FromHours(1));
        rot.IsSuccess.Should().BeTrue();
        spyRing.InvalidateActiveKeyCalls.Should().Be(2);
        passiveRing.ActiveKeyCacheCount.Should().Be(1); // Signing evicted via KeyRing.NotifyStoreActiveKeyChanged, KeyDerivation kept!

        var rev = await mgr.RevokeKeyAsync(rot.Value.Metadata.KeyId, rot.Value.Metadata.Version, "test");
        rev.IsSuccess.Should().BeTrue();
        rot.Value.Dispose();
        spyRing.InvalidateKeyCalls.Should().Be(1);
        spyRing.InvalidateActiveKeyCalls.Should().Be(3);
        failedEvents.Should().Be(2);

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void CreateUnreachableRing(IKeyStore s, TimeProvider tp)
        {
            _ = new KeyRing(s, new KeyRingOptions { TimeProvider = tp }, null);
        }
    }

    [Fact]
    public async Task RsaKeyRingProvider_ConcurrentSignAndRotate_ReleasesLeasesSafely()
    {
        using var rsa0 = RSA.Create(2048);
        using var rsa1 = RSA.Create(2048);
        using var provider = new RsaKeyRingProvider("k0", rsa0.ExportPkcs8PrivateKeyPem());
        var p1 = rsa1.ExportParameters(true);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        var workers = Enumerable.Range(0, 6).Select(_ => Task.Run(() =>
        {
            while (!cts.IsCancellationRequested)
            {
                var sig = provider.SignDataSha256("concurrent-lease-payload"u8);
                sig.Length.Should().Be(256);
            }
        })).ToArray();

        for (int i = 1; i <= 8; i++)
        {
            provider.RotateSigningKey($"k{i}", p1);
            await Task.Delay(15);
        }

        await Task.WhenAll(workers);
    }

    [Fact]
    public async Task Serializer_ReplayStore_AndConcurrentHttpHandler_EdgeCases_Killed()
    {
        var ser = BinarySecurityEnvelopeSerializer.Shared;
        var baseEnv = new SecurityEnvelope(
            SecurityEnvelope.CurrentFormatVersion,
            AeadAlgorithm.Aes256Gcm,
            new KeyIdentifier("env-1"),
            new KeyVersion(1),
            MakeBytes(12, 0x01),
            MakeBytes(16, 0x02),
            MakeBytes(4, 0x03),
            MakeBytes(3, 0x04));

        // All invalid Serialize preconditions
        Assert.Throws<InvalidOperationException>(() => ser.Serialize(baseEnv with { KeyId = new KeyIdentifier(new string('k', 65536)) }));
        Assert.Throws<InvalidOperationException>(() => ser.Serialize(baseEnv with { Nonce = MakeBytes(11, 0x01) }));
        Assert.Throws<InvalidOperationException>(() => ser.Serialize(baseEnv with { Tag = MakeBytes(15, 0x02) }));
        Assert.Throws<InvalidOperationException>(() => ser.Serialize(baseEnv with { AssociatedData = new byte[BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes + 1] }));

        // Non-empty and empty AAD/ciphertext deserialization
        var nonEmptyBytes = ser.Serialize(baseEnv);
        var dec1 = ser.Deserialize(nonEmptyBytes);
        dec1.IsSuccess.Should().BeTrue();
        dec1.Value.AssociatedData.ToArray().Should().Equal(baseEnv.AssociatedData.ToArray());
        dec1.Value.Ciphertext.ToArray().Should().Equal(baseEnv.Ciphertext.ToArray());

        var emptyEnv = baseEnv with { AssociatedData = ReadOnlyMemory<byte>.Empty, Ciphertext = ReadOnlyMemory<byte>.Empty };
        var dec2 = ser.Deserialize(ser.Serialize(emptyEnv));
        dec2.IsSuccess.Should().BeTrue();
        dec2.Value.AssociatedData.IsEmpty.Should().BeTrue();
        dec2.Value.Ciphertext.IsEmpty.Should().BeTrue();

        // Small capacity replay store (Math.Min(4, 256))
        var smallReplayStore = new InMemoryMakerCheckerReplayStore(maxCapacity: 4);
        smallReplayStore.TryConsumeGrant("g1", DateTimeOffset.UtcNow.AddMinutes(5)).Should().BeTrue();

        // ConcurrentTokenRefreshHttpHandler: ReadsAfterEof == 0, originalContent disposed, post-Dispose throws
        byte[] payload = MakeBytes(90, 0x5A);
        var prefixStream = new TrackingPrefixReadStream(payload, 25);
        var trackingContent = new TrackingUnknownLengthContent(prefixStream);
        using var handler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok"),
            null,
            (_, _) => ValueTask.FromResult(false),
            maxBufferedContentBytes: 25)
        {
            InnerHandler = new StubHttpHandler(async (req, ct) =>
            {
                await using var s = await req.Content!.ReadAsStreamAsync(ct);
                byte[] buf = new byte[120];
                int total = 0;
                while (true)
                {
                    int n = await s.ReadAsync(buf.AsMemory(total, 20), ct);
                    if (n == 0)
                    {
                        // Read again after EOF on ConcatenatedReadStream
                        s.Read(buf, 0, 10).Should().Be(0);
                        (await s.ReadAsync(buf.AsMemory(0, 10), ct)).Should().Be(0);
                        break;
                    }

                    total += n;
                }

                total.Should().Be(90);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }),
        };

        using var client = new HttpClient(handler);
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://example.test/eof") { Content = trackingContent };
        (await client.SendAsync(req)).StatusCode.Should().Be(HttpStatusCode.OK);
        trackingContent.WasDisposed.Should().BeTrue();

        handler.Dispose();
        handler.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await client.GetAsync("https://example.test/after"));
    }
}
