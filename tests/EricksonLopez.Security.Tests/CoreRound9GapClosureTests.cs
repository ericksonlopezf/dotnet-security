// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class CoreRound9GapClosureTests
{
    private sealed class StepClock(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _now = startUtc;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class LocalNotifier : IKeyRevocationNotifier
    {
        private readonly List<Action<KeyIdentifier, KeyVersion, KeyPurpose>> _handlers = [];

        public void Raise(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose)
        {
            foreach (var h in _handlers.ToArray())
            {
                h(keyId, version, purpose);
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
            return new Sub(() => _handlers.Remove(handler));
        }

        private sealed class Sub(Action unsub) : IDisposable
        {
            public void Dispose() => unsub();
        }
    }

    private sealed class SpyKeyStore(IKeyStore inner) : IKeyStore
    {
        public Action? OnBeforeListMetadata { get; set; }
        public Action? OnAfterListMetadata { get; set; }
        public int GetKeyCalls { get; private set; }
        public int ListMetadataCalls { get; private set; }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            inner.SaveKeyAsync(key, cancellationToken);

        public ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
        {
            GetKeyCalls++;
            return inner.GetKeyAsync(keyId, version, cancellationToken);
        }

        public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
        {
            ListMetadataCalls++;
            OnBeforeListMetadata?.Invoke();
            var result = await inner.ListMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
            OnAfterListMetadata?.Invoke();
            return result;
        }

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus status, CancellationToken cancellationToken = default) =>
            inner.UpdateStatusAsync(keyId, version, status, cancellationToken);
    }

    private sealed class UnknownLengthChunkedContent(Stream stream) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream target, TransportContext? context) => stream.CopyToAsync(target);
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(stream);
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class MultiReadBoundaryStream(byte[] data, int firstChunk) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(Math.Min(count, firstChunk), data.Length - _pos);
            Buffer.BlockCopy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int n = Math.Min(Math.Min(buffer.Length, firstChunk), data.Length - _pos);
            data.AsMemory(_pos, n).CopyTo(buffer);
            _pos += n;
            return ValueTask.FromResult(n);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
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

    private static byte[] BuildMinimalPng(uint idatChunkLengthOverride = 0, byte[]? appendChunkTail = null)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        byte[] ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(0, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4, 4), 1);
        ihdr[8] = 8;
        ihdr[9] = 2;
        WritePngChunk(ms, "IHDR"u8, ihdr);
        if (idatChunkLengthOverride > 0)
        {
            Span<byte> len = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(len, idatChunkLengthOverride);
            ms.Write(len);
            ms.Write("IDAT"u8);
            ms.Write(new byte[16]); // 8 (sig) + 25 (IHDR) + 4 + 4 + 16 = 57 bytes >= minPng
        }
        else
        {
            WritePngChunk(ms, "IDAT"u8, [0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
            WritePngChunk(ms, "IEND"u8, []);
        }

        if (appendChunkTail is not null)
        {
            ms.Write(appendChunkTail);
        }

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

    private static string BuildLuhnPan(string prefixWithoutCheck)
    {
        int sum = 0;
        bool doubleDigit = true;
        for (int i = prefixWithoutCheck.Length - 1; i >= 0; i--)
        {
            int d = prefixWithoutCheck[i] - '0';
            if (doubleDigit)
            {
                d *= 2;
                if (d > 9)
                {
                    d -= 9;
                }
            }

            sum += d;
            doubleDigit = !doubleDigit;
        }

        int check = (10 - (sum % 10)) % 10;
        return prefixWithoutCheck + check;
    }

    private static string SignMcg2Payload(byte[] signingKey, byte[] payload)
    {
        string payloadB64 = CanonicalBase64Url.Encode(payload);
        Span<byte> macInput = stackalloc byte[9 + 4 + payload.Length];
        "EL.MCG.V2"u8.CopyTo(macInput);
        BinaryPrimitives.WriteInt32LittleEndian(macInput.Slice(9, 4), payload.Length);
        payload.CopyTo(macInput[13..]);
        byte[] mac = HMACSHA256.HashData(signingKey, macInput);
        return $"mcg2.{payloadB64}.{CanonicalBase64Url.Encode(mac)}";
    }

    private static byte[] BuildMcg2Payload(
        string makerId = "m1",
        string checkerId = "c1",
        string scope = "s1",
        string resource = "*",
        string digest = "*",
        byte boundByte = 0,
        byte[]? rawOverrideTail = null)
    {
        using var ms = new MemoryStream();
        ms.WriteByte(2);
        ms.Write(Guid.NewGuid().ToByteArray());
        ms.Write(new byte[16]); // companyId
        ms.Write(new byte[16]); // approverGuid
        ms.Write(new byte[16]); // actorGuid
        Span<byte> times = stackalloc byte[16];
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        BinaryPrimitives.WriteInt64LittleEndian(times[..8], now);
        BinaryPrimitives.WriteInt64LittleEndian(times[8..], now + 300);
        ms.Write(times);
        ms.WriteByte(boundByte);

        if (rawOverrideTail is not null)
        {
            ms.Write(rawOverrideTail);
            return ms.ToArray();
        }

        byte[] len = new byte[4];
        foreach (string s in new[] { makerId, checkerId, scope, resource, digest })
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(s);
            BinaryPrimitives.WriteInt32LittleEndian(len, utf8.Length);
            ms.Write(len);
            ms.Write(utf8);
        }

        return ms.ToArray();
    }

    [Fact]
    public void SecurityServiceCollectionExtensions_DoubleNulls_ThrowForServicesFirst()
    {
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddVersionedSecretProtection(null!, null!))
            .ParamName.Should().Be("services");
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddVersionedCredentialHmac(null!, null!))
            .ParamName.Should().Be("services");
    }

    [Fact]
    public async Task KeyRing_RegistryUnregisterMultiVersionAndZeroTtlStoreRevocation_KillRemainingMutants()
    {
        var clock = new StepClock(new DateTimeOffset(2026, 12, 19, 0, 0, 0, TimeSpan.Zero));
        var innerStore = new InMemoryKeyStore();
        var spyStore = new SpyKeyStore(innerStore);
        var notifier = new LocalNotifier();
        var now = clock.GetUtcNow();

        var kid = new KeyIdentifier("multi-ver");
        var otherId = new KeyIdentifier("enc-keep");
        var v1 = new KeyVersion(1);
        var v2 = new KeyVersion(2);

        await spyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(kid, v1, KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", now, now.AddHours(2)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x11))));
        await spyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(kid, v2, KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", now, now.AddHours(2)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x12))));
        await spyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(otherId, v1, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", now, now.AddHours(2)),
            SecretBuffer.FromSpan(MakeBytes(32, 0x22))));

        // Unregister decrements Count 1 -> 0 on Dispose, and dead weakrefs are pruned on new registration!
        CreateUnreachableRing(spyStore, clock);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        var ring = new KeyRing(spyStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2), TimeProvider = clock }, notifier);
        KeyRing.GetRegisteredRingCount(spyStore).Should().Be(1);

        // Cache both v1 and v2 of kid, then InvalidateKey(kid, (KeyVersion?)v1) must KEEP v2 cached (zero extra GetKeyCalls for v2)!
        (await ring.GetKeyAsync(kid, v1)).Value.Dispose();
        (await ring.GetKeyAsync(kid, v2)).Value.Dispose();
        int callsBefore = spyStore.GetKeyCalls;
        ring.InvalidateKey(kid, (KeyVersion?)v1);
        (await ring.GetKeyAsync(kid, v2)).Value.Dispose();
        spyStore.GetKeyCalls.Should().Be(callsBefore);
        (await ring.GetKeyAsync(kid, v1)).Value.Dispose();
        spyStore.GetKeyCalls.Should().Be(callsBefore + 1);

        // InvalidateActiveKey(kid) leaves otherId (Encryption) cached -> subsequent Encryption lookup makes zero store calls!
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        int listCallsBefore = spyStore.ListMetadataCalls;
        ring.InvalidateActiveKey(kid);
        (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        spyStore.ListMetadataCalls.Should().Be(listCallsBefore);

        // InvalidateActiveKey(kid) during FetchAndCacheActiveKeyAsync prevents stale caching (kills L245 _revocationEpoch++).
        spyStore.OnBeforeListMetadata = () =>
        {
            spyStore.OnBeforeListMetadata = null;
            ring.InvalidateActiveKey(kid);
        };
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        ring.ActiveKeyCacheCount.Should().Be(1); // Only Encryption remains; Signing wasn't cached!

        // Revocation raised during FetchAndCacheActiveKeyAsync returns Security.KeyRevoked immediately (kills L389 NoCoverage).
        spyStore.OnAfterListMetadata = () =>
        {
            spyStore.OnAfterListMetadata = null;
            notifier.Raise(kid, v2, KeyPurpose.Signing);
        };
        var revDuringActiveFetch = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        revDuringActiveFetch.IsFailure.Should().BeTrue();
        revDuringActiveFetch.Error.Code.Should().Be("Security.KeyRevoked");

        ring.Dispose();
        KeyRing.GetRegisteredRingCount(spyStore).Should().Be(0);

        // Zero CacheTtl still enforces 5m tombstone TTL when GetKeyAsync sees Revoked in store (kills L522).
        var revId = new KeyIdentifier("store-rev");
        await spyStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(revId, v1, KeyPurpose.Encryption, KeyStatus.Revoked, "AES-256-GCM", now, null),
            SecretBuffer.FromSpan(MakeBytes(32, 0x33))));
        using var zeroRing = new KeyRing(spyStore, new KeyRingOptions { CacheTtl = TimeSpan.Zero, TimeProvider = clock }, null);
        int revCallsBefore = spyStore.GetKeyCalls;
        (await zeroRing.GetKeyAsync(revId, v1)).IsFailure.Should().BeTrue();
        spyStore.GetKeyCalls.Should().Be(revCallsBefore + 1);
        clock.Advance(TimeSpan.FromMinutes(4));
        zeroRing.PruneKeyCache(clock.GetUtcNow());
        (await zeroRing.GetKeyAsync(revId, v1)).IsFailure.Should().BeTrue();
        spyStore.GetKeyCalls.Should().Be(revCallsBefore + 1); // Still tombstoned at 4m < 5m!

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void CreateUnreachableRing(IKeyStore s, TimeProvider tp)
        {
            _ = new KeyRing(s, new KeyRingOptions { TimeProvider = tp }, null);
        }
    }

    [Fact]
    public async Task VersionedAesGcmSecretProtector_AndLocalKms_NullAndErrorAndDisposeDetails_Verified()
    {
        var k1 = MakeBytes(32, 0x11);
        var k2 = MakeBytes(32, 0x22);
        var opts = new VersionedSecretProtectorOptions { ActiveKeyVersion = 1, MinimumDecryptionKeyVersion = 1 };
        opts.MasterKeys[1] = k1;
        using var protector = new VersionedAesGcmSecretProtector(opts);

        string tokV1 = protector.ProtectString("secret-1", "p", "aad").Value.Ciphertext;

        // Null ciphertext envelope fails gracefully without NullReferenceException (kills L471).
        protector.Unprotect((string)null!, "p", "aad"u8).IsFailure.Should().BeTrue();

        // Purge retired v1 -> Unprotect MUST fail with Security.KeyNotFound after resetting minimum floor!
        protector.RotateMasterKey(2, k2, purgeRetiredKeys: true);
        protector.SetMinimumDecryptionKeyVersion(1);
        var missingKeyRes = protector.Unprotect(tokV1, "p", "aad");
        missingKeyRes.IsFailure.Should().BeTrue();
        missingKeyRes.Error.Code.Should().Be("Security.KeyNotFound");
        missingKeyRes.Error.Message.Should().Contain("'1'");

        // Unsupported payload format version 0x09 returns Security.UnsupportedAlgorithm with "v9" metadata.
        byte[] badFormat = new byte[40];
        badFormat[0] = 0x09;
        var badFormatRes = protector.UnprotectFromBytes(badFormat, "p", "aad"u8);
        badFormatRes.IsFailure.Should().BeTrue();
        badFormatRes.Error.Code.Should().Be("Security.UnsupportedAlgorithm");
        badFormatRes.Error.Message.Should().Contain("0x09");

        protector.Dispose();
        protector.Dispose();

        using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var kmsBad = await kms.UnwrapKeyAsync(badFormat);
        kmsBad.IsFailure.Should().BeTrue();
        kmsBad.Error.Code.Should().Be("Security.UnsupportedAlgorithm");
        kms.Dispose();
        kms.Dispose();
    }

    [Fact]
    public async Task SecretProtectorAndMemoryTypes_EmptyAadAndDoubleDisposeAndFinalizer_BehaveCorrectly()
    {
        var store = new InMemoryKeyStore();
        var clock = new StepClock(new DateTimeOffset(2026, 12, 19, 0, 0, 0, TimeSpan.Zero));
        var now = clock.GetUtcNow();
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(new KeyIdentifier("sec-k"), new KeyVersion(1), KeyPurpose.SecretProtection, KeyStatus.Active, "AES-256-GCM", now, null),
            SecretBuffer.FromSpan(MakeBytes(32, 0x55))));

        using var ring = new KeyRing(store, null, null, clock);
        var protector = new AesGcmSecretProtector(ring);
        var enc = await protector.ProtectAsync("abc"u8.ToArray(), KeyPurpose.SecretProtection, default);
        enc.IsSuccess.Should().BeTrue();
        var dec = await protector.UnprotectAsync(enc.Value, default);
        dec.IsSuccess.Should().BeTrue();
        dec.Value.Should().Equal("abc"u8.ToArray());

        var emptyBuf = SecretBuffer.Empty;
        emptyBuf.Length.Should().Be(0);
        emptyBuf.Dispose();

        var ps = new ProtectedSecret(new KeyIdentifier("ps-k"), new KeyVersion(1), MakeBytes(16, 0x77));
        ps.Dispose();
        ps.Dispose();

        CreateUndisposedMemoryTypes();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void CreateUndisposedMemoryTypes()
        {
            _ = SecretBuffer.FromSpan(MakeBytes(16, 0x1A));
            _ = new Secret<string>("ephemeral-secret");
        }
    }

    [Fact]
    public void BinaryImageInspector_BoundaryChecksAndCaseInsensitiveNeedles_Enforced()
    {
        var policy = new ImageSecurityPolicy();

        // PNG chunk length overflow (chunkLength == data.Length - offset - 12 + 1 = 13 and uint.MaxValue)
        byte[] overflowPng13 = BuildMinimalPng(13);
        var rOverflow13 = BinaryImageInspector.Inspect(overflowPng13, policy);
        rOverflow13.IsFailure.Should().BeTrue();
        rOverflow13.Error.Message.Should().Be("PNG chunk length exceeds payload bounds.");

        byte[] overflowPng = BuildMinimalPng(uint.MaxValue);
        var rOverflow = BinaryImageInspector.Inspect(overflowPng, policy);
        rOverflow.IsFailure.Should().BeTrue();
        rOverflow.Error.Message.Should().Be("PNG chunk length exceeds payload bounds.");

        // JPEG: < 20 bytes with valid FF D9, and 20 bytes with FE D9 / FF D8
        byte[] jpeg19 = new byte[19];
        jpeg19[0] = 0xFF; jpeg19[1] = 0xD8; jpeg19[2] = 0xFF; jpeg19[^2] = 0xFF; jpeg19[^1] = 0xD9;
        BinaryImageInspector.Inspect(jpeg19, policy).Error.Message.Should().Be("JPEG stream is truncated or missing terminal FF D9 EOI marker.");

        byte[] jpegBad2 = new byte[20];
        jpegBad2[0] = 0xFF; jpegBad2[1] = 0xD8; jpegBad2[2] = 0xFF; jpegBad2[^2] = 0xFE; jpegBad2[^1] = 0xD9;
        BinaryImageInspector.Inspect(jpegBad2, policy).Error.Message.Should().Be("JPEG stream is truncated or missing terminal FF D9 EOI marker.");

        byte[] jpegBadSeg = new byte[22];
        jpegBadSeg[0] = 0xFF; jpegBadSeg[1] = 0xD8;
        jpegBadSeg[2] = 0xFF; jpegBadSeg[3] = 0xE0;
        jpegBadSeg[4] = 0x00; jpegBadSeg[5] = 0x01; // segmentLength = 1 < 2
        jpegBadSeg[^2] = 0xFF; jpegBadSeg[^1] = 0xD9;
        BinaryImageInspector.Inspect(jpegBadSeg, policy).IsFailure.Should().BeTrue();

        // GIF: 14 bytes ending in 0x3B (< 15), and blockSize == remaining + 1
        byte[] gif14 = [(byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 1, 0, 1, 0, 0, 0, 0, 0x3B];
        BinaryImageInspector.Inspect(gif14, policy).Error.Message.Should().Be("GIF stream is truncated or missing terminal 0x3B trailer.");

        // GIF: Local Color Table truncated by 1 byte
        byte[] gifLctTrunc =
        [
            (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a',
            1, 0, 1, 0, 0, 0, 0,
            0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x80, // LCT bit=1, size code=0 => 6 bytes LCT
            1, 2, 3, 4, 5, 6, 0x3B // length - offset == 7 < 6 + 2
        ];
        BinaryImageInspector.Inspect(gifLctTrunc, policy).IsFailure.Should().BeTrue();

        // WebP: VP8L invalid header, VP8 lossy invalid header, and valid VP8X+VP8L with trailing 8-byte empty JUNK chunk (succeeds!)
        var webpBadVp8L = new byte[25];
        "RIFF"u8.CopyTo(webpBadVp8L);
        BinaryPrimitives.WriteUInt32LittleEndian(webpBadVp8L.AsSpan(4, 4), (uint)(webpBadVp8L.Length - 8));
        "WEBP"u8.CopyTo(webpBadVp8L.AsSpan(8, 4));
        "VP8L"u8.CopyTo(webpBadVp8L.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpBadVp8L.AsSpan(16, 4), 4u); // < 5
        BinaryImageInspector.Inspect(webpBadVp8L, policy).Error.Message.Should().Be("WebP VP8L lossless bitstream header is invalid.");

        var webpBadVp8 = new byte[30];
        "RIFF"u8.CopyTo(webpBadVp8);
        BinaryPrimitives.WriteUInt32LittleEndian(webpBadVp8.AsSpan(4, 4), (uint)(webpBadVp8.Length - 8));
        "WEBP"u8.CopyTo(webpBadVp8.AsSpan(8, 4));
        "VP8 "u8.CopyTo(webpBadVp8.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpBadVp8.AsSpan(16, 4), 9u); // < 10
        BinaryImageInspector.Inspect(webpBadVp8, policy).Error.Message.Should().Be("WebP VP8 lossy keyframe header is invalid.");

        var webpWithJunk = new byte[44 + 8];
        "RIFF"u8.CopyTo(webpWithJunk);
        BinaryPrimitives.WriteUInt32LittleEndian(webpWithJunk.AsSpan(4, 4), (uint)(webpWithJunk.Length - 8));
        "WEBP"u8.CopyTo(webpWithJunk.AsSpan(8, 4));
        "VP8X"u8.CopyTo(webpWithJunk.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpWithJunk.AsSpan(16, 4), 10u);
        "VP8L"u8.CopyTo(webpWithJunk.AsSpan(30, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpWithJunk.AsSpan(34, 4), 5u);
        webpWithJunk[38] = 0x2F;
        "JUNK"u8.CopyTo(webpWithJunk.AsSpan(44, 4));
        BinaryImageInspector.Inspect(webpWithJunk, policy).IsSuccess.Should().BeTrue();

        // Embedded PE + uppercase needle start ('T', 'J') + mzRel == 0 ("MZMZ...") + exact end PE\0\0
        var pngBase = BuildMinimalPng();
        byte[] peEnd = new byte[pngBase.Length + 64];
        pngBase.CopyTo(peEnd, 0);
        int mzStart = peEnd.Length - 64;
        peEnd[mzStart] = (byte)'M'; peEnd[mzStart + 1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(peEnd.AsSpan(mzStart + 0x3C, 4), 60u);
        peEnd[mzStart + 60] = (byte)'P'; peEnd[mzStart + 61] = (byte)'E'; peEnd[mzStart + 62] = 0; peEnd[mzStart + 63] = 0;
        BinaryImageInspector.Inspect(peEnd, policy).IsFailure.Should().BeTrue();

        // "MZMZThis program" so first MZ fails PE/stub and second MZ starts at mzRel == 0 with uppercase 'T'
        byte[] mzMzCap = new byte[pngBase.Length + 80];
        pngBase.CopyTo(mzMzCap, 0);
        mzMzCap[pngBase.Length] = (byte)'M'; mzMzCap[pngBase.Length + 1] = (byte)'Z';
        mzMzCap[pngBase.Length + 2] = (byte)'M'; mzMzCap[pngBase.Length + 3] = (byte)'Z';
        "This program"u8.CopyTo(mzMzCap.AsSpan(pngBase.Length + 4));
        BinaryImageInspector.Inspect(mzMzCap, policy).IsFailure.Should().BeTrue();

        // Capital 'J' for "JavaScript:" active markup
        byte[] jsCap = new byte[pngBase.Length + 20];
        pngBase.CopyTo(jsCap, 0);
        "JavaScript:alert(1)"u8.CopyTo(jsCap.AsSpan(pngBase.Length));
        BinaryImageInspector.Inspect(jsCap, policy).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task MakerCheckerGrantValidator_CorruptedBinaryFramingAndBoundaryLengths_Rejected()
    {
        var signingKey = MakeBytes(32, 0x88);
        using var validator = new MakerCheckerGrantValidator(signingKey);

        var issued = validator.IssueGrant("maker-1", "checker-1", "transfer:approve");
        string valid = issued.Value;

        // 2049 chars with trailing space must fail L604 BEFORE trimming (kills && mutant).
        string over2049 = " " + valid + new string(' ', MakerCheckerGrantValidator.MaxTokenLengthChars - valid.Length);
        over2049.Length.Should().Be(2049);
        (await validator.ValidateAsync(over2049, "maker-1", "transfer:approve")).Error.Code.Should().Be("MakerChecker.MalformedToken");

        // middleCheck starting with '.' (index 0) must fail L623 (kills > 0 mutant).
        (await validator.ValidateAsync("mcg2..abc.def", "maker-1", "transfer:approve")).Error.Code.Should().Be("MakerChecker.MalformedToken");

        // Craft signed binary payloads with invalid framing
        byte[] tooShort101 = new byte[101]; tooShort101[0] = 2;
        (await validator.ValidateAsync(SignMcg2Payload(signingKey, tooShort101), "maker-1", "s1")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Payload truncated right before 4-byte length header
        byte[] truncStr = BuildMcg2Payload(rawOverrideTail: [0x01, 0x02]);
        (await validator.ValidateAsync(SignMcg2Payload(signingKey, truncStr), "maker-1", "s1")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Payload with byteLen == 0
        byte[] zeroLenStr = BuildMcg2Payload(rawOverrideTail: [0, 0, 0, 0]);
        (await validator.ValidateAsync(SignMcg2Payload(signingKey, zeroLenStr), "maker-1", "s1")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Payload with byteLen == 1025 (> MaxFieldLengthChars * 4)
        byte[] overLenTail = new byte[4 + 1025];
        BinaryPrimitives.WriteInt32LittleEndian(overLenTail, 1025);
        byte[] overLenStr = BuildMcg2Payload(rawOverrideTail: overLenTail);
        (await validator.ValidateAsync(SignMcg2Payload(signingKey, overLenStr), "maker-1", "s1")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Payload with invalid UTF-8 bytes [0xFF, 0xFE]
        byte[] badUtf8Tail = [2, 0, 0, 0, 0xFF, 0xFE];
        byte[] badUtf8 = BuildMcg2Payload(rawOverrideTail: badUtf8Tail);
        (await validator.ValidateAsync(SignMcg2Payload(signingKey, badUtf8), "maker-1", "s1")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        validator.Dispose();
        validator.Dispose();
    }

    [Fact]
    public void PciDataGuard_PanOverflowTrack1BoundaryAndAdjacentPans_HandledAccurately()
    {
        // Valid 19-digit Luhn PAN redacted; 20-digit sequence starting with 19 digits MUST NOT throw and MUST NOT redact as 19-digit PAN.
        string pan19 = BuildLuhnPan("400000000000000000");
        pan19.Length.Should().Be(19);
        PciDataGuard.ContainsLuhnPan($"card:{pan19}").Should().BeTrue();
        PciDataGuard.ContainsLuhnPan($"{pan19}9-1234").Should().BeFalse();

        // %B at end - 2 (no space after %B) must not crash or false-positive
        PciDataGuard.ContainsTrackData("prefix%B").Should().BeFalse();
        PciDataGuard.RedactPanSequences("prefix%B").Should().Be("prefix%B");

        // Exact 15-char valid Track1 + short 14-char Track1
        string track14 = "%B4111111111^A";
        PciDataGuard.ContainsTrackData(track14).Should().BeFalse();
        string pan16 = BuildLuhnPan("411111111111111");
        string track1Min15 = $"%B{pan16}^A^2512?";
        PciDataGuard.ContainsTrackData(track1Min15).Should().BeTrue();
        PciDataGuard.RedactPanSequences($"x {pan16}, {pan16} y").Should().Be("x [REDACTED-PAN], [REDACTED-PAN] y");
    }

    [Fact]
    public void TokenHasherAndRandomnessAndPasswords_ExactEdgeCases_Killed()
    {
        // Find token whose HMAC starts with "0f" and "f0" so replacing 'f' with 'z' (-1 & 0xF == 0xF) would match FixedTimeEquals unless invalidAccumulator catches!
        var pepper = MakeBytes(32, 0x45);
        using var hasher = new HmacSha256TokenHasher(pepper);
        string? tok0f = null;
        string? hex0f = null;
        string? tokF0 = null;
        string? hexF0 = null;
        for (int i = 0; i < 5000 && (tok0f is null || tokF0 is null); i++)
        {
            string cand = $"probe-{i}";
            string h = hasher.HashToken(cand);
            if (tok0f is null && h.StartsWith("0f", StringComparison.Ordinal))
            {
                tok0f = cand;
                hex0f = h;
            }
            if (tokF0 is null && h.StartsWith("f0", StringComparison.Ordinal))
            {
                tokF0 = cand;
                hexF0 = h;
            }
        }

        tok0f.Should().NotBeNull();
        tokF0.Should().NotBeNull();
        hasher.VerifyToken(tok0f!, "0z" + hex0f![2..]).Should().BeFalse();
        hasher.VerifyToken(tokF0!, "z0" + hexF0![2..]).Should().BeFalse();

        // ApiKeyGenerator.GenerateApiKeySecretBuffer whitespace prefix throws ArgumentException
        var gen = new ApiKeyGenerator(hasher);
        Assert.Throws<ArgumentException>(() => gen.GenerateApiKeySecretBuffer("o", "n", prefix: "   "));

        // ConstantTimeComparer null & 256/257 byte strings
        ConstantTimeComparer.Shared.FixedTimeEquals((string?)null, "abc").Should().BeFalse();
        ConstantTimeComparer.Shared.FixedTimeEquals("abc", (string?)null).Should().BeFalse();
        string s256 = new('x', 256);
        string s257 = new('y', 257);
        ConstantTimeComparer.Shared.FixedTimeEquals(s256, s256).Should().BeTrue();
        ConstantTimeComparer.Shared.FixedTimeEquals(s257, s257).Should().BeTrue();
        ConstantTimeComparer.Shared.FixedTimeEquals(s257, new string('y', 256) + "z").Should().BeFalse();

        // CryptographicRandom <= 256 vs > 256 bytes
        CryptographicRandom.Shared.GetHexString(256).Length.Should().Be(512);
        CryptographicRandom.Shared.GetHexString(258).Length.Should().Be(516);

        // LegacyPbkdf2 t=0 rejects & Composite '=' without ',t=120000,' routes to legacy
        var legacy = new LegacyPbkdf2PasswordHasher();
        byte[] salt = MakeBytes(16, 0x19);
        byte[] hBytes = Rfc2898DeriveBytes.Pbkdf2("StrongP@ss123!"u8, salt, 210_000, HashAlgorithmName.SHA512, 32);
        string tZero = $"$legacy-pbkdf2$v=19$m=65536,t=0,p=4${Convert.ToBase64String(salt)}${Convert.ToBase64String(hBytes)}";
        legacy.VerifyPassword("StrongP@ss123!", tZero).Should().Be(PasswordVerificationResult.Failed);

        var composite = new CompositePasswordHasher(new Argon2idPasswordHasher(), [legacy]);
        string spoofedPaddedNoT120k = $"$argon2id$v=19$m=65536,t=3,p=4${Convert.ToBase64String(salt)}${Convert.ToBase64String(hBytes)}";
        composite.VerifyPassword("StrongP@ss123!", spoofedPaddedNoT120k).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
    }

    [Fact]
    public async Task RsaKeyRingAndConcurrentTokenHandler_BoundaryEdgeCases_Verified()
    {
        var clock = new StepClock(new DateTimeOffset(2026, 12, 19, 0, 0, 0, TimeSpan.Zero));
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);

        Assert.Throws<ArgumentException>(() => new RsaKeyRing("   ", rsa1.ExportParameters(true), clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => RsaKeyRing.CreateEphemeral("bad-bits", 8193, clock));

        using var ring = new RsaKeyRing("k1", rsa1.ExportParameters(true), clock);
        Assert.Throws<ArgumentException>(() => ring.RegisterRotatedKey("   ", rsa2.ExportParameters(true)));

        // Register a secondary public validation key expiring at now + 10s, advance exactly +10s -> evicted!
        ring.RegisterPublicValidationKeyPem("pub-exp", rsa2.ExportSubjectPublicKeyInfoPem(), clock.GetUtcNow().AddSeconds(10));
        ring.ValidationKeyCount.Should().Be(2);
        clock.Advance(TimeSpan.FromSeconds(10));
        ring.GetValidationKeys().Should().NotContain(d => d.KeyId == "pub-exp");
        ring.ValidationKeyCount.Should().Be(1);

        // overlap == TimeSpan.Zero removes previous key immediately BEFORE advancing clock!
        var sigK1 = ring.SignDataSha256("msg"u8);
        ring.RegisterRotatedKey("k2", rsa2.ExportParameters(true), previousKeyOverlapWindow: TimeSpan.Zero);
        ring.VerifyDataSha256("msg"u8, sigK1, "k1").Should().BeFalse();

        ring.Dispose();
        ring.Dispose();

        // ConcatenatedReadStream boundary across exact _first -> _second boundary (sync + async)
        byte[] body = new byte[100];
        RandomNumberGenerator.Fill(body);
        byte[]? captured = null;
        using var handler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok"),
            null,
            (_, _) => ValueTask.FromResult(false),
            maxBufferedContentBytes: 30)
        {
            InnerHandler = new StubHttpHandler(async (req, ct) =>
            {
                await using var stream = await req.Content!.ReadAsStreamAsync(ct);
                // Read exact prefix (30 bytes) then boundary cross (20 bytes) asynchronously, rest synchronously
                byte[] buf = new byte[100];
                int r1 = await stream.ReadAsync(buf.AsMemory(0, 30), ct);
                int total = r1;
                while (total < 100)
                {
                    int n = stream.Read(buf, total, Math.Min(15, 100 - total));
                    if (n == 0)
                    {
                        break;
                    }

                    total += n;
                }

                captured = buf[..total];
                return new HttpResponseMessage(HttpStatusCode.OK);
            }),
        };

        using var client = new HttpClient(handler);
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://example.test/concat")
        {
            Content = new UnknownLengthChunkedContent(new MultiReadBoundaryStream(body, 25)),
        };
        (await client.SendAsync(req)).StatusCode.Should().Be(HttpStatusCode.OK);
        captured.Should().Equal(body);
    }
}
