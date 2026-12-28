// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Xunit;

public sealed class CoreRound11GapClosureTests
{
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

    private sealed class SpyDisposeKeyStore(IKeyStore inner) : IKeyStore
    {
        public Action? OnAfterGetKey { get; set; }
        public Action? OnAfterListMetadata { get; set; }
        public SecretBuffer? LastReturnedBuffer { get; private set; }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            inner.SaveKeyAsync(key, cancellationToken);

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
        {
            var res = await inner.GetKeyAsync(keyId, version, cancellationToken).ConfigureAwait(false);
            if (res.IsSuccess)
            {
                LastReturnedBuffer = SecretBuffer.FromSpan(res.Value.GetKeyBytes());
                var meta = res.Value.Metadata;
                res.Value.Dispose();
                OnAfterGetKey?.Invoke();
                return new CryptographicKey(meta, LastReturnedBuffer);
            }

            OnAfterGetKey?.Invoke();
            return res;
        }

        public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
        {
            var res = await inner.ListMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
            OnAfterListMetadata?.Invoke();
            return res;
        }

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus status, CancellationToken cancellationToken = default) =>
            inner.UpdateStatusAsync(keyId, version, status, cancellationToken);
    }

    private sealed class UnknownLengthStreamContent(Stream stream) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream target, TransportContext? context) => stream.CopyToAsync(target);
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(stream);
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class ChunkedReadStream(byte[] data, int chunkSize) : Stream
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
            int n = Math.Min(Math.Min(count, chunkSize), data.Length - _pos);
            Buffer.BlockCopy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int n = Math.Min(Math.Min(buffer.Length, chunkSize), data.Length - _pos);
            data.AsMemory(_pos, n).CopyTo(buffer);
            _pos += n;
            return ValueTask.FromResult(n);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            fn(request, cancellationToken);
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
    public void HmacSha256TokenHasher_AndServiceCredentialEvaluator_RemainingKills_Verified()
    {
        byte[] pepper = new byte[32];
        Array.Fill(pepper, (byte)0x51);
        using var hasher = new HmacSha256TokenHasher(pepper);

        // Find token whose HMAC has at least TWO "0f" byte positions (kills ^= accumulator mutant)
        // and a token with a "0" nibble (replaced by 'g', kills ('f' + x) mutant).
        string? dupTok = null;
        int pos1 = -1;
        int pos2 = -1;
        for (int i = 0; i < 20000; i++)
        {
            string tok = $"m-{i}";
            string h = hasher.HashToken(tok);
            int p1 = -1;
            int p2 = -1;
            for (int b = 0; b < 32; b++)
            {
                if (h[b * 2] == '0' && h[b * 2 + 1] == 'f')
                {
                    if (p1 < 0)
                    {
                        p1 = b;
                    }
                    else
                    {
                        p2 = b;
                        break;
                    }
                }
            }

            if (p2 >= 0)
            {
                dupTok = tok;
                pos1 = p1;
                pos2 = p2;
                break;
            }
        }

        dupTok.Should().NotBeNull();
        char[] chars = hasher.HashToken(dupTok!).ToCharArray();
        chars[pos1 * 2 + 1] = 'z';
        chars[pos2 * 2 + 1] = 'z';
        hasher.VerifyToken(dupTok!, new string(chars)).Should().BeFalse();

        string tokG = "probe-g-test";
        string hexG = hasher.HashToken(tokG);
        int zeroIdx = hexG.IndexOf('0');
        if (zeroIdx < 0)
        {
            tokG = "probe-g-test-2";
            hexG = hasher.HashToken(tokG);
            zeroIdx = hexG.IndexOf('0');
        }

        zeroIdx.Should().BeGreaterThanOrEqualTo(0);
        char[] gChars = hexG.ToCharArray();
        gChars[zeroIdx] = 'g';
        hasher.VerifyToken(tokG, new string(gChars)).Should().BeFalse();

        // ServiceCredentialEvaluator.TryExtractKeyPrefix direct assertion for 9-char middle segment (kills L75 ||)
        using var hmac = new VersionedCredentialHmacService(new VersionedCredentialHmacOptions
        {
            PepperKeys = { [1] = pepper },
        });
        var eval = new ServiceCredentialEvaluator(hmac);
        eval.TryExtractKeyPrefix($"sk_live_123456789_{new string('A', 32)}", out _).Should().BeFalse();
    }

    [Fact]
    public async Task KeyRing_RsaKeyRing_AndEnvelopeProtector_RemainingKills_Verified()
    {
        var store = new InMemoryKeyStore();
        var spyStore = new SpyDisposeKeyStore(store);
        var notifier = new LocalNotifier();
        var now = DateTimeOffset.UtcNow;

        var kid = new KeyIdentifier("disp-key");
        var ver = new KeyVersion(1);
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(kid, ver, KeyPurpose.Signing, KeyStatus.Active, "HMAC-SHA256", now, now.AddHours(1)),
            SecretBuffer.FromSpan(new byte[32])));

        // Revoke during GetActiveKeyAsync -> returned Key buffer MUST be disposed (kills L423).
        using var ring = new KeyRing(spyStore, null, notifier);
        spyStore.OnAfterGetKey = () =>
        {
            spyStore.OnAfterGetKey = null;
            notifier.Raise(kid, ver, KeyPurpose.Signing);
        };
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).IsFailure.Should().BeTrue();
        spyStore.LastReturnedBuffer!.IsDisposed.Should().BeTrue();

        // Revoke during GetKeyAsync (on a fresh non-tombstoned key) -> buffer MUST be disposed (kills L550).
        var kid2 = new KeyIdentifier("disp-key-2");
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(kid2, ver, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", now, now.AddHours(1)),
            SecretBuffer.FromSpan(new byte[32])));
        spyStore.OnAfterGetKey = () =>
        {
            spyStore.OnAfterGetKey = null;
            notifier.Raise(kid2, ver, KeyPurpose.Encryption);
        };
        (await ring.GetKeyAsync(kid2, ver)).IsFailure.Should().BeTrue();
        spyStore.LastReturnedBuffer!.IsDisposed.Should().BeTrue();

        // RsaKeyRing: CreateEphemeral invalid activeKeyId throws ArgumentException BEFORE keySizeBits check (kills L123).
        Assert.Throws<ArgumentException>(() => RsaKeyRing.CreateEphemeral("   ", 1024));

        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        var p2 = rsa2.ExportParameters(true);
        using var rsaRing = new RsaKeyRing("k1", rsa1.ExportParameters(true));
        rsaRing.RegisterRotatedKey("k2", p2, previousKeyOverlapWindow: TimeSpan.Zero);
        rsaRing.ValidationKeyCount.Should().Be(1); // Kills L350 <= vs < (if <, count stays 2 until GetValidationKeys)
        rsaRing.Dispose();
        Assert.Throws<ObjectDisposedException>(() => rsaRing.RegisterRotatedKey("k3", p2)); // Kills L341

        // RsaKeyEnvelopeProtector: canceled token checked BEFORE parameter validation (kills L135, L271).
        using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var protector = new RsaKeyEnvelopeProtector(kms);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await protector.GenerateAndWrapKeyAsync("k", 1024, cancellationToken: cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await protector.UnwrapToRsaParametersAsync("", Array.Empty<byte>(), cancellationToken: cts.Token));
    }

    [Fact]
    public void BinaryImageInspector_ExactRemainingSubBounds_Killed()
    {
        var policy = new ImageSecurityPolicy();

        // GIF LCT exact message check (kills L433 lctBytes - 2)
        byte[] gifLctTrunc =
        [
            (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a',
            1, 0, 1, 0, 0, 0, 0,
            0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x80,
            1, 2, 3, 4, 5, 6, 0x3B
        ];
        BinaryImageInspector.Inspect(gifLctTrunc, policy).Error.Message.Should().Be("GIF Local Color Table is truncated.");

        // WebP VP8L: data[20] == 0x2F so only chunkSize < 5 check fires (kills L503 && mutant)
        var vp8lOnlySize = new byte[25];
        "RIFF"u8.CopyTo(vp8lOnlySize);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8lOnlySize.AsSpan(4, 4), 17u);
        "WEBPVP8L"u8.CopyTo(vp8lOnlySize.AsSpan(8, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8lOnlySize.AsSpan(16, 4), 4u);
        vp8lOnlySize[20] = 0x2F;
        BinaryImageInspector.Inspect(vp8lOnlySize, policy).Error.Message.Should().Be("WebP VP8L lossless bitstream header is invalid.");

        // WebP VP8 : valid 9D 01 2A marker so only chunkSize < 10 fires (kills L514 && mutant)
        var vp8OnlySize = new byte[30];
        "RIFF"u8.CopyTo(vp8OnlySize);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8OnlySize.AsSpan(4, 4), 22u);
        "WEBPVP8 "u8.CopyTo(vp8OnlySize.AsSpan(8, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8OnlySize.AsSpan(16, 4), 9u);
        vp8OnlySize[23] = 0x9D; vp8OnlySize[24] = 0x01; vp8OnlySize[25] = 0x2A;
        BinaryImageInspector.Inspect(vp8OnlySize, policy).Error.Message.Should().Be("WebP VP8 lossy keyframe header is invalid.");

        // Two-MZ PNG: mzPos1 = data.Length - 66 (peOffset = 0, skipped), mzPos2 = data.Length - 64 (peOffset = 4 from IEND CRC [04,00,00,00], "PE\0\0" at twoMz[6..10]) -> kills L706 <
        byte[] twoMz = new byte[50]; // 50 + 4 tEXt CRC + 12 IEND = 66 bytes from twoMz[0] to EOF
        twoMz[0] = (byte)'M'; twoMz[1] = (byte)'Z';
        twoMz[2] = (byte)'M'; twoMz[3] = (byte)'Z';
        "PE\0\0"u8.CopyTo(twoMz.AsSpan(6)); // mzPos2 + 4 == twoMz[6..10]; IEND CRC == [0x04, 0x00, 0x00, 0x00] == mzPos2 + 0x3C!
        BinaryImageInspector.Inspect(WrapTextInValidPng(twoMz, [0x04, 0x00, 0x00, 0x00]), policy)
            .Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // Overflow peOffset = 81 (mzPos + 81 + 4 = data.Length + 1) must NOT throw ArgumentOutOfRangeException (kills L718 - 4UL)
        byte[] overPe = new byte[68]; // 68 + 4 + 12 = 84 bytes from overPe[0]
        overPe[0] = (byte)'M'; overPe[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(overPe.AsSpan(0x3C, 4), 81u);
        BinaryImageInspector.Inspect(WrapTextInValidPng(overPe), policy).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task MakerChecker_SliceBounds_AndConcurrentHttpHandler_CanWrite_Killed()
    {
        // MakerChecker: 0 < byteLen <= 1024 with offset + byteLen > source.Length must return MalformedPayload (kills L933 offset - byteLen)
        byte[] key = new byte[32];
        Array.Fill(key, (byte)0x77);
        using var mc = new MakerCheckerGrantValidator(key);

        using var ms = new MemoryStream();
        ms.WriteByte(2);
        ms.Write(Guid.NewGuid().ToByteArray());
        ms.Write(new byte[16]); // company
        ms.Write(new byte[16]); // approver
        ms.Write(new byte[16]); // actor
        Span<byte> times = stackalloc byte[16];
        long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        BinaryPrimitives.WriteInt64LittleEndian(times[..8], nowUnix);
        BinaryPrimitives.WriteInt64LittleEndian(times[8..], nowUnix + 300);
        ms.Write(times);
        ms.WriteByte(0);
        byte[] len10 = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len10, 10);
        ms.Write(len10);
        ms.Write([0x41, 0x42]); // Only 2 bytes when byteLen == 10!
        byte[] payload = ms.ToArray();

        byte[] macInput = new byte[13 + payload.Length];
        "EL.MCG.V2"u8.CopyTo(macInput);
        BinaryPrimitives.WriteInt32LittleEndian(macInput.AsSpan(9, 4), payload.Length);
        payload.CopyTo(macInput.AsSpan(13));
        byte[] mac = HMACSHA256.HashData(key, macInput);
        string tok = $"mcg2.{CanonicalBase64Url.Encode(payload)}.{CanonicalBase64Url.Encode(mac)}";
        (await mc.ValidateAsync(tok, "m", "s")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // ConcurrentTokenRefreshHttpHandler ConcatenatedReadStream CanWrite == false coverage (L425)
        bool canWriteObserved = true;
        byte[] body = new byte[60];
        using var handler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok"),
            null,
            (_, _) => ValueTask.FromResult(false),
            maxBufferedContentBytes: 20)
        {
            InnerHandler = new StubHandler((req, ct) =>
            {
                using var s = req.Content!.ReadAsStream(ct);
                canWriteObserved = s.CanWrite;
                s.CopyTo(Stream.Null);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
            }),
        };
        using var client = new HttpClient(handler);
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://example.test/canwrite")
        {
            Content = new UnknownLengthStreamContent(new ChunkedReadStream(body, 15)),
        };
        (await client.SendAsync(req)).StatusCode.Should().Be(HttpStatusCode.OK);
        canWriteObserved.Should().BeFalse();
    }
}
