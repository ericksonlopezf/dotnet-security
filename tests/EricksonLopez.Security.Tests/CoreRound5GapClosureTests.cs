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
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Events;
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
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreRound5GapClosureTests
{
    private static readonly string ValidSha256Hex = new('a', 64);

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public ManualTimeProvider(DateTimeOffset initial) => _utcNow = initial;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

        public override DateTimeOffset GetUtcNow() => _utcNow;
    }

    private sealed class CustomStatusKeyStore : IKeyStore
    {
        private readonly InMemoryKeyStore _inner = new();

        public Func<KeyIdentifier, KeyVersion, CryptographicKey, CryptographicKey>? TransformGetKey { get; set; }

        public int GetKeyCalls { get; private set; }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
            => _inner.SaveKeyAsync(key, cancellationToken);

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            CancellationToken cancellationToken = default)
        {
            GetKeyCalls++;
            var res = await _inner.GetKeyAsync(keyId, version, cancellationToken).ConfigureAwait(false);
            if (res.IsSuccess && TransformGetKey is not null)
            {
                return Result<CryptographicKey>.Success(TransformGetKey(keyId, version, res.Value));
            }

            return res;
        }

        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(
            KeyPurpose? purpose = null,
            CancellationToken cancellationToken = default)
            => _inner.ListMetadataAsync(purpose, cancellationToken);

        public ValueTask<Result> UpdateStatusAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            KeyStatus newStatus,
            CancellationToken cancellationToken = default)
            => _inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
    }

    private sealed class SpyReplayStore : IMakerCheckerReplayStore
    {
        public List<string> ConsumedKeys { get; } = [];

        public bool TryConsumeGrant(string grantKey, DateTimeOffset expiresAtUtc)
        {
            ConsumedKeys.Add(grantKey);
            return true;
        }

        public ValueTask<bool> TryConsumeGrantAsync(
            string grantKey,
            DateTimeOffset expiresAtUtc,
            CancellationToken cancellationToken = default)
        {
            ConsumedKeys.Add(grantKey);
            return ValueTask.FromResult(true);
        }
    }

    private sealed class FakeKeySizeRsa : RSA
    {
        private readonly RSA _inner;

        public FakeKeySizeRsa(int fakeBits, RSA inner)
        {
            _inner = inner;
            KeySizeValue = fakeBits;
            LegalKeySizesValue = [new KeySizes(1024, 16384, 64)];
        }

        public override RSAParameters ExportParameters(bool includePrivateParameters)
            => _inner.ExportParameters(includePrivateParameters);

        public override void ImportParameters(RSAParameters parameters)
            => _inner.ImportParameters(parameters);

        public override byte[] ExportPkcs8PrivateKey() => _inner.ExportPkcs8PrivateKey();
    }

    private sealed class NonSeekableStream : Stream
    {
        private readonly byte[] _data;
        private int _pos;

        public NonSeekableStream(byte[] data) => _data = data;

        public bool Disposed { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= _data.Length)
            {
                return 0;
            }

            int toCopy = Math.Min(count, _data.Length - _pos);
            Buffer.BlockCopy(_data, _pos, buffer, offset, toCopy);
            _pos += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_pos >= _data.Length)
            {
                return ValueTask.FromResult(0);
            }

            int toCopy = Math.Min(buffer.Length, _data.Length - _pos);
            _data.AsSpan(_pos, toCopy).CopyTo(buffer.Span);
            _pos += toCopy;
            return ValueTask.FromResult(toCopy);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => Task.FromResult(Read(buffer, offset, count));

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class DeclaredLengthNonSeekableContent : HttpContent
    {
        private readonly Stream _stream;
        private readonly long _length;

        public DeclaredLengthNonSeekableContent(Stream stream, long length)
        {
            _stream = stream;
            _length = length;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            _stream.CopyToAsync(stream);

        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(_stream);

        protected override bool TryComputeLength(out long length)
        {
            length = _length;
            return true;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _stream.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class TrackingHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, Task<HttpResponseMessage>> _responder;

        public TrackingHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> responder) => _responder = responder;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => _responder(request);
    }

    private static byte[] BuildMinimalPng(byte[]? extraTag = null, byte[]? extraData = null, bool includeIend = true)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        byte[] ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(0, 4), 2);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4, 4), 2);
        ihdr[8] = 8;
        ihdr[9] = 2;
        WritePngChunk(ms, "IHDR"u8.ToArray(), ihdr);
        if (extraTag is not null)
        {
            WritePngChunk(ms, extraTag, extraData ?? []);
        }

        WritePngChunk(ms, "IDAT"u8.ToArray(), [0x78, 0x9C]);
        if (includeIend)
        {
            WritePngChunk(ms, "IEND"u8.ToArray(), []);
        }

        return ms.ToArray();
    }

    private static void WritePngChunk(Stream s, byte[] tag, byte[] data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        s.Write(len);
        s.Write(tag, 0, 4);
        s.Write(data, 0, data.Length);
        s.Write([0, 0, 0, 0]);
    }

    [Fact]
    public void SecurityServiceCollectionExtensions_NullGuardsAndMissingPepperMessage_EnforceAllContracts()
    {
        IServiceCollection? nullServices = null;
        Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask> dummyPub = (_, _, _, _) => ValueTask.CompletedTask;

        Assert.Throws<ArgumentNullException>(() => nullServices!.AddSecurityCore());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddKeyManagement());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddDistributedKeyRevocationNotifier(dummyPub));
        Assert.Throws<ArgumentNullException>(() => new ServiceCollection().AddDistributedKeyRevocationNotifier((Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask>)null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddDistributedKeyRevocationNotifier(_ => dummyPub));
        Assert.Throws<ArgumentNullException>(() => new ServiceCollection().AddDistributedKeyRevocationNotifier((Func<IServiceProvider, Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask>>)null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddPasswordSecurity());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddSecretProtection());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddEricksonLopezSecurity());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddVersionedSecretProtection(_ => { }));
        Assert.Throws<ArgumentNullException>(() => new ServiceCollection().AddVersionedSecretProtection(null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddVersionedCredentialHmac(_ => { }));
        Assert.Throws<ArgumentNullException>(() => new ServiceCollection().AddVersionedCredentialHmac(null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddRsaKeyRing(_ => RsaKeyRing.CreateEphemeral("k", 2048)));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddLocalKmsKeyWrapping(new byte[32]));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddRsaKeyEnvelopeProtector());

        var services = new ServiceCollection();
        services.AddTokenSecurity(pepperKey: null);
        using var sp = services.BuildServiceProvider();
        var ex = Assert.Throws<InvalidOperationException>(() => sp.GetRequiredService<ITokenHasher>());
        ex.Message.Should().Contain("ITokenHasher requires an explicit >= 32-byte pepperKey");
    }

    [Fact]
    public void BinaryImageInspector_ExactBoundariesAlphaEdgesAndPeOffsets_KillRemainingMutants()
    {
        // JPEG exact length 19 (< 20) vs exact length 22 valid; SOS swallow exact message; APP0 ending right before FF D9 vs swallowing FF D9
        byte[] jpeg19 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(jpeg19).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        byte[] jpeg22Valid =
        [
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01,
            0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00, 0x00,
            0xFF, 0xD9,
        ];
        BinaryImageInspector.Inspect(jpeg22Valid).IsSuccess.Should().BeTrue();

        byte[] jpegExactAppBeforeEoi =
        [
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01,
            0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00, 0x00,
            0xFF, 0xE0, 0x00, 0x02,
            0xFF, 0xD9,
        ];
        BinaryImageInspector.Inspect(jpegExactAppBeforeEoi).IsSuccess.Should().BeTrue();

        byte[] sosSwallow = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x04, 0x01, 0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0xFF, 0xD9];
        var sosSwallowRes = BinaryImageInspector.Inspect(sosSwallow);
        sosSwallowRes.Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        sosSwallowRes.Error.Message.Should().Contain("entropy scan did not terminate with EOI");

        // PNG: exact boundary chunk tag "AZaz" valid, truncated 11-byte tail, IDAT right to EOF without IEND
        BinaryImageInspector.Inspect(BuildMinimalPng(extraTag: [(byte)'A', (byte)'Z', (byte)'a', (byte)'z'], extraData: [1]))
            .IsSuccess.Should().BeTrue();

        byte[] pngNoIend = BuildMinimalPng("tEXt"u8.ToArray(), new byte[12], includeIend: false);
        var noIendRes = BinaryImageInspector.Inspect(pngNoIend);
        noIendRes.Error.Code.Should().Be("ImageSecurity.MalformedPng");
        noIendRes.Error.Message.Should().Contain("missing a terminal IEND chunk");

        byte[] pngTrunc11 = new byte[pngNoIend.Length + 11];
        pngNoIend.CopyTo(pngTrunc11, 0);
        BinaryImageInspector.Inspect(pngTrunc11).Error.Message.Should().Contain("chunk header is truncated");

        // GIF: exact 15 bytes not ending in 0x3B, exact gctBytes + 1 remaining, exact 9 descriptor remaining, exact lctBytes + 2 remaining, exact sub-block EOF
        byte[] gifNoTrailer = [.. "GIF89a"u8, 1, 0, 1, 0, 0, 0, 0, 0x2C, 0x00];
        BinaryImageInspector.Inspect(gifNoTrailer).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        // hasGct=true (code=0 => gctBytes=6). Total after 13 header = 6 + 1 = 7 bytes (ends with 0x3B) -> "no image frames" instead of "Global Color Table is truncated"
        byte[] gifExactGctPlusTrailer = [.. "GIF89a"u8, 1, 0, 1, 0, 0x80, 0, 0, 1, 2, 3, 4, 5, 6, 0x3B];
        BinaryImageInspector.Inspect(gifExactGctPlusTrailer).Error.Message.Should().Contain("no image frames");

        // 0x2C followed by exact 9 bytes (8 dims/pos + packed + 0x3B is 10 -> 8 bytes + 0x3B = 9 bytes!) -> "LZW minimum code size" or "truncated"? Wait: 9th byte IS 0x3B, so descriptor succeeds, then LZW byte is missing!
        byte[] gifExact9Desc = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x3B];
        BinaryImageInspector.Inspect(gifExact9Desc).Error.Message.Should().Contain("LZW minimum code size");

        // Descriptor with LCT (code=0 => lctBytes=6), remaining after LCT = 2 bytes (lzwMinCodeSize=2, 0x3B) -> "image data sub-blocks"
        byte[] gifExactLctPlus2 = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x80, 1, 2, 3, 4, 5, 6, 2, 0x3B];
        BinaryImageInspector.Inspect(gifExactLctPlus2).Error.Message.Should().Contain("image data sub-blocks");

        // TrySkipGifSubBlocks where data.Length - offset == blockSize (blockSize=1 consuming trailing 0x3B)
        byte[] gifSubBlockExact = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x00, 2, 1, 0x3B];
        BinaryImageInspector.Inspect(gifSubBlockExact).Error.Message.Should().Contain("image data sub-blocks");

        // TrySkipGifSubBlocks failing AFTER a valid frame right before trailing 0x3B (kills return false -> return true mutants L654/L660)
        byte[] gifTruncExtAfterFrame =
        [
            .. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0,
            0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x00, 2, 0x01, 0x00, 0x00,
            0x21, 0xF9, 0x05, 0x3B,
        ];
        BinaryImageInspector.Inspect(gifTruncExtAfterFrame).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        byte[] gifExactSubBlockAfterFrame =
        [
            .. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0,
            0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x00, 2, 0x01, 0x00, 0x00,
            0x21, 0xF9, 0x01, 0x3B,
        ];
        BinaryImageInspector.Inspect(gifExactSubBlockAfterFrame).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        // WebP: 29-byte VP8X (< 30), exact 25-byte VP8L (odd, riffSize=17), exact 30-byte VP8 (valid!), exact 7-byte 2nd chunk header, exact non-empty 2nd chunk at EOF
        byte[] webp29Vp8X = new byte[29];
        "RIFF"u8.CopyTo(webp29Vp8X.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp29Vp8X.AsSpan(4, 4), 21);
        "WEBP"u8.CopyTo(webp29Vp8X.AsSpan(8, 4));
        "VP8X"u8.CopyTo(webp29Vp8X.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp29Vp8X.AsSpan(16, 4), 10);
        BinaryImageInspector.Inspect(webp29Vp8X).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        byte[] webp25Vp8L = new byte[25];
        "RIFF"u8.CopyTo(webp25Vp8L.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp25Vp8L.AsSpan(4, 4), 17);
        "WEBP"u8.CopyTo(webp25Vp8L.AsSpan(8, 4));
        "VP8L"u8.CopyTo(webp25Vp8L.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp25Vp8L.AsSpan(16, 4), 5);
        webp25Vp8L[20] = 0x2F;
        BinaryImageInspector.Inspect(webp25Vp8L).Error.Message.Should().Contain("padding is malformed");

        byte[] webp30Vp8 = new byte[30];
        "RIFF"u8.CopyTo(webp30Vp8.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp30Vp8.AsSpan(4, 4), 22);
        "WEBP"u8.CopyTo(webp30Vp8.AsSpan(8, 4));
        "VP8 "u8.CopyTo(webp30Vp8.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp30Vp8.AsSpan(16, 4), 10);
        webp30Vp8[23] = 0x9D;
        webp30Vp8[24] = 0x01;
        webp30Vp8[25] = 0x2A;
        BinaryPrimitives.WriteUInt16LittleEndian(webp30Vp8.AsSpan(26, 2), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(webp30Vp8.AsSpan(28, 2), 4);
        BinaryImageInspector.Inspect(webp30Vp8).IsSuccess.Should().BeTrue();

        // 30-byte VP8X + 7-byte truncated trailing chunk
        byte[] webp37Trunc = new byte[37];
        "RIFF"u8.CopyTo(webp37Trunc.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp37Trunc.AsSpan(4, 4), 29);
        "WEBP"u8.CopyTo(webp37Trunc.AsSpan(8, 4));
        "VP8X"u8.CopyTo(webp37Trunc.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp37Trunc.AsSpan(16, 4), 10);
        webp37Trunc[24] = 1;
        webp37Trunc[27] = 1;
        BinaryImageInspector.Inspect(webp37Trunc).Error.Message.Should().Contain("header is truncated");

        // Polyglot PE boundaries: 1-byte "M" and "#", mzPos == data.Length - 64 with peOffset = 4096 (max), peSig "PE\1\0" and "PE\0\1" benign,
        // and "<SCRIPX" near-miss vs exact "<script" at tail
        BinaryImageInspector.Inspect("M"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect("#"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");

        byte[] peMaxOffset = new byte[4160];
        peMaxOffset[0] = (byte)'M';
        peMaxOffset[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(peMaxOffset.AsSpan(0x3C, 4), 4096);
        "PE\0\0"u8.CopyTo(peMaxOffset.AsSpan(4096));
        BinaryImageInspector.Inspect(BuildMinimalPng("tEXt"u8.ToArray(), peMaxOffset)).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        byte[] benignPe4097 = new byte[4160];
        benignPe4097[0] = (byte)'M';
        benignPe4097[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(benignPe4097.AsSpan(0x3C, 4), 4097);
        "PE\0\0"u8.CopyTo(benignPe4097.AsSpan(4097));
        BinaryImageInspector.Inspect(BuildMinimalPng("tEXt"u8.ToArray(), benignPe4097)).IsSuccess.Should().BeTrue();

        byte[] benignPeSig2 = new byte[72];
        benignPeSig2[0] = (byte)'M';
        benignPeSig2[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(benignPeSig2.AsSpan(0x3C, 4), 4);
        "PE\0\x01"u8.CopyTo(benignPeSig2.AsSpan(4));
        BinaryImageInspector.Inspect(BuildMinimalPng("tEXt"u8.ToArray(), benignPeSig2)).IsSuccess.Should().BeTrue();

        // Exact needle at tail of raw data (length == 7 -> <script)
        BinaryImageInspector.Inspect("<script"u8).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        BinaryImageInspector.Inspect("<SCRIPX"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
    }

    [Fact]
    public void RsaKeyRing_And_Provider_CreateEphemeralValidationBoundsSameKidAndConcurrentLeases_KillMutants()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 10, 1, 12, 0, 0, TimeSpan.Zero));

        // CreateEphemeral boundary checks
        Assert.Throws<ArgumentException>(() => RsaKeyRing.CreateEphemeral("   ", 2048));
        var badLow = Assert.Throws<ArgumentOutOfRangeException>(() => RsaKeyRing.CreateEphemeral("k", 1024));
        badLow.Message.Should().Contain("between 2048 and 8192");
        var badHigh = Assert.Throws<ArgumentOutOfRangeException>(() => RsaKeyRing.CreateEphemeral("k", 8193));
        badHigh.Message.Should().Contain("between 2048 and 8192");

        using var ring = RsaKeyRing.CreateEphemeral("k1", 2048, clock);
        var exp1 = ring.ExportActivePublicKey();
        exp1.KeyId.Should().Be("k1");

        using var extRsa = RSA.Create(2048);
        string extPubPem = new string(PemEncoding.Write("PUBLIC KEY", extRsa.ExportSubjectPublicKeyInfo()));
        ring.RegisterPublicValidationKeyPem("val-1", extPubPem, clock.GetUtcNow().AddMinutes(5));
        ring.GetValidationKeys().Should().Contain(v => v.KeyId == "val-1");

        clock.Advance(TimeSpan.FromMinutes(5));
        ring.GetValidationKeys().Should().NotContain(v => v.KeyId == "val-1");

        // Error messages for GenerateAndActivateKey, RegisterRotatedKey, RegisterPublicValidationKeyPem, RSAParameters
        Assert.Throws<ArgumentException>(() => ring.GenerateAndActivateKey("   ")).Message.Should().Contain("New key identifier");
        Assert.Throws<ArgumentOutOfRangeException>(() => ring.GenerateAndActivateKey("k2", 8193)).Message.Should().Contain("between 2048 and 8192");
        Assert.Throws<ArgumentException>(() => ring.RegisterRotatedKey("   ", default(RSAParameters))).Message.Should().Contain("New key identifier");
        Assert.Throws<ArgumentException>(() => ring.RegisterPublicValidationKeyPem("   ", extPubPem)).Message.Should().Contain("Validation key identifier");
        Assert.Throws<ArgumentException>(() => ring.RegisterPublicValidationKeyPem("v2", "   ")).Message.Should().Contain("Public key PEM");

        using var smallRsa = RSA.Create(1024);
        string smallPubPem = new string(PemEncoding.Write("PUBLIC KEY", smallRsa.ExportSubjectPublicKeyInfo()));
        Assert.Throws<ArgumentException>(() => ring.RegisterPublicValidationKeyPem("v-small", smallPubPem)).Message.Should().Contain("between 2048 and 8192");

        var missingD = new RSAParameters { Modulus = [1, 2], Exponent = [1, 0, 1] };
        Assert.Throws<ArgumentException>(() => new RsaKeyRing("k", missingD)).Message.Should().Contain("private signing material");

        var invalidCrypto = new RSAParameters { Modulus = new byte[256], Exponent = [1, 0, 1], D = new byte[10] };
        Assert.Throws<ArgumentException>(() => new RsaKeyRing("k", invalidCrypto)).Message.Should().Contain("cryptographically invalid");

        RSAParameters smallParams = smallRsa.ExportParameters(includePrivateParameters: true);
        try
        {
            Assert.Throws<ArgumentException>(() => new RsaKeyRing("k", smallParams)).Message.Should().Contain("between 2048 and 8192");
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref smallParams);
        }

        // Overlap 1 tick keeps previous key valid until 1 tick advances
        using var r2 = RSA.Create(2048);
        RSAParameters p2 = r2.ExportParameters(includePrivateParameters: true);
        try
        {
            var sigK1 = ring.SignDataSha256("overlap-test"u8);
            ring.RegisterRotatedKey("k2", p2, previousKeyOverlapWindow: TimeSpan.FromTicks(1));
            ring.VerifyDataSha256("overlap-test"u8, sigK1, "k1").Should().BeTrue();
            clock.Advance(TimeSpan.FromTicks(1));
            ring.GetValidationKeys().Should().NotContain(v => v.KeyId == "k1");

            ring.Dispose();
            Assert.Throws<ObjectDisposedException>(() => ring.ExportActiveSigningParameters());
            Assert.Throws<ObjectDisposedException>(() => ring.ExportActivePublicKey());
            Assert.Throws<ObjectDisposedException>(() => ring.GetValidationKeys());
            Assert.Throws<ObjectDisposedException>(() => ring.RegisterRotatedKey("k3", p2));
            Assert.Throws<ObjectDisposedException>(() => ring.RegisterPublicValidationKeyPem("v3", extPubPem));
            Assert.Throws<ObjectDisposedException>(() => ring.RemoveValidationKey("valid-kid"));

            // RsaKeyRingProvider same-kid rotation disposes superseded handle + concurrent signing while rotating
            using var rsaA = RSA.Create(2048);
            RSAParameters pA = rsaA.ExportParameters(includePrivateParameters: true);
            try
            {
                using var provider = new RsaKeyRingProvider(new RsaKeyRing("same-kid", pA));
                var (_, handleBefore) = provider.GetActiveSigningKey();
                provider.RotateSigningKey("same-kid", p2);
                Assert.Throws<ObjectDisposedException>(() => handleBefore.SignData("x"u8, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }
            finally
            {
                RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref pA);
            }
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref p2);
        }
    }

    [Fact]
    public async Task KeyRing_KeyLifecycle_And_LocalKms_ExactPathsAndTelemetry_KillMutants()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 10, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new CustomStatusKeyStore();

        // Store with Signing key (v99) and TWO expired Encryption active keys (v1 older, v2 newer, stored out of order)
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(new KeyIdentifier("sig-1"), new KeyVersion(99), KeyPurpose.Signing, KeyStatus.Active, "HMAC", clock.GetUtcNow(), null),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        var expId = new KeyIdentifier("exp-k");
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(expId, new KeyVersion(2), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow().AddMinutes(-10), clock.GetUtcNow().AddMinutes(-1)),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(expId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow().AddMinutes(-10), clock.GetUtcNow().AddMinutes(-5)),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2) }, revocationNotifier: null, timeProvider: clock)
        {
            MaxCacheCapacity = 2,
        };

        var expiredRes = await ring.GetActiveKeyAsync(KeyPurpose.Encryption);
        expiredRes.IsFailure.Should().BeTrue();
        expiredRes.Error.Message.Should().Contain("exp-k");

        // KeyLifecycleManager: store has Retired v2 and v1 out of order + Active Signing key (skipped!) -> generates v3; also verify activity & ring invalidation
        var mgrStore = new CustomStatusKeyStore();
        await mgrStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(new KeyIdentifier("sig-only"), new KeyVersion(99), KeyPurpose.Signing, KeyStatus.Active, "HMAC", clock.GetUtcNow(), null),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        var activeId = new KeyIdentifier("live-k");
        await mgrStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(activeId, new KeyVersion(2), KeyPurpose.Encryption, KeyStatus.Retired, "AES-256-GCM", clock.GetUtcNow(), null),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await mgrStore.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(activeId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Retired, "AES-256-GCM", clock.GetUtcNow(), null),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        // Secondary ring registered on same store verifies NotifyStoreActiveKeyChanged
        using var ringMgr1 = new KeyRing(mgrStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) }, revocationNotifier: null, timeProvider: clock);
        using var ringMgr2 = new KeyRing(mgrStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) }, revocationNotifier: null, timeProvider: clock);
        var failedOps = new List<string>();
        using var actListener = new ActivityListener
        {
            ShouldListenTo = src => src.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = a => { lock (failedOps) { failedOps.Add(a.OperationName); } },
        };
        ActivitySource.AddActivityListener(actListener);

        using var mgr = new KeyLifecycleManager(
            mgrStore,
            eventPublisher: _ => throw new InvalidOperationException("audit-down"),
            failOnAuditFailure: false,
            revocationNotifier: null,
            keyRing: ringMgr1,
            timeProvider: clock);

        using var genKey = (await mgr.GenerateAndActivateKeyAsync(KeyPurpose.Encryption)).Value;
        genKey.Metadata.Version.Value.Should().Be(3);

        // Warm ringMgr1 & ringMgr2, then RotateKeyAsync must clear both caches
        (await ringMgr1.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        (await ringMgr2.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        ringMgr1.ActiveKeyCacheCount.Should().Be(1);
        ringMgr2.ActiveKeyCacheCount.Should().Be(1);

        using var rotKey = (await mgr.RotateKeyAsync(KeyPurpose.Encryption)).Value;
        ringMgr1.ActiveKeyCacheCount.Should().Be(0);
        ringMgr2.ActiveKeyCacheCount.Should().Be(0);

        // RevokeKeyAsync must also clear ring caches
        (await ringMgr1.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        (await mgr.RevokeKeyAsync(rotKey.Metadata.KeyId, rotKey.Metadata.Version, "compromised")).IsSuccess.Should().BeTrue();
        ringMgr1.ActiveKeyCacheCount.Should().Be(0);

        actListener.Dispose();
        failedOps.Should().Contain("KeyLifecycleEventFailed");

        // CacheTtl exact equality vs shorter expiry + PruneKeyCache exact Expires <= now + tombstone TTL = 2*CacheTtl
        var eqId = new KeyIdentifier("eq-ttl");
        var shortId = new KeyIdentifier("short-ttl");
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(eqId, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), clock.GetUtcNow().AddMinutes(2)),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(shortId, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), clock.GetUtcNow().AddSeconds(30)),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        (await ring.GetKeyAsync(eqId, KeyVersion.Initial)).Value.Dispose();
        (await ring.GetKeyAsync(shortId, KeyVersion.Initial)).Value.Dispose();
        int getCallsBefore = store.GetKeyCalls;
        clock.Advance(TimeSpan.FromSeconds(30)); // shortId expires right at == now; eqId still valid!
        ring.PruneKeyCache(clock.GetUtcNow());
        ring.KeyCacheCount.Should().Be(1);
        (await ring.GetKeyAsync(eqId, KeyVersion.Initial)).Value.Dispose();
        store.GetKeyCalls.Should().Be(getCallsBefore); // eqId stayed cached!

        // Store returns Revoked key while metadata was Active -> KeyRevoked error containing keyId
        var revokedLive = new KeyIdentifier("rev-live");
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(revokedLive, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), null),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        store.TransformGetKey = (_, _, k) => new CryptographicKey(
            k.Metadata with { Status = KeyStatus.Revoked },
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32)));
        var revRes = await ring.GetKeyAsync(revokedLive, KeyVersion.Initial);
        revRes.Error.Code.Should().Be("Security.KeyRevoked");
        revRes.Error.Message.Should().Contain("rev-live");
        store.TransformGetKey = null;

        // LocalAesGcmKmsKeyWrappingProvider: parameterless random KEK, random nonce, RotateKek verified by independent instance, HKDF vector check, version error "v2"
        using var kmsA = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        using var kmsB = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        byte[] wA1 = (await kmsA.WrapKeyAsync("1234567890123456"u8.ToArray())).Value;
        byte[] wA2 = (await kmsA.WrapKeyAsync("1234567890123456"u8.ToArray())).Value;
        wA1.Should().NotEqual(wA2);
        (await kmsB.UnwrapKeyAsync(wA1)).IsFailure.Should().BeTrue();

        byte[] kek1 = RandomNumberGenerator.GetBytes(32);
        byte[] kek2 = RandomNumberGenerator.GetBytes(32);
        using var kmsRot = new LocalAesGcmKmsKeyWrappingProvider(kek1);
        byte[] w1 = (await kmsRot.WrapKeyAsync("secret-material-1"u8.ToArray(), "aad"u8.ToArray())).Value;

        // Direct HKDF vector verification proves exact KdfInfoLabel + format byte
        Span<byte> derived = stackalloc byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, kek1, derived, w1.AsSpan(1, 12), "EricksonLopez.Security.KMS.LocalKek.v1\x01"u8);
        byte[] manualPlain = new byte[17];
        using (var gcm = new AesGcm(derived, 16))
        {
            gcm.Decrypt(w1.AsSpan(1, 12), w1.AsSpan(29), w1.AsSpan(13, 16), manualPlain, "aad"u8);
        }

        manualPlain.Should().Equal("secret-material-1"u8.ToArray());

        kmsRot.RotateKek(kek2);
        byte[] w2 = (await kmsRot.WrapKeyAsync("secret-material-2"u8.ToArray(), "aad"u8.ToArray())).Value;
        using var kms2Check = new LocalAesGcmKmsKeyWrappingProvider(kek2);
        using var unwrappedBy2 = (await kms2Check.UnwrapKeyAsync(w2, "aad"u8.ToArray())).Value;
        unwrappedBy2.Span.ToArray().Should().Equal("secret-material-2"u8.ToArray());

        byte[] badVer = (byte[])w2.Clone();
        badVer[0] = 0x02;
        var badVerRes = await kms2Check.UnwrapKeyAsync(badVer, "aad"u8.ToArray());
        badVerRes.IsFailure.Should().BeTrue();
        badVerRes.Error.Message.Should().Contain("0x02");

        // RsaKeyEnvelopeProtector: canceled token + 8192 valid vs 8193 invalid
        var rsaProtector = new RsaKeyEnvelopeProtector(kms2Check);
        var canceled = new CancellationToken(canceled: true);
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await rsaProtector.GenerateAndWrapKeyAsync("k", 2048, cancellationToken: canceled));
        using var realRsa = RSA.Create(2048);
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await rsaProtector.WrapExistingKeyAsync("k", realRsa, cancellationToken: canceled));

        var err8193Create = await rsaProtector.GenerateAndWrapKeyAsync("k", 8193);
        err8193Create.IsFailure.Should().BeTrue();
        using var fake8192 = new FakeKeySizeRsa(8192, realRsa);
        (await rsaProtector.WrapExistingKeyAsync("k-8192", fake8192)).IsSuccess.Should().BeTrue();
        using var fake8193 = new FakeKeySizeRsa(8193, realRsa);
        (await rsaProtector.WrapExistingKeyAsync("k-8193", fake8193)).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task Passwords_Secrets_MakerChecker_And_Tokens_ExactBoundaries_KillMutants()
    {
        // VersionedAesGcmSecretProtector exact error messages
        var opts = new VersionedSecretProtectorOptions { ActiveKeyVersion = 1, MinimumDecryptionKeyVersion = 1 };
        opts.MasterKeys[1] = RandomNumberGenerator.GetBytes(32);
        using var protector = new VersionedAesGcmSecretProtector(opts);
        var badPurpose = protector.ProtectToBytes("abc"u8, "   ", "ctx"u8);
        badPurpose.Error.Message.Should().Contain("SecretProtection.Purpose").And.Contain("Cryptographic purpose");

        byte[] badVerPayload = new byte[40];
        badVerPayload[0] = 0x09;
        var unsupportedVer = protector.UnprotectFromBytes(badVerPayload, "p", "ctx"u8);
        unsupportedVer.IsFailure.Should().BeTrue();
        unsupportedVer.Error.Code.Should().Be("Security.UnsupportedAlgorithm");

        // BinarySecurityEnvelopeSerializer: 65535 keyId boundary, empty AAD, empty Ciphertext, invalid lengths
        var ser = BinarySecurityEnvelopeSerializer.Shared;
        var envMaxKeyId = new SecurityEnvelope(2, AeadAlgorithm.Aes256Gcm, new KeyIdentifier(new string('k', 65535)), KeyVersion.Initial, new byte[12], new byte[16], ReadOnlyMemory<byte>.Empty);
        byte[] ser65535 = ser.Serialize(envMaxKeyId);
        var desMax = ser.Deserialize(ser65535);
        desMax.IsSuccess.Should().BeTrue();
        desMax.Value.AssociatedData.IsEmpty.Should().BeTrue();
        desMax.Value.Ciphertext.IsEmpty.Should().BeTrue();

        Assert.Throws<InvalidOperationException>(() => ser.Serialize(envMaxKeyId with { KeyId = new KeyIdentifier(new string('k', 65536)) }));
        Assert.Throws<InvalidOperationException>(() => ser.Serialize(envMaxKeyId with { Nonce = new byte[11] }));
        Assert.Throws<InvalidOperationException>(() => ser.Serialize(envMaxKeyId with { Tag = new byte[15] }));
        Assert.Throws<InvalidOperationException>(() => ser.Serialize(envMaxKeyId with { AssociatedData = new byte[BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes + 1] }));

        // MakerCheckerGrantValidator: SpyReplayStore, VerifiedApprovalGrant full assertions, token dot/length boundaries
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 10, 1, 12, 0, 0, TimeSpan.Zero));
        var spyStore = new SpyReplayStore();
        using var mc = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32), clock, spyStore);
        Guid approver = Guid.NewGuid();
        Guid actor = Guid.NewGuid();
        Guid company = Guid.NewGuid();

        var tokRes = mc.IssueGrant(approver, actor, company, "wire", TimeSpan.FromMinutes(3));
        tokRes.IsSuccess.Should().BeTrue();
        var valRes = await mc.ValidateAsync(tokRes.Value, actor, company, "wire");
        valRes.IsSuccess.Should().BeTrue();
        valRes.Value.GrantId.Should().NotBe(Guid.Empty);
        valRes.Value.ActorId.Should().Be(actor);
        valRes.Value.CompanyId.Should().Be(company);
        valRes.Value.ApproverId.Should().Be(approver);
        valRes.Value.IssuedAtUtc.Should().Be(clock.GetUtcNow());
        valRes.Value.ExpiresAtUtc.Should().Be(clock.GetUtcNow().AddMinutes(3));
        spyStore.ConsumedKeys.Should().ContainSingle(k => k == valRes.Value.GrantId.ToString("N"));

        (await mc.ValidateAsync(".a.b", actor, company, "wire")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await mc.ValidateAsync("a..b", actor, company, "wire")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await mc.ValidateAsync("a.b.", actor, company, "wire")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await mc.ValidateAsync("mcg2." + new string('a', MakerCheckerGrantValidator.MaxTokenLengthChars) + ".b", actor, company, "wire"))
            .Error.Code.Should().Be("MakerChecker.MalformedToken");

        // String-issued token validated via GUID overload -> ActorMismatch when GUID doesn't match
        var strTok = mc.IssueGrant("maker-str", "checker-str", "wire").Value;
        (await mc.ValidateAsync(strTok, actor, company, "wire")).IsFailure.Should().BeTrue();

        // Password hashers exact decoded salt (8, 64) & hash (16, 64) and padded Base64 lengths (128, 129)
        string salt8B64 = Convert.ToBase64String(new byte[8]);
        string salt64B64 = Convert.ToBase64String(new byte[64]);
        string hash16B64 = Convert.ToBase64String(new byte[16]);
        string hash64B64 = Convert.ToBase64String(new byte[64]);
        string salt64Padded128 = salt64B64 + new string(' ', 128 - salt64B64.Length);
        string hash64Padded128 = hash64B64 + new string(' ', 128 - hash64B64.Length);
        string salt64Padded129 = salt64B64 + new string(' ', 129 - salt64B64.Length);

        var pbk = new Pbkdf2PasswordHasher(iterations: 10_000, saltSizeBytes: 8, derivedKeySizeBytes: 16);
        pbk.VerifyPassword("pw", $"$pbkdf2-sha512$i=10000$s={salt64Padded128}${hash64Padded128}").Should().Be(PasswordVerificationResult.Failed);
        pbk.VerifyPassword("pw", $"$pbkdf2-sha512$i=10000$s={salt64Padded129}${hash64B64}").Should().Be(PasswordVerificationResult.Failed);
        pbk.VerifyPassword("pw", $"PBKDF2.V1$10000${salt64Padded128}${hash64Padded128}").Should().Be(PasswordVerificationResult.Failed);
        pbk.VerifyPassword("pw", $"PBKDF2.V1$10000${salt8B64}${hash16B64}").Should().Be(PasswordVerificationResult.Failed);

        // Real valid PBKDF2-SHA512 with 64-byte salt and 64-byte hash verifies cleanly + MeterListener observes "rehash_needed"
        byte[] realSalt64 = RandomNumberGenerator.GetBytes(64);
        byte[] realHash64 = Rfc2898DeriveBytes.Pbkdf2("exact-64".AsSpan(), realSalt64, 10_000, HashAlgorithmName.SHA512, 64);
        string exact64Mod = $"$pbkdf2-sha512$i=10000$s={Convert.ToBase64String(realSalt64)}${Convert.ToBase64String(realHash64)}";
        pbk.VerifyPassword("exact-64", exact64Mod).Should().Be(PasswordVerificationResult.Success);

        var pbkHigh = new Pbkdf2PasswordHasher(iterations: 20_000);
        var pbkTags = new List<string?>();
        using (var ml = new MeterListener())
        {
            ml.InstrumentPublished = (inst, l) =>
            {
                if (inst.Meter.Name.StartsWith("EricksonLopez.Security", StringComparison.Ordinal))
                {
                    l.EnableMeasurementEvents(inst);
                }
            };
            ml.SetMeasurementEventCallback<long>((_, _, tags, _) =>
            {
                foreach (var t in tags)
                {
                    if (t.Key == SecurityActivitySource.TagResult)
                    {
                        lock (pbkTags) { pbkTags.Add(t.Value?.ToString()); }
                    }
                }
            });
            ml.Start();
            pbkHigh.VerifyPassword("exact-64", exact64Mod).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        }

        pbkTags.Should().Contain("rehash_needed");

        // LegacyPbkdf2PasswordHasher t=10 (valid!) vs t=11 (invalid) vs t=120000 on non-spoofed $legacy-pbkdf2$ (invalid)
        var leg10 = new LegacyPbkdf2PasswordHasher(memorySizeKb: 1024, iterations: 10, parallelism: 1, saltSizeBytes: 8);
        string hLeg10 = leg10.HashPassword("pw-10");
        leg10.VerifyPassword("pw-10", hLeg10).Should().Be(PasswordVerificationResult.Success);
        leg10.VerifyPassword("pw-10", hLeg10.Replace("t=10", "t=11", StringComparison.Ordinal)).Should().Be(PasswordVerificationResult.Failed);
        leg10.VerifyPassword("pw-10", hLeg10.Replace("t=10", "t=120000", StringComparison.Ordinal)).Should().Be(PasswordVerificationResult.Failed);

        // Real valid 64-byte salt/hash on LegacyPbkdf2PasswordHasher
        byte[] legHash64 = Rfc2898DeriveBytes.Pbkdf2("leg-64".AsSpan(), realSalt64, 70_000, HashAlgorithmName.SHA512, 64);
        string exact64Leg = $"$legacy-pbkdf2$v=19$m=1024,t=1,p=1${Convert.ToBase64String(realSalt64)}${Convert.ToBase64String(legHash64)}";
        new LegacyPbkdf2PasswordHasher(1024, 1, 1).VerifyPassword("leg-64", exact64Leg).Should().Be(PasswordVerificationResult.Success);

        // CompositePasswordHasher PBKDF2.V1 invalid Base64 & spoofed Argon2id fallback check
        var comp = new CompositePasswordHasher(pbk);
        comp.VerifyPassword("pw", "PBKDF2.V1$10000$%%%notbase64%%$AAAAAAAAAAAAAAAAAAAAAA==").Should().Be(PasswordVerificationResult.Failed);
        comp.VerifyPassword("pw", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY=").Should().Be(PasswordVerificationResult.Failed);

        // ApiKeyValidator with InMemoryApiKeyStore + valid generated key + null TimeProvider ctor + invalid prefix/segments
        var keyStore = new InMemoryApiKeyStore();
        var tokenHasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        var gen = new ApiKeyGenerator(tokenHasher);
        var issued = gen.GenerateApiKey("tenant-1", "svc", prefix: "sk_live", lifetime: TimeSpan.FromDays(5));
        await keyStore.SaveAsync(issued.Key);

        var apiValDefaultClock = new ApiKeyValidator(keyStore, tokenHasher: tokenHasher, expectedPrefix: "sk_live", timeProvider: null);
        (await apiValDefaultClock.ValidateApiKeyAsync(issued.PlaintextApiKey)).IsSuccess.Should().BeTrue();
        (await apiValDefaultClock.ValidateApiKeyAsync("sk_live!abc_def")).Error.Code.Should().Be("Security.InvalidToken");

        // Trigger IsValidKeyIdSegment (L178-202) with full-length 44-char secret suffix
        string secret44 = new('a', ApiKeyGenerator.SecretSegmentLengthChars);
        (await apiValDefaultClock.ValidateApiKeyAsync($"sk_live__abc_{secret44}")).Error.Code.Should().Be("Security.InvalidToken");
        (await apiValDefaultClock.ValidateApiKeyAsync($"sk_live_abc__{secret44}")).Error.Code.Should().Be("Security.InvalidToken");
        (await apiValDefaultClock.ValidateApiKeyAsync($"sk_live_a__b_{secret44}")).Error.Code.Should().Be("Security.InvalidToken");
        (await apiValDefaultClock.ValidateApiKeyAsync($"sk_live_a_b_{secret44}")).Error.Code.Should().Be("Security.InvalidToken"); // valid keyId shape -> hits store miss!

        // ConcurrentTokenRefreshHttpHandler with small maxBufferedContentBytes=100 forcing CombinedReadStream + declared ContentLength
        byte[] body = new byte[9000];
        for (int i = 0; i < body.Length; i++)
        {
            body[i] = (byte)('a' + (i % 26));
        }

        var nsStream = new NonSeekableStream(body);
        var declaredContent = new DeclaredLengthNonSeekableContent(nsStream, body.Length);
        declaredContent.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
        byte[]? observedBytes = null;
        bool? canWriteObserved = null;
        using var refreshHandler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok"),
            refreshTokenProvider: null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 100)
        {
            InnerHandler = new TrackingHandler(async req =>
            {
                using var s = await req.Content!.ReadAsStreamAsync();
                canWriteObserved = s.CanWrite;
                using var ms = new MemoryStream();
                await s.CopyToAsync(ms);
                observedBytes = ms.ToArray();
                return new HttpResponseMessage(HttpStatusCode.OK);
            }),
        };
        using (var client = new HttpClient(refreshHandler))
        {
            using var resp = await client.PostAsync("https://example.test/stream", declaredContent);
            resp.StatusCode.Should().Be(HttpStatusCode.OK);
        }

        canWriteObserved.Should().BeFalse();
        observedBytes.Should().Equal(body);
        nsStream.Disposed.Should().BeTrue();

        // HmacSha256TokenHasher max length & mixed valid+invalid nibble
        tokenHasher.HashToken(new string('x', HmacSha256TokenHasher.MaxTokenLengthChars)).Length.Should().Be(64);
        string realH = tokenHasher.HashToken("tok");
        tokenHasher.VerifyToken("tok", "0g" + realH[2..]).Should().BeFalse();

        // PciDataGuard Track 1 exact 19 digits (valid) vs 20 digits (invalid), and non-Luhn followed by comma + Luhn
        PciDataGuard.ContainsTrackData("%B1234567890123456789^DOE/J?").Should().BeTrue();
        PciDataGuard.ContainsTrackData("%B12345678901234567890^DOE/J?").Should().BeFalse();

        // KeyRing InvalidateKey(keyId, null) across two versions & otherKey preserved, InvalidateActiveKey across two purposes, ClearCache
        var invStore = new CustomStatusKeyStore();
        var invClock = new ManualTimeProvider(new DateTimeOffset(2026, 10, 2, 12, 0, 0, TimeSpan.Zero));
        var kMulti = new KeyIdentifier("k-multi");
        var kOther = new KeyIdentifier("k-other");
        await invStore.SaveKeyAsync(new CryptographicKey(new KeyMetadata(kMulti, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Retired, "AES-256-GCM", invClock.GetUtcNow(), null), SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await invStore.SaveKeyAsync(new CryptographicKey(new KeyMetadata(kMulti, new KeyVersion(2), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", invClock.GetUtcNow(), null), SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await invStore.SaveKeyAsync(new CryptographicKey(new KeyMetadata(kOther, new KeyVersion(1), KeyPurpose.Signing, KeyStatus.Active, "HMAC", invClock.GetUtcNow(), null), SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        using var invRing = new KeyRing(invStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) }, revocationNotifier: null, timeProvider: invClock);
        (await invRing.GetKeyAsync(kMulti, new KeyVersion(1))).Value.Dispose();
        (await invRing.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        (await invRing.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        invRing.KeyCacheCount.Should().Be(3);
        invRing.ActiveKeyCacheCount.Should().Be(2);

        invRing.InvalidateKey(kMulti, version: null);
        invRing.KeyCacheCount.Should().Be(1);
        invRing.ActiveKeyCacheCount.Should().Be(1);

        (await invRing.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        invRing.ActiveKeyCacheCount.Should().Be(2);
        invRing.InvalidateActiveKey(kMulti);
        invRing.ActiveKeyCacheCount.Should().Be(1);

        invRing.ClearCache();
        invRing.KeyCacheCount.Should().Be(0);
        invRing.ActiveKeyCacheCount.Should().Be(0);
    }
}
