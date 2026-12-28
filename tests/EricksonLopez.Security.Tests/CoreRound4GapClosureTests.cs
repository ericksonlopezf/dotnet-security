// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers;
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
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Randomness;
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
public sealed class CoreRound4GapClosureTests
{
    private static readonly string ValidSha256Hex = new('a', 64);

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public ManualTimeProvider(DateTimeOffset initial) => _utcNow = initial;

        public void SetUtcNow(DateTimeOffset value) => _utcNow = value;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

        public override DateTimeOffset GetUtcNow() => _utcNow;
    }

    private sealed class InterceptingKeyStore : IKeyStore
    {
        private readonly IKeyStore _inner;

        public InterceptingKeyStore(IKeyStore inner) => _inner = inner;

        public Action? OnAfterListMetadata { get; set; }

        public Action? OnAfterGetKey { get; set; }

        public int ListMetadataCalls { get; private set; }

        public int GetKeyCalls { get; private set; }

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            CancellationToken cancellationToken = default)
        {
            GetKeyCalls++;
            var res = await _inner.GetKeyAsync(keyId, version, cancellationToken).ConfigureAwait(false);
            OnAfterGetKey?.Invoke();
            return res;
        }

        public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(
            KeyPurpose? purpose = null,
            CancellationToken cancellationToken = default)
        {
            ListMetadataCalls++;
            var res = await _inner.ListMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
            OnAfterListMetadata?.Invoke();
            return res;
        }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
            => _inner.SaveKeyAsync(key, cancellationToken);

        public ValueTask<Result> UpdateStatusAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            KeyStatus newStatus,
            CancellationToken cancellationToken = default)
            => _inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
    }

    private sealed class StaticKeyProvider : IEncryptionKeyProvider
    {
        private readonly byte[] _keyBytes;
        private readonly KeyIdentifier _keyId;
        private readonly KeyVersion _keyVersion;

        public StaticKeyProvider(byte[] keyBytes, string keyId = "static-k1", int version = 1)
        {
            _keyBytes = keyBytes;
            _keyId = new KeyIdentifier(keyId);
            _keyVersion = new KeyVersion(version);
        }

        public ValueTask<Result<CryptographicKey>> GetActiveEncryptionKeyAsync(
            KeyPurpose purpose,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<CryptographicKey>.Success(CreateKey()));

        public ValueTask<Result<CryptographicKey>> GetDecryptionKeyAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<CryptographicKey>.Success(CreateKey()));

        private CryptographicKey CreateKey()
        {
            var meta = new KeyMetadata(
                _keyId,
                _keyVersion,
                KeyPurpose.Encryption,
                KeyStatus.Active,
                "AES-256-GCM",
                DateTimeOffset.UtcNow,
                null);
            return new CryptographicKey(meta, SecretBuffer.FromSpan(_keyBytes));
        }
    }

    private sealed class EmptyApiKeyStore : IApiKeyStore
    {
        public ValueTask<Result> SaveAsync(ApiKey apiKey, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success());

        public ValueTask<Result<ApiKey>> GetByIdAsync(ApiKeyId keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<ApiKey>.Failure(SecurityError.InvalidToken("not found")));

        public ValueTask<Result> RevokeAsync(ApiKeyId keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success());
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

    private sealed class TrackingReplayHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, int, Task<HttpResponseMessage>> _responder;

        public TrackingReplayHandler(Func<HttpRequestMessage, int, Task<HttpResponseMessage>> responder)
            => _responder = responder;

        public bool Disposed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => _responder(request, 0);

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    private static string ExportPkcs8Pem(RSA rsa)
    {
        byte[] pkcs8 = rsa.ExportPkcs8PrivateKey();
        return new string(PemEncoding.Write("PRIVATE KEY", pkcs8));
    }

    private static byte[] BuildMinimalPng(
        int width = 1,
        int height = 1,
        byte bitDepth = 8,
        byte colorType = 2,
        byte compression = 0,
        byte filter = 0,
        byte interlace = 0,
        byte[]? extraChunkType = null,
        byte[]? extraChunkData = null,
        uint? overrideIhdrLen = null,
        byte[]? customIhdrTag = null,
        byte[]? customIdatTag = null,
        byte[]? customIdatData = null,
        byte[]? customIendTag = null,
        byte[]? customIendData = null,
        bool includeIdat = true,
        bool includeIend = true,
        byte[]? trailingAfterIend = null)
    {
        byte[] sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] ihdrData = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdrData.AsSpan(0, 4), (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(ihdrData.AsSpan(4, 4), (uint)height);
        ihdrData[8] = bitDepth;
        ihdrData[9] = colorType;
        ihdrData[10] = compression;
        ihdrData[11] = filter;
        ihdrData[12] = interlace;

        using var ms = new MemoryStream();
        ms.Write(sig);

        WritePngChunk(ms, customIhdrTag ?? "IHDR"u8.ToArray(), ihdrData, overrideIhdrLen);

        if (extraChunkType is not null)
        {
            WritePngChunk(ms, extraChunkType, extraChunkData ?? []);
        }

        if (includeIdat)
        {
            WritePngChunk(ms, customIdatTag ?? "IDAT"u8.ToArray(), customIdatData ?? [0x78, 0x9C]);
        }

        if (includeIend)
        {
            WritePngChunk(ms, customIendTag ?? "IEND"u8.ToArray(), customIendData ?? []);
        }

        if (trailingAfterIend is not null)
        {
            ms.Write(trailingAfterIend);
        }

        return ms.ToArray();
    }

    private static void WritePngChunk(Stream s, byte[] tag, byte[] data, uint? overrideLength = null)
    {
        Span<byte> lenBytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lenBytes, overrideLength ?? (uint)data.Length);
        s.Write(lenBytes);
        s.Write(tag, 0, 4);
        s.Write(data, 0, data.Length);
        s.Write([0, 0, 0, 0]);
    }

    private static byte[] BuildMinimalJpeg(
        int width = 16,
        int height = 16,
        byte sofMarker = 0xC0,
        byte[]? prefixSegments = null,
        byte[]? entropyBytes = null,
        byte[]? suffixBeforeEoi = null,
        byte[]? trailingAfterEoi = null)
    {
        using var ms = new MemoryStream();
        ms.Write([0xFF, 0xD8]);
        if (prefixSegments is not null)
        {
            ms.Write(prefixSegments);
        }

        ms.Write([0xFF, sofMarker, 0x00, 0x08, 0x08]);
        Span<byte> dims = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(dims.Slice(0, 2), (ushort)height);
        BinaryPrimitives.WriteUInt16BigEndian(dims.Slice(2, 2), (ushort)width);
        ms.Write(dims);
        ms.WriteByte(0x03);

        ms.Write([0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00, 0x00]);
        ms.Write(entropyBytes ?? [0x11, 0x22, 0x33]);

        if (suffixBeforeEoi is not null)
        {
            ms.Write(suffixBeforeEoi);
        }

        ms.Write([0xFF, 0xD9]);
        if (trailingAfterEoi is not null)
        {
            ms.Write(trailingAfterEoi);
        }

        return ms.ToArray();
    }

    private static byte[] BuildMinimalGif(
        string magic = "GIF89a",
        ushort logicalWidth = 4,
        ushort logicalHeight = 4,
        bool hasGct = false,
        byte gctSizeCode = 0,
        bool includeExtension = false,
        bool includeFrame = true,
        ushort frameLeft = 0,
        ushort frameTop = 0,
        ushort frameWidth = 4,
        ushort frameHeight = 4,
        bool hasLct = false,
        byte lctSizeCode = 0,
        byte lzwMinCodeSize = 2,
        byte[]? trailingAfterTrailer = null)
    {
        using var ms = new MemoryStream();
        ms.Write(Encoding.ASCII.GetBytes(magic));

        Span<byte> dims = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16LittleEndian(dims.Slice(0, 2), logicalWidth);
        BinaryPrimitives.WriteUInt16LittleEndian(dims.Slice(2, 2), logicalHeight);
        ms.Write(dims);

        byte packed = (byte)((hasGct ? 0x80 : 0x00) | (gctSizeCode & 0x07));
        ms.WriteByte(packed);
        ms.WriteByte(0x00);
        ms.WriteByte(0x00);

        if (hasGct)
        {
            int gctBytes = 3 * (1 << ((packed & 0x07) + 1));
            ms.Write(new byte[gctBytes]);
        }

        if (includeExtension)
        {
            ms.Write([0x21, 0xF9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
        }

        if (includeFrame)
        {
            ms.WriteByte(0x2C);
            Span<byte> fd = stackalloc byte[8];
            BinaryPrimitives.WriteUInt16LittleEndian(fd.Slice(0, 2), frameLeft);
            BinaryPrimitives.WriteUInt16LittleEndian(fd.Slice(2, 2), frameTop);
            BinaryPrimitives.WriteUInt16LittleEndian(fd.Slice(4, 2), frameWidth);
            BinaryPrimitives.WriteUInt16LittleEndian(fd.Slice(6, 2), frameHeight);
            ms.Write(fd);
            byte localPacked = (byte)((hasLct ? 0x80 : 0x00) | (lctSizeCode & 0x07));
            ms.WriteByte(localPacked);

            if (hasLct)
            {
                int lctBytes = 3 * (1 << ((localPacked & 0x07) + 1));
                ms.Write(new byte[lctBytes]);
            }

            ms.WriteByte(lzwMinCodeSize);
            ms.Write([0x02, 0x4C, 0x01, 0x00]);
        }

        ms.WriteByte(0x3B);
        if (trailingAfterTrailer is not null)
        {
            ms.Write(trailingAfterTrailer);
        }

        return ms.ToArray();
    }

    private static byte[] BuildWebpVp8(int width = 8, int height = 6, int extraPayloadBytes = 0)
    {
        int chunkSize = 10 + extraPayloadBytes;
        int paddedChunk = chunkSize + (chunkSize & 1);
        byte[] data = new byte[12 + 8 + paddedChunk];
        "RIFF"u8.CopyTo(data.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4, 4), (uint)(data.Length - 8));
        "WEBP"u8.CopyTo(data.AsSpan(8, 4));
        "VP8 "u8.CopyTo(data.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16, 4), (uint)chunkSize);
        data[23] = 0x9D;
        data[24] = 0x01;
        data[25] = 0x2A;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(26, 2), (ushort)width);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(28, 2), (ushort)height);
        return data;
    }

    private static byte[] BuildWebpVp8L(int width = 8, int height = 6)
    {
        byte[] data = new byte[26];
        "RIFF"u8.CopyTo(data.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4, 4), (uint)(data.Length - 8));
        "WEBP"u8.CopyTo(data.AsSpan(8, 4));
        "VP8L"u8.CopyTo(data.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16, 4), 5);
        data[20] = 0x2F;
        uint bits = (uint)((width - 1) | ((height - 1) << 14));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(21, 4), bits);
        return data;
    }

    private static byte[] BuildWebpVp8X(int width = 8, int height = 6, string secondFourCc = "VP8 ", uint secondChunkSize = 10, bool includePadding = true)
    {
        int paddedSecond = (int)secondChunkSize + (includePadding ? ((int)secondChunkSize & 1) : 0);
        byte[] data = new byte[12 + 18 + 8 + paddedSecond];
        "RIFF"u8.CopyTo(data.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4, 4), (uint)(data.Length - 8));
        "WEBP"u8.CopyTo(data.AsSpan(8, 4));
        "VP8X"u8.CopyTo(data.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16, 4), 10);

        int wm1 = width - 1;
        int hm1 = height - 1;
        data[24] = (byte)(wm1 & 0xFF);
        data[25] = (byte)((wm1 >> 8) & 0xFF);
        data[26] = (byte)((wm1 >> 16) & 0xFF);
        data[27] = (byte)(hm1 & 0xFF);
        data[28] = (byte)((hm1 >> 8) & 0xFF);
        data[29] = (byte)((hm1 >> 16) & 0xFF);

        Encoding.ASCII.GetBytes(secondFourCc).CopyTo(data, 30);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(34, 4), secondChunkSize);
        if (secondFourCc == "VP8 " && secondChunkSize >= 10)
        {
            data[41] = 0x9D;
            data[42] = 0x01;
            data[43] = 0x2A;
        }

        return data;
    }

    #region BinaryImageInspector Round 4 Boundaries

    [Fact]
    public void BinaryImageInspector_PolicyFilenamesAndMagicShortPayloads_EnforcesStrictBoundaries()
    {
        var validPng = BuildMinimalPng();

        BinaryImageInspector.Inspect(validPng, originalFileName: "   ").IsSuccess.Should().BeTrue();
        BinaryImageInspector.Inspect(validPng, originalFileName: "avatar_no_ext").IsSuccess.Should().BeTrue();
        BinaryImageInspector.Inspect(validPng, originalFileName: "evil.SVG   ").Error.Code.Should().Be("ImageSecurity.ForbiddenExtension");
        BinaryImageInspector.Inspect(validPng, originalFileName: "evil\0.png").Error.Code.Should().Be("ImageSecurity.ForbiddenExtension");

        var exactPolicy = new ImageSecurityPolicy { MaxBytes = validPng.Length, MaxWidthPx = 1, MaxHeightPx = 1, MaxTotalPixels = 1 };
        var okExact = BinaryImageInspector.Inspect(validPng, exactPolicy, "ok.png");
        okExact.IsSuccess.Should().BeTrue();
        okExact.Value.WidthPx.Should().Be(1);
        okExact.Value.HeightPx.Should().Be(1);
        okExact.Value.ByteSize.Should().Be(validPng.Length);
        okExact.Value.Sha256Hex.Length.Should().Be(64);

        BinaryImageInspector.Inspect(validPng, new ImageSecurityPolicy { MaxBytes = 0, MaxWidthPx = 10, MaxHeightPx = 10, MaxTotalPixels = 100 }).Error.Code.Should().Be("ImageSecurity.InvalidPolicy");
        BinaryImageInspector.Inspect(validPng, new ImageSecurityPolicy { MaxBytes = 1000, MaxWidthPx = 0, MaxHeightPx = 10, MaxTotalPixels = 100 }).Error.Code.Should().Be("ImageSecurity.InvalidPolicy");
        BinaryImageInspector.Inspect(validPng, new ImageSecurityPolicy { MaxBytes = 1000, MaxWidthPx = 10, MaxHeightPx = 0, MaxTotalPixels = 100 }).Error.Code.Should().Be("ImageSecurity.InvalidPolicy");
        BinaryImageInspector.Inspect(validPng, new ImageSecurityPolicy { MaxBytes = 1000, MaxWidthPx = 10, MaxHeightPx = 10, MaxTotalPixels = 0 }).Error.Code.Should().Be("ImageSecurity.InvalidPolicy");
        BinaryImageInspector.Inspect(validPng, new ImageSecurityPolicy { MaxBytes = validPng.Length - 1, MaxWidthPx = 10, MaxHeightPx = 10, MaxTotalPixels = 100 }).Error.Code.Should().Be("ImageSecurity.PayloadTooLarge");

        BinaryImageInspector.Inspect([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A]).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect("GIF89"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect("RIFF\x10\0\0\0WEB"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect("RIFF\x10\0\0\0AVI "u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect([0xFF, 0xD8, 0xFF, 0xE0]).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
    }

    [Fact]
    public void BinaryImageInspector_PngColorBitDepthsChunksAndMalformedBoundaries_EnforcesSpec()
    {
        (byte Color, byte Depth, byte Interlace)[] validCombos =
        [
            (0, 1, 0), (0, 2, 0), (0, 4, 0), (0, 8, 1), (0, 16, 0),
            (2, 8, 0), (2, 16, 1),
            (3, 1, 0), (3, 2, 0), (3, 4, 0), (3, 8, 1),
            (4, 8, 0), (4, 16, 0),
            (6, 8, 0), (6, 16, 1),
        ];

        foreach (var (color, depth, interlace) in validCombos)
        {
            var png = BuildMinimalPng(width: 2, height: 3, bitDepth: depth, colorType: color, interlace: interlace,
                extraChunkType: "tEXt"u8.ToArray(), extraChunkData: "ok"u8.ToArray());
            var res = BinaryImageInspector.Inspect(png);
            res.IsSuccess.Should().BeTrue($"color={color}, depth={depth}, interlace={interlace}");
            res.Value.MimeType.Should().Be("image/png");
        }

        (byte Color, byte Depth, byte Comp, byte Filter, byte Interlace)[] invalidHeaders =
        [
            (0, 3, 0, 0, 0),
            (1, 8, 0, 0, 0),
            (2, 4, 0, 0, 0),
            (3, 16, 0, 0, 0),
            (4, 4, 0, 0, 0),
            (6, 4, 0, 0, 0),
            (2, 8, 1, 0, 0),
            (2, 8, 0, 1, 0),
            (2, 8, 0, 0, 2),
        ];

        foreach (var (color, depth, comp, filter, interlace) in invalidHeaders)
        {
            var badPng = BuildMinimalPng(bitDepth: depth, colorType: color, compression: comp, filter: filter, interlace: interlace);
            BinaryImageInspector.Inspect(badPng).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        }

        BinaryImageInspector.Inspect(BuildMinimalPng(width: 0, height: 2)).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalPng(width: 2, height: 0)).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalPng(width: 11, height: 1), new ImageSecurityPolicy { MaxBytes = 10000, MaxWidthPx = 10, MaxHeightPx = 10, MaxTotalPixels = 100 }).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalPng(width: 1, height: 11), new ImageSecurityPolicy { MaxBytes = 10000, MaxWidthPx = 10, MaxHeightPx = 10, MaxTotalPixels = 100 }).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalPng(width: 8, height: 8), new ImageSecurityPolicy { MaxBytes = 10000, MaxWidthPx = 10, MaxHeightPx = 10, MaxTotalPixels = 63 }).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");

        var min56 = new byte[56];
        BuildMinimalPng().AsSpan(0, 56).CopyTo(min56);
        BinaryImageInspector.Inspect(min56).Error.Code.Should().Be("ImageSecurity.MalformedPng");

        BinaryImageInspector.Inspect(BuildMinimalPng(overrideIhdrLen: 12)).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(customIhdrTag: "ABCD"u8.ToArray())).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "IHDR"u8.ToArray(), extraChunkData: new byte[13])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: [0x40, 0x41, 0x41, 0x41])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: [0x5B, 0x41, 0x41, 0x41])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: [0x60, 0x61, 0x61, 0x61])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: [0x7B, 0x61, 0x61, 0x61])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(customIdatData: [])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(includeIdat: false)).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(customIendData: [1])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(includeIend: false)).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(trailingAfterIend: [0, 1])).Error.Code.Should().Be("ImageSecurity.MalformedPng");

        var missingIendTrunc = new byte[BuildMinimalPng(includeIend: false).Length + 11];
        BuildMinimalPng(includeIend: false).CopyTo(missingIendTrunc, 0);
        BinaryImageInspector.Inspect(missingIendTrunc).Error.Code.Should().Be("ImageSecurity.MalformedPng");

        var overflowPng = BuildMinimalPng();
        BinaryPrimitives.WriteUInt32BigEndian(overflowPng.AsSpan(33, 4), (uint)(overflowPng.Length - 33 - 12 + 1));
        BinaryImageInspector.Inspect(overflowPng).Error.Code.Should().Be("ImageSecurity.MalformedPng");
    }

    [Fact]
    public void BinaryImageInspector_JpegMarkersScanStuffingAndMalformedBoundaries_EnforcesSpec()
    {
        byte[] prefix = [0xFF, 0xFF, 0x01, 0xFF, 0xD0, 0xFF, 0xD7, 0xFF, 0xE0, 0x00, 0x02];
        byte[] entropy = [0x11, 0xFF, 0x00, 0x22, 0xFF, 0xD3, 0xFF, 0xD7, 0x33];
        byte[] suffix = [0xFF, 0xFE, 0x00, 0x02];
        var validComplex = BuildMinimalJpeg(width: 24, height: 12, sofMarker: 0xC2, prefixSegments: prefix, entropyBytes: entropy, suffixBeforeEoi: suffix);
        var ok = BinaryImageInspector.Inspect(validComplex);
        ok.IsSuccess.Should().BeTrue();
        ok.Value.WidthPx.Should().Be(24);
        ok.Value.HeightPx.Should().Be(12);
        ok.Value.MimeType.Should().Be("image/jpeg");

        foreach (byte sof in new byte[] { 0xC0, 0xC1, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF })
        {
            BinaryImageInspector.Inspect(BuildMinimalJpeg(sofMarker: sof)).IsSuccess.Should().BeTrue($"SOF 0x{sof:X2}");
        }

        BinaryImageInspector.Inspect([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9])
            .Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        BinaryImageInspector.Inspect([0xFF, 0xD8, 0xFF, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9])
            .Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        BinaryImageInspector.Inspect([0xFF, 0xD8, 0xFF, 0xD8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9])
            .Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        BinaryImageInspector.Inspect([0xFF, 0xD8, 0xFF, 0xD9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9])
            .Error.Code.Should().Be("ImageSecurity.MissingJpegDimensions");

        byte[] sofOnly = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x04, 0x01, 0xFF, 0xD9, 0, 0, 0, 0, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(sofOnly).Error.Code.Should().Be("ImageSecurity.MissingJpegDimensions");

        BinaryImageInspector.Inspect(BuildMinimalJpeg(trailingAfterEoi: [0x00, 0xFF, 0xD9]))
            .Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        byte[] segLen1 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(segLen1).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        byte[] segSwallow = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(segSwallow).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        byte[] segOverflow = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(segOverflow).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        byte[] sofTrunc = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x01, 0x00, 0x01, 0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(sofTrunc).Error.Code.Should().Be("ImageSecurity.MalformedJpegSof");

        BinaryImageInspector.Inspect(BuildMinimalJpeg(width: 0, height: 1)).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");

        byte[] sosBeforeSof = [0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(sosBeforeSof).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        byte[] sosShort = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x04, 0x01, 0xFF, 0xDA, 0x00, 0x05, 0x01, 0x01, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(sosShort).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        byte[] sosSwallow = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x04, 0x01, 0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(sosSwallow).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
    }

    [Fact]
    public void BinaryImageInspector_GifAndWebpAndPolyglotBoundaries_EnforcesSpec()
    {
        var policy10 = new ImageSecurityPolicy { MaxBytes = 10000, MaxWidthPx = 10, MaxHeightPx = 10, MaxTotalPixels = 100 };

        var gif87 = BuildMinimalGif("GIF87a", 10, 10, hasGct: true, gctSizeCode: 1, includeExtension: true,
            frameLeft: 5, frameTop: 5, frameWidth: 5, frameHeight: 5, hasLct: true, lctSizeCode: 0, lzwMinCodeSize: 2);
        var okGif87 = BinaryImageInspector.Inspect(gif87, policy10);
        okGif87.IsSuccess.Should().BeTrue();
        okGif87.Value.MimeType.Should().Be("image/gif");

        var gifLzw12 = BuildMinimalGif("GIF89a", 4, 4, frameWidth: 4, frameHeight: 4, lzwMinCodeSize: 12);
        BinaryImageInspector.Inspect(gifLzw12).IsSuccess.Should().BeTrue();

        BinaryImageInspector.Inspect(new byte[] { (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 1, 0, 1, 0, 0, 0, 0, 0x3B })
            .Error.Code.Should().Be("ImageSecurity.MalformedGif");
        BinaryImageInspector.Inspect(BuildMinimalGif(logicalWidth: 0, logicalHeight: 2)).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalGif(includeFrame: false)).Error.Code.Should().Be("ImageSecurity.MalformedGif");
        BinaryImageInspector.Inspect(BuildMinimalGif(trailingAfterTrailer: [0x00, 0x3B])).Error.Code.Should().Be("ImageSecurity.MalformedGif");
        BinaryImageInspector.Inspect(BuildMinimalGif(frameWidth: 0, frameHeight: 2)).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalGif(logicalWidth: 10, logicalHeight: 10, frameLeft: 6, frameWidth: 5), policy10)
            .Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalGif(logicalWidth: 10, logicalHeight: 10, frameTop: 6, frameHeight: 5), policy10)
            .Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalGif(lzwMinCodeSize: 1)).Error.Code.Should().Be("ImageSecurity.MalformedGif");
        BinaryImageInspector.Inspect(BuildMinimalGif(lzwMinCodeSize: 13)).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        byte[] truncGct = [.. "GIF89a"u8, 1, 0, 1, 0, 0x80, 0, 0, 1, 2, 3, 4, 5, 0x3B];
        BinaryImageInspector.Inspect(truncGct).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        byte[] truncExt = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x21, 0xF9, 0x10, 0, 0, 0, 0x3B];
        BinaryImageInspector.Inspect(truncExt).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        byte[] badIntroducer = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x99, 0, 0, 0, 0, 0x3B];
        BinaryImageInspector.Inspect(badIntroducer).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        byte[] truncDesc = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x2C, 0, 0, 0, 0, 0x3B];
        BinaryImageInspector.Inspect(truncDesc).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        byte[] truncLct = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x80, 1, 2, 3, 4, 0x3B];
        BinaryImageInspector.Inspect(truncLct).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        byte[] missingLzw = [.. "GIF89a"u8, 1, 0, 1, 0, 0x00, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x00, 0x3B];
        BinaryImageInspector.Inspect(missingLzw).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        BinaryImageInspector.Inspect(BuildWebpVp8(16, 12, extraPayloadBytes: 0)).IsSuccess.Should().BeTrue();
        var vp8Odd = BinaryImageInspector.Inspect(BuildWebpVp8(16, 12, extraPayloadBytes: 1));
        vp8Odd.IsSuccess.Should().BeTrue();
        vp8Odd.Value.MimeType.Should().Be("image/webp");
        BinaryImageInspector.Inspect(BuildWebpVp8L(16, 12)).IsSuccess.Should().BeTrue();
        BinaryImageInspector.Inspect(BuildWebpVp8X(16, 12, "ANMF", 16)).IsSuccess.Should().BeTrue();
        BinaryImageInspector.Inspect(BuildWebpVp8X(16, 12, "VP8L", 5)).IsSuccess.Should().BeTrue();

        var badRiff = BuildWebpVp8();
        BinaryPrimitives.WriteUInt32LittleEndian(badRiff.AsSpan(4, 4), (uint)(badRiff.Length - 7));
        BinaryImageInspector.Inspect(badRiff).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        var overflowFirst = BuildWebpVp8();
        BinaryPrimitives.WriteUInt32LittleEndian(overflowFirst.AsSpan(16, 4), (uint)(overflowFirst.Length - 19));
        BinaryImageInspector.Inspect(overflowFirst).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        var badVp8X = BuildWebpVp8X();
        BinaryPrimitives.WriteUInt32LittleEndian(badVp8X.AsSpan(16, 4), 9);
        BinaryImageInspector.Inspect(badVp8X).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        var badVp8L = BuildWebpVp8L();
        badVp8L[20] = 0x00;
        BinaryImageInspector.Inspect(badVp8L).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        var badVp8Sig = BuildWebpVp8();
        badVp8Sig[23] = 0x00;
        BinaryImageInspector.Inspect(badVp8Sig).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        var badFourCc = BuildWebpVp8();
        "VP9 "u8.CopyTo(badFourCc.AsSpan(12, 4));
        BinaryImageInspector.Inspect(badFourCc).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        BinaryImageInspector.Inspect(BuildWebpVp8X(secondFourCc: "ICCP", secondChunkSize: 4)).Error.Code.Should().Be("ImageSecurity.MalformedWebP");
        BinaryImageInspector.Inspect(BuildWebpVp8X(secondFourCc: "ANMF", secondChunkSize: 0)).Error.Code.Should().Be("ImageSecurity.MalformedWebP");
        BinaryImageInspector.Inspect(BuildWebpVp8X(secondFourCc: "ICCP", secondChunkSize: 3, includePadding: false)).Error.Code.Should().Be("ImageSecurity.MalformedWebP");
        BinaryImageInspector.Inspect(BuildWebpVp8(0, 10)).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");

        BinaryImageInspector.Inspect("MZ123456"u8).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        BinaryImageInspector.Inspect("#!/bin/sh"u8).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        BinaryImageInspector.Inspect([0x7F, (byte)'E', (byte)'L', (byte)'F', 0, 0]).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        byte[] eocd = [0x50, 0x4B, 0x05, 0x06, 0, 0];
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: eocd)).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        byte[] peValidOffset = new byte[72];
        peValidOffset[0] = (byte)'M';
        peValidOffset[1] = (byte)'Z';
        peValidOffset[4] = (byte)'P';
        peValidOffset[5] = (byte)'E';
        BinaryPrimitives.WriteUInt32LittleEndian(peValidOffset.AsSpan(0x3C, 4), 4);
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: peValidOffset)).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        byte[] benignMz = new byte[72];
        benignMz[0] = (byte)'M';
        benignMz[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(benignMz.AsSpan(0x3C, 4), 3);
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: benignMz)).IsSuccess.Should().BeTrue();

        byte[] stubMz = new byte[72];
        stubMz[0] = (byte)'M';
        stubMz[1] = (byte)'Z';
        "THIS program"u8.CopyTo(stubMz.AsSpan(10));
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: stubMz)).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        foreach (string markup in new[] { "<SCRIPT", "<?PhP", "<HtMl", "<SvG", "<IfRaMe", "<!EnTiTy", "<!DoCtYpE", "JaVaScRiPt:" })
        {
            var poly = BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: Encoding.ASCII.GetBytes(markup));
            BinaryImageInspector.Inspect(poly).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        }
    }

    #endregion

    #region RsaKeyRing & RsaKeyRingProvider Round 4

    [Fact]
    public void RsaKeyRing_DisposedBeforeArgValidationAndLifecycleBoundaries_EnforcesAllInvariants()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
        using var rsa = RSA.Create(2048);
        string pem = ExportPkcs8Pem(rsa);

        Assert.Throws<ArgumentException>(() => new RsaKeyRing("  ", pem, clock));
        Assert.Throws<ArgumentException>(() => new RsaKeyRing("k1", "   ", clock));
        Assert.Throws<ArgumentException>(() => new RsaKeyRing("k1", "not-a-pem", clock));

        using var ring = new RsaKeyRing("k1", pem, clock);
        byte[] payload = "sign-payload"u8.ToArray();
        byte[] sig = ring.SignDataSha256(payload);
        ring.VerifyDataSha256(payload, sig).Should().BeTrue();
        ring.VerifyDataSha256("tampered"u8, sig).Should().BeFalse();

        // Register external public validation key with exact expiration, verify removal rules & expiry pruning via ExportPublicValidationKeys
        using var extRsa = RSA.Create(2048);
        string extPubPem = new string(PemEncoding.Write("PUBLIC KEY", extRsa.ExportSubjectPublicKeyInfo()));
        byte[] extPayload = "ext-check"u8.ToArray();
        byte[] extSig = extRsa.SignData(extPayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        ring.RegisterPublicValidationKeyPem("ext-expiring", extPubPem, clock.GetUtcNow().AddMinutes(5));
        ring.RemoveValidationKey("k1").Should().BeFalse();
        ring.RemoveValidationKey("does-not-exist").Should().BeFalse();
        ring.VerifyDataSha256(extPayload, extSig, "ext-expiring").Should().BeTrue();

        clock.Advance(TimeSpan.FromMinutes(5));
        ring.VerifyDataSha256(extPayload, extSig, "ext-expiring").Should().BeFalse();

        Assert.Throws<ArgumentException>(() => ring.RegisterRotatedKey("  ", default(RSAParameters)));
        Assert.Throws<ArgumentException>(() => ring.RegisterRotatedKey("k1", default(RSAParameters)));
        using var rsa2 = RSA.Create(2048);
        RSAParameters p2 = rsa2.ExportParameters(includePrivateParameters: true);
        try
        {
            ring.RegisterRotatedKey("k2", p2, previousKeyOverlapWindow: TimeSpan.Zero);
            ring.ActiveKeyId.Should().Be("k2");
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref p2);
        }

        ring.GenerateAndActivateKey("k3", 2048, TimeSpan.FromMinutes(10));
        ring.ActiveKeyId.Should().Be("k3");

        ring.Dispose();
        ring.Dispose();

        Assert.Throws<ObjectDisposedException>(() => _ = ring.ActiveKeyId);
        Assert.Throws<ObjectDisposedException>(() => ring.SignDataSha256([]));
        Assert.Throws<ObjectDisposedException>(() => ring.VerifyDataSha256([], []));
        Assert.Throws<ObjectDisposedException>(() => ring.GenerateAndActivateKey("   "));
        Assert.Throws<ObjectDisposedException>(() => ring.RegisterRotatedKey("   ", default(RSAParameters)));
        Assert.Throws<ObjectDisposedException>(() => ring.RegisterPublicValidationKeyPem("   ", ReadOnlySpan<char>.Empty));
        Assert.Throws<ObjectDisposedException>(() => ring.RemoveValidationKey("   "));
    }

    [Fact]
    public void RsaKeyRingProvider_HandleRetirementDisposalAndConcurrentLeases_DisposeOldNativeHandles()
    {
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        RSAParameters p1 = rsa1.ExportParameters(includePrivateParameters: true);
        RSAParameters p2 = rsa2.ExportParameters(includePrivateParameters: true);
        try
        {
            Assert.Throws<ArgumentNullException>(() => new RsaKeyRingProvider((RsaKeyRing)null!));

            using var provider = new RsaKeyRingProvider(new RsaKeyRing("kid-1", p1));
            provider.ActiveKeyId.Should().Be("kid-1");
            provider.KeyRing.Should().NotBeNull();

            var (kid1, handle1) = provider.GetActiveSigningKey();
            kid1.Should().Be("kid-1");
            var (usedKid1, sig1) = provider.SignDataWithActiveKeySha256("msg-1"u8);
            usedKid1.Should().Be("kid-1");
            provider.KeyRing.VerifyDataSha256("msg-1"u8, sig1, "kid-1").Should().BeTrue();

            // Rotating must retire & dispose old native RSA handle1 once refcount hits 0
            provider.RotateSigningKey("kid-2", p2, TimeSpan.FromMinutes(5));
            provider.ActiveKeyId.Should().Be("kid-2");
            Assert.Throws<ObjectDisposedException>(() => handle1.SignData("after-rotate"u8, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

            var (kid2, handle2) = provider.GetActiveSigningKey();
            kid2.Should().Be("kid-2");

            Parallel.For(0, 12, idx =>
            {
                var (k, s) = provider.SignDataWithActiveKeySha256(Encoding.UTF8.GetBytes($"p-{idx}"));
                provider.KeyRing.VerifyDataSha256(Encoding.UTF8.GetBytes($"p-{idx}"), s, k).Should().BeTrue();
            });

            provider.Dispose();
            provider.Dispose();

            Assert.Throws<ObjectDisposedException>(() => handle2.SignData("after-dispose"u8, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            Assert.Throws<ObjectDisposedException>(() => provider.GetActiveSigningKey());
            Assert.Throws<ObjectDisposedException>(() => provider.SignDataSha256("x"u8));
            Assert.Throws<ObjectDisposedException>(() => provider.SignDataWithActiveKeySha256("x"u8));
            Assert.Throws<ObjectDisposedException>(() => provider.RotateSigningKey("kid-3", p1));
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref p1);
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref p2);
        }
    }

    #endregion

    #region KeyRing, KeyLifecycleManager & LocalAesGcmKmsKeyWrappingProvider Round 4

    [Fact]
    public async Task KeyRing_InFlightInvalidateAllAndCapacityAndExpiryBoundaries_MaintainInvariants()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 8, 1, 10, 0, 0, TimeSpan.Zero));
        var inner = new InMemoryKeyStore();
        var store = new InterceptingKeyStore(inner);

        var keyId = new KeyIdentifier("enc-main");
        var metaV1 = new KeyMetadata(keyId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM",
            clock.GetUtcNow().AddMinutes(-10), clock.GetUtcNow().AddSeconds(10));
        await inner.SaveKeyAsync(new CryptographicKey(metaV1, SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(10) }, revocationNotifier: null, timeProvider: clock)
        {
            MaxCacheCapacity = 2,
        };

        bool invalidatedOnce = false;
        store.OnAfterListMetadata = () =>
        {
            if (!invalidatedOnce)
            {
                invalidatedOnce = true;
                ring.InvalidateAll();
            }
        };

        var res1 = await ring.GetActiveKeyAsync(KeyPurpose.Encryption);
        res1.IsSuccess.Should().BeTrue();
        res1.Value.Dispose();

        ring.ActiveKeyCacheCount.Should().Be(0);
        ring.InvalidateAll();
        ring.KeyCacheCount.Should().Be(0);
        store.OnAfterListMetadata = null;

        bool invalidatedGetKey = false;
        store.OnAfterGetKey = () =>
        {
            if (!invalidatedGetKey)
            {
                invalidatedGetKey = true;
                ring.InvalidateAll();
            }
        };

        var res2 = await ring.GetKeyAsync(keyId, new KeyVersion(1));
        res2.IsSuccess.Should().BeTrue();
        res2.Value.Dispose();
        ring.InvalidateKey(keyId, new KeyVersion(1));
        ring.KeyCacheCount.Should().Be(0);
        store.OnAfterGetKey = null;

        var res3 = await ring.GetActiveKeyAsync(KeyPurpose.Encryption);
        res3.IsSuccess.Should().BeTrue();
        res3.Value.Dispose();

        ring.ActiveKeyCacheCount.Should().Be(1);
        ring.KeyCacheCount.Should().Be(1);

        clock.Advance(TimeSpan.FromSeconds(10));
        var expiredActive = await ring.GetActiveKeyAsync(KeyPurpose.Encryption);
        expiredActive.IsFailure.Should().BeTrue();

        var k2 = new KeyIdentifier("enc-2");
        var k3 = new KeyIdentifier("enc-3");
        var k4 = new KeyIdentifier("enc-4");
        await inner.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(k2, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), clock.GetUtcNow().AddMinutes(10)),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await inner.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(k3, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), clock.GetUtcNow().AddMinutes(10)),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await inner.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(k4, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), clock.GetUtcNow().AddMinutes(10)),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        (await ring.GetKeyAsync(k2, KeyVersion.Initial)).Value.Dispose();
        (await ring.GetKeyAsync(k3, KeyVersion.Initial)).Value.Dispose();
        (await ring.GetKeyAsync(k4, KeyVersion.Initial)).Value.Dispose();
        ring.KeyCacheCount.Should().BeLessThanOrEqualTo(2);
    }

    [Fact]
    public async Task KeyLifecycleManager_MultipleActiveVersionsAndGracePeriod_RotatesCleanly()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new InMemoryKeyStore();
        var keyId = new KeyIdentifier("multi-key");

        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(keyId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), null),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));
        await store.SaveKeyAsync(new CryptographicKey(
            new KeyMetadata(keyId, new KeyVersion(2), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow(), null),
            SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))));

        using var lifecycle = new KeyLifecycleManager(store, null, false, null, null, clock);
        var rotated = await lifecycle.RotateKeyAsync(KeyPurpose.Encryption, validityPeriod: TimeSpan.FromDays(30));
        rotated.IsSuccess.Should().BeTrue();
        rotated.Value.Metadata.Version.Value.Should().Be(3);
        rotated.Value.Metadata.ExpiresAtUtc.Should().Be(clock.GetUtcNow().AddDays(30));
        rotated.Value.Dispose();
    }

    [Fact]
    public async Task LocalAesGcmKmsKeyWrappingProvider_DisposedAndBoundaries_EnforceContract()
    {
        Assert.Throws<ArgumentException>(() => new LocalAesGcmKmsKeyWrappingProvider(new byte[31]));
        byte[] kek1 = RandomNumberGenerator.GetBytes(32);
        byte[] kek2 = RandomNumberGenerator.GetBytes(32);

        using var provider = new LocalAesGcmKmsKeyWrappingProvider(kek1, requireAssociatedData: true);

        (await provider.WrapKeyAsync(ReadOnlyMemory<byte>.Empty, "aad"u8.ToArray())).Error.Code.Should().Be("Security.InvalidKey");
        (await provider.WrapKeyAsync("secret-key-32-bytes-long-padding"u8.ToArray(), ReadOnlyMemory<byte>.Empty))
            .Error.Code.Should().Be("Security.AssociatedDataMismatch");
        (await provider.UnwrapKeyAsync(new byte[10], "aad"u8.ToArray())).Error.Code.Should().Be("Security.InvalidCiphertext");

        byte[] wrapped = (await provider.WrapKeyAsync("dek-material-1234"u8.ToArray(), "tenant-1"u8.ToArray())).Value;

        byte[] badVer = (byte[])wrapped.Clone();
        badVer[0] = 0x02;
        (await provider.UnwrapKeyAsync(badVer, "tenant-1"u8.ToArray())).IsFailure.Should().BeTrue();
        (await provider.UnwrapKeyAsync(wrapped, "tenant-2"u8.ToArray())).IsFailure.Should().BeTrue();

        provider.RotateKek(kek2);
        (await provider.UnwrapKeyAsync(wrapped, "tenant-1"u8.ToArray())).IsFailure.Should().BeTrue();
        byte[] wrapped2 = (await provider.WrapKeyAsync("dek-material-5678"u8.ToArray(), "tenant-1"u8.ToArray())).Value;
        using var unwrapped = (await provider.UnwrapKeyAsync(wrapped2, "tenant-1"u8.ToArray())).Value;
        unwrapped.Span.ToArray().Should().Equal("dek-material-5678"u8.ToArray());

        provider.Dispose();
        provider.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await provider.WrapKeyAsync(ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await provider.UnwrapKeyAsync(ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty));
        Assert.Throws<ObjectDisposedException>(() => provider.RotateKek(new byte[32]));
    }

    #endregion

    #region PciDataGuard Round 4 Boundaries

    [Fact]
    public void PciDataGuard_BoundaryPanLengthsSeparatorsAndTrackSentinels_RedactPrecisely()
    {
        string valid19 = "4444444444444444442";
        PciDataGuard.ValidateNoCardholderData(valid19).IsFailure.Should().BeTrue();
        PciDataGuard.RedactPanSequences($"pan={valid19}").Should().Be("pan=[REDACTED-PAN]");

        string digits20 = "44444444444444444420";
        PciDataGuard.ValidateNoCardholderData(digits20).IsSuccess.Should().BeTrue();
        PciDataGuard.RedactPanSequences($"id={digits20}").Should().Be($"id={digits20}");

        PciDataGuard.RedactPanSequences("card=4111-1111-1111-1111-abc").Should().Be("card=[REDACTED-PAN]-abc");
        PciDataGuard.RedactPanSequences("card=4111-1111-1111-1111--end").Should().Be("card=[REDACTED-PAN]--end");

        PciDataGuard.ContainsTrackData("%B411111111111^DOE/J").Should().BeTrue();
        PciDataGuard.ContainsTrackData("%b411111111111^DOE/J?").Should().BeTrue();
        PciDataGuard.ContainsTrackData("%B41111111111^DOE/J").Should().BeFalse();
        PciDataGuard.ContainsTrackData("padding123456%B").Should().BeFalse();

        PciDataGuard.RedactPanSequences(";4111111111111111=2512101?9999").Should().Be("[REDACTED-PAN]9999");

        PciDataGuard.RedactPanSequences("4111-1111-1111-1112,4111-1111-1111-1111")
            .Should().Be("4111-1111-1111-1112,[REDACTED-PAN]");
    }

    #endregion

    #region Secrets, Serialization & EncryptionEngines Round 4

    [Fact]
    public void VersionedAesGcmSecretProtector_CanonicalBase64UrlAndEngines_CoverRemainingContracts()
    {
        CanonicalBase64Url.HasNonCanonicalPaddingBits("AE".AsSpan()).Should().BeTrue();
        Assert.Throws<FormatException>(() => CanonicalBase64Url.DecodeStrict("AE".AsSpan()));

        var opts = new VersionedSecretProtectorOptions
        {
            ActiveKeyVersion = 2,
            MinimumDecryptionKeyVersion = 1,
        };
        opts.MasterKeys[2] = RandomNumberGenerator.GetBytes(32);
        opts.MasterKeys[1] = RandomNumberGenerator.GetBytes(32);

        using var protector = new VersionedAesGcmSecretProtector(opts);
        var badPurpose = protector.Protect("abc"u8, "   ", "ctx"u8);
        badPurpose.IsFailure.Should().BeTrue();
        badPurpose.Error.Code.Should().Be("Security.PolicyViolation");

        var envV2 = protector.Protect("hello"u8, "p1", "ctx"u8);
        envV2.IsSuccess.Should().BeTrue();

        protector.UnprotectFromBytes("WRONG.v1.abc"u8, "p1", "ctx"u8).IsFailure.Should().BeTrue();

        byte[] k3 = RandomNumberGenerator.GetBytes(32);
        protector.RotateMasterKey(3, k3, purgeRetiredKeys: true);
        var afterRetire = protector.Unprotect(envV2.Value.Ciphertext, "p1", "ctx"u8);
        afterRetire.IsFailure.Should().BeTrue();
        afterRetire.Error.Message.Should().Contain("'2'");

        // Pre-staged future key overwritten in-place by RotateMasterKey
        byte[] k4a = RandomNumberGenerator.GetBytes(32);
        byte[] k4b = RandomNumberGenerator.GetBytes(32);
        var optsPrestage = new VersionedSecretProtectorOptions { ActiveKeyVersion = 1, MinimumDecryptionKeyVersion = 1 };
        optsPrestage.MasterKeys[1] = RandomNumberGenerator.GetBytes(32);
        optsPrestage.MasterKeys[4] = k4a;
        using var protectorPre = new VersionedAesGcmSecretProtector(optsPrestage);
        protectorPre.RotateMasterKey(4, k4b, purgeRetiredKeys: false);
        protectorPre.ActiveKeyVersion.Should().Be(4);

        protector.Dispose();
        protector.Dispose();
        Assert.Throws<ObjectDisposedException>(() => protector.Protect("a"u8, " ", "ctx"u8));
        Assert.Throws<ObjectDisposedException>(() => protector.UnprotectFromBytes("bad"u8, " ", "ctx"u8));
        Assert.Throws<ObjectDisposedException>(() => protector.RotateMasterKey(99, new byte[32]));

        // EncryptionEngines: caller-visible destination zeroing on auth-tag failure & empty plaintext roundtrip
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var aes = AesGcmEncryptionEngine.Shared;
        var encAesEmpty = aes.Encrypt(ReadOnlySpan<byte>.Empty, key, "aad"u8).Value;
        aes.Decrypt(encAesEmpty.Ciphertext.Span, key, encAesEmpty.Nonce.Span, encAesEmpty.Tag.Span, "aad"u8, Span<byte>.Empty, out int aesEmptyLen).IsSuccess.Should().BeTrue();
        aesEmptyLen.Should().Be(0);

        var encAes = aes.Encrypt("payload-123"u8, key, "aad"u8).Value;
        byte[] badTagAes = new byte[16];
        byte[] callerDestAes = new byte[encAes.Ciphertext.Length];
        callerDestAes.AsSpan().Fill(0xAA);
        aes.Decrypt(encAes.Ciphertext.Span, key, encAes.Nonce.Span, badTagAes, "aad"u8, callerDestAes, out _).IsFailure.Should().BeTrue();
        callerDestAes.Should().AllSatisfy(b => b.Should().Be(0));

        if (ChaCha20Poly1305EncryptionEngine.IsSupported)
        {
            var chacha = ChaCha20Poly1305EncryptionEngine.Shared;
            var encCcEmpty = chacha.Encrypt(ReadOnlySpan<byte>.Empty, key, "aad"u8).Value;
            chacha.Decrypt(encCcEmpty.Ciphertext.Span, key, encCcEmpty.Nonce.Span, encCcEmpty.Tag.Span, "aad"u8, Span<byte>.Empty, out int ccEmptyLen).IsSuccess.Should().BeTrue();
            ccEmptyLen.Should().Be(0);

            var encCc = chacha.Encrypt("payload-456"u8, key, "aad"u8).Value;
            byte[] badTagCc = new byte[16];
            byte[] callerDestCc = new byte[encCc.Ciphertext.Length];
            callerDestCc.AsSpan().Fill(0xBB);
            chacha.Decrypt(encCc.Ciphertext.Span, key, encCc.Nonce.Span, badTagCc, "aad"u8, callerDestCc, out _).IsFailure.Should().BeTrue();
            callerDestCc.Should().AllSatisfy(b => b.Should().Be(0));
        }

        var validEnv = new SecurityEnvelope(
            2,
            AeadAlgorithm.Aes256Gcm,
            new KeyIdentifier("key-1"),
            KeyVersion.Initial,
            new byte[12],
            new byte[16],
            "cipher"u8.ToArray(),
            "aad"u8.ToArray());

        byte[] raw = BinarySecurityEnvelopeSerializer.Shared.Serialize(validEnv);
        BinarySecurityEnvelopeSerializer.Shared.TrySerialize(validEnv, new byte[raw.Length - 1], out _).Should().BeFalse();
        BinarySecurityEnvelopeSerializer.Shared.Deserialize(raw).IsSuccess.Should().BeTrue();

        for (int len = 0; len < raw.Length; len++)
        {
            BinarySecurityEnvelopeSerializer.Shared.Deserialize(raw.AsSpan(0, len)).IsFailure.Should().BeTrue();
        }

        BinarySecurityEnvelopeSerializer.Shared.Deserialize([.. raw, 0x00]).IsFailure.Should().BeTrue();

        byte[] src = [1, 2, 3, 4];
        using var sb = SecretBuffer.FromSpan(src);
        src[0] = 99;
        sb.Span.ToArray().Should().Equal(1, 2, 3, 4);
        sb.Dispose();
        sb.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = sb.Span.Length);
    }

    #endregion

    #region MakerCheckerGrantValidator Round 4

    [Fact]
    public async Task MakerCheckerGrantValidator_AllPrincipalBoundsReplayAndDisposedGuards_EnforceContract()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
        using var validator = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32), clock);

        Guid approver = Guid.NewGuid();
        Guid actor = Guid.NewGuid();
        Guid company = Guid.NewGuid();

        validator.IssueGrant(approver, approver, company, "pay").Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");
        validator.IssueGrant(approver, actor, Guid.Empty, "pay").Error.Code.Should().Be("MakerChecker.InvalidCompany");
        validator.IssueGrant(approver, Guid.Empty, company, "pay").Error.Code.Should().Be("MakerChecker.InvalidActor");
        validator.IssueGrant(approver, actor, company, "bad|scope").Error.Code.Should().Be("MakerChecker.InvalidScope");
        validator.IssueGrant(approver, actor, company, "pay", "bad|res", ValidSha256Hex).Error.Code.Should().Be("MakerChecker.InvalidTargetResource");
        validator.IssueGrant(approver, actor, company, "pay", "res-1", new string('a', 63)).Error.Code.Should().Be("MakerChecker.InvalidPayloadHash");
        validator.IssueGrant(approver, actor, company, "pay", "res-1", new string('g', 64)).Error.Code.Should().Be("MakerChecker.InvalidPayloadHash");

        var issuedRes = validator.IssueGrant("maker-1", "checker-1", "order:approve", "order-42", ValidSha256Hex.ToUpperInvariant(), TimeSpan.FromMinutes(2));
        issuedRes.IsSuccess.Should().BeTrue();

        (await validator.ValidateGrantAsync(issuedRes.Value, "maker-1", "order:approve", "order-99", ValidSha256Hex)).IsFailure.Should().BeTrue();
        (await validator.ValidateGrantAsync(issuedRes.Value, "maker-1", "order:approve", "order-42", new string('b', 64))).IsFailure.Should().BeTrue();
        (await validator.ValidateGrantAsync(issuedRes.Value, "maker-1", "order:approve", "order-42", ValidSha256Hex.ToUpperInvariant())).IsSuccess.Should().BeTrue();
        (await validator.ValidateGrantAsync(issuedRes.Value, "maker-1", "order:approve", "order-42", ValidSha256Hex))
            .Error.Code.Should().Be("MakerChecker.GrantReplayed");

        var expiring = validator.IssueGrant(approver, actor, company, "wire", TimeSpan.FromMinutes(5)).Value;
        clock.Advance(TimeSpan.FromMinutes(5));
        clock.Advance(TimeSpan.FromSeconds(1));
        (await validator.ValidateAsync(expiring, actor, company, "wire")).Error.Code.Should().Be("MakerChecker.GrantExpired");

        validator.Dispose();
        validator.Dispose();
        Assert.Throws<ObjectDisposedException>(() => validator.IssueGrant(approver, actor, company, "wire"));
        Assert.Throws<ObjectDisposedException>(() => validator.IssueGrant("m", "c", "s", "r", ValidSha256Hex));
        Assert.Throws<ObjectDisposedException>(() => validator.Validate(expiring.AsSpan(), actor, company, "wire"));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await validator.ValidateGrantAsync(issuedRes.Value, "maker-1", "order:approve", "order-42", ValidSha256Hex));
    }

    #endregion

    #region Passwords, Tokens & DI Round 4

    [Fact]
    public void PasswordHashers_ParameterBoundariesNeedsRehashAndTelemetry_EnforceContract()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(iterations: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(iterations: 11));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(memorySizeKb: 1023));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(memorySizeKb: 65537));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(parallelism: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(parallelism: 17));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(saltSizeBytes: 7));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LegacyPbkdf2PasswordHasher(saltSizeBytes: 65));

        var minLegacy = new LegacyPbkdf2PasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1, saltSizeBytes: 8);
        var maxLegacy = new LegacyPbkdf2PasswordHasher(memorySizeKb: 65536, iterations: 10, parallelism: 16, saltSizeBytes: 64);
        string minHash = minLegacy.HashPassword("pw-1");
        minLegacy.NeedsRehash(minHash).Should().BeFalse();
        minLegacy.NeedsRehash("   ").Should().BeTrue();
        minLegacy.NeedsRehash("$argon2id$v=19$m=1024,t=1,p=1$abc$def").Should().BeTrue();
        minLegacy.NeedsRehash("$legacy-pbkdf2$v=19$m=1024,t=1,p=1$abc").Should().BeTrue();
        minLegacy.NeedsRehash("$legacy-pbkdf2$v=19$m=bad,t=1,p=1$abc$def").Should().BeTrue();
        minLegacy.NeedsRehash("$legacy-pbkdf2$v=19$m=2048,t=1,p=1$abc$def").Should().BeTrue();
        minLegacy.NeedsRehash("$legacy-pbkdf2$v=19$m=1024,t=2,p=1$abc$def").Should().BeTrue();
        minLegacy.NeedsRehash("$legacy-pbkdf2$v=19$m=1024,t=1,p=2$abc$def").Should().BeTrue();
        maxLegacy.VerifyPassword("pw-1", minHash).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        var pbkdf2 = new Pbkdf2PasswordHasher(iterations: 10000, saltSizeBytes: 8, derivedKeySizeBytes: 16);
        string validLowPbkdf2 = pbkdf2.HashPassword("pw-2");
        pbkdf2.VerifyPassword("pw-2", validLowPbkdf2).Should().Be(PasswordVerificationResult.Success);
        pbkdf2.VerifyPassword("pw-2", $"$pbkdf2-sha512$i=10000$s={new string('A', 10)}${new string('A', 24)}").Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("pw-2", $"$pbkdf2-sha512$i=10000$s={new string('A', 129)}${new string('A', 24)}").Should().Be(PasswordVerificationResult.Failed);
        string sixtyFiveBytesB64 = Convert.ToBase64String(new byte[65]);
        pbkdf2.VerifyPassword("pw-2", $"$pbkdf2-sha512$i=10000$s={sixtyFiveBytesB64}${Convert.ToBase64String(new byte[16])}").Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("pw-2", $"$pbkdf2-sha512$i=10000$s={Convert.ToBase64String(new byte[8])}${sixtyFiveBytesB64}").Should().Be(PasswordVerificationResult.Failed);

        using var aLow = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1, saltSizeBytes: 8);
        using var aHigh = new Argon2idPasswordHasher(memorySizeKb: 2048, iterations: 2, parallelism: 1);
        string hLow = aLow.HashPassword("arg-pw");
        var observedResults = new List<string?>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (inst, l) =>
        {
            if (inst.Meter.Name.StartsWith("EricksonLopez.Security", StringComparison.Ordinal))
            {
                l.EnableMeasurementEvents(inst);
            }
        };
        listener.SetMeasurementEventCallback<long>((inst, _, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == SecurityActivitySource.TagResult)
                {
                    observedResults.Add(tag.Value?.ToString());
                }
            }
        });
        listener.Start();

        aLow.VerifyPassword("arg-pw", hLow).Should().Be(PasswordVerificationResult.Success);
        aHigh.VerifyPassword("arg-pw", hLow).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        aLow.VerifyPassword("wrong", hLow).Should().Be(PasswordVerificationResult.Failed);
        observedResults.Should().Contain(["success", "rehash_needed", "failure"]);
    }

    [Fact]
    public async Task TokensAndDi_ValidationBoundariesStreamReplayDisposalAndRegistration_EnforceContract()
    {
        var apiKeyStore = new EmptyApiKeyStore();
        var valDefault = new ApiKeyValidator(apiKeyStore, expectedPrefix: "sk_live");
        (await valDefault.ValidateApiKeyAsync("sk_livebad")).IsFailure.Should().BeTrue();
        (await valDefault.ValidateApiKeyAsync("sk_live_\x7f")).IsFailure.Should().BeTrue();
        (await valDefault.ValidateApiKeyAsync("sk_live_\u0080")).IsFailure.Should().BeTrue();
        (await valDefault.ValidateApiKeyAsync("sk_live__abc.secret")).IsFailure.Should().BeTrue();
        (await valDefault.ValidateApiKeyAsync("sk_live_abc_.secret")).IsFailure.Should().BeTrue();
        (await valDefault.ValidateApiKeyAsync("sk_live_a__b.secret")).IsFailure.Should().BeTrue();

        var hasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        string h84 = hasher.HashToken(new string('a', 84));
        string h85 = hasher.HashToken(new string('a', 85));
        hasher.VerifyToken(new string('a', 84), h84).Should().BeTrue();
        hasher.VerifyToken(new string('a', 85), h85).Should().BeTrue();
        hasher.VerifyToken("a", "00" + new string('z', 62)).Should().BeFalse();
        hasher.VerifyToken("a", new string('z', 62) + "00").Should().BeFalse();
        hasher.VerifyToken("a", "/:@G`g" + new string('0', 58)).Should().BeFalse();

        byte[] samePepper = new byte[32];
        samePepper.AsSpan().Fill(0x42);
        var hmacOpts = new VersionedCredentialHmacOptions { ActivePepperVersion = 1 };
        hmacOpts.PepperKeys[2] = (byte[])samePepper.Clone();
        hmacOpts.PepperKeys[1] = (byte[])samePepper.Clone();
        using var hmacSvc = new VersionedCredentialHmacService(hmacOpts);
        string mac1 = hmacSvc.ComputeHmac("purpose", "value", pepperVersion: 1);
        string mac2 = hmacSvc.ComputeHmac("purpose", "value", pepperVersion: 2);
        mac1.Should().NotBe(mac2);
        hmacSvc.VerifyHmac("purpose", "   ", mac1).Should().BeFalse();
        hmacSvc.VerifyHmac("purpose", "value", new string('a', 63)).Should().BeFalse();

        var c1 = hmacSvc.IssueServiceCredential("svc_app");
        var c2 = hmacSvc.IssueServiceCredential("svc_app");
        c1.ToString().Should().NotBe(c2.ToString());

        hmacSvc.Dispose();
        hmacSvc.Dispose();
        Assert.Throws<ObjectDisposedException>(() => hmacSvc.VerifyBackupCode("1234", mac1));
        Assert.Throws<ObjectDisposedException>(() => hmacSvc.IssueServiceCredential("svc_app"));

        var evalOpts = new VersionedCredentialHmacOptions { ActivePepperVersion = 1 };
        evalOpts.PepperKeys[1] = RandomNumberGenerator.GetBytes(32);
        using var evalSvc = new VersionedCredentialHmacService(evalOpts);
        var evaluator = new ServiceCredentialEvaluator(evalSvc);

        string validRawKey = "ohk_live_Ab12Cd34_0123456789abcdefghijklmnopqrstuvwxyzABCD_12";
        string validHmac = evalSvc.ComputeServiceCredentialHmac(validRawKey, pepperVersion: 1);
        var rec = new ServiceCredentialRecord(
            CredentialId: "cred-1",
            PrincipalId: "sp-1",
            KeyPrefix: "ohk_live_Ab12Cd34",
            SecretHmacHex: validHmac,
            PepperVersion: 1,
            ExpiresAtUtc: new DateTimeOffset(2027, 9, 1, 12, 0, 0, TimeSpan.Zero),
            GraceUntilUtc: null,
            IsRevoked: false,
            AllowedCidrs: ["192.168.1.0/24", "::ffff:10.0.0.0/104"]);

        evaluator.Evaluate($" {new string('a', 42)} ".AsSpan(), rec).IsFailure.Should().BeTrue();
        evaluator.Evaluate($"sk__01234567_{new string('a', 35)}".AsSpan(), rec).IsFailure.Should().BeTrue();
        evaluator.Evaluate(validRawKey.AsSpan(), rec, "::ffff:10.0.0.5").IsSuccess.Should().BeTrue();

        byte[] largeBody = new byte[9000];
        for (int i = 0; i < largeBody.Length; i++)
        {
            largeBody[i] = (byte)('A' + (i % 26));
        }

        var innerStream = new NonSeekableStream(largeBody);
        var originalContent = new StreamContent(innerStream);
        originalContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        int calls = 0;
        var seenPayloads = new List<byte[]>();
        var seenContentTypes = new List<string?>();
        var innerHandler = new TrackingReplayHandler(async (req, _) =>
        {
            int c = Interlocked.Increment(ref calls);
            var s = await req.Content!.ReadAsStreamAsync();
            s.CanWrite.Should().BeFalse();
            using var ms = new MemoryStream();
            await s.CopyToAsync(ms);
            seenPayloads.Add(ms.ToArray());
            seenContentTypes.Add(req.Content.Headers.ContentType?.MediaType);
            return new HttpResponseMessage(c == 1 ? HttpStatusCode.Unauthorized : HttpStatusCode.OK);
        });

        string currentToken = "tok-1";
        var refreshHandler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>(currentToken),
            _ => { currentToken = "tok-2"; return ValueTask.FromResult(true); })
        {
            InnerHandler = innerHandler,
        };

        using (var client = new HttpClient(refreshHandler, disposeHandler: true))
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "https://example.test/upload")
            {
                Content = originalContent,
            };
            using var resp = await client.SendAsync(req);
            resp.StatusCode.Should().Be(HttpStatusCode.OK);
        }

        innerStream.Disposed.Should().BeTrue();
        innerHandler.Disposed.Should().BeTrue();
        seenPayloads.Should().HaveCount(2);
        seenPayloads[0].Should().Equal(largeBody);
        seenPayloads[1].Should().Equal(largeBody);
        seenContentTypes.Should().AllBe("application/octet-stream");

        refreshHandler.Dispose();
        await Assert.ThrowsAnyAsync<ObjectDisposedException>(async () =>
        {
            using var invoker = new HttpMessageInvoker(refreshHandler, disposeHandler: false);
            await invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://example.test/"), CancellationToken.None);
        });

        IServiceCollection? nullServices = null;
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddEricksonLopezSecurity());

        var services = new ServiceCollection();
        services.AddEricksonLopezSecurity();
        await using var sp = services.BuildServiceProvider();
        sp.GetRequiredService<IPasswordHasher>().Should().NotBeNull();
        sp.GetRequiredService<IConstantTimeComparer>().Should().NotBeNull();
    }

    #endregion
}
