// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Media;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using EricksonLopez.Result;

/// <summary>
/// Inspects untrusted binary image uploads using pure <see cref="ReadOnlySpan{T}"/> magic-byte and full container grammar parsing
/// (PNG <c>IHDR..IDAT..IEND</c>, JPEG <c>SOI..SOF..SOS..EOI</c>, GIF <c>GIF87a/89a..0x3B</c>, and WebP <c>RIFF..VP8/VP8L/VP8X</c>)
/// without invoking native image decoders. Scans the entire payload for embedded active markup, PHP/HTML/SVG/script polyglots,
/// PE executables, ZIP archives, trailing polyglot garbage, and decompression bombs.
/// </summary>
public static class BinaryImageInspector
{
    private static ReadOnlySpan<byte> PngSignature => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    private static ReadOnlySpan<byte> IhdrTag => "IHDR"u8;
    private static ReadOnlySpan<byte> IdatTag => "IDAT"u8;
    private static ReadOnlySpan<byte> IendTag => "IEND"u8;
    private static ReadOnlySpan<byte> Gif87aSignature => "GIF87a"u8;
    private static ReadOnlySpan<byte> Gif89aSignature => "GIF89a"u8;
    private static ReadOnlySpan<byte> RiffTag => "RIFF"u8;
    private static ReadOnlySpan<byte> WebpTag => "WEBP"u8;
    private static ReadOnlySpan<byte> ZipLocalHeader => [0x50, 0x4B, 0x03, 0x04];
    private static ReadOnlySpan<byte> ZipEndOfCentralDir => [0x50, 0x4B, 0x05, 0x06];
    private static ReadOnlySpan<byte> ElfHeader => [0x7F, (byte)'E', (byte)'L', (byte)'F'];

    private static readonly string[] ForbiddenExtensions =
    [
        ".svg", ".svgz", ".xml", ".html", ".htm", ".xhtml", ".js", ".mjs",
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".sh", ".php", ".phtml", ".jsp", ".asp", ".aspx"
    ];

    /// <summary>
    /// Inspects <paramref name="data"/> against <paramref name="policy"/> and optional <paramref name="originalFileName"/>.
    /// </summary>
    /// <param name="data">The raw uploaded image bytes.</param>
    /// <param name="policy">Optional security policy; defaults to <see cref="ImageSecurityPolicy.Default"/>.</param>
    /// <param name="originalFileName">Optional original filename checked against forbidden executable/markup extensions.</param>
    /// <returns>Verified <see cref="InspectedImageMetadata"/> on success; otherwise, a validation error.</returns>
    public static Result<InspectedImageMetadata> Inspect(
        ReadOnlySpan<byte> data,
        ImageSecurityPolicy? policy = null,
        string? originalFileName = null)
    {
        var effectivePolicy = policy ?? ImageSecurityPolicy.Default;

        if (data.IsEmpty)
        {
            return Error.Validation("ImageSecurity.EmptyPayload", "Uploaded image payload is empty.");
        }

        if (effectivePolicy.MaxBytes <= 0 ||
            effectivePolicy.MaxWidthPx <= 0 ||
            effectivePolicy.MaxHeightPx <= 0 ||
            effectivePolicy.MaxTotalPixels <= 0)
        {
            return Error.Validation("ImageSecurity.InvalidPolicy", "ImageSecurityPolicy bounds must be positive.");
        }

        if (data.Length > effectivePolicy.MaxBytes)
        {
            return Error.Validation(
                "ImageSecurity.PayloadTooLarge",
                $"Uploaded image size ({data.Length} bytes) exceeds maximum limit of {effectivePolicy.MaxBytes} bytes.");
        }

        if (!string.IsNullOrWhiteSpace(originalFileName))
        {
            string trimmedName = originalFileName.Trim();
            if (trimmedName.Contains('\0', StringComparison.Ordinal))
            {
                return Error.Validation("ImageSecurity.ForbiddenExtension", "Filename contains illegal null bytes.");
            }

            var ext = Path.GetExtension(trimmedName);
            if (!string.IsNullOrEmpty(ext))
            {
                for (var i = 0; i < ForbiddenExtensions.Length; i++)
                {
                    if (string.Equals(ext, ForbiddenExtensions[i], StringComparison.OrdinalIgnoreCase))
                    {
                        return Error.Validation("ImageSecurity.ForbiddenExtension", $"File extension '{ext}' is prohibited.");
                    }
                }
            }
        }

        if (ContainsExecutableOrActiveMarkup(data))
        {
            return Error.Validation(
                "ImageSecurity.MaliciousPolyglot",
                "Active markup, PHP/HTML/SVG/script tag, XXE declaration, or executable/archive polyglot signature detected.");
        }

        if (data.Length >= 8 && data[..8].SequenceEqual(PngSignature))
        {
            return InspectPng(data, effectivePolicy);
        }

        if (data.Length >= 4 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
        {
            return InspectJpeg(data, effectivePolicy);
        }

        if (effectivePolicy.AllowGif &&
            data.Length >= 6 &&
            (data[..6].SequenceEqual(Gif87aSignature) || data[..6].SequenceEqual(Gif89aSignature)))
        {
            return InspectGif(data, effectivePolicy);
        }

        if (effectivePolicy.AllowWebP &&
            data.Length >= 12 &&
            data[..4].SequenceEqual(RiffTag) &&
            data.Slice(8, 4).SequenceEqual(WebpTag))
        {
            return InspectWebP(data, effectivePolicy);
        }

        return Error.Validation(
            "ImageSecurity.UnsupportedFormat",
            "Invalid image magic bytes. Only genuine PNG, JPEG, GIF, or WebP images are permitted.");
    }

    private static Result<InspectedImageMetadata> InspectPng(ReadOnlySpan<byte> data, ImageSecurityPolicy policy)
    {
        // Minimum valid PNG: 8 (sig) + 25 (IHDR) + 12 (IDAT >= 1 byte -> 13) + 12 (IEND) = 58 bytes
        if (data.Length < 57)
        {
            return Error.Validation("ImageSecurity.MalformedPng", "PNG stream is truncated.");
        }

        uint ihdrLen = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(8, 4));
        if (ihdrLen != 13 || !data.Slice(12, 4).SequenceEqual(IhdrTag))
        {
            return Error.Validation("ImageSecurity.MalformedPng", "PNG file is missing a valid 13-byte leading IHDR chunk.");
        }

        uint width = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(16, 4));
        uint height = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(20, 4));
        byte bitDepth = data[24];
        byte colorType = data[25];
        byte compression = data[26];
        byte filter = data[27];
        byte interlace = data[28];

        if (compression != 0 || filter != 0 || interlace > 1 || !IsValidPngColorAndBitDepth(colorType, bitDepth))
        {
            return Error.Validation("ImageSecurity.MalformedPng", "PNG IHDR header contains invalid color type, bit depth, or filter parameters.");
        }

        var dimCheck = ValidateDimensionsOnly(width, height, policy);
        if (dimCheck.IsFailure)
        {
            return Result<InspectedImageMetadata>.Failure(dimCheck.Error);
        }

        int offset = 33; // 8-byte signature + 25-byte IHDR chunk (4 len + 4 type + 13 data + 4 CRC)
        bool sawIdat = false;

        while (offset < data.Length)
        {
            if (data.Length - offset < 12)
            {
                return Error.Validation("ImageSecurity.MalformedPng", "PNG chunk header is truncated.");
            }

            uint chunkLength = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
            if (chunkLength > (uint)(data.Length - offset - 12))
            {
                return Error.Validation("ImageSecurity.MalformedPng", "PNG chunk length exceeds payload bounds.");
            }

            ReadOnlySpan<byte> chunkType = data.Slice(offset + 4, 4);
            if (!IsAsciiAlphaChunkType(chunkType) || chunkType.SequenceEqual(IhdrTag))
            {
                return Error.Validation("ImageSecurity.MalformedPng", "PNG contains invalid or duplicate chunk type.");
            }

            if (chunkType.SequenceEqual(IdatTag))
            {
                if (chunkLength == 0)
                {
                    return Error.Validation("ImageSecurity.MalformedPng", "PNG contains an empty IDAT chunk.");
                }

                sawIdat = true;
            }
            else if (chunkType.SequenceEqual(IendTag))
            {
                if (chunkLength != 0)
                {
                    return Error.Validation("ImageSecurity.MalformedPng", "PNG IEND chunk must have zero data length.");
                }

                if (!sawIdat)
                {
                    return Error.Validation("ImageSecurity.MalformedPng", "PNG stream is missing IDAT image data before IEND.");
                }

                int endOffset = offset + 12;
                if (endOffset != data.Length)
                {
                    return Error.Validation("ImageSecurity.MalformedPng", "PNG contains trailing polyglot bytes after IEND chunk.");
                }

                return BuildMetadata("image/png", width, height, data);
            }

            offset += 12 + (int)chunkLength;
        }

        return Error.Validation("ImageSecurity.MalformedPng", "PNG stream is missing a terminal IEND chunk.");
    }

    private static Result<InspectedImageMetadata> InspectJpeg(ReadOnlySpan<byte> data, ImageSecurityPolicy policy)
    {
        if (data.Length < 20 || data[^2] != 0xFF || data[^1] != 0xD9)
        {
            return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG stream is truncated or missing terminal FF D9 EOI marker.");
        }

        int offset = 2;
        bool sawSof = false;
        bool sawSos = false;
        uint width = 0;
        uint height = 0;

        while (offset < data.Length)
        {
            if (data[offset] != 0xFF)
            {
                return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG stream contains unexpected non-marker bytes.");
            }

            while (data[offset] == 0xFF)
            {
                offset++;
            }

            byte marker = data[offset++];
            if (marker is 0x00 or 0xD8)
            {
                return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG contains illegal marker byte.");
            }

            if (marker == 0xD9)
            {
                if (!sawSof || !sawSos)
                {
                    return Error.Validation("ImageSecurity.MissingJpegDimensions", "JPEG stream reached EOI before SOF and SOS segments.");
                }

                if (offset != data.Length)
                {
                    return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG contains trailing polyglot bytes after EOI marker.");
                }

                return BuildMetadata("image/jpeg", width, height, data);
            }

            if (marker is 0x01 or (>= 0xD0 and <= 0xD7))
            {
                continue;
            }

            ushort segmentLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
            if (segmentLength < 2 || segmentLength > data.Length - offset)
            {
                return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG segment length exceeds payload bounds.");
            }

            bool isSof = marker is 0xC0 or 0xC1 or 0xC2 or 0xC3 or 0xC5 or 0xC6 or 0xC7 or 0xC9 or 0xCA or 0xCB or 0xCD or 0xCE or 0xCF;
            if (isSof)
            {
                if (segmentLength < 8)
                {
                    return Error.Validation("ImageSecurity.MalformedJpegSof", "JPEG SOF frame header is truncated.");
                }

                height = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 3, 2));
                width = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 5, 2));
                var dimCheck = ValidateDimensionsOnly(width, height, policy);
                if (dimCheck.IsFailure)
                {
                    return Result<InspectedImageMetadata>.Failure(dimCheck.Error);
                }

                sawSof = true;
            }

            offset += segmentLength;

            if (marker == 0xDA)
            {
                if (!sawSof || segmentLength < 6)
                {
                    return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG SOS scan encountered before valid SOF frame header.");
                }

                sawSos = true;

                // Advance through entropy-coded scan data until the next unstuffed JPEG marker.
                bool foundNextMarker = false;
                while (offset < data.Length)
                {
                    if (data[offset] != 0xFF)
                    {
                        offset++;
                        continue;
                    }

                    int markerStart = offset;
                    while (data[offset] == 0xFF)
                    {
                        offset++;
                    }

                    byte next = data[offset];
                    if (next == 0x00 || next is >= 0xD0 and <= 0xD7)
                    {
                        // Stuffed 0xFF 0x00 byte or RST0..RST7 restart marker inside entropy data
                        offset++;
                        continue;
                    }

                    offset = markerStart;
                    foundNextMarker = true;
                    break;
                }

                if (!foundNextMarker)
                {
                    return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG entropy scan did not terminate with EOI.");
                }
            }
        }

        return Error.Validation("ImageSecurity.MalformedJpeg", "JPEG stream did not terminate cleanly with EOI.");
    }

    private static Result<InspectedImageMetadata> InspectGif(ReadOnlySpan<byte> data, ImageSecurityPolicy policy)
    {
        if (data.Length < 15 || data[^1] != 0x3B)
        {
            return Error.Validation("ImageSecurity.MalformedGif", "GIF stream is truncated or missing terminal 0x3B trailer.");
        }

        uint width = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(6, 2));
        uint height = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(8, 2));
        var dimCheck = ValidateDimensionsOnly(width, height, policy);
        if (dimCheck.IsFailure)
        {
            return Result<InspectedImageMetadata>.Failure(dimCheck.Error);
        }

        byte packed = data[10];
        int offset = 13;
        if ((packed & 0x80) != 0)
        {
            int gctBytes = 3 * (1 << ((packed & 0x07) + 1));
            if (data.Length - offset < gctBytes + 1)
            {
                return Error.Validation("ImageSecurity.MalformedGif", "GIF Global Color Table is truncated.");
            }

            offset += gctBytes;
        }

        bool sawFrame = false;
        while (offset < data.Length)
        {
            byte introducer = data[offset++];
            if (introducer == 0x3B)
            {
                if (!sawFrame)
                {
                    return Error.Validation("ImageSecurity.MalformedGif", "GIF stream contains no image frames.");
                }

                if (offset != data.Length)
                {
                    return Error.Validation("ImageSecurity.MalformedGif", "GIF contains trailing polyglot bytes after 0x3B trailer.");
                }

                return BuildMetadata("image/gif", width, height, data);
            }

            if (introducer == 0x21)
            {
                offset++; // Skip extension label
                if (!TrySkipGifSubBlocks(data, ref offset))
                {
                    return Error.Validation("ImageSecurity.MalformedGif", "GIF extension sub-blocks are truncated.");
                }

                continue;
            }

            if (introducer == 0x2C)
            {
                if (data.Length - offset < 9)
                {
                    return Error.Validation("ImageSecurity.MalformedGif", "GIF image descriptor is truncated.");
                }

                uint frameLeft = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
                uint frameTop = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset + 2, 2));
                uint frameWidth = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset + 4, 2));
                uint frameHeight = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset + 6, 2));
                byte localPacked = data[offset + 8];
                offset += 9;

                var frameCheck = ValidateDimensionsOnly(frameWidth, frameHeight, policy);
                if (frameCheck.IsFailure)
                {
                    return Result<InspectedImageMetadata>.Failure(frameCheck.Error);
                }

                if ((ulong)frameLeft + frameWidth > (ulong)policy.MaxWidthPx ||
                    (ulong)frameTop + frameHeight > (ulong)policy.MaxHeightPx)
                {
                    return Error.Validation("ImageSecurity.InvalidDimensions", "GIF frame offset and dimensions exceed policy bounds.");
                }

                if ((localPacked & 0x80) != 0)
                {
                    int lctBytes = 3 * (1 << ((localPacked & 0x07) + 1));
                    if (data.Length - offset < lctBytes + 2)
                    {
                        return Error.Validation("ImageSecurity.MalformedGif", "GIF Local Color Table is truncated.");
                    }

                    offset += lctBytes;
                }

                if (offset >= data.Length)
                {
                    return Error.Validation("ImageSecurity.MalformedGif", "GIF LZW minimum code size byte is missing.");
                }

                byte lzwMinCodeSize = data[offset++];
                if (lzwMinCodeSize is < 2 or > 12)
                {
                    return Error.Validation("ImageSecurity.MalformedGif", "GIF LZW minimum code size is invalid.");
                }

                if (!TrySkipGifSubBlocks(data, ref offset))
                {
                    return Error.Validation("ImageSecurity.MalformedGif", "GIF image data sub-blocks are truncated.");
                }

                sawFrame = true;
                continue;
            }

            return Error.Validation("ImageSecurity.MalformedGif", "GIF stream contains unrecognized block introducer.");
        }

        return Error.Validation("ImageSecurity.MalformedGif", "GIF stream did not terminate with 0x3B trailer.");
    }

    private static Result<InspectedImageMetadata> InspectWebP(ReadOnlySpan<byte> data, ImageSecurityPolicy policy)
    {
        if (data.Length < 20)
        {
            return Error.Validation("ImageSecurity.MalformedWebP", "WebP RIFF container is truncated.");
        }

        uint riffSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(4, 4));
        if ((ulong)riffSize + 8UL != (ulong)data.Length)
        {
            return Error.Validation(
                "ImageSecurity.MalformedWebP",
                "WebP RIFF declared container size does not match exact payload length (truncated or trailing polyglot data).");
        }

        ReadOnlySpan<byte> firstChunkFourCc = data.Slice(12, 4);
        uint firstChunkSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(16, 4));
        if (firstChunkSize > (uint)(data.Length - 20))
        {
            return Error.Validation("ImageSecurity.MalformedWebP", "WebP primary chunk length exceeds RIFF container.");
        }

        uint width;
        uint height;
        if (firstChunkFourCc.SequenceEqual("VP8X"u8))
        {
            if (firstChunkSize != 10 || data.Length < 30)
            {
                return Error.Validation("ImageSecurity.MalformedWebP", "WebP VP8X chunk must be exactly 10 bytes.");
            }

            width = 1u + (uint)(data[24] | (data[25] << 8) | (data[26] << 16));
            height = 1u + (uint)(data[27] | (data[28] << 8) | (data[29] << 16));
        }
        else if (firstChunkFourCc.SequenceEqual("VP8L"u8))
        {
            if (firstChunkSize < 5 || data.Length < 25 || data[20] != 0x2F)
            {
                return Error.Validation("ImageSecurity.MalformedWebP", "WebP VP8L lossless bitstream header is invalid.");
            }

            uint bits = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(21, 4));
            width = (bits & 0x3FFFu) + 1u;
            height = ((bits >> 14) & 0x3FFFu) + 1u;
        }
        else if (firstChunkFourCc.SequenceEqual("VP8 "u8))
        {
            if (firstChunkSize < 10 || data.Length < 30 || data[23] != 0x9D || data[24] != 0x01 || data[25] != 0x2A)
            {
                return Error.Validation("ImageSecurity.MalformedWebP", "WebP VP8 lossy keyframe header is invalid.");
            }

            width = (uint)(BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(26, 2)) & 0x3FFF);
            height = (uint)(BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(28, 2)) & 0x3FFF);
        }
        else
        {
            return Error.Validation("ImageSecurity.MalformedWebP", "WebP container does not begin with a valid VP8/VP8L/VP8X chunk.");
        }

        var dimCheck = ValidateDimensionsOnly(width, height, policy);
        if (dimCheck.IsFailure)
        {
            return Result<InspectedImageMetadata>.Failure(dimCheck.Error);
        }

        // Validate all RIFF sub-chunks fit cleanly without truncation or trailing unframed bytes.
        int offset = 12;
        bool sawImagePayload = !firstChunkFourCc.SequenceEqual("VP8X"u8);
        while (offset < data.Length)
        {
            if (data.Length - offset < 8)
            {
                return Error.Validation("ImageSecurity.MalformedWebP", "WebP RIFF chunk header is truncated.");
            }

            ReadOnlySpan<byte> fourCc = data.Slice(offset, 4);
            uint chunkSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset + 4, 4));
            if (chunkSize > (uint)(data.Length - offset - 8))
            {
                return Error.Validation("ImageSecurity.MalformedWebP", "WebP RIFF chunk size overflows container.");
            }

            if (fourCc.SequenceEqual("VP8 "u8) || fourCc.SequenceEqual("VP8L"u8) || fourCc.SequenceEqual("ANMF"u8))
            {
                if (chunkSize == 0)
                {
                    return Error.Validation("ImageSecurity.MalformedWebP", "WebP image data chunk cannot be empty.");
                }

                sawImagePayload = true;
            }

            long paddedAdvance = 8L + chunkSize + (chunkSize & 1u);
            if (offset + paddedAdvance > data.Length)
            {
                // Final odd-sized chunk without trailing pad byte is invalid per RIFF spec when riffSize matched data.Length - 8
                return Error.Validation("ImageSecurity.MalformedWebP", "WebP RIFF chunk padding is malformed.");
            }

            offset += (int)paddedAdvance;
        }

        if (!sawImagePayload || offset != data.Length)
        {
            return Error.Validation("ImageSecurity.MalformedWebP", "WebP VP8X container is missing an image frame chunk.");
        }

        return BuildMetadata("image/webp", width, height, data);
    }

    private static Result ValidateDimensionsOnly(uint width, uint height, ImageSecurityPolicy policy)
    {
        if (width == 0 ||
            height == 0 ||
            width > (uint)policy.MaxWidthPx ||
            height > (uint)policy.MaxHeightPx ||
            (long)width * height > policy.MaxTotalPixels)
        {
            return Error.Validation(
                "ImageSecurity.InvalidDimensions",
                $"Image dimensions ({width}x{height}) violate safe bounds (max {policy.MaxWidthPx}x{policy.MaxHeightPx}, max area {policy.MaxTotalPixels}).");
        }

        return Result.Success();
    }

    private static Result<InspectedImageMetadata> BuildMetadata(
        string mimeType,
        uint width,
        uint height,
        ReadOnlySpan<byte> data)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(data, digest);
        var shaHex = Convert.ToHexStringLower(digest);

        return Result<InspectedImageMetadata>.Success(new InspectedImageMetadata(
            mimeType,
            (int)width,
            (int)height,
            data.Length,
            shaHex));
    }

    private static bool IsValidPngColorAndBitDepth(byte colorType, byte bitDepth) =>
        colorType switch
        {
            0 => bitDepth is 1 or 2 or 4 or 8 or 16,
            2 => bitDepth is 8 or 16,
            3 => bitDepth is 1 or 2 or 4 or 8,
            4 => bitDepth is 8 or 16,
            6 => bitDepth is 8 or 16,
            _ => false
        };

    private static bool IsAsciiAlphaChunkType(ReadOnlySpan<byte> chunkType)
    {
        for (int i = 0; i < 4; i++)
        {
            byte b = chunkType[i];
            bool isAlpha = (b is >= (byte)'A' and <= (byte)'Z') || (b is >= (byte)'a' and <= (byte)'z');
            if (!isAlpha)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TrySkipGifSubBlocks(ReadOnlySpan<byte> data, ref int offset)
    {
        while (offset < data.Length)
        {
            byte blockSize = data[offset++];
            if (blockSize == 0)
            {
                return true;
            }

            if (data.Length - offset < blockSize)
            {
                return false;
            }

            offset += blockSize;
        }

        return false;
    }

    private static bool ContainsExecutableOrActiveMarkup(ReadOnlySpan<byte> data)
    {
        // Leading executable headers (PE/MZ, ELF, Mach-O / shell script shebang)
        if (data.Length >= 2 && data[0] == (byte)'M' && data[1] == (byte)'Z')
        {
            return true;
        }

        if (data.Length >= 2 && data[0] == (byte)'#' && data[1] == (byte)'!')
        {
            return true;
        }

        if (data.Length >= 4 && data[..4].SequenceEqual(ElfHeader))
        {
            return true;
        }

        // Full-payload zero-allocation scan for ZIP polyglots (PK\x03\x04 / PK\x05\x06), embedded PE headers,
        // and active HTML/SVG/XML/PHP/JS markup anywhere in the file (including beyond byte 4096).
        if (data.IndexOf(ZipLocalHeader) >= 0 || data.IndexOf(ZipEndOfCentralDir) >= 0)
        {
            return true;
        }

        if (ContainsEmbeddedPeExecutable(data))
        {
            return true;
        }

        return ContainsAsciiCaseInsensitive(data, "<script"u8) ||
               ContainsAsciiCaseInsensitive(data, "<?php"u8) ||
               ContainsAsciiCaseInsensitive(data, "<html"u8) ||
               ContainsAsciiCaseInsensitive(data, "<svg"u8) ||
               ContainsAsciiCaseInsensitive(data, "<iframe"u8) ||
               ContainsAsciiCaseInsensitive(data, "<!entity"u8) ||
               ContainsAsciiCaseInsensitive(data, "<!doctype"u8) ||
               ContainsAsciiCaseInsensitive(data, "javascript:"u8);
    }

    private static bool ContainsEmbeddedPeExecutable(ReadOnlySpan<byte> data)
    {
        int searchOffset = 0;
        while (searchOffset + 64 <= data.Length)
        {
            int mzRel = data[searchOffset..].IndexOf("MZ"u8);
            if (mzRel < 0)
            {
                return false;
            }

            int mzPos = searchOffset + mzRel;
            if (mzPos + 64 <= data.Length)
            {
                uint peOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(mzPos + 0x3C, 4));
                if (peOffset >= 4 && peOffset <= 4096 && (ulong)mzPos + peOffset + 4UL <= (ulong)data.Length)
                {
                    ReadOnlySpan<byte> peSig = data.Slice(mzPos + (int)peOffset, 4);
                    if (peSig[0] == (byte)'P' && peSig[1] == (byte)'E' && peSig[2] == 0 && peSig[3] == 0)
                    {
                        return true;
                    }
                }

                int stubWindow = Math.Min(128, data.Length - mzPos);
                if (ContainsAsciiCaseInsensitive(data.Slice(mzPos, stubWindow), "this program"u8))
                {
                    return true;
                }
            }

            searchOffset = mzPos + 2;
        }

        return false;
    }

    private static bool ContainsAsciiCaseInsensitive(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needleLowerAscii)
    {
        if (haystack.Length < needleLowerAscii.Length)
        {
            return false;
        }

        byte firstLower = needleLowerAscii[0];
        byte firstUpper = (byte)(firstLower is >= (byte)'a' and <= (byte)'z' ? firstLower - 32 : firstLower);
        int limit = haystack.Length - needleLowerAscii.Length;

        for (int i = 0; i <= limit; i++)
        {
            byte b = haystack[i];
            if (b != firstLower && b != firstUpper)
            {
                continue;
            }

            bool matched = true;
            for (int j = 1; j < needleLowerAscii.Length; j++)
            {
                byte hj = haystack[i + j];
                if (hj is >= (byte)'A' and <= (byte)'Z')
                {
                    hj = (byte)(hj + 32);
                }

                if (hj != needleLowerAscii[j])
                {
                    matched = false;
                    break;
                }
            }

            if (matched)
            {
                return true;
            }
        }

        return false;
    }
}
