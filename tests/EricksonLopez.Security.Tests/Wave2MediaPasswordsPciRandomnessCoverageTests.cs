// Copyright © Erickson Lopez. MIT License.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using Xunit;

namespace EricksonLopez.Security.Tests;

public sealed class Wave2MediaPasswordsPciRandomnessCoverageTests
{
    [Fact]
    public void BinaryImageInspector_PolicyFilenameAndPolyglotChecks_DetectsInvalidAndMaliciousPayloads()
    {
        Assert.Equal("ImageSecurity.EmptyPayload", BinaryImageInspector.Inspect(ReadOnlySpan<byte>.Empty).Error.Code);

        Assert.Equal("ImageSecurity.InvalidPolicy", BinaryImageInspector.Inspect([1], new ImageSecurityPolicy { MaxBytes = 0 }).Error.Code);
        Assert.Equal("ImageSecurity.InvalidPolicy", BinaryImageInspector.Inspect([1], new ImageSecurityPolicy { MaxWidthPx = 0 }).Error.Code);
        Assert.Equal("ImageSecurity.InvalidPolicy", BinaryImageInspector.Inspect([1], new ImageSecurityPolicy { MaxHeightPx = 0 }).Error.Code);
        Assert.Equal("ImageSecurity.InvalidPolicy", BinaryImageInspector.Inspect([1], new ImageSecurityPolicy { MaxTotalPixels = 0 }).Error.Code);

        Assert.Equal("ImageSecurity.PayloadTooLarge", BinaryImageInspector.Inspect(new byte[32], new ImageSecurityPolicy { MaxBytes = 16 }).Error.Code);
        Assert.Equal("ImageSecurity.ForbiddenExtension", BinaryImageInspector.Inspect(new byte[16], originalFileName: "bad\0name.png").Error.Code);
        Assert.Equal("ImageSecurity.ForbiddenExtension", BinaryImageInspector.Inspect(new byte[16], originalFileName: "shell.php").Error.Code);

        // Short payload (< needle lengths) exercises ContainsAsciiCaseInsensitive short-haystack return and UnsupportedFormat
        Assert.Equal("ImageSecurity.UnsupportedFormat", BinaryImageInspector.Inspect([0x01, 0x02, 0x03], originalFileName: "readme").Error.Code);
        Assert.Equal("ImageSecurity.UnsupportedFormat", BinaryImageInspector.Inspect([0x01, 0x02, 0x03], originalFileName: "photo.png").Error.Code);

        // Leading executable & archive signatures
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect("MZ\x90\x00"u8).Error.Code);
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect("#!/bin/sh\n"u8).Error.Code);
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect([0x7F, (byte)'E', (byte)'L', (byte)'F', 0, 0]).Error.Code);
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect([1, 2, 0x50, 0x4B, 0x03, 0x04, 0, 0]).Error.Code);
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect([1, 2, 0x50, 0x4B, 0x05, 0x06, 0, 0]).Error.Code);
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect("prefix <SCRIPT>alert(1)</SCRIPT>"u8).Error.Code);

        // Embedded PE executable variants (offset > 0):
        // 1) Valid PE\0\0 header at peOffset
        byte[] embeddedPe = new byte[120];
        embeddedPe[10] = (byte)'M';
        embeddedPe[11] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(embeddedPe.AsSpan(10 + 0x3C, 4), 16u);
        "PE\0\0"u8.CopyTo(embeddedPe.AsSpan(10 + 16));
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect(embeddedPe).Error.Code);

        // 2) Non-PE signature at peOffset + uppercase "THIS PROGRAM" DOS stub
        byte[] embeddedStub = new byte[120];
        embeddedStub[10] = (byte)'M';
        embeddedStub[11] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(embeddedStub.AsSpan(10 + 0x3C, 4), 24u);
        "PX\0\0"u8.CopyTo(embeddedStub.AsSpan(10 + 24));
        "THIS PROGRAM CANNOT BE RUN"u8.CopyTo(embeddedStub.AsSpan(12));
        Assert.Equal("ImageSecurity.MaliciousPolyglot", BinaryImageInspector.Inspect(embeddedStub).Error.Code);

        // 3) Benign 'MZ' sequences (one with peOffset out of range / non-matching PE bytes, and one near tail where mzPos + 64 > Length)
        byte[] benignMz = new byte[96];
        benignMz[4] = (byte)'M';
        benignMz[5] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(benignMz.AsSpan(4 + 0x3C, 4), 8u);
        "PE\x01\0"u8.CopyTo(benignMz.AsSpan(4 + 8));
        benignMz[80] = (byte)'M';
        benignMz[81] = (byte)'Z';
        Assert.Equal("ImageSecurity.UnsupportedFormat", BinaryImageInspector.Inspect(benignMz).Error.Code);
    }

    [Fact]
    public void BinaryImageInspector_ValidAndMalformedPngAndJpegPayloads_ValidatesStructureStrictly()
    {
        // Valid PNG across all permitted colorType / bitDepth pairs + InspectedImageMetadata getters
        (byte ColorType, byte[] ValidDepths, byte InvalidDepth)[] pngColorMatrix =
        [
            (0, [1, 2, 4, 8, 16], 3),
            (2, [8, 16], 4),
            (3, [1, 2, 4, 8], 16),
            (4, [8, 16], 4),
            (6, [8, 16], 4)
        ];

        foreach (var (colorType, validDepths, invalidDepth) in pngColorMatrix)
        {
            foreach (byte depth in validDepths)
            {
                byte[] validPng = BuildPng(width: 4, height: 3, bitDepth: depth, colorType: colorType);
                var ok = BinaryImageInspector.Inspect(validPng);
                Assert.True(ok.IsSuccess);
                Assert.Equal("image/png", ok.Value.MimeType);
                Assert.Equal(4, ok.Value.WidthPx);
                Assert.Equal(3, ok.Value.HeightPx);
                Assert.Equal(validPng.Length, ok.Value.ByteSize);
                Assert.Equal(64, ok.Value.Sha256Hex.Length);
            }

            byte[] badDepthPng = BuildPng(width: 4, height: 3, bitDepth: invalidDepth, colorType: colorType);
            Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(badDepthPng).Error.Code);
        }

        // Unknown colorType (9), invalid compression/filter/interlace
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(BuildPng(4, 3, 8, colorType: 9)).Error.Code);
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(BuildPng(4, 3, 8, 2, compression: 1)).Error.Code);

        // Truncated PNG (< 57 bytes)
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0]).Error.Code);

        // Bad IHDR length
        byte[] badIhdr = BuildPng(4, 3, 8, 2);
        BinaryPrimitives.WriteUInt32BigEndian(badIhdr.AsSpan(8, 4), 12u);
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(badIhdr).Error.Code);

        // Truncated chunk header after IDAT (< 12 bytes remaining, total >= 57)
        byte[] valid60 = BuildPng(4, 3, 8, 2, idatData: [1, 2, 3, 4]);
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(valid60.AsSpan(0, valid60.Length - 4)).Error.Code);

        // Chunk length overflow
        byte[] overflowChunk = BuildPng(4, 3, 8, 2);
        BinaryPrimitives.WriteUInt32BigEndian(overflowChunk.AsSpan(33, 4), 500u);
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(overflowChunk).Error.Code);

        // Non-ASCII alpha chunk type ("1234") & duplicate "IHDR"
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(
            BuildPngCustomChunks(4, 3, [("1234"u8.ToArray(), [1, 2, 3, 4]), ("IEND"u8.ToArray(), [])])).Error.Code);
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(
            BuildPngCustomChunks(4, 3, [("IHDR"u8.ToArray(), new byte[13]), ("IEND"u8.ToArray(), [])])).Error.Code);

        // Empty IDAT chunk (length 0)
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(
            BuildPngCustomChunks(4, 3, [("tEXt"u8.ToArray(), [1, 2, 3, 4]), ("IDAT"u8.ToArray(), []), ("IEND"u8.ToArray(), [])])).Error.Code);

        // Non-zero IEND chunk
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(
            BuildPngCustomChunks(4, 3, [("IDAT"u8.ToArray(), [1, 2]), ("IEND"u8.ToArray(), [9])])).Error.Code);

        // Missing IDAT before IEND
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(
            BuildPngCustomChunks(4, 3, [("tEXt"u8.ToArray(), [1, 2, 3, 4]), ("IEND"u8.ToArray(), [])])).Error.Code);

        // Trailing bytes after IEND
        byte[] pngWithTrailing = [.. BuildPng(4, 3, 8, 2), 0xAA, 0xBB];
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(pngWithTrailing).Error.Code);

        // Missing terminal IEND
        Assert.Equal("ImageSecurity.MalformedPng", BinaryImageInspector.Inspect(
            BuildPngCustomChunks(4, 3, [("IDAT"u8.ToArray(), new byte[16])])).Error.Code);

        // JPEG edge cases (all >= 20 bytes ending FF D9 to enter main JPEG marker loop)
        byte[] nonMarkerJpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.MalformedJpeg", BinaryImageInspector.Inspect(nonMarkerJpeg).Error.Code);

        byte[] illegalMarkerJpeg = [0xFF, 0xD8, 0xFF, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.MalformedJpeg", BinaryImageInspector.Inspect(illegalMarkerJpeg).Error.Code);

        byte[] eoiBeforeSofJpeg = [0xFF, 0xD8, 0xFF, 0x01, 0xFF, 0xE0, 0x00, 0x0E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.MissingJpegDimensions", BinaryImageInspector.Inspect(eoiBeforeSofJpeg).Error.Code);

        byte[] badSegLenJpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.MalformedJpeg", BinaryImageInspector.Inspect(badSegLenJpeg).Error.Code);

        byte[] shortSofJpeg = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.MalformedJpegSof", BinaryImageInspector.Inspect(shortSofJpeg).Error.Code);

        byte[] zeroDimSofJpeg = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x00, 0x00, 0x04, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.InvalidDimensions", BinaryImageInspector.Inspect(zeroDimSofJpeg).Error.Code);

        byte[] sosBeforeSofJpeg = [0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x06, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.MalformedJpeg", BinaryImageInspector.Inspect(sosBeforeSofJpeg).Error.Code);

        // Valid JPEG with stuffed 0xFF 0x00 and RST0 0xFF 0xD0 inside scan data, plus trailing polyglot bytes ending FF D9
        byte[] validJpeg =
        [
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x02, 0x00, 0x03, 0x01, 0x01, 0x11, 0x00,
            0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00, 0x00, 0x3F,
            0x11, 0xFF, 0x00, 0x22, 0xFF, 0xD0, 0x33,
            0xFF, 0xD9
        ];
        Assert.True(BinaryImageInspector.Inspect(validJpeg).IsSuccess);

        byte[] jpegTrailing = [.. validJpeg, 0xFF, 0xD9];
        Assert.Equal("ImageSecurity.MalformedJpeg", BinaryImageInspector.Inspect(jpegTrailing).Error.Code);
    }

    [Fact]
    public void BinaryImageInspector_ValidAndMalformedGifAndWebPPayloads_ValidatesStructureStrictly()
    {
        // Disallowed by policy
        byte[] validGif = BuildGif(width: 2, height: 2, includeExtension: true, includeLocalColorTable: true);
        Assert.True(BinaryImageInspector.Inspect(validGif).IsSuccess);
        Assert.Equal("ImageSecurity.UnsupportedFormat", BinaryImageInspector.Inspect(validGif, new ImageSecurityPolicy { AllowGif = false }).Error.Code);

        // GIF dimension error (width = 0)
        byte[] zeroWidthGif = [.. "GIF89a"u8, 0, 0, 2, 0, 0, 0, 0, 0, 0x3B];
        Assert.Equal("ImageSecurity.InvalidDimensions", BinaryImageInspector.Inspect(zeroWidthGif).Error.Code);

        // GIF truncated GCT
        byte[] truncGctGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0x87, 0, 0, 0, 0, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(truncGctGif).Error.Code);

        // GIF no frames before 0x3B
        byte[] noFramesGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x3B, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(noFramesGif).Error.Code);

        // GIF trailing bytes after first 0x3B
        byte[] trailingGif = [.. validGif, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(trailingGif).Error.Code);

        // GIF truncated extension sub-block (blockSize > remaining) & unterminated sub-blocks (reaching EOF without 0x00)
        byte[] truncExtGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x21, 0xFE, 0x10, 0x01, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(truncExtGif).Error.Code);

        byte[] untermExtGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x21, 0xFE, 0x01, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(untermExtGif).Error.Code);

        // GIF truncated image descriptor (< 9 bytes)
        byte[] truncDescGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(truncDescGif).Error.Code);

        // GIF frame dimension = 0
        byte[] zeroFrameGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0x3B];
        Assert.Equal("ImageSecurity.InvalidDimensions", BinaryImageInspector.Inspect(zeroFrameGif).Error.Code);

        // GIF frame offset + width/height > policy bounds
        byte[] frameOffsetOverflowX = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0xFF, 0x1F, 0, 0, 2, 0, 2, 0, 0, 0x3B];
        Assert.Equal("ImageSecurity.InvalidDimensions", BinaryImageInspector.Inspect(frameOffsetOverflowX).Error.Code);
        byte[] frameOffsetOverflowY = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0, 0, 0xFF, 0x1F, 2, 0, 2, 0, 0, 0x3B];
        Assert.Equal("ImageSecurity.InvalidDimensions", BinaryImageInspector.Inspect(frameOffsetOverflowY).Error.Code);

        // GIF truncated Local Color Table
        byte[] truncLctGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x87, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(truncLctGif).Error.Code);

        // GIF missing LZW minimum code size byte (9th byte of descriptor is 0x3B at exact EOF)
        byte[] missingLzwGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(missingLzwGif).Error.Code);

        // GIF invalid LZW minimum code size (1)
        byte[] badLzwGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0x01, 0x00, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(badLzwGif).Error.Code);

        // GIF truncated image data sub-blocks
        byte[] truncImgSubGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0x02, 0x08, 0xAA, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(truncImgSubGif).Error.Code);

        // GIF unrecognized block introducer
        byte[] unknownIntroGif = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x99, 0x3B];
        Assert.Equal("ImageSecurity.MalformedGif", BinaryImageInspector.Inspect(unknownIntroGif).Error.Code);

        // WebP tests
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect("RIFF\x08\0\0\0WEBP1234"u8).Error.Code);
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8 ", 100u, new byte[4])])).Error.Code);

        // VP8X invalid size (!= 10)
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8X", 8u, new byte[8])])).Error.Code);

        // VP8X valid header (10x10 -> 9, 9) + sub-chunk variants
        byte[] vp8x10 = [0, 0, 0, 0, 9, 0, 0, 9, 0, 0];
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8X", 10u, vp8x10), ("ICCP", 4u, [1, 2, 3, 4])])).Error.Code);
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8X", 10u, vp8x10), ("ANMF", 0u, [])])).Error.Code);

        byte[] validVp8xWebP = BuildRiffWebP([("VP8X", 10u, vp8x10), ("VP8L", 6u, [0x2F, 1, 0, 0, 0, 0])]);
        Assert.True(BinaryImageInspector.Inspect(validVp8xWebP).IsSuccess);
        Assert.Equal("ImageSecurity.UnsupportedFormat", BinaryImageInspector.Inspect(validVp8xWebP, new ImageSecurityPolicy { AllowWebP = false }).Error.Code);

        // VP8X with truncated trailing 4-byte sub-chunk header
        byte[] vp8xTruncSub = [.. BuildRiffWebP([("VP8X", 10u, vp8x10)]), 1, 2, 3, 4];
        BinaryPrimitives.WriteUInt32LittleEndian(vp8xTruncSub.AsSpan(4, 4), (uint)(vp8xTruncSub.Length - 8));
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(vp8xTruncSub).Error.Code);

        // VP8X with sub-chunk overflowing container
        byte[] vp8xOverflowSub = [.. BuildRiffWebP([("VP8X", 10u, vp8x10)]), .. "ICCP"u8, 50, 0, 0, 0];
        BinaryPrimitives.WriteUInt32LittleEndian(vp8xOverflowSub.AsSpan(4, 4), (uint)(vp8xOverflowSub.Length - 8));
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(vp8xOverflowSub).Error.Code);

        // VP8X with odd-sized sub-chunk missing RIFF pad byte
        byte[] vp8xOddNoPad = [.. BuildRiffWebP([("VP8X", 10u, vp8x10)]), .. "VP8L"u8, 3, 0, 0, 0, 0x2F, 1, 2];
        BinaryPrimitives.WriteUInt32LittleEndian(vp8xOddNoPad.AsSpan(4, 4), (uint)(vp8xOddNoPad.Length - 8));
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(vp8xOddNoPad).Error.Code);

        // VP8L invalid signature byte (!= 0x2F) & valid primary VP8L
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8L", 6u, [0x00, 1, 0, 0, 0, 0])])).Error.Code);
        Assert.True(BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8L", 6u, [0x2F, 3, 0, 1, 0, 0])])).IsSuccess);

        // VP8 lossy invalid headers, zero dimensions, and valid lossy keyframe + unknown FourCC
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("XXXX", 4u, [1, 2, 3, 4])])).Error.Code);
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8 ", 8u, new byte[8])])).Error.Code);
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8 ", 10u, [0, 0, 0, 0x00, 0x01, 0x2A, 4, 0, 4, 0])])).Error.Code);
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8 ", 10u, [0, 0, 0, 0x9D, 0x00, 0x2A, 4, 0, 4, 0])])).Error.Code);
        Assert.Equal("ImageSecurity.MalformedWebP", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8 ", 10u, [0, 0, 0, 0x9D, 0x01, 0x00, 4, 0, 4, 0])])).Error.Code);
        Assert.Equal("ImageSecurity.InvalidDimensions", BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8 ", 10u, [0, 0, 0, 0x9D, 0x01, 0x2A, 0, 0, 4, 0])])).Error.Code);
        Assert.True(BinaryImageInspector.Inspect(
            BuildRiffWebP([("VP8 ", 10u, [0, 0, 0, 0x9D, 0x01, 0x2A, 8, 0, 6, 0])])).IsSuccess);
    }

    [Fact]
    public async Task ProtectedSecretPasswordHashersAndComparer_EdgeCasesAndDisposal_BehavesAsExpected()
    {
        // ProtectedSecret.UnprotectToSecretBufferAsync + idempotent Dispose
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(store);
        using var activeKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
        using var ring = new KeyRing(store);
        var protector = new AesGcmSecretProtector(ring);

        byte[] ciphertext = (await protector.ProtectAsync("top-secret-value"u8.ToArray())).Value;
        var protectedSecret = new ProtectedSecret(activeKey.Metadata.KeyId, activeKey.Metadata.Version, ciphertext);

        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await protectedSecret.UnprotectToSecretBufferAsync(null!));

        var bufResult = await protectedSecret.UnprotectToSecretBufferAsync(protector);
        Assert.True(bufResult.IsSuccess);
        using (bufResult.Value)
        {
            Assert.Equal("top-secret-value", Encoding.UTF8.GetString(bufResult.Value.Span));
        }

        protectedSecret.Dispose();
        protectedSecret.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await protectedSecret.UnprotectToSecretBufferAsync(protector));

        // Argon2idPasswordHasher legacy v1 spoofed t=120000 migration (match + mismatch)
        byte[] v1Salt = RandomNumberGenerator.GetBytes(16);
        byte[] v1Derived = Rfc2898DeriveBytes.Pbkdf2("LegacyPass123!", v1Salt, 120_000, HashAlgorithmName.SHA512, 32);
        string spoofedV1Hash = $"$argon2id$v=19$m=65536,t=120000,p=4${Convert.ToBase64String(v1Salt)}${Convert.ToBase64String(v1Derived)}";

        using var argon = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        Assert.Equal(PasswordVerificationResult.SuccessRehashNeeded, argon.VerifyPassword("LegacyPass123!".AsSpan(), spoofedV1Hash));
        Assert.Equal(PasswordVerificationResult.Failed, argon.VerifyPassword("WrongPass!".AsSpan(), spoofedV1Hash));

        // CompositePasswordHasher ISimplePasswordHasher.Hash + VerifyCrossTierPbkdf2V1 invalid UTF-16 & malformed iterations
        var fastPbkdf2 = new Pbkdf2PasswordHasher(iterations: 10_000);
        ISimplePasswordHasher simpleComposite = new CompositePasswordHasher(fastPbkdf2);
        string simpleHash = simpleComposite.Hash("SimplePass123!");
        Assert.True(simpleComposite.Verify("SimplePass123!", simpleHash));
        Assert.False(simpleComposite.NeedsRehash(simpleHash));

        var composite = (CompositePasswordHasher)simpleComposite;
        char[] invalidUtf16 = ['a', '\uD800'];
        Assert.Equal(PasswordVerificationResult.Failed, composite.VerifyPassword(invalidUtf16, "PBKDF2.V1$1000$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY="));
        Assert.Equal(PasswordVerificationResult.Failed, composite.VerifyPassword("pw".AsSpan(), "PBKDF2.V1$notint$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY="));

        // LegacyPbkdf2PasswordHasher invalid UTF-16, missing t= parameter, and invalid hash Base64
        var legacy = new LegacyPbkdf2PasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        Assert.Throws<ArgumentException>(() => legacy.HashPassword(invalidUtf16));
        Assert.Equal(PasswordVerificationResult.Failed, legacy.VerifyPassword(invalidUtf16, spoofedV1Hash));
        Assert.Equal(PasswordVerificationResult.Failed, legacy.VerifyPassword("pw".AsSpan(), "$legacy-pbkdf2$v=19$m=1024,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY="));
        Assert.Equal(PasswordVerificationResult.Failed, legacy.VerifyPassword("pw".AsSpan(), "$legacy-pbkdf2$v=19$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4$%%%invalid-base64%%%"));

        // Pbkdf2PasswordHasher invalid UTF-16 & whitespace-padded Base64 salt decoding to < 8 bytes
        Assert.Throws<ArgumentException>(() => fastPbkdf2.HashPassword(invalidUtf16));
        Assert.Equal(PasswordVerificationResult.Failed, fastPbkdf2.VerifyPassword(invalidUtf16, simpleHash));
        Assert.Equal(PasswordVerificationResult.Failed, fastPbkdf2.VerifyPassword("pw".AsSpan(), "$pbkdf2-sha512$i=10000$s=AAAA    AAAA$aGFzaDEyMzQ1Njc4OTAxMjM0NTY="));

        // Randomness.ConstantTimeComparer large ArrayPool path & invalid UTF-16 surrogate fallback
        string largeCompA = new('z', 200);
        string largeCompB = new('z', 200);
        Assert.True(ConstantTimeComparer.Shared.FixedTimeEqualsSecure(largeCompA.AsSpan(), largeCompB.AsSpan()));
        Assert.True(ConstantTimeComparer.Shared.FixedTimeEqualsSecure(invalidUtf16, ['a', '\uD800']));
        Assert.False(ConstantTimeComparer.Shared.FixedTimeEqualsSecure(invalidUtf16, ['a', '\uD801']));
    }

    [Fact]
    public void PciDataGuard_ValidationTrackDetectionAndRedaction_ProtectsCardholderData()
    {
        Assert.True(PciDataGuard.ValidateNoCardholderData(ReadOnlySpan<char>.Empty).IsSuccess);
        Assert.Equal("Pci.TokenRequired", PciDataGuard.ValidatePaymentToken("   ").Error.Code);
        Assert.Equal("Pci.TokenTooLong", PciDataGuard.ValidatePaymentToken("tok_1234567890", maxLength: 6).Error.Code);
        Assert.Equal("Pci.InvalidControlCharacters", PciDataGuard.ValidatePaymentToken("tok_abc\nxyz").Error.Code);
        Assert.Equal("Pci.RawPanProhibited", PciDataGuard.ValidatePaymentToken("4111111111111112").Error.Code);

        // Track 1 & Track 2 boundary / non-matching / overflow / separator / fullwidth cases
        Assert.False(PciDataGuard.ContainsTrackData("0123456789abcdef%".AsSpan()));
        Assert.False(PciDataGuard.ContainsTrackData("%X4111111111111111^DOE/JOHN?".AsSpan()));
        Assert.False(PciDataGuard.ContainsTrackData("%B12345678901234567890^DOE?".AsSpan()));
        Assert.False(PciDataGuard.ContainsTrackData("%B41111111@1111111^DOE?".AsSpan()));
        Assert.True(PciDataGuard.ContainsTrackData("%b4111 1111-1111 1111^DOE/JOHN^2912?".AsSpan()));

        Assert.False(PciDataGuard.ContainsTrackData(";12345678901234567890=2912?".AsSpan()));
        Assert.False(PciDataGuard.ContainsTrackData(";12345=2912?".AsSpan()));
        Assert.False(PciDataGuard.ContainsTrackData(";4111111111111111".AsSpan()));
        Assert.True(PciDataGuard.ContainsTrackData("\uFF1B4111111111111111\uFF1D2912101?".AsSpan()));
        Assert.True(PciDataGuard.ContainsTrackData(";4111111111111111D2912101?".AsSpan()));
        Assert.True(PciDataGuard.ContainsTrackData(";4111111111111111d2912101?".AsSpan()));

        // Unicode dash/space separators & trailing alpha / >19-digit non-PAN runs
        Assert.True(PciDataGuard.ContainsLuhnPan("4111\u00A01111\u20131111\u20021111".AsSpan()));
        Assert.True(PciDataGuard.ContainsLuhnPan("4111\t1111.1111\u22121111".AsSpan()));
        Assert.True(PciDataGuard.ContainsLuhnPan("4111\u16801111\u202F1111\u205F1111".AsSpan()));
        Assert.True(PciDataGuard.ContainsLuhnPan("4111\u30001111\uFEFF1111\uFF0D1111".AsSpan()));
        Assert.True(PciDataGuard.ContainsLuhnPan("4111\uFF0E1111-1111 1111".AsSpan()));
        Assert.False(PciDataGuard.ContainsLuhnPan("4111111111111111A".AsSpan()));
        Assert.False(PciDataGuard.ContainsLuhnPan("1234-5678-9012-3456-7890-1234 end".AsSpan()));
        Assert.False(PciDataGuard.ContainsLuhnPan("12345678901234567890".AsSpan()));

        // RedactPanSequences: null/empty, clean identity reference, Track 1, Track 2, non-Luhn 16-digit + Luhn PAN
        Assert.Equal(string.Empty, PciDataGuard.RedactPanSequences(null));
        Assert.Equal(string.Empty, PciDataGuard.RedactPanSequences(""));
        string cleanText = "Invoice #99812 paid via tok_live_abc";
        Assert.Same(cleanText, PciDataGuard.RedactPanSequences(cleanText));

        string mixed = "T1=%B4111111111111111^DOE/J? T2=;4111111111111111=2912? Ref=1234567890123456 Card=4111 1111 1111 1111 %X %";
        string redacted = PciDataGuard.RedactPanSequences(mixed);
        Assert.DoesNotContain("4111111111111111", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("4111 1111 1111 1111", redacted, StringComparison.Ordinal);
        Assert.Contains("Ref=1234567890123456", redacted, StringComparison.Ordinal);
        Assert.Contains("T1=[REDACTED-PAN]", redacted, StringComparison.Ordinal);
        Assert.Contains("T2=[REDACTED-PAN]", redacted, StringComparison.Ordinal);
        Assert.Contains("Card=[REDACTED-PAN]", redacted, StringComparison.Ordinal);
    }

    private static byte[] BuildPng(
        uint width,
        uint height,
        byte bitDepth,
        byte colorType,
        byte compression = 0,
        byte filter = 0,
        byte interlace = 0,
        byte[]? idatData = null)
    {
        byte[] payload = idatData ?? [0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01];
        return BuildPngCustomChunks(
            width,
            height,
            [("IDAT"u8.ToArray(), payload), ("IEND"u8.ToArray(), [])],
            bitDepth,
            colorType,
            compression,
            filter,
            interlace);
    }

    private static byte[] BuildPngCustomChunks(
        uint width,
        uint height,
        (byte[] Type, byte[] Data)[] chunks,
        byte bitDepth = 8,
        byte colorType = 2,
        byte compression = 0,
        byte filter = 0,
        byte interlace = 0)
    {
        var bytes = new List<byte>();
        bytes.AddRange([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

        byte[] ihdr = new byte[25];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(0, 4), 13u);
        "IHDR"u8.CopyTo(ihdr.AsSpan(4, 4));
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(8, 4), width);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(12, 4), height);
        ihdr[16] = bitDepth;
        ihdr[17] = colorType;
        ihdr[18] = compression;
        ihdr[19] = filter;
        ihdr[20] = interlace;
        bytes.AddRange(ihdr);

        foreach (var (type, data) in chunks)
        {
            byte[] header = new byte[8];
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(0, 4), (uint)data.Length);
            type.AsSpan(0, 4).CopyTo(header.AsSpan(4, 4));
            bytes.AddRange(header);
            bytes.AddRange(data);
            bytes.AddRange([0, 0, 0, 0]); // CRC placeholder
        }

        return bytes.ToArray();
    }

    private static byte[] BuildGif(ushort width, ushort height, bool includeExtension, bool includeLocalColorTable)
    {
        var bytes = new List<byte>();
        bytes.AddRange("GIF89a"u8.ToArray());
        byte[] lsd = new byte[7];
        BinaryPrimitives.WriteUInt16LittleEndian(lsd.AsSpan(0, 2), width);
        BinaryPrimitives.WriteUInt16LittleEndian(lsd.AsSpan(2, 2), height);
        bytes.AddRange(lsd);

        if (includeExtension)
        {
            bytes.AddRange([0x21, 0xF9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
        }

        bytes.Add(0x2C);
        byte[] desc = new byte[9];
        BinaryPrimitives.WriteUInt16LittleEndian(desc.AsSpan(4, 2), width);
        BinaryPrimitives.WriteUInt16LittleEndian(desc.AsSpan(6, 2), height);
        desc[8] = includeLocalColorTable ? (byte)0x80 : (byte)0x00;
        bytes.AddRange(desc);

        if (includeLocalColorTable)
        {
            bytes.AddRange(new byte[6]); // 2-entry LCT (3 * 2 bytes)
        }

        bytes.AddRange([0x02, 0x02, 0x4C, 0x01, 0x00, 0x3B]);
        return bytes.ToArray();
    }

    private static byte[] BuildRiffWebP((string FourCc, uint DeclaredSize, byte[] Data)[] chunks)
    {
        var body = new List<byte>();
        body.AddRange("WEBP"u8.ToArray());
        foreach (var (fourCc, declaredSize, data) in chunks)
        {
            body.AddRange(Encoding.ASCII.GetBytes(fourCc));
            byte[] sz = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(sz, declaredSize);
            body.AddRange(sz);
            body.AddRange(data);
            if ((data.Length & 1) == 1)
            {
                body.Add(0);
            }
        }

        byte[] full = new byte[8 + body.Count];
        "RIFF"u8.CopyTo(full.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(full.AsSpan(4, 4), (uint)body.Count);
        body.CopyTo(full, 8);
        return full;
    }
}
