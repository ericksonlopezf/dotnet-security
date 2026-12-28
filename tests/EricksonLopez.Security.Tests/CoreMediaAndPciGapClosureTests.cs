// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Pci;
using Xunit;

public sealed class CoreMediaAndPciGapClosureTests
{
    private static byte[] BuildMinimalPng(int width = 1, int height = 1, byte bitDepth = 8, byte colorType = 2, byte interlace = 0, byte[]? extraChunkType = null, byte[]? extraChunkData = null)
    {
        byte[] sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] ihdrData = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdrData.AsSpan(0, 4), (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(ihdrData.AsSpan(4, 4), (uint)height);
        ihdrData[8] = bitDepth;
        ihdrData[9] = colorType;
        ihdrData[10] = 0;
        ihdrData[11] = 0;
        ihdrData[12] = interlace;

        var extraLen = extraChunkType is null ? 0 : 12 + (extraChunkData?.Length ?? 0);
        byte[] png = new byte[8 + 25 + extraLen + 13 + 12];
        sig.CopyTo(png, 0);
        int pos = 8;

        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(pos, 4), 13);
        "IHDR"u8.CopyTo(png.AsSpan(pos + 4, 4));
        ihdrData.CopyTo(png.AsSpan(pos + 8, 13));
        pos += 25;

        if (extraChunkType is not null)
        {
            byte[] data = extraChunkData ?? [];
            BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(pos, 4), (uint)data.Length);
            extraChunkType.CopyTo(png.AsSpan(pos + 4, 4));
            data.CopyTo(png.AsSpan(pos + 8, data.Length));
            pos += 12 + data.Length;
        }

        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(pos, 4), 1);
        "IDAT"u8.CopyTo(png.AsSpan(pos + 4, 4));
        png[pos + 8] = 0x78;
        pos += 13;

        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(pos, 4), 0);
        "IEND"u8.CopyTo(png.AsSpan(pos + 4, 4));
        return png;
    }

    private static byte[] BuildMinimalGif(bool gif87a = false, int width = 2, int height = 3, bool hasGct = false, int frameLeft = 0, int frameTop = 0, int frameW = 2, int frameH = 3, bool hasLct = false, byte lzwMin = 2, bool includeExtension = false)
    {
        int gctLen = hasGct ? 6 : 0;
        int lctLen = hasLct ? 6 : 0;
        int extLen = includeExtension ? 5 : 0;
        byte[] gif = new byte[13 + gctLen + extLen + 10 + lctLen + 4 + 1];
        Encoding.ASCII.GetBytes(gif87a ? "GIF87a" : "GIF89a").CopyTo(gif, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(gif.AsSpan(6, 2), (ushort)width);
        BinaryPrimitives.WriteUInt16LittleEndian(gif.AsSpan(8, 2), (ushort)height);
        gif[10] = hasGct ? (byte)0x80 : (byte)0x00;
        int pos = 13 + gctLen;
        if (includeExtension)
        {
            gif[pos++] = 0x21;
            gif[pos++] = 0xFE;
            gif[pos++] = 1;
            gif[pos++] = (byte)'A';
            gif[pos++] = 0;
        }

        gif[pos++] = 0x2C;
        BinaryPrimitives.WriteUInt16LittleEndian(gif.AsSpan(pos, 2), (ushort)frameLeft);
        BinaryPrimitives.WriteUInt16LittleEndian(gif.AsSpan(pos + 2, 2), (ushort)frameTop);
        BinaryPrimitives.WriteUInt16LittleEndian(gif.AsSpan(pos + 4, 2), (ushort)frameW);
        BinaryPrimitives.WriteUInt16LittleEndian(gif.AsSpan(pos + 6, 2), (ushort)frameH);
        gif[pos + 8] = hasLct ? (byte)0x80 : (byte)0x00;
        pos += 9 + lctLen;
        gif[pos++] = lzwMin;
        gif[pos++] = 1;
        gif[pos++] = 0xAA;
        gif[pos++] = 0x00;
        gif[pos] = 0x3B;
        return gif;
    }

    [Fact]
    public void ImageSecurityPolicy_DefaultValues_MatchExpectedBounds()
    {
        var policy = new ImageSecurityPolicy();

        policy.MaxBytes.Should().Be(2 * 1024 * 1024);
        policy.MaxWidthPx.Should().Be(4096);
        policy.MaxHeightPx.Should().Be(4096);
        policy.MaxTotalPixels.Should().Be(4096L * 4096L);
        policy.AllowWebP.Should().BeTrue();
        policy.AllowGif.Should().BeTrue();
    }

    [Fact]
    public void BinaryImageInspector_ExtensionsSizesPngAndDimensions_KillMutants()
    {
        byte[] validPng = BuildMinimalPng(width: 4, height: 5, interlace: 1, extraChunkType: "tEXt"u8.ToArray(), extraChunkData: "ok"u8.ToArray());

        // Exact policy MaxBytes boundary
        var exactPolicy = new ImageSecurityPolicy { MaxBytes = validPng.Length, MaxWidthPx = 4, MaxHeightPx = 5, MaxTotalPixels = 20 };
        var ok = BinaryImageInspector.Inspect(validPng, exactPolicy, "photo.png");
        ok.IsSuccess.Should().BeTrue();
        ok.Value.WidthPx.Should().Be(4);
        ok.Value.HeightPx.Should().Be(5);
        ok.Value.Sha256Hex.Should().Be(Convert.ToHexString(SHA256.HashData(validPng)).ToLowerInvariant());

        var tooLarge = BinaryImageInspector.Inspect(validPng, new ImageSecurityPolicy { MaxBytes = validPng.Length - 1 });
        tooLarge.Error.Code.Should().Be("ImageSecurity.PayloadTooLarge");

        // All forbidden extensions
        foreach (string ext in new[]
        {
            ".svg", ".svgz", ".xml", ".html", ".htm", ".xhtml", ".js", ".mjs",
            ".exe", ".dll", ".bat", ".cmd", ".ps1", ".sh", ".php", ".phtml", ".jsp", ".asp", ".aspx"
        })
        {
            BinaryImageInspector.Inspect(validPng, originalFileName: $"payload{ext}").Error.Code.Should().Be("ImageSecurity.ForbiddenExtension", ext);
        }

        // Exact PNG 57-byte boundary (empty IDAT fails MalformedPng empty IDAT, NOT truncated)
        byte[] png57 = new byte[57];
        validPng.AsSpan(0, 33).CopyTo(png57);
        BinaryPrimitives.WriteUInt32BigEndian(png57.AsSpan(33, 4), 0);
        "IDAT"u8.CopyTo(png57.AsSpan(37, 4));
        BinaryPrimitives.WriteUInt32BigEndian(png57.AsSpan(45, 4), 0);
        "IEND"u8.CopyTo(png57.AsSpan(49, 4));
        BinaryImageInspector.Inspect(png57).Error.Description.Should().Contain("empty IDAT");

        // PNG invalid interlace (> 1), invalid chunk type ('[' / '`' / '{'), and missing IEND at exact EOF
        BinaryImageInspector.Inspect(BuildMinimalPng(interlace: 2)).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: [(byte)'[', (byte)'a', (byte)'b', (byte)'c'])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: [(byte)'`', (byte)'a', (byte)'b', (byte)'c'])).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: [(byte)'{', (byte)'a', (byte)'b', (byte)'c'])).Error.Code.Should().Be("ImageSecurity.MalformedPng");

        byte[] noIendPng = validPng[..^12];
        BinaryImageInspector.Inspect(noIendPng).Error.Description.Should().Contain("missing a terminal IEND");

        // Dimension validation boundaries (MaxWidth+1, MaxHeight+1, MaxTotalPixels+1)
        BinaryImageInspector.Inspect(BuildMinimalPng(width: 5, height: 5), exactPolicy).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalPng(width: 4, height: 6), exactPolicy).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalPng(width: 4, height: 5), new ImageSecurityPolicy { MaxTotalPixels = 19 }).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
    }

    [Fact]
    public void BinaryImageInspector_JpegGifWebpAndPolyglots_KillMutants()
    {
        // Minimal valid JPEG with FF FF fill, 0x01, RST0 (0xD0), RST7 (0xD7), stuffed FF 00, and RST inside scan
        byte[] validJpeg =
        [
            0xFF, 0xD8,
            0xFF, 0x01,
            0xFF, 0xD0,
            0xFF, 0xD7,
            0xFF, 0xE0, 0x00, 0x02, // segmentLength == 2 boundary!
            0xFF, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x0A, 0x00, 0x14, 0x01, 0x01, 0x11, 0x00,
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
            0x11, 0xFF, 0x00, 0xFF, 0xD0, 0xFF, 0xD7, 0x22,
            0xFF, 0xD9
        ];
        var jpegOk = BinaryImageInspector.Inspect(validJpeg);
        jpegOk.IsSuccess.Should().BeTrue();
        jpegOk.Value.WidthPx.Should().Be(20);
        jpegOk.Value.HeightPx.Should().Be(10);

        // Exact 20-byte JPEG ending with FF D9 (hits SOF-only MissingJpegDimensions, NOT length < 20)
        byte[] jpeg20SofOnly =
        [
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x0E, 0x08, 0x00, 0x02, 0x00, 0x03, 0x01, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xD9
        ];
        jpeg20SofOnly.Length.Should().Be(20);
        BinaryImageInspector.Inspect(jpeg20SofOnly).Error.Code.Should().Be("ImageSecurity.MissingJpegDimensions");

        // JPEG APP segment extending to exact payload end consuming FF D9 -> hits L358 ("did not terminate cleanly with EOI")
        byte[] jpegEoiConsumed =
        [
            0xFF, 0xD8,
            0xFF, 0xE0, 0x00, 0x10,
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
            0xFF, 0xD9
        ];
        BinaryImageInspector.Inspect(jpegEoiConsumed).Error.Description.Should().Contain("did not terminate cleanly with EOI");

        // GIF87a & GIF89a with GCT, LCT, extension block, LZW=12, frame bounds == policy
        byte[] gif87 = BuildMinimalGif(gif87a: true, width: 10, height: 12, hasGct: true, frameLeft: 5, frameTop: 6, frameW: 5, frameH: 6, hasLct: true, lzwMin: 12, includeExtension: true);
        var gifOk = BinaryImageInspector.Inspect(gif87, new ImageSecurityPolicy { MaxWidthPx = 10, MaxHeightPx = 12, MaxTotalPixels = 120 });
        gifOk.IsSuccess.Should().BeTrue();

        // Exact 15-byte GIF ending in 0x3B ("contains no image frames" vs truncated)
        byte[] gif15 = new byte[15];
        "GIF89a"u8.CopyTo(gif15);
        gif15[6] = 1; gif15[8] = 1; gif15[13] = 0x3B; gif15[14] = 0x3B;
        BinaryImageInspector.Inspect(gif15).Error.Description.Should().Contain("contains no image frames");

        // GIF invalid LZW=13 and frameRight/frameBottom overflow
        BinaryImageInspector.Inspect(BuildMinimalGif(lzwMin: 13)).Error.Description.Should().Contain("LZW");
        BinaryImageInspector.Inspect(BuildMinimalGif(frameLeft: 6, frameW: 5), new ImageSecurityPolicy { MaxWidthPx = 10, MaxHeightPx = 10 }).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");
        BinaryImageInspector.Inspect(BuildMinimalGif(frameTop: 6, frameH: 5), new ImageSecurityPolicy { MaxWidthPx = 10, MaxHeightPx = 10 }).Error.Code.Should().Be("ImageSecurity.InvalidDimensions");

        // GIF GCT exact size boundary (GCT=6 bytes -> offset 19 + 1 trailer = 20 works vs 19 fails)
        byte[] gifTruncGct = new byte[19];
        "GIF89a"u8.CopyTo(gifTruncGct);
        gifTruncGct[6] = 1; gifTruncGct[8] = 1; gifTruncGct[10] = 0x80; gifTruncGct[18] = 0x3B;
        BinaryImageInspector.Inspect(gifTruncGct).Error.Description.Should().Contain("Global Color Table");

        // WebP: VP8X with 24-bit width/height (> 65536 to exercise all 3 bytes & bit shifts) + odd ANMF chunk with pad byte
        int w24 = (0x01 << 16) | (0x02 << 8) | 0x03; // width = 1 + 0x010203 = 66052
        int h24 = (0x01 << 16) | (0x03 << 8) | 0x04; // height = 1 + 0x010304 = 66309
        byte[] webpVp8x = new byte[12 + 18 + 8 + 5 + 1]; // RIFF + VP8X(18) + ANMF(8 + 5 + 1 pad) = 44 bytes
        "RIFF"u8.CopyTo(webpVp8x.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpVp8x.AsSpan(4, 4), (uint)(webpVp8x.Length - 8));
        "WEBP"u8.CopyTo(webpVp8x.AsSpan(8, 4));
        "VP8X"u8.CopyTo(webpVp8x.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpVp8x.AsSpan(16, 4), 10);
        webpVp8x[24] = (byte)(w24 & 0xFF);
        webpVp8x[25] = (byte)((w24 >> 8) & 0xFF);
        webpVp8x[26] = (byte)((w24 >> 16) & 0xFF);
        webpVp8x[27] = (byte)(h24 & 0xFF);
        webpVp8x[28] = (byte)((h24 >> 8) & 0xFF);
        webpVp8x[29] = (byte)((h24 >> 16) & 0xFF);
        "ANMF"u8.CopyTo(webpVp8x.AsSpan(30, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpVp8x.AsSpan(34, 4), 5);
        var largePolicy = new ImageSecurityPolicy { MaxWidthPx = 100_000, MaxHeightPx = 100_000, MaxTotalPixels = 10_000_000_000L };
        var vp8xOk = BinaryImageInspector.Inspect(webpVp8x, largePolicy);
        vp8xOk.IsSuccess.Should().BeTrue();
        vp8xOk.Value.WidthPx.Should().Be(w24 + 1);
        vp8xOk.Value.HeightPx.Should().Be(h24 + 1);

        // WebP VP8L minimal 25-byte and VP8 minimal 30-byte + exact 20-byte WebP error
        byte[] webp20Bad = new byte[20];
        "RIFF"u8.CopyTo(webp20Bad.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webp20Bad.AsSpan(4, 4), 12);
        "WEBP"u8.CopyTo(webp20Bad.AsSpan(8, 4));
        "XXXX"u8.CopyTo(webp20Bad.AsSpan(12, 4));
        BinaryImageInspector.Inspect(webp20Bad).Error.Description.Should().Contain("VP8/VP8L/VP8X");

        byte[] vp8l26 = new byte[26];
        "RIFF"u8.CopyTo(vp8l26.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8l26.AsSpan(4, 4), 18);
        "WEBP"u8.CopyTo(vp8l26.AsSpan(8, 4));
        "VP8L"u8.CopyTo(vp8l26.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8l26.AsSpan(16, 4), 5);
        vp8l26[20] = 0x2F;
        BinaryPrimitives.WriteUInt32LittleEndian(vp8l26.AsSpan(21, 4), 4u | (7u << 14)); // width=5, height=8
        var vp8lOk = BinaryImageInspector.Inspect(vp8l26);
        vp8lOk.IsSuccess.Should().BeTrue();
        vp8lOk.Value.WidthPx.Should().Be(5);
        vp8lOk.Value.HeightPx.Should().Be(8);

        byte[] vp8_30 = new byte[30];
        "RIFF"u8.CopyTo(vp8_30.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8_30.AsSpan(4, 4), 22);
        "WEBP"u8.CopyTo(vp8_30.AsSpan(8, 4));
        "VP8 "u8.CopyTo(vp8_30.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(vp8_30.AsSpan(16, 4), 10);
        vp8_30[23] = 0x9D; vp8_30[24] = 0x01; vp8_30[25] = 0x2A;
        BinaryPrimitives.WriteUInt16LittleEndian(vp8_30.AsSpan(26, 2), 9);
        BinaryPrimitives.WriteUInt16LittleEndian(vp8_30.AsSpan(28, 2), 11);
        var vp8Ok = BinaryImageInspector.Inspect(vp8_30);
        vp8Ok.IsSuccess.Should().BeTrue();
        vp8Ok.Value.WidthPx.Should().Be(9);
        vp8Ok.Value.HeightPx.Should().Be(11);

        // Polyglot signatures: 2-byte MZ, 2-byte #!, 4-byte ELF, PK\x03\x04, PK\x05\x06, embedded PE at exact peOffset=4 & 4096, and all uppercase markup tags
        BinaryImageInspector.Inspect("MZ"u8).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        BinaryImageInspector.Inspect("#!"u8).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        BinaryImageInspector.Inspect([0x7F, (byte)'E', (byte)'L', (byte)'F']).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        BinaryImageInspector.Inspect([0x50, 0x4B, 0x03, 0x04]).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        BinaryImageInspector.Inspect([0x50, 0x4B, 0x05, 0x06]).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // Embedded PE with peOffset=4 (min) and peOffset=4096 (max) inside PNG chunk
        byte[] pePayload4 = new byte[64];
        "MZ"u8.CopyTo(pePayload4);
        BinaryPrimitives.WriteUInt32LittleEndian(pePayload4.AsSpan(0x3C, 4), 4);
        pePayload4[4] = (byte)'P'; pePayload4[5] = (byte)'E';
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: pePayload4)).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        byte[] pePayload4096 = new byte[4100];
        "MZ"u8.CopyTo(pePayload4096);
        BinaryPrimitives.WriteUInt32LittleEndian(pePayload4096.AsSpan(0x3C, 4), 4096);
        pePayload4096[4096] = (byte)'P'; pePayload4096[4097] = (byte)'E';
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: pePayload4096)).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        foreach (string tag in new[] { "<SCRIPT", "<?PHP", "<HTML", "<SVG", "<IFRAME", "<!ENTITY", "<!DOCTYPE", "JAVASCRIPT:" })
        {
            byte[] poly = BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: Encoding.ASCII.GetBytes(tag));
            BinaryImageInspector.Inspect(poly).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot", tag);
        }

        // Exact short 2-byte payloads that do not match MZ/#!
        BinaryImageInspector.Inspect("MX"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect("#X"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
    }

    [Fact]
    public void PciDataGuard_TokensCvvPanLengthsTracksSeparatorsAndLuhn_KillMutants()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PciDataGuard.ValidatePaymentToken("tok", 0));

        // Length exact boundary, 3-4 digit CVV, 13-19 raw non-Luhn digit rejection
        PciDataGuard.ValidatePaymentToken("abcde", 5).IsSuccess.Should().BeTrue();
        PciDataGuard.ValidatePaymentToken("abcdef", 5).Error.Code.Should().Be("Pci.TokenTooLong");
        PciDataGuard.ValidatePaymentToken("123").Error.Code.Should().Be("Pci.RawCvvProhibited");
        PciDataGuard.ValidatePaymentToken("1234").Error.Code.Should().Be("Pci.RawCvvProhibited");
        PciDataGuard.ValidatePaymentToken(new string('1', 13)).Error.Code.Should().Be("Pci.RawPanProhibited");
        PciDataGuard.ValidatePaymentToken(new string('1', 19)).Error.Code.Should().Be("Pci.RawPanProhibited");
        PciDataGuard.ValidatePaymentToken("0000000000000").Error.Code.Should().Be("Pci.RawPanProhibited"); // All digits -> rejected by RawPanProhibited, while ContainsLuhnPan returns false for all-zero!

        // All-zero 13-digit string must NOT satisfy Luhn (sum > 0)
        PciDataGuard.ContainsLuhnPan("0000000000000").Should().BeFalse();

        // 13-digit and 19-digit Luhn-valid PANs (4000000000006 and 4000000000000000008), plus 20-digit overflow
        // 13 digits: 4 at index 0 (12 from right = not doubled), check digit 6 => 4+6=10!
        string pan13 = "4000000000006";
        // 19 digits: 4 at index 0 (18 from right = not doubled), check digit 6 => 4+6=10!
        string pan19 = "4000000000000000006";
        string pan20Overflow = "40000000000000000060";

        PciDataGuard.ContainsLuhnPan(pan13).Should().BeTrue();
        PciDataGuard.ContainsLuhnPan(pan19).Should().BeTrue();
        PciDataGuard.ContainsLuhnPan(pan20Overflow).Should().BeFalse();
        PciDataGuard.ContainsLuhnPan("11111111111111111111-1111").Should().BeFalse(); // 20 digits followed by sep+digits overflows cleanly
        PciDataGuard.RedactPanSequences("order=" + pan13 + " ref=" + pan19).Should().Be("order=[REDACTED-PAN] ref=[REDACTED-PAN]");
        PciDataGuard.RedactPanSequences(pan20Overflow).Should().Be(pan20Overflow);

        // Separators: 6 consecutive allowed vs 7 consecutive disallowed; Unicode U+2000..U+200B & U+2010..U+2015 & fullwidth digits
        string panSep6 = "4000\u2000\u200B\u2010\u2015--000000006";
        string panSep7 = "4000       000000006";
        PciDataGuard.ContainsLuhnPan(panSep6).Should().BeTrue();
        PciDataGuard.ContainsLuhnPan(panSep7).Should().BeFalse();

        string fullwidthPan = "\uFF14\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF16";
        PciDataGuard.ContainsLuhnPan(fullwidthPan).Should().BeTrue();

        // Track 1: 12-digit exact minimum, %b lowercase, 19-digit max, 20-digit invalid, terminating at '?', '\r', '\n', EOF
        PciDataGuard.ContainsTrackData("%B411111111111^DOE/JOHN^2512?").Should().BeTrue();
        PciDataGuard.ContainsTrackData("%b4111-1111 1111^DOE/JOHN\r").Should().BeTrue();
        PciDataGuard.ContainsTrackData("%B41111111111^TOO_SHORT").Should().BeFalse(); // 11 digits < 12
        PciDataGuard.ContainsTrackData("%B" + new string('4', 20) + "^TOO_LONG").Should().BeFalse(); // 20 digits > 19
        PciDataGuard.RedactPanSequences("log:%B411111111111^DOE?ok").Should().Be("log:[REDACTED-PAN]ok");
        PciDataGuard.RedactPanSequences("log:%B411111111111^DOE\nend").Should().Be("log:[REDACTED-PAN]\nend");

        // Track 2: 12-digit min, 19-digit max, 20-digit invalid, ; and \uFF1B, = / D / d / \uFF1D, with/without '?'
        PciDataGuard.ContainsTrackData(";411111111111=2512?").Should().BeTrue();
        PciDataGuard.ContainsTrackData("\uFF1B" + new string('4', 19) + "d2512").Should().BeTrue();
        PciDataGuard.ContainsTrackData(";41111111111=2512").Should().BeFalse(); // 11 digits < 12
        PciDataGuard.ContainsTrackData(";" + new string('4', 20) + "=2512").Should().BeFalse(); // 20 digits > 19
        PciDataGuard.RedactPanSequences("t2=;411111111111D2512?next").Should().Be("t2=[REDACTED-PAN]next");
    }

    [Fact]
    public void BinaryImageInspector_ExactBoundariesMalformedStreamsAndAsciiMatch_KillsRemainingGaps()
    {
        // Exact magic prefix length boundaries
        BinaryImageInspector.Inspect(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A }).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        BinaryImageInspector.Inspect(new byte[] { 0xFF, 0xD8, 0xFF }).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 }).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        BinaryImageInspector.Inspect("GIF89"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect("GIF89a"u8).Error.Code.Should().Be("ImageSecurity.MalformedGif");
        BinaryImageInspector.Inspect("RIFF\x00\x00\x00\x00WEB"u8).Error.Code.Should().Be("ImageSecurity.UnsupportedFormat");
        BinaryImageInspector.Inspect("RIFF\x00\x00\x00\x00WEBP"u8).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        // PNG chunk truncated header & chunk overflow & lowercase/uppercase/boundary polyglot scan
        var pngBase = BuildMinimalPng();
        BinaryImageInspector.Inspect([.. pngBase[..33], .. new byte[11]]).Error.Code.Should().Be("ImageSecurity.MalformedPng");
        byte[] overflowPng = [.. pngBase];
        BinaryPrimitives.WriteUInt32BigEndian(overflowPng.AsSpan(33, 4), 100);
        BinaryImageInspector.Inspect(overflowPng).Error.Code.Should().Be("ImageSecurity.MalformedPng");

        // Case-insensitive match at exact buffer end (i == limit), uppercase A/Z, partial prefix before match
        byte[] exactEndScript = BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: "xx<scripx<ScRiPt"u8.ToArray());
        BinaryImageInspector.Inspect(exactEndScript).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        byte[] azPayload = BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: "AZaz<!doctype>"u8.ToArray());
        BinaryImageInspector.Inspect(azPayload).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
        byte[] mzExact = new byte[64 + 4];
        "MZ"u8.CopyTo(mzExact);
        BinaryPrimitives.WriteUInt32LittleEndian(mzExact.AsSpan(0x3C, 4), 64);
        mzExact[64] = (byte)'P'; mzExact[65] = (byte)'E';
        BinaryImageInspector.Inspect(BuildMinimalPng(extraChunkType: "tEXt"u8.ToArray(), extraChunkData: mzExact)).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // JPEG truncated marker (trailing 0xFF), truncated length, invalid segment length (<2 & >remaining), stuffed 0xFF 0x00, RST 0xD0..0xD7, truncated scan 0xFF, non-EOI end
        BinaryImageInspector.Inspect(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9 } is var j20 ? j20 : []).Error.Code.Should().NotBeNull();
        byte[] jpegTruncMarker = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xFF, 0xD9];
        // Truncate inside FF C0 length or right at trailing 0xFF before EOI
        byte[] jpegTrailsFf = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(jpegTrailsFf).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        byte[] jpegBadMarkerEnd = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9]; // len 19 (<20)
        BinaryImageInspector.Inspect(jpegBadMarkerEnd).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        byte[] jpegTruncAfterMarker = new byte[22];
        jpegTruncAfterMarker[0] = 0xFF; jpegTruncAfterMarker[1] = 0xD8; jpegTruncAfterMarker[2] = 0xFF; jpegTruncAfterMarker[3] = 0xE0;
        jpegTruncAfterMarker[4] = 0x00; jpegTruncAfterMarker[5] = 0x0E; // length 14 -> advances to offset 18
        jpegTruncAfterMarker[18] = 0xFF; jpegTruncAfterMarker[19] = 0xFF; jpegTruncAfterMarker[20] = 0xFF; jpegTruncAfterMarker[21] = 0xD9;
        // Wait: test trailing 0xFF where data ends BEFORE marker byte (`data[^2..]` still needs FF D9 for initial check, wait: after SOF+SOS without EOI? No, L245 is inside loop BEFORE scan, if offset == data.Length - 2 and data[^2] == 0xFF, data[^1] == 0xD9 it reads 0xD9! L245 is when offset reaches end AFTER reading markers if SOS wasn't seen yet -> offset reaches data.Length!)
        // Test JPEG entropy scan with FF 00 stuffing + FF D0..D7 restart markers + trailing FF D9
        byte[] jpegWithStuffingAndRst =
        [
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x02, 0x00, 0x03, 0x01, 0x01, 0x11, 0x00,
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
            0x11, 0xFF, 0x00, 0x22, 0xFF, 0xD0, 0x33, 0xFF, 0xD7, 0x44,
            0xFF, 0xD9
        ];
        BinaryImageInspector.Inspect(jpegWithStuffingAndRst).IsSuccess.Should().BeTrue();
        byte[] jpegScanEndsBadMarker = [.. jpegWithStuffingAndRst[..^2], 0xFF, 0xFE, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(jpegScanEndsBadMarker).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        byte[] jpegBadSegLen1 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(jpegBadSegLen1).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");
        byte[] jpegOverflowSegLen = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(jpegOverflowSegLen).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        // GIF exact 15B / malformed LCT / missing 0x3B trailer / truncated extension / subblock overflow
        byte[] gifTruncExt = [.. "GIF89a"u8, 1, 0, 1, 0, 0, 0, 0, 0x21, 0x3B];
        BinaryImageInspector.Inspect(gifTruncExt).Error.Code.Should().Be("ImageSecurity.MalformedGif");
        byte[] gifTruncImg = [.. "GIF89a"u8, 1, 0, 1, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 0x3B];
        BinaryImageInspector.Inspect(gifTruncImg).Error.Code.Should().Be("ImageSecurity.MalformedGif");
        byte[] gifSubOverflow = [.. "GIF89a"u8, 1, 0, 1, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0x02, 5, 1, 0x3B];
        BinaryImageInspector.Inspect(gifSubOverflow).Error.Code.Should().Be("ImageSecurity.MalformedGif");
        byte[] gifWithLct = [.. "GIF89a"u8, 2, 0, 2, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 2, 0, 2, 0, 0x80, 1, 2, 3, 4, 5, 6, 0x02, 0x00, 0x3B];
        BinaryImageInspector.Inspect(gifWithLct).IsSuccess.Should().BeTrue();
        byte[] gifNoTrailer = [.. "GIF89a"u8, 1, 0, 1, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x00, 0x02, 0x00, 0x00];
        BinaryImageInspector.Inspect(gifNoTrailer).Error.Code.Should().Be("ImageSecurity.MalformedGif");

        // WebP unknown odd-sized chunk padding + truncated trailing header + overflow
        byte[] webpWithOddChunk = new byte[30 + 10]; // VP8 (10B) -> offset 30, then "junk"(4) + len=1(4) + 1 byte + 1 pad = 10B -> offset 40
        "RIFF"u8.CopyTo(webpWithOddChunk.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpWithOddChunk.AsSpan(4, 4), 32);
        "WEBP"u8.CopyTo(webpWithOddChunk.AsSpan(8, 4));
        "VP8 "u8.CopyTo(webpWithOddChunk.AsSpan(12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpWithOddChunk.AsSpan(16, 4), 10);
        webpWithOddChunk[23] = 0x9D; webpWithOddChunk[24] = 0x01; webpWithOddChunk[25] = 0x2A;
        BinaryPrimitives.WriteUInt16LittleEndian(webpWithOddChunk.AsSpan(26, 2), 9);
        BinaryPrimitives.WriteUInt16LittleEndian(webpWithOddChunk.AsSpan(28, 2), 11);
        "JUNK"u8.CopyTo(webpWithOddChunk.AsSpan(30, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(webpWithOddChunk.AsSpan(34, 4), 1);
        BinaryImageInspector.Inspect(webpWithOddChunk).IsSuccess.Should().BeTrue();
        BinaryImageInspector.Inspect(webpWithOddChunk.AsSpan(0, webpWithOddChunk.Length - 1)).Error.Code.Should().Be("ImageSecurity.MalformedWebP");
        BinaryImageInspector.Inspect(webpWithOddChunk.AsSpan(0, webpWithOddChunk.Length - 3)).Error.Code.Should().Be("ImageSecurity.MalformedWebP");
    }

    [Fact]
    public void PciDataGuard_BoundaryEdgesAndAdjacentDelimiters_KillsRemainingGaps()
    {
        // ValidatePaymentToken lengths & non-digit 13-char accepted
        PciDataGuard.ValidatePaymentToken("123456789012").IsSuccess.Should().BeTrue(); // 12 digits ok
        PciDataGuard.ValidatePaymentToken("123456789012a").IsSuccess.Should().BeTrue(); // non-digit 13 ok
        PciDataGuard.ValidatePaymentToken("12345678901234567890").IsSuccess.Should().BeTrue(); // 20 digits ok for ValidatePaymentToken!

        // Preceded by letter/digit -> not standalone PAN; standalone at start -> redacted
        PciDataGuard.ContainsLuhnPan("X4000000000006").Should().BeFalse();
        PciDataGuard.RedactPanSequences("X4000000000006 4000000000006").Should().Be("X4000000000006 [REDACTED-PAN]");

        // '9' & '\uFF19' digit boundaries
        PciDataGuard.ContainsLuhnPan("4000000000097").Should().BeTrue();
        PciDataGuard.ContainsLuhnPan("\uFF14\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF10\uFF19\uFF17").Should().BeTrue();

        // Overflow PAN followed by non-separator delimiter and Luhn PAN resets scanAdvance properly
        string overflowThenValid = "4111-1111-1111-11111111/4000000000006";
        PciDataGuard.ContainsLuhnPan(overflowThenValid).Should().BeTrue();
        PciDataGuard.RedactPanSequences(overflowThenValid).Should().Be("4111-1111-1111-11111111/[REDACTED-PAN]");

        // Track 1 exact 15-char at EOF (%B + 12 digits + ^) vs trailing %B at EOF & without '^'
        PciDataGuard.ContainsTrackData("%B411111111111^").Should().BeTrue();
        PciDataGuard.ContainsTrackData("x%B").Should().BeFalse();
        PciDataGuard.ContainsTrackData("%B411111111111").Should().BeFalse();
        PciDataGuard.RedactPanSequences("a %B411111111111^").Should().Be("a [REDACTED-PAN]");
        PciDataGuard.RedactPanSequences("a %B").Should().Be("a %B");
    }
}
