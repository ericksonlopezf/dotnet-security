// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa.Tests;

using System;
using System.Text;
using AwesomeAssertions;
using Xunit;

public sealed class Base32EncodingTests
{
    // Official RFC 4648 Section 10 Base32 Test Vectors (both unpadded and padded)
    [Theory]
    [InlineData("", "", "")]
    [InlineData("f", "MY", "MY======")]
    [InlineData("fo", "MZXQ", "MZXQ====")]
    [InlineData("foo", "MZXW6", "MZXW6===")]
    [InlineData("foob", "MZXW6YQ", "MZXW6YQ=")]
    [InlineData("fooba", "MZXW6YTB", "MZXW6YTB")]
    [InlineData("foobar", "MZXW6YTBOI", "MZXW6YTBOI======")]
    public void Base32_Rfc4648Section10TestVectors_EncodeAndDecodeMatch(
        string raw,
        string expectedUnpadded,
        string expectedPadded)
    {
        var rawBytes = Encoding.ASCII.GetBytes(raw);

        var encodedUnpadded = Base32Encoding.ToBase32String(rawBytes);
        encodedUnpadded.Should().Be(expectedUnpadded);

        var encodedPadded = Base32Encoding.ToBase32String(rawBytes, includePadding: true);
        encodedPadded.Should().Be(expectedPadded);

        var decodedUnpadded = Base32Encoding.FromBase32String(encodedUnpadded);
        Encoding.ASCII.GetString(decodedUnpadded).Should().Be(raw);

        var decodedPadded = Base32Encoding.FromBase32String(encodedPadded);
        Encoding.ASCII.GetString(decodedPadded).Should().Be(raw);
    }

    [Fact]
    public void Base32_EmptyInput_HandlesEmptyEdgeCases()
    {
        Base32Encoding.ToBase32String(Array.Empty<byte>()).Should().Be(string.Empty);
        Base32Encoding.ToBase32String(ReadOnlySpan<byte>.Empty, includePadding: true).Should().Be(string.Empty);
        Assert.Same(Array.Empty<byte>(), Base32Encoding.FromBase32String(""));
        Assert.Same(Array.Empty<byte>(), Base32Encoding.FromBase32String("   "));
    }

    [Theory]
    [InlineData("=")]
    [InlineData("===")]
    [InlineData("========")]
    [InlineData("MY=")]                   // 2 data chars require 6 '=' pads, not 1
    [InlineData("MY===")]                 // invalid quantum length 5
    [InlineData("MY=======")]             // 9 chars total
    [InlineData("MZXW6=")]                // 5 data chars require 3 '=' pads, not 1
    [InlineData("MZXW6YTB========")]      // 8 data chars cannot have an empty 8-pad quantum
    [InlineData("MY=A")]                  // '=' inside body
    [InlineData("MZXW6===MY======")]      // '=' between two quanta
    [InlineData("JBSWY3DPEHPK3PXP===")]   // 16 data chars + 3 pads (invalid mod 8)
    public void Base32_InvalidRfc4648Padding_ThrowsFormatExceptionAndFailsTryDecode(string malformed)
    {
        Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String(malformed));
        Base32Encoding.TryDecode(malformed, out var bytes).Should().BeFalse();
        bytes.Should().BeEmpty();
    }

    [Fact]
    public void Base32_ArgumentValidation_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => Base32Encoding.ToBase32String(null!));
        Assert.Throws<ArgumentNullException>(() => Base32Encoding.FromBase32String(null!));
    }

    [Fact]
    public void Base32_InvalidCharacters_ThrowsFormatException()
    {
        var ex1 = Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZXW6Y1B")); // '1' is invalid
        Assert.Contains("Invalid Base32 character", ex1.Message);

        var ex8 = Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZXW6Y8B")); // '8' is invalid
        Assert.Contains("Invalid Base32 character", ex8.Message);

        Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZXW6Y9B")); // '9' is invalid
        Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZXW6Y0B")); // '0' is invalid
        Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZXW6Y?B")); // '?' is invalid
    }

    [Fact]
    public void Base32_WithPaddingAndWhitespace_DecodesCorrectly()
    {
        var decoded = Base32Encoding.FromBase32String("  MZXW6===  ");
        Encoding.ASCII.GetString(decoded).Should().Be("foo");
    }

    [Fact]
    public void Base32_ExactBitBoundaries_EncodeAndDecode()
    {
        byte[] b1 = [0b11111000];
        byte[] b2 = [0xAA, 0x55];
        byte[] b3 = [0x12, 0x34, 0x56];
        byte[] b4 = [0xFF, 0x00, 0xAA, 0x55];
        byte[] b5 = [0x01, 0x02, 0x03, 0x04, 0x05];

        Base32Encoding.FromBase32String(Base32Encoding.ToBase32String(b1)).Should().BeEquivalentTo(b1);
        Base32Encoding.FromBase32String(Base32Encoding.ToBase32String(b2)).Should().BeEquivalentTo(b2);
        Base32Encoding.FromBase32String(Base32Encoding.ToBase32String(b3)).Should().BeEquivalentTo(b3);
        Base32Encoding.FromBase32String(Base32Encoding.ToBase32String(b4)).Should().BeEquivalentTo(b4);
        Base32Encoding.FromBase32String(Base32Encoding.ToBase32String(b5)).Should().BeEquivalentTo(b5);
    }

    [Fact]
    public void Base32_Roundtrip_VariousByteLengths()
    {
        for (var len = 1; len <= 40; len++)
        {
            var bytes = new byte[len];
            for (var i = 0; i < len; i++)
            {
                bytes[i] = (byte)((i * 37 + 13) & 0xFF);
            }

            var encoded = Base32Encoding.ToBase32String(bytes);
            var expectedLen = (int)Math.Ceiling(len * 8.0 / 5.0);
            encoded.Length.Should().Be(expectedLen);

            var decoded = Base32Encoding.FromBase32String(encoded);
            decoded.Should().BeEquivalentTo(bytes);

            var padded = Base32Encoding.ToBase32String(bytes, includePadding: true);
            (padded.Length % 8).Should().Be(0);
            Base32Encoding.FromBase32String(padded).Should().BeEquivalentTo(bytes);
        }
    }

    [Fact]
    public void Base32_ExactFiveByteMultiple_HasNoTrailingLeftoverChars()
    {
        byte[] fiveBytes = [1, 2, 3, 4, 5];
        var encoded5 = Base32Encoding.ToBase32String(fiveBytes);
        encoded5.Length.Should().Be(8);

        byte[] tenBytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        var encoded10 = Base32Encoding.ToBase32String(tenBytes);
        encoded10.Length.Should().Be(16);
    }

    [Fact]
    public void Base32_OverlongInput_ThrowsArgumentException()
    {
        var overlongInput = new string('A', 2049);
        var ex = Assert.Throws<ArgumentException>(() => Base32Encoding.FromBase32String(overlongInput));
        Assert.Contains("maximum allowed length", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Base32_ExactlyAtLengthLimit_DoesNotThrow()
    {
        var atLimit = new string('A', 2048);
        var decoded = Base32Encoding.FromBase32String(atLimit);
        decoded.Length.Should().Be(1280);
    }

    [Fact]
    public void Base32_TryDecode_And_DecodeLenient_WithInteriorSpacesAndLowercase_DecodesCorrectly()
    {
        var expected = Encoding.ASCII.GetBytes("foo");
        const string input = " m z x w 6 = = = ";

        Base32Encoding.TryDecode(input, out var decoded).Should().BeTrue();
        decoded.Should().BeEquivalentTo(expected);
        Base32Encoding.DecodeLenient(input).Should().BeEquivalentTo(expected);
        Base32Encoding.FromBase32String(input).Should().BeEquivalentTo(expected);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("€")]
    [InlineData("!")]
    [InlineData("A")]
    [InlineData("00======")]
    [InlineData("11======")]
    [InlineData("88======")]
    [InlineData("INVALID?CHAR")]
    public void Base32_TryDecode_And_DecodeLenient_WithInvalidOrEmptyInput_ReturnsEmptyWithoutThrowing(string? input)
    {
        Base32Encoding.TryDecode(input, out var bytes).Should().BeFalse();
        bytes.Should().BeEmpty();
        Base32Encoding.DecodeLenient(input).Should().BeEmpty();
    }

    [Fact]
    public void Base32_NonZeroTrailingPadBits_RejectedInStrictMode_AcceptedInLenientMode()
    {
        // "MZ======" has 2 Base32 chars (10 bits: 'M'=12=01100, 'Z'=25=11001 -> 01100_11001; last 2 pad bits are '01' != 0)
        Assert.Throws<FormatException>(() => Base32Encoding.FromBase32String("MZ======"));
        Base32Encoding.TryDecode("MZ======", out var strictBytes).Should().BeFalse();
        strictBytes.Should().BeEmpty();

        Base32Encoding.TryDecode("MZ======", out var lenientBytes, ignorePaddingBits: true).Should().BeTrue();
        lenientBytes.Should().HaveCount(1);
    }

    [Theory]
    [InlineData(0, "755224")]
    [InlineData(1, "287082")]
    [InlineData(2, "359152")]
    [InlineData(3, "969429")]
    [InlineData(4, "338314")]
    [InlineData(5, "254676")]
    [InlineData(6, "287922")]
    [InlineData(7, "162583")]
    [InlineData(8, "399871")]
    [InlineData(9, "520489")]
    [InlineData(37037036, "081804")]
    public void TotpService_ComputeHotpCode_MatchesRfc4226Vectors(long counter, string expectedOtp)
    {
        var rfcSecretBytes = "12345678901234567890"u8;
        TotpService.ComputeHotpCode(rfcSecretBytes, counter).Should().Be(expectedOtp);
    }
}
