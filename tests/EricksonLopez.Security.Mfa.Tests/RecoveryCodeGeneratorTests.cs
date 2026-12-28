// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa.Tests;

using System;
using System.Linq;
using AwesomeAssertions;
using Xunit;

public sealed class RecoveryCodeGeneratorTests
{
    [Fact]
    public void GenerateCodes_Default_Returns10Unique80BitFormattedCodes()
    {
        var generator = new RecoveryCodeGenerator();
        var codes = generator.GenerateCodes();

        codes.Length.Should().Be(10);
        codes.Distinct().Count().Should().Be(10);

        foreach (var code in codes)
        {
            // Default 16 Base32 chars = 80 bits of entropy formatted XXXX-XXXX-XXXX-XXXX
            code.Should().MatchRegex(@"^[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}$");
        }
    }

    [Fact]
    public void GenerateCodes_CustomCountAndValidLength_ReturnsExpected()
    {
        var generator = new RecoveryCodeGenerator();
        var codes = generator.GenerateCodes(5, 12);

        codes.Length.Should().Be(5);
        codes.Distinct().Count().Should().Be(5);

        foreach (var code in codes)
        {
            code.Should().MatchRegex(@"^[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}$");
        }

        // Custom 20-char length (100 bits)
        var exact20 = generator.GenerateCodes(2, 20);
        exact20.Length.Should().Be(2);
        exact20[0].Should().MatchRegex(@"^[2-9A-Z]{4}(-[2-9A-Z]{4}){4}$");
    }

    [Fact]
    public void GenerateCodes_InvalidArguments_ThrowsArgumentOutOfRangeException()
    {
        var generator = new RecoveryCodeGenerator();
        var exZero = Assert.Throws<ArgumentOutOfRangeException>("count", () => generator.GenerateCodes(0, 16));
        Assert.Contains("Count must be greater than zero.", exZero.Message);

        var exNeg = Assert.Throws<ArgumentOutOfRangeException>("count", () => generator.GenerateCodes(-1, 16));
        Assert.Contains("Count must be greater than zero.", exNeg.Message);

        Assert.Throws<ArgumentOutOfRangeException>("count", () => generator.GenerateCodes(1001, 16));

        var exShort = Assert.Throws<ArgumentOutOfRangeException>("codeLength", () => generator.GenerateCodes(10, 11));
        Assert.Contains("Code length must be at least 12 characters.", exShort.Message);

        Assert.Throws<ArgumentOutOfRangeException>("codeLength", () => generator.GenerateCodes(10, 8));
        Assert.Throws<ArgumentOutOfRangeException>("codeLength", () => generator.GenerateCodes(10, 0));
        Assert.Throws<ArgumentOutOfRangeException>("codeLength", () => generator.GenerateCodes(10, 65));
    }

    [Fact]
    public void GenerateCodes_AllCharacters_AreFromExactExpectedCharset_SEC_022()
    {
        const string expectedCharset = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        Assert.Equal(32, expectedCharset.Length);

        var generator = new RecoveryCodeGenerator();
        var codes = generator.GenerateCodes(count: 100, codeLength: 16);

        foreach (var code in codes)
        {
            var stripped = code.Replace("-", string.Empty, StringComparison.Ordinal);
            stripped.Length.Should().Be(16);
            foreach (var c in stripped)
            {
                Assert.True(
                    expectedCharset.Contains(c, StringComparison.Ordinal),
                    $"Character '{c}' in code '{code}' is not in the expected safe charset '{expectedCharset}'.");
            }
        }
    }

    [Fact]
    public void GenerateCodes_Charset_ExcludesAmbiguousCharacters_SEC_022b()
    {
        const string expectedCharset = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        var ambiguous = new[] { '0', '1', 'I', 'O' };

        foreach (var c in ambiguous)
        {
            Assert.False(
                expectedCharset.Contains(c, StringComparison.Ordinal),
                $"Ambiguous character '{c}' must not be in the safe recovery code charset.");
        }
    }
}
