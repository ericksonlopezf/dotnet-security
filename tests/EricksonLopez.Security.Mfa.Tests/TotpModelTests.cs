// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa.Tests;

using System;
using AwesomeAssertions;
using Xunit;

public sealed class TotpModelTests
{
    [Fact]
    public void TotpOptions_Defaults_AreConfiguredProperly()
    {
        var options = new TotpOptions();

        options.Digits.Should().Be(6);
        options.PeriodSeconds.Should().Be(30);
        options.Algorithm.Should().Be(TotpHashAlgorithm.Sha1);
        options.AllowedDriftSteps.Should().Be(1);
        options.PreventReplay.Should().BeTrue();

        options.Digits = 8;
        options.PeriodSeconds = 60;
        options.Algorithm = TotpHashAlgorithm.Sha512;
        options.AllowedDriftSteps = 2;

        options.Digits.Should().Be(8);
        options.PeriodSeconds.Should().Be(60);
        options.Algorithm.Should().Be(TotpHashAlgorithm.Sha512);
        options.AllowedDriftSteps.Should().Be(2);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(7)]
    [InlineData(9)]
    [InlineData(0)]
    public void TotpOptions_InvalidDigits_ThrowsArgumentOutOfRangeException(int invalidDigits)
    {
        var options = new TotpOptions();
        Assert.Throws<ArgumentOutOfRangeException>(() => options.Digits = invalidDigits);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(14)]
    [InlineData(301)]
    public void TotpOptions_InvalidPeriodSeconds_ThrowsArgumentOutOfRangeException(int invalidPeriod)
    {
        var options = new TotpOptions();
        Assert.Throws<ArgumentOutOfRangeException>(() => options.PeriodSeconds = invalidPeriod);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(11)]
    [InlineData(10_000)]
    public void TotpOptions_InvalidAllowedDriftSteps_ThrowsArgumentOutOfRangeException(int invalidDrift)
    {
        var options = new TotpOptions();
        Assert.Throws<ArgumentOutOfRangeException>(() => options.AllowedDriftSteps = invalidDrift);
    }

    [Fact]
    public void TotpOptions_ValidBoundaryValues_AreAccepted()
    {
        var options = new TotpOptions
        {
            PeriodSeconds = 15,
            AllowedDriftSteps = 0,
            Digits = 6
        };
        options.PeriodSeconds.Should().Be(15);
        options.AllowedDriftSteps.Should().Be(0);

        options.PeriodSeconds = 300;
        options.AllowedDriftSteps = 10;
        options.Digits = 8;
        options.PeriodSeconds.Should().Be(300);
        options.AllowedDriftSteps.Should().Be(10);

        Assert.Throws<ArgumentOutOfRangeException>(() => options.Algorithm = (TotpHashAlgorithm)99);
    }

    [Fact]
    public void TotpHashAlgorithm_EnumValues_MatchExpected()
    {
        ((int)TotpHashAlgorithm.Sha1).Should().Be(0);
        ((int)TotpHashAlgorithm.Sha256).Should().Be(1);
        ((int)TotpHashAlgorithm.Sha512).Should().Be(2);
    }

    [Fact]
    public void TotpSetupInfo_RedactsSensitiveFieldsInToString_SEC_064()
    {
        var info1 = new TotpSetupInfo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ", "otpauth://totp/Erickson:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        var info2 = new TotpSetupInfo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ", "otpauth://totp/Erickson:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        var info3 = info1 with { SecretKey = "OTHER" };

        info1.SecretKey.Should().Be("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        info1.Should().Be(info2);
        info1.Should().NotBe(info3);

        var text = info1.ToString();
        text.Should().Contain("[REDACTED]");
        text.Should().NotContain("GEZDGNBVGY3TQOJQ");
        text.Should().NotContain("otpauth://");
    }
}
