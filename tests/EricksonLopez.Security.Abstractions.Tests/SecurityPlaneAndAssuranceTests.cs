// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tests;

using System;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using Xunit;

public sealed class SecurityPlaneAndAssuranceTests
{
    [Fact]
    public void ToWireCode_ValidSecurityPlanes_ReturnsCanonicalUppercaseCodes()
    {
        SecurityPlane.Control.ToWireCode().Should().Be("CONTROL");
        SecurityPlane.Tenant.ToWireCode().Should().Be("TENANT");
        SecurityPlane.Service.ToWireCode().Should().Be("M2M");
    }

    [Fact]
    public void ToWireCode_UndefinedOrNoneSecurityPlane_ThrowsArgumentOutOfRangeException()
    {
        var invalid = (SecurityPlane)99;
        Assert.Throws<ArgumentOutOfRangeException>(() => invalid.ToWireCode());
        Assert.Throws<ArgumentOutOfRangeException>(() => SecurityPlane.None.ToWireCode());
        default(SecurityPlane).Should().Be(SecurityPlane.None);
    }

    [Theory]
    [InlineData("CONTROL", SecurityPlane.Control)]
    [InlineData(" control ", SecurityPlane.Control)]
    [InlineData("TENANT", SecurityPlane.Tenant)]
    [InlineData("tenant", SecurityPlane.Tenant)]
    [InlineData("M2M", SecurityPlane.Service)]
    [InlineData("m2m", SecurityPlane.Service)]
    [InlineData("SERVICE", SecurityPlane.Service)]
    [InlineData(" service ", SecurityPlane.Service)]
    public void TryParseWireCode_RecognizedSecurityPlaneStrings_ReturnsTrueAndExpectedPlane(string raw, SecurityPlane expected)
    {
        bool parsed = SecurityPlaneWireFormat.TryParseWireCode(raw, out var actual);
        parsed.Should().BeTrue();
        actual.Should().Be(expected);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("UNKNOWN")]
    public void TryParseWireCode_InvalidOrEmptySecurityPlaneStrings_ReturnsFalse(string? raw)
    {
        bool parsed = SecurityPlaneWireFormat.TryParseWireCode(raw, out var actual);
        parsed.Should().BeFalse();
        actual.Should().Be(SecurityPlane.None);
    }

    [Fact]
    public void ToWireCode_ValidAssuranceLevels_ReturnsCanonicalLowercaseCodes()
    {
        AuthenticationAssuranceLevel.None.ToWireCode().Should().Be("none");
        AuthenticationAssuranceLevel.Aal1.ToWireCode().Should().Be("aal1");
        AuthenticationAssuranceLevel.Aal2.ToWireCode().Should().Be("aal2");
        AuthenticationAssuranceLevel.Aal3.ToWireCode().Should().Be("aal3");
    }

    [Fact]
    public void ToWireCode_UndefinedAssuranceLevel_ThrowsArgumentOutOfRangeException()
    {
        var invalid = (AuthenticationAssuranceLevel)99;
        Assert.Throws<ArgumentOutOfRangeException>(() => invalid.ToWireCode());
    }

    [Theory]
    [InlineData("none", AuthenticationAssuranceLevel.None)]
    [InlineData("0", AuthenticationAssuranceLevel.None)]
    [InlineData("aal1", AuthenticationAssuranceLevel.Aal1)]
    [InlineData(" AAL1 ", AuthenticationAssuranceLevel.Aal1)]
    [InlineData("1", AuthenticationAssuranceLevel.Aal1)]
    [InlineData("aal2", AuthenticationAssuranceLevel.Aal2)]
    [InlineData("AAL2", AuthenticationAssuranceLevel.Aal2)]
    [InlineData("2", AuthenticationAssuranceLevel.Aal2)]
    [InlineData("aal3", AuthenticationAssuranceLevel.Aal3)]
    [InlineData("AAL3", AuthenticationAssuranceLevel.Aal3)]
    [InlineData("3", AuthenticationAssuranceLevel.Aal3)]
    public void TryParseWireCode_RecognizedAssuranceStrings_ReturnsTrueAndExpectedLevel(string raw, AuthenticationAssuranceLevel expected)
    {
        bool parsed = AuthenticationAssuranceLevelWireFormat.TryParseWireCode(raw, out var actual);
        parsed.Should().BeTrue();
        actual.Should().Be(expected);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("aal4")]
    [InlineData("invalid")]
    public void TryParseWireCode_InvalidAssuranceStrings_ReturnsFalseAndNone(string? raw)
    {
        bool parsed = AuthenticationAssuranceLevelWireFormat.TryParseWireCode(raw, out var actual);
        parsed.Should().BeFalse();
        actual.Should().Be(AuthenticationAssuranceLevel.None);
    }

    [Fact]
    public void SecurityError_NewCredentialAndEnvelopeErrors_ReturnExpectedCodesAndDescriptions()
    {
        var keyMismatch = SecurityError.KeyVersionMismatch(2, 1);
        keyMismatch.Code.Should().Be("Security.KeyVersionMismatch");
        keyMismatch.Description.Should().Contain("'1'").And.Contain("'2'");

        var ipRejectedDefault = SecurityError.ClientIpRejected();
        ipRejectedDefault.Code.Should().Be("Security.ClientIpRejected");
        ipRejectedDefault.Description.Should().Contain("CIDR");

        var ipRejectedCustom = SecurityError.ClientIpRejected("Custom IP error");
        ipRejectedCustom.Description.Should().Be("Custom IP error");

        var ipNotAllowedDefault = SecurityError.ClientIpNotAllowed();
        ipNotAllowedDefault.Code.Should().Be("Security.ClientIpNotAllowed");
        ipNotAllowedDefault.Description.Should().Contain("outside");

        var ipNotAllowedCustom = SecurityError.ClientIpNotAllowed("Custom allowlist failure");
        ipNotAllowedCustom.Description.Should().Be("Custom allowlist failure");
    }

    [Fact]
    public void TokenRevocationStoreUnavailableException_Constructors_PreserveMessageAndInnerException()
    {
        var defaultEx = new TokenRevocationStoreUnavailableException();
        defaultEx.Message.Should().Contain("fail-closed");
        defaultEx.InnerException.Should().BeNull();

        var msgEx = new TokenRevocationStoreUnavailableException("Redis unreachable");
        msgEx.Message.Should().Be("Redis unreachable");

        var inner = new InvalidOperationException("Socket closed");
        var wrappedEx = new TokenRevocationStoreUnavailableException("Store down", inner);
        wrappedEx.Message.Should().Be("Store down");
        wrappedEx.InnerException.Should().BeSameAs(inner);
    }
}
