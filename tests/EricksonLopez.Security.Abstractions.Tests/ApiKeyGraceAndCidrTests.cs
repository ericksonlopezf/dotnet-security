// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tests;

using System;
using System.Net;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using Xunit;

public sealed class ApiKeyGraceAndCidrTests
{
    [Fact]
    public void IsActive_GraceUntilUtcWindow_EnforcesRotationDeadline()
    {
        var now = new DateTimeOffset(2026, 11, 21, 12, 0, 0, TimeSpan.Zero);
        var baseKey = new ApiKey(
            Id: new ApiKeyId("sk_live_12345678"),
            OwnerId: "tenant-1",
            Name: "Integration Key",
            DisplayPrefix: "sk_live_1234****",
            HashedSecret: new string('a', 64),
            CreatedAtUtc: now.AddDays(-10),
            ExpiresAtUtc: now.AddDays(30))
        {
            PepperVersion = 2
        };

        baseKey.PepperVersion.Should().Be(2);
        baseKey.IsActive(now).Should().BeTrue();

        var activeGraceKey = baseKey with { GraceUntilUtc = now.AddMinutes(15) };
        activeGraceKey.IsActive(now).Should().BeTrue();

        var boundaryGraceKey = baseKey with { GraceUntilUtc = now };
        boundaryGraceKey.IsActive(now).Should().BeFalse();

        var expiredGraceKey = baseKey with { GraceUntilUtc = now.AddMinutes(-1) };
        expiredGraceKey.IsActive(now).Should().BeFalse();

        var revokedWithFutureGrace = activeGraceKey with { RevokedAtUtc = now.AddSeconds(-5) };
        revokedWithFutureGrace.IsActive(now).Should().BeFalse();
    }

    [Fact]
    public void IsClientIpAllowed_ConfiguredIpv4AndIpv6Cidrs_ValidatesAccurately()
    {
        var unrestricted = new ApiKey(
            new ApiKeyId("sk_live_00000001"),
            "owner-1",
            "Unrestricted",
            "sk_live_****",
            new string('b', 64),
            DateTimeOffset.UtcNow);

        unrestricted.IsClientIpAllowed(null).Should().BeTrue();
        unrestricted.IsClientIpAllowed(IPAddress.Parse("203.0.113.10")).Should().BeTrue();

        var emptyCidrs = unrestricted with { AllowedCidrs = Array.Empty<string>() };
        emptyCidrs.IsClientIpAllowed(IPAddress.Parse("203.0.113.10")).Should().BeTrue();

        var restricted = unrestricted with
        {
            AllowedCidrs = [" ", "invalid-cidr", "10.20.0.0/16", "2001:db8:abcd::/48"]
        };

        restricted.IsClientIpAllowed(null).Should().BeFalse();
        restricted.IsClientIpAllowed(IPAddress.Parse("10.20.45.99")).Should().BeTrue();
        restricted.IsClientIpAllowed(IPAddress.Parse("::ffff:10.20.45.99")).Should().BeTrue();
        restricted.IsClientIpAllowed(IPAddress.Parse("10.21.0.1")).Should().BeFalse();
        restricted.IsClientIpAllowed(IPAddress.Parse("::ffff:10.21.0.1")).Should().BeFalse();
        restricted.IsClientIpAllowed(IPAddress.Parse("2001:db8:abcd:0001::5")).Should().BeTrue();
        restricted.IsClientIpAllowed(IPAddress.Parse("2001:db8:ffff::1")).Should().BeFalse();
    }

    private sealed class StubApiKeyValidator(ApiKey key) : EricksonLopez.Security.Abstractions.Tokens.IApiKeyValidator
    {
        public System.Threading.Tasks.ValueTask<EricksonLopez.Result.Result<ApiKey>> ValidateApiKeyAsync(
            string plaintextApiKey,
            System.Threading.CancellationToken cancellationToken = default) =>
            plaintextApiKey == "valid"
                ? System.Threading.Tasks.ValueTask.FromResult(EricksonLopez.Result.Result.Success(key))
                : System.Threading.Tasks.ValueTask.FromResult(EricksonLopez.Result.Result.Failure<ApiKey>(EricksonLopez.Security.Abstractions.Errors.SecurityError.InvalidToken()));
    }

    [Fact]
    public async System.Threading.Tasks.Task IApiKeyValidator_DefaultClientIpOverload_EnforcesAllowedCidrsFailClosed()
    {
        var key = new ApiKey(
            new ApiKeyId("sk_live_00000002"),
            "owner-1",
            "Restricted",
            "sk_live_****",
            new string('c', 64),
            DateTimeOffset.UtcNow)
        {
            AllowedCidrs = ["10.20.0.0/16"]
        };

        EricksonLopez.Security.Abstractions.Tokens.IApiKeyValidator validator = new StubApiKeyValidator(key);
        (await validator.ValidateApiKeyAsync("invalid", IPAddress.Parse("10.20.1.1"))).Error.Code.Should().Be("Security.InvalidToken");
        (await validator.ValidateApiKeyAsync("valid", clientIpAddress: null)).Error.Code.Should().Be("Security.ClientIpRejected");
        (await validator.ValidateApiKeyAsync("valid", IPAddress.Parse("192.168.1.1"))).Error.Code.Should().Be("Security.ClientIpNotAllowed");
        (await validator.ValidateApiKeyAsync("valid", IPAddress.Parse("::ffff:10.20.1.5"))).IsSuccess.Should().BeTrue();

        var unrestrictedValidator = (EricksonLopez.Security.Abstractions.Tokens.IApiKeyValidator)new StubApiKeyValidator(key with { AllowedCidrs = null });
        (await unrestrictedValidator.ValidateApiKeyAsync("valid", clientIpAddress: null)).IsSuccess.Should().BeTrue();
    }
}
