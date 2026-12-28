// Copyright © Erickson Lopez. MIT License.
using System;
using System.Net;
using AwesomeAssertions;
using Xunit;

namespace EricksonLopez.Security.Network.Tests;

public sealed class TenantIpAccessEvaluatorTests
{
    private readonly TenantIpAccessEvaluator _evaluator = TenantIpAccessEvaluator.Instance;
    private static readonly DateTimeOffset FixedNow = new(2026, 11, 24, 19, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Evaluate_DenyOverridesAllow_EvenWhenAllowIsMoreSpecific()
    {
        var allowSpecific = TenantIpRule.Create("allow-host", "203.0.113.42/32", IpAccessEffect.Allow).Value;
        var denySubnet = TenantIpRule.Create("deny-subnet", "203.0.113.0/24", IpAccessEffect.Deny).Value;

        var decision = _evaluator.Evaluate("203.0.113.42", [allowSpecific, denySubnet], evaluationTimeUtc: FixedNow);

        decision.IsAllowed.Should().BeFalse();
        decision.Reason.Should().Be(IpAccessDecisionReason.DeniedByMatchingRule);
        decision.MatchedRuleId.Should().Be("deny-subnet");
    }

    [Fact]
    public void Evaluate_AllowlistPresent_AllowsMatchingAndBlocksUnlisted()
    {
        var office = TenantIpRule.Create("office-v4", "198.51.100.0/24", IpAccessEffect.Allow).Value;
        var officeV6 = TenantIpRule.Create("office-v6", "2001:db8:abcd::/48", IpAccessEffect.Allow).Value;

        var allowedV4 = _evaluator.Evaluate("198.51.100.19", [office, officeV6], evaluationTimeUtc: FixedNow);
        allowedV4.IsAllowed.Should().BeTrue();
        allowedV4.Reason.Should().Be(IpAccessDecisionReason.AllowedByMatchingRule);
        allowedV4.MatchedRuleId.Should().Be("office-v4");

        var allowedMapped = _evaluator.Evaluate(IPAddress.Parse("::ffff:198.51.100.19"), [office, officeV6], evaluationTimeUtc: FixedNow);
        allowedMapped.IsAllowed.Should().BeTrue();

        var allowedV6 = _evaluator.Evaluate("2001:db8:abcd:0001::5", [office, officeV6], evaluationTimeUtc: FixedNow);
        allowedV6.IsAllowed.Should().BeTrue();
        allowedV6.MatchedRuleId.Should().Be("office-v6");

        var deniedUnlisted = _evaluator.Evaluate("192.0.2.77", [office, officeV6], evaluationTimeUtc: FixedNow);
        deniedUnlisted.IsAllowed.Should().BeFalse();
        deniedUnlisted.Reason.Should().Be(IpAccessDecisionReason.DeniedNoMatchingAllowRule);
    }

    [Fact]
    public void Evaluate_OnlyBlocklistOrEmpty_FollowsDefaultBehavior_AndIgnoresExpiredRules()
    {
        var expiredDeny = TenantIpRule.Create(
            "expired-deny",
            "192.0.2.10",
            IpAccessEffect.Deny,
            expiresAtUtc: FixedNow.AddMinutes(-5)).Value;

        var decision = _evaluator.Evaluate("192.0.2.10", [expiredDeny], IpAccessDefaultBehavior.AllowWhenNoAllowRules, FixedNow);
        decision.IsAllowed.Should().BeTrue();
        decision.Reason.Should().Be(IpAccessDecisionReason.AllowedByDefaultNoAllowRules);

        var strictDeny = _evaluator.Evaluate("192.0.2.10", [expiredDeny], IpAccessDefaultBehavior.DenyByDefault, FixedNow);
        strictDeny.IsAllowed.Should().BeFalse();
        strictDeny.Reason.Should().Be(IpAccessDecisionReason.DeniedNoMatchingAllowRule);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData("010.0.0.1")]
    [InlineData("0x7f000001")]
    [InlineData("2130706433")]
    [InlineData("127.1")]
    public void Evaluate_InvalidIp_ReturnsDeniedInvalidClientIp(string? invalidIp)
    {
        var decision = _evaluator.Evaluate(invalidIp, [], evaluationTimeUtc: FixedNow);
        decision.IsAllowed.Should().BeFalse();
        decision.Reason.Should().Be(IpAccessDecisionReason.DeniedInvalidClientIp);
    }

    [Fact]
    public void Evaluate_Ipv6TransitionTunnels_CannotBypassIpv4DenyRule()
    {
        var denyHost = TenantIpRule.Create("deny-v4", "203.0.113.42/32", IpAccessEffect.Deny).Value;
        var nat64Address = IPAddress.Parse("64:ff9b::203.0.113.42");
        var sixToFourAddress = IPAddress.Parse("2002:cb00:712a::1");

        _evaluator.Evaluate(nat64Address, [denyHost], evaluationTimeUtc: FixedNow).IsAllowed.Should().BeFalse();
        _evaluator.Evaluate(sixToFourAddress, [denyHost], evaluationTimeUtc: FixedNow).IsAllowed.Should().BeFalse();
    }

    [Theory]
    [InlineData("", "10.0.0.1")]
    [InlineData("r1", "")]
    [InlineData("r1", "999.999.999.999/24")]
    [InlineData("r1", "10.0.0.0/40")]
    [InlineData("r1", "010.0.0.0/8")]
    [InlineData("r1", "0x7f000001")]
    public void TenantIpRule_Create_InvalidInputs_ReturnsFailure(string ruleId, string cidr)
    {
        TenantIpRule.Create(ruleId, cidr, IpAccessEffect.Allow).IsFailure.Should().BeTrue();
    }
}
