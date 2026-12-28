// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network;

/// <summary>
/// Represents the deterministic outcome of evaluating a client IP against tenant IP access rules.
/// </summary>
/// <param name="IsAllowed">Whether the client IP is permitted.</param>
/// <param name="Reason">Structured reason explaining the decision.</param>
/// <param name="MatchedRuleId">Identifier of the rule that triggered the decision, if any.</param>
/// <param name="MatchedRange">CIDR range of the rule that triggered the decision, if any.</param>
public readonly record struct IpAccessDecision(
    bool IsAllowed,
    IpAccessDecisionReason Reason,
    string? MatchedRuleId = null,
    IpAddressRange? MatchedRange = null);
