// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

/// <summary>
/// Provides a stateless, thread-safe, Zero-Trust CIDR evaluator enforcing strict <c>Deny-Overrides</c> precedence across IPv4, IPv6,
/// and IPv4-mapped IPv6 addresses.
/// </summary>
public sealed class TenantIpAccessEvaluator : ITenantIpAccessEvaluator
{
    /// <summary>
    /// Gets a shared singleton instance of <see cref="TenantIpAccessEvaluator"/>.
    /// </summary>
    public static TenantIpAccessEvaluator Instance { get; } = new();

    /// <inheritdoc />
    public IpAccessDecision Evaluate(
        string? clientIpString,
        IReadOnlyList<TenantIpRule> rules,
        IpAccessDefaultBehavior defaultBehavior = IpAccessDefaultBehavior.AllowWhenNoAllowRules,
        DateTimeOffset? evaluationTimeUtc = null)
    {
        ArgumentNullException.ThrowIfNull(rules);

        if (string.IsNullOrWhiteSpace(clientIpString))
        {
            return new IpAccessDecision(IsAllowed: false, IpAccessDecisionReason.DeniedInvalidClientIp);
        }

        var trimmed = clientIpString.Trim();
        if (SafeDnsResolver.HasAmbiguousNumericFormat(trimmed) || !IPAddress.TryParse(trimmed, out var parsedIp))
        {
            return new IpAccessDecision(IsAllowed: false, IpAccessDecisionReason.DeniedInvalidClientIp);
        }

        if (parsedIp.AddressFamily == AddressFamily.InterNetwork &&
            !string.Equals(parsedIp.ToString(), trimmed, StringComparison.Ordinal))
        {
            return new IpAccessDecision(IsAllowed: false, IpAccessDecisionReason.DeniedInvalidClientIp);
        }

        return Evaluate(parsedIp, rules, defaultBehavior, evaluationTimeUtc);
    }

    /// <inheritdoc />
    public IpAccessDecision Evaluate(
        IPAddress? clientIp,
        IReadOnlyList<TenantIpRule> rules,
        IpAccessDefaultBehavior defaultBehavior = IpAccessDefaultBehavior.AllowWhenNoAllowRules,
        DateTimeOffset? evaluationTimeUtc = null)
    {
        ArgumentNullException.ThrowIfNull(rules);

        if (clientIp is null)
        {
            return new IpAccessDecision(IsAllowed: false, IpAccessDecisionReason.DeniedInvalidClientIp);
        }

        var normalizedIp = NormalizeAddress(clientIp);
        _ = SafeDnsResolver.TryExtractEmbeddedIPv4(clientIp, out var embeddedIPv4);
        var now = evaluationTimeUtc ?? DateTimeOffset.UtcNow;

        // Pass 1: Strict Deny-Overrides — any active matching Deny rule immediately blocks access.
        for (int i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            if (rule is null)
            {
                continue;
            }

            if (rule.Effect == IpAccessEffect.Deny &&
                rule.IsActiveAt(now) &&
                (MatchesRange(normalizedIp, rule.Range) ||
                 (embeddedIPv4 is not null && MatchesRange(embeddedIPv4, rule.Range))))
            {
                return new IpAccessDecision(
                    IsAllowed: false,
                    IpAccessDecisionReason.DeniedByMatchingRule,
                    rule.RuleId,
                    rule.Range);
            }
        }

        // Pass 2: Evaluate active Allow rules.
        bool hasActiveAllowRules = false;
        for (int i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            if (rule is null || rule.Effect != IpAccessEffect.Allow || !rule.IsActiveAt(now))
            {
                continue;
            }

            hasActiveAllowRules = true;
            if (MatchesRange(normalizedIp, rule.Range))
            {
                return new IpAccessDecision(
                    IsAllowed: true,
                    IpAccessDecisionReason.AllowedByMatchingRule,
                    rule.RuleId,
                    rule.Range);
            }
        }

        if (hasActiveAllowRules || defaultBehavior == IpAccessDefaultBehavior.DenyByDefault)
        {
            return new IpAccessDecision(IsAllowed: false, IpAccessDecisionReason.DeniedNoMatchingAllowRule);
        }

        return new IpAccessDecision(IsAllowed: true, IpAccessDecisionReason.AllowedByDefaultNoAllowRules);
    }

    private static IPAddress NormalizeAddress(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6
            ? address.MapToIPv4()
            : address;

    private static bool MatchesRange(IPAddress normalizedClientIp, IpAddressRange range)
    {
        if (range.Contains(normalizedClientIp))
        {
            return true;
        }

        // Handle IPv4-mapped IPv6 CIDR rules evaluated against a normalized IPv4 client address
        if (normalizedClientIp.AddressFamily == AddressFamily.InterNetwork &&
            range.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return range.Contains(normalizedClientIp.MapToIPv6());
        }

        return false;
    }
}
