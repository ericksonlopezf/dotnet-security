// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network;

using System;
using System.Collections.Generic;
using System.Net;

/// <summary>
/// Evaluates client IPv4/IPv6 addresses against per-tenant CIDR allowlists and blocklists using strict <c>Deny-Overrides</c> precedence.
/// </summary>
public interface ITenantIpAccessEvaluator
{
    /// <summary>
    /// Evaluates <paramref name="clientIp"/> against <paramref name="rules"/> using <c>Deny-Overrides</c> precedence.
    /// </summary>
    /// <param name="clientIp">The resolved client IP address to evaluate.</param>
    /// <param name="rules">The tenant IP access control rules.</param>
    /// <param name="defaultBehavior">The default behavior applied when no active allow rules exist.</param>
    /// <param name="evaluationTimeUtc">Optional UTC timestamp used to evaluate rule expiration (defaults to current UTC time).</param>
    /// <returns>The deterministic <see cref="IpAccessDecision"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="rules"/> is <see langword="null"/>.</exception>
    IpAccessDecision Evaluate(
        IPAddress? clientIp,
        IReadOnlyList<TenantIpRule> rules,
        IpAccessDefaultBehavior defaultBehavior = IpAccessDefaultBehavior.AllowWhenNoAllowRules,
        DateTimeOffset? evaluationTimeUtc = null);

    /// <summary>
    /// Parses <paramref name="clientIpString"/> and evaluates it against <paramref name="rules"/> using <c>Deny-Overrides</c> precedence.
    /// </summary>
    /// <param name="clientIpString">The client IP address string to parse and evaluate.</param>
    /// <param name="rules">The tenant IP access control rules.</param>
    /// <param name="defaultBehavior">The default behavior applied when no active allow rules exist.</param>
    /// <param name="evaluationTimeUtc">Optional UTC timestamp used to evaluate rule expiration (defaults to current UTC time).</param>
    /// <returns>The deterministic <see cref="IpAccessDecision"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="rules"/> is <see langword="null"/>.</exception>
    IpAccessDecision Evaluate(
        string? clientIpString,
        IReadOnlyList<TenantIpRule> rules,
        IpAccessDefaultBehavior defaultBehavior = IpAccessDefaultBehavior.AllowWhenNoAllowRules,
        DateTimeOffset? evaluationTimeUtc = null);
}
