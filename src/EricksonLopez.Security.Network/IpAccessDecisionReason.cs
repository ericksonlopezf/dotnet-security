// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network;

/// <summary>
/// Explains why a client IP address was allowed or denied by <see cref="TenantIpAccessEvaluator"/>.
/// </summary>
public enum IpAccessDecisionReason
{
    /// <summary>
    /// No active allow rules were configured and <see cref="IpAccessDefaultBehavior.AllowWhenNoAllowRules"/> applied.
    /// </summary>
    AllowedByDefaultNoAllowRules = 0,

    /// <summary>
    /// Matched an active <see cref="IpAccessEffect.Allow"/> rule with no matching <see cref="IpAccessEffect.Deny"/> rule.
    /// </summary>
    AllowedByMatchingRule = 1,

    /// <summary>
    /// Blocked because an active <see cref="IpAccessEffect.Deny"/> rule matched (<c>Deny-Overrides</c> precedence).
    /// </summary>
    DeniedByMatchingRule = 2,

    /// <summary>
    /// Blocked because active allowlist rules exist (or <see cref="IpAccessDefaultBehavior.DenyByDefault"/> is active) and none matched.
    /// </summary>
    DeniedNoMatchingAllowRule = 3,

    /// <summary>
    /// Blocked because the supplied client IP address was null, empty, non-canonical, or malformed.
    /// </summary>
    DeniedInvalidClientIp = 4
}
