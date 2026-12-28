// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network;

/// <summary>
/// Controls default evaluation behavior when no active <see cref="IpAccessEffect.Allow"/> rules are configured for a tenant.
/// </summary>
public enum IpAccessDefaultBehavior
{
    /// <summary>
    /// Permits traffic when no active allowlist rules exist (unless matched by an active <see cref="IpAccessEffect.Deny"/> rule).
    /// </summary>
    AllowWhenNoAllowRules = 0,

    /// <summary>
    /// Denies all traffic unless matched by at least one active <see cref="IpAccessEffect.Allow"/> rule.
    /// </summary>
    DenyByDefault = 1
}
