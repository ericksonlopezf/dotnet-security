// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network;

/// <summary>
/// Defines the access control effect of a tenant IP or CIDR rule.
/// </summary>
public enum IpAccessEffect
{
    /// <summary>
    /// Explicitly permits requests originating from the matching IP or CIDR network.
    /// </summary>
    Allow = 0,

    /// <summary>
    /// Explicitly blocks requests originating from the matching IP or CIDR network (takes precedence over <see cref="Allow"/>).
    /// </summary>
    Deny = 1
}
