// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network;

using System;
using EricksonLopez.Result;

/// <summary>
/// Represents an immutable per-tenant IPv4 or IPv6 CIDR access control rule.
/// </summary>
/// <param name="RuleId">Unique identifier of the policy rule.</param>
/// <param name="Range">Parsed IPv4 or IPv6 CIDR range.</param>
/// <param name="Effect">Whether the rule allows or denies matching addresses.</param>
/// <param name="ExpiresAtUtc">Optional UTC expiration timestamp after which the rule is ignored.</param>
/// <param name="IsEnabled">Whether the rule is currently active.</param>
/// <param name="Description">Optional human-readable audit description.</param>
public sealed record TenantIpRule(
    string RuleId,
    IpAddressRange Range,
    IpAccessEffect Effect,
    DateTimeOffset? ExpiresAtUtc = null,
    bool IsEnabled = true,
    string? Description = null)
{
    /// <summary>
    /// Creates a validated <see cref="TenantIpRule"/> from a single IP or CIDR notation string.
    /// </summary>
    /// <param name="ruleId">Unique rule identifier.</param>
    /// <param name="ipOrCidr">Single IPv4/IPv6 address or CIDR range (for example, <c>"203.0.113.0/24"</c> or <c>"2001:db8::/32"</c>).</param>
    /// <param name="effect">Rule access effect.</param>
    /// <param name="expiresAtUtc">Optional UTC expiration timestamp.</param>
    /// <param name="isEnabled">Whether the rule is active.</param>
    /// <param name="description">Optional audit description.</param>
    /// <returns>A <see cref="Result{TenantIpRule}"/> containing the parsed rule or a validation error.</returns>
    public static Result<TenantIpRule> Create(
        string ruleId,
        string? ipOrCidr,
        IpAccessEffect effect,
        DateTimeOffset? expiresAtUtc = null,
        bool isEnabled = true,
        string? description = null)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return Result<TenantIpRule>.Failure(Error.Validation(
                "TenantIpRule.RuleIdRequired",
                "Rule identifier is required."));
        }

        if (string.IsNullOrWhiteSpace(ipOrCidr))
        {
            return Result<TenantIpRule>.Failure(Error.Validation(
                "TenantIpRule.IpOrCidrRequired",
                "IP address or CIDR notation is required."));
        }

        try
        {
            var range = IpAddressRange.Parse(ipOrCidr.Trim());
            return Result<TenantIpRule>.Success(new TenantIpRule(
                ruleId.Trim(),
                range,
                effect,
                expiresAtUtc,
                isEnabled,
                description));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentOutOfRangeException)
        {
            return Result<TenantIpRule>.Failure(Error.Validation(
                "TenantIpRule.InvalidCidr",
                $"'{ipOrCidr}' is not a valid IPv4/IPv6 address or CIDR range: {ex.Message}"));
        }
    }

    /// <summary>
    /// Determines whether this rule is active at <paramref name="asOfUtc"/>.
    /// </summary>
    /// <param name="asOfUtc">The UTC timestamp at which rule expiration is evaluated.</param>
    /// <returns><see langword="true"/> if the rule is enabled, initialized, and unexpired at <paramref name="asOfUtc"/>; otherwise, <see langword="false"/>.</returns>
    public bool IsActiveAt(DateTimeOffset asOfUtc) =>
        IsEnabled && !Range.IsDefault && (!ExpiresAtUtc.HasValue || ExpiresAtUtc.Value > asOfUtc);
}
