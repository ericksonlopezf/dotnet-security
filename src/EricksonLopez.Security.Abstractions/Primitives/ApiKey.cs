// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Primitives;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;

/// <summary>
/// Represents an immutable, persisted API key metadata entity without storing the plaintext secret.
/// Stores only the key identifier, display prefix, salted cryptographic hash, and access scopes.
/// </summary>
/// <param name="Id">Unique API key identifier for indexed lookup.</param>
/// <param name="OwnerId">Identifier of the owning identity or tenant.</param>
/// <param name="Name">Human-readable description or client name.</param>
/// <param name="DisplayPrefix">Safe display prefix (e.g. "ek_live_9f8a...").</param>
/// <param name="HashedSecret">Secure cryptographic hash of the secret portion.</param>
/// <param name="CreatedAtUtc">UTC creation timestamp.</param>
/// <param name="ExpiresAtUtc">Optional UTC expiration timestamp.</param>
/// <param name="RevokedAtUtc">Optional UTC revocation timestamp.</param>
/// <param name="Scopes">Authorized scope strings granted to this API key.</param>
[DebuggerDisplay("{DisplayPrefix} ({OwnerId}, Active={IsActive()})")]
public sealed record ApiKey(
    ApiKeyId Id,
    string OwnerId,
    string Name,
    string DisplayPrefix,
    string HashedSecret,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? ExpiresAtUtc = null,
    DateTimeOffset? RevokedAtUtc = null,
    IReadOnlySet<string>? Scopes = null)
{
    /// <summary>
    /// Gets an optional UTC rotation grace-window deadline. When set after credential rotation,
    /// the key ceases to be active once <see cref="GraceUntilUtc"/> elapses even if <see cref="ExpiresAtUtc"/> is later.
    /// </summary>
    public DateTimeOffset? GraceUntilUtc { get; init; }

    /// <summary>
    /// Gets the optional server HMAC pepper version used when <see cref="HashedSecret"/> was computed.
    /// </summary>
    public int? PepperVersion { get; init; }

    /// <summary>
    /// Gets the optional list of CIDR network ranges permitted to present this API key.
    /// When null or empty, no IP network restriction is enforced.
    /// </summary>
    public IReadOnlyList<string>? AllowedCidrs { get; init; }

    /// <summary>
    /// Gets a value indicating whether this API key has been revoked.
    /// </summary>
    public bool IsRevoked => RevokedAtUtc.HasValue;

    /// <summary>
    /// Determines whether the API key is currently active, non-revoked, and within both its expiration and rotation grace windows.
    /// </summary>
    /// <param name="nowUtc">Reference UTC timestamp to evaluate against, or <see langword="null"/> to use <see cref="DateTimeOffset.UtcNow"/>.</param>
    /// <returns><see langword="true"/> if valid and active; otherwise, <see langword="false"/>.</returns>
    public bool IsActive(DateTimeOffset? nowUtc = null)
    {
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        if (RevokedAtUtc.HasValue)
        {
            return false;
        }

        if (GraceUntilUtc.HasValue && GraceUntilUtc.Value <= now)
        {
            return false;
        }

        return ExpiresAtUtc is null || ExpiresAtUtc.Value > now;
    }

    /// <summary>
    /// Determines whether the specified client IP address is permitted by <see cref="AllowedCidrs"/>.
    /// </summary>
    /// <param name="clientIp">The client IP address to verify.</param>
    /// <returns><see langword="true"/> if no CIDR restrictions are configured or if <paramref name="clientIp"/> falls within at least one allowed CIDR network; otherwise, <see langword="false"/>.</returns>
    public bool IsClientIpAllowed(IPAddress? clientIp)
    {
        if (AllowedCidrs is null or { Count: 0 })
        {
            return true;
        }

        if (clientIp is null)
        {
            return false;
        }

        var normalizedIp = clientIp.IsIPv4MappedToIPv6 ? clientIp.MapToIPv4() : clientIp;

        for (int i = 0; i < AllowedCidrs.Count; i++)
        {
            var rawCidr = AllowedCidrs[i];
            if (!string.IsNullOrWhiteSpace(rawCidr) &&
                IPNetwork.TryParse(rawCidr.AsSpan().Trim(), out var network) &&
                (network.Contains(normalizedIp) || (!ReferenceEquals(normalizedIp, clientIp) && network.Contains(clientIp))))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether the API key is authorized for a specific scope.
    /// </summary>
    /// <param name="scope">Requested scope name to evaluate.</param>
    /// <returns><see langword="true"/> if authorized; otherwise, <see langword="false"/>.</returns>
    public bool HasScope(string scope)
    {
        if (Scopes is null or { Count: 0 })
        {
            return false;
        }

        return Scopes.Contains(scope);
    }

    /// <summary>
    /// Returns a redacted diagnostic representation that omits <see cref="HashedSecret"/>.
    /// </summary>
    /// <returns>A safe summary string excluding secret material.</returns>
    public override string ToString() =>
        $"ApiKey {{ Id = {Id}, OwnerId = {OwnerId}, DisplayPrefix = {DisplayPrefix}, HashedSecret = [REDACTED] }}";
}
