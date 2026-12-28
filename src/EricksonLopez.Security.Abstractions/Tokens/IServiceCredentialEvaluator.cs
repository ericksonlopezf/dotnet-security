// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System;
using EricksonLopez.Result;

/// <summary>
/// Evaluates incoming M2M service API keys in constant time against persisted <see cref="ServiceCredentialRecord"/> metadata,
/// enforcing versioned HMAC proof-of-possession before status checks, rotation grace windows (<c>GraceUntilUtc</c>),
/// and client IP CIDR allowlists.
/// </summary>
public interface IServiceCredentialEvaluator
{
    /// <summary>
    /// Attempts to extract the indexed <c>{prefixTag}_{randomId8}</c> lookup prefix from a raw service API key.
    /// </summary>
    /// <param name="rawApiKey">The presented raw service API key.</param>
    /// <param name="keyPrefix">When this method returns, contains the extracted key prefix if valid.</param>
    /// <returns><see langword="true"/> if the credential matches the canonical structural format; otherwise, <see langword="false"/>.</returns>
    bool TryExtractKeyPrefix(ReadOnlySpan<char> rawApiKey, out string keyPrefix);

    /// <summary>
    /// Evaluates a presented service API key against a candidate <see cref="ServiceCredentialRecord"/> (or <see langword="null"/> on store miss)
    /// with timing-equalized HMAC verification, revocation, expiration, rotation grace-window, and CIDR allowlist checks.
    /// </summary>
    /// <param name="rawApiKey">The raw service API key presented by the caller.</param>
    /// <param name="candidate">The stored credential record resolved by prefix, or <see langword="null"/> when not found.</param>
    /// <param name="clientIpAddress">Optional client IP address string evaluated when <see cref="ServiceCredentialRecord.AllowedCidrs"/> is non-empty.</param>
    /// <returns>A <see cref="Result{T}"/> containing the verified <see cref="ServiceCredentialRecord"/> on success, or a typed security error.</returns>
    Result<ServiceCredentialRecord> Evaluate(
        ReadOnlySpan<char> rawApiKey,
        ServiceCredentialRecord? candidate,
        string? clientIpAddress = null);
}
