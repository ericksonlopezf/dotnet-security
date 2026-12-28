// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tokens;

using System;
using System.Net;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Tokens;

/// <summary>
/// Evaluates incoming M2M service API keys in constant time against persisted <see cref="ServiceCredentialRecord"/> metadata,
/// enforcing versioned HMAC proof-of-possession first (defeating existence and status timing oracles), followed by
/// prefix binding, revocation, absolute expiration, rotation grace-window (<c>GraceUntilUtc</c>), and CIDR network allowlist checks.
/// </summary>
public sealed class ServiceCredentialEvaluator : IServiceCredentialEvaluator
{
    private const int MaxRawApiKeyLengthChars = 512;
    private const string ServiceCredentialPurpose = "service-credential";
    private const string DummyTimingDigest = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly IVersionedCredentialHmacService _hmacService;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="ServiceCredentialEvaluator"/> class.
    /// </summary>
    /// <param name="hmacService">The versioned credential HMAC service.</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="hmacService"/> is <see langword="null"/>.</exception>
    public ServiceCredentialEvaluator(
        IVersionedCredentialHmacService hmacService,
        TimeProvider? timeProvider = null)
    {
        _hmacService = hmacService ?? throw new ArgumentNullException(nameof(hmacService));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public bool TryExtractKeyPrefix(ReadOnlySpan<char> rawApiKey, out string keyPrefix)
    {
        keyPrefix = string.Empty;
        if (rawApiKey.Length > MaxRawApiKeyLengthChars)
        {
            return false;
        }

        var trimmed = rawApiKey.Trim();
        if (trimmed.Length < 43)
        {
            return false;
        }

        int firstUnderscore = trimmed.IndexOf('_');
        if (firstUnderscore < 2 || firstUnderscore > 16 || !IsAsciiAlphanumeric(trimmed[..firstUnderscore]))
        {
            return false;
        }

        var afterFirst = trimmed[(firstUnderscore + 1)..];
        int secondUnderscoreRel = afterFirst.IndexOf('_');
        if (secondUnderscoreRel <= 0)
        {
            return false;
        }

        var secondSegment = afterFirst[..secondUnderscoreRel];
        if (!IsAsciiAlphanumeric(secondSegment))
        {
            return false;
        }

        var afterSecond = afterFirst[(secondUnderscoreRel + 1)..];
        int thirdUnderscoreRel = afterSecond.IndexOf('_');
        if (thirdUnderscoreRel == 8 && IsAsciiAlphanumeric(afterSecond[..8]))
        {
            var candidateSecret3 = afterSecond[9..];
            if (IsValidBase64UrlSecret(candidateSecret3) && IsEnvironmentQualifier(secondSegment))
            {
                int prefixLen3 = firstUnderscore + 1 + secondUnderscoreRel + 1 + 8;
                keyPrefix = trimmed[..prefixLen3].ToString();
                return true;
            }
        }

        if (secondSegment.Length == 8 && IsValidBase64UrlSecret(afterSecond))
        {
            int prefixLen2 = firstUnderscore + 1 + 8;
            keyPrefix = trimmed[..prefixLen2].ToString();
            return true;
        }

        return false;
    }

    /// <inheritdoc />
    public Result<ServiceCredentialRecord> Evaluate(
        ReadOnlySpan<char> rawApiKey,
        ServiceCredentialRecord? candidate,
        string? clientIpAddress = null)
    {
        if (rawApiKey.Length > MaxRawApiKeyLengthChars)
        {
            _hmacService.VerifyHmac(ServiceCredentialPurpose, "invalid-format-probe", DummyTimingDigest);
            return SecurityError.InvalidToken("Service API key format is invalid.");
        }

        var trimmed = rawApiKey.Trim();
        if (!TryExtractKeyPrefix(trimmed, out string extractedPrefix))
        {
            _hmacService.VerifyHmac(ServiceCredentialPurpose, "invalid-format-probe", DummyTimingDigest);
            return SecurityError.InvalidToken("Service API key format is invalid.");
        }

        if (candidate is null)
        {
            _hmacService.VerifyHmac(ServiceCredentialPurpose, trimmed, DummyTimingDigest);
            return SecurityError.InvalidToken("Service API key credentials are invalid.");
        }

        if (!_hmacService.VerifyHmac(ServiceCredentialPurpose, trimmed, candidate.SecretHmacHex, candidate.PepperVersion))
        {
            return SecurityError.InvalidToken("Service API key verification failed.");
        }

        if (!string.Equals(extractedPrefix, candidate.KeyPrefix, StringComparison.Ordinal))
        {
            return SecurityError.InvalidToken("Service API key prefix mismatch.");
        }

        if (candidate.IsRevoked)
        {
            return SecurityError.TokenRevoked("Service API key has been revoked.");
        }

        var now = _timeProvider.GetUtcNow();
        if (candidate.ExpiresAtUtc <= now ||
            (candidate.GraceUntilUtc.HasValue && candidate.GraceUntilUtc.Value <= now))
        {
            return SecurityError.TokenExpired("Service API key has expired.");
        }

        if (candidate.AllowedCidrs is { Count: > 0 })
        {
            if (string.IsNullOrWhiteSpace(clientIpAddress) ||
                !IPAddress.TryParse(clientIpAddress.Trim(), out var parsedIp))
            {
                return SecurityError.ClientIpRejected();
            }

            var normalizedIp = parsedIp.IsIPv4MappedToIPv6 ? parsedIp.MapToIPv4() : parsedIp;

            bool ipAllowed = false;
            for (int i = 0; i < candidate.AllowedCidrs.Count; i++)
            {
                var rawCidr = candidate.AllowedCidrs[i];
                if (!string.IsNullOrWhiteSpace(rawCidr) &&
                    IPNetwork.TryParse(rawCidr.AsSpan().Trim(), out var network) &&
                    (network.Contains(normalizedIp) || (!ReferenceEquals(normalizedIp, parsedIp) && network.Contains(parsedIp))))
                {
                    ipAllowed = true;
                    break;
                }
            }

            if (!ipAllowed)
            {
                return SecurityError.ClientIpNotAllowed();
            }
        }

        return Result.Success(candidate);
    }

    private static bool IsEnvironmentQualifier(ReadOnlySpan<char> segment) =>
        segment.Equals("live", StringComparison.OrdinalIgnoreCase) ||
        segment.Equals("test", StringComparison.OrdinalIgnoreCase) ||
        segment.Equals("prod", StringComparison.OrdinalIgnoreCase) ||
        segment.Equals("dev", StringComparison.OrdinalIgnoreCase) ||
        segment.Equals("stg", StringComparison.OrdinalIgnoreCase) ||
        segment.Equals("sandbox", StringComparison.OrdinalIgnoreCase);

    private static bool IsAsciiAlphanumeric(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiLetterOrDigit(span[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidBase64UrlSecret(ReadOnlySpan<char> secret)
    {
        if (secret.Length is < 32 or > 64)
        {
            return false;
        }

        for (int i = 0; i < secret.Length; i++)
        {
            char c = secret[i];
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_')
            {
                return false;
            }
        }

        return true;
    }
}
