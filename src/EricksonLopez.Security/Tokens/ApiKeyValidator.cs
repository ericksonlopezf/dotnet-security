// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tokens;

using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Diagnostics;

/// <summary>
/// Provides an implementation of <see cref="IApiKeyValidator"/> to authenticate incoming API keys using constant-time evaluation,
/// strict structural prefix validation, repository lookups, lifecycle status validation, and CIDR network enforcement.
/// </summary>
public sealed class ApiKeyValidator : IApiKeyValidator
{
    private const string DummyTimingHash =
        "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly IApiKeyStore _apiKeyStore;
    private readonly ITokenHasher _tokenHasher;
    private readonly string? _expectedPrefixWithDelimiter;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="ApiKeyValidator"/> class.
    /// </summary>
    /// <param name="apiKeyStore">The API key storage repository.</param>
    /// <param name="tokenHasher">The optional custom token hasher.</param>
    /// <param name="expectedPrefix">Optional required key prefix (e.g. <c>"ek_live"</c>). When set, keys with non-matching prefixes are rejected.</param>
    /// <param name="timeProvider">Optional time provider for deterministic expiration evaluation.</param>
    /// <exception cref="ArgumentNullException"><paramref name="apiKeyStore"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="expectedPrefix"/> is non-null and empty or whitespace.</exception>
    public ApiKeyValidator(
        IApiKeyStore apiKeyStore,
        ITokenHasher? tokenHasher = null,
        string? expectedPrefix = null,
        TimeProvider? timeProvider = null)
    {
        _apiKeyStore = apiKeyStore ?? throw new ArgumentNullException(nameof(apiKeyStore));
        _tokenHasher = tokenHasher ?? new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        _timeProvider = timeProvider ?? TimeProvider.System;

        if (expectedPrefix is not null)
        {
            if (string.IsNullOrWhiteSpace(expectedPrefix))
            {
                throw new ArgumentException("Expected API key prefix cannot be empty or whitespace when specified.", nameof(expectedPrefix));
            }

            string clean = expectedPrefix.Trim().Trim('_');
            if (clean.Length == 0)
            {
                throw new ArgumentException("Expected API key prefix must contain non-underscore characters.", nameof(expectedPrefix));
            }

            _expectedPrefixWithDelimiter = clean + "_";
        }
    }

    /// <inheritdoc />
    public ValueTask<Result<ApiKey>> ValidateApiKeyAsync(
        string plaintextApiKey,
        CancellationToken cancellationToken = default) =>
        ValidateApiKeyAsync(plaintextApiKey, clientIpAddress: null, cancellationToken);

    /// <inheritdoc />
    public async ValueTask<Result<ApiKey>> ValidateApiKeyAsync(
        string plaintextApiKey,
        IPAddress? clientIpAddress,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(plaintextApiKey))
        {
            RecordValidationMetric("invalid");
            return SecurityError.InvalidToken("API key is null or empty.");
        }

        if (plaintextApiKey.Length > HmacSha256TokenHasher.MaxTokenLengthChars ||
            !IsStructurallyValidRawKey(plaintextApiKey, out int lastUnderscore))
        {
            RecordValidationMetric("invalid");
            return SecurityError.InvalidToken("API key format is invalid.");
        }

        string keyIdString = plaintextApiKey[..lastUnderscore];
        int secretOffset = lastUnderscore + 1;

        if (_expectedPrefixWithDelimiter is not null &&
            !keyIdString.StartsWith(_expectedPrefixWithDelimiter, StringComparison.Ordinal))
        {
            _tokenHasher.VerifyToken(plaintextApiKey.AsSpan(secretOffset), DummyTimingHash);
            RecordValidationMetric("invalid");
            return SecurityError.InvalidToken("Invalid API key credentials.");
        }

        var keyId = new ApiKeyId(keyIdString);
        var lookupResult = await _apiKeyStore.GetByIdAsync(keyId, cancellationToken).ConfigureAwait(false);
        if (lookupResult.IsFailure)
        {
            _tokenHasher.VerifyToken(plaintextApiKey.AsSpan(secretOffset), DummyTimingHash);
            RecordValidationMetric("invalid");
            return SecurityError.InvalidToken("Invalid API key credentials.");
        }

        var apiKey = lookupResult.Value;

        // Always authenticate secret proof-of-possession FIRST to prevent pre-verification status oracles.
        bool matches = _tokenHasher.VerifyToken(plaintextApiKey.AsSpan(secretOffset), apiKey.HashedSecret);
        if (!matches)
        {
            RecordValidationMetric("invalid");
            return SecurityError.InvalidToken("Invalid API key credentials.");
        }

        if (apiKey.IsRevoked)
        {
            RecordValidationMetric("revoked");
            return SecurityError.TokenRevoked("The presented API key has been revoked.");
        }

        if (!apiKey.IsActive(_timeProvider.GetUtcNow()))
        {
            RecordValidationMetric("expired");
            return SecurityError.TokenExpired("The presented API key has expired.");
        }

        if (apiKey.AllowedCidrs is { Count: > 0 })
        {
            if (clientIpAddress is null)
            {
                RecordValidationMetric("ip_rejected");
                return SecurityError.ClientIpRejected();
            }

            if (!apiKey.IsClientIpAllowed(clientIpAddress))
            {
                RecordValidationMetric("ip_not_allowed");
                return SecurityError.ClientIpNotAllowed();
            }
        }

        RecordValidationMetric("success");
        return apiKey;
    }

    private static bool IsStructurallyValidRawKey(string rawKey, out int lastUnderscore)
    {
        lastUnderscore = -1;

        // Reject leading/trailing/embedded whitespace or ASCII control characters (fixes crash on "   _secret").
        for (int i = 0; i < rawKey.Length; i++)
        {
            char c = rawKey[i];
            if (c is <= ' ' or >= (char)0x7F)
            {
                return false;
            }

            if (c == '_')
            {
                lastUnderscore = i;
            }
        }

        if (lastUnderscore <= 0 || lastUnderscore >= rawKey.Length - 1)
        {
            return false;
        }

        ReadOnlySpan<char> keyIdSpan = rawKey.AsSpan(0, lastUnderscore);
        if (keyIdSpan[0] == '_' || keyIdSpan[^1] == '_')
        {
            return false;
        }

        bool prevUnderscore = false;
        for (int i = 0; i < keyIdSpan.Length; i++)
        {
            char c = keyIdSpan[i];
            if (c == '_')
            {
                if (prevUnderscore)
                {
                    return false;
                }

                prevUnderscore = true;
            }
            else if (char.IsAsciiLetterOrDigit(c) || c == '-')
            {
                prevUnderscore = false;
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    private static void RecordValidationMetric(string resultTag)
    {
        SecurityMeter.ApiKeyValidationsTotal.Add(1, new KeyValuePair<string, object?>("security.result", resultTag));
    }
}
