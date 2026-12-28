// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Revocation;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Tokens;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>
/// Provides a fail-closed <see cref="ITokenDenyList"/> backed by <see cref="IDistributedCache"/> (such as Redis).
/// Empty identifiers are treated as denied (<see langword="true"/>), and any backing-store exception raises
/// <see cref="TokenRevocationStoreUnavailableException"/> so callers return HTTP <c>503 Service Unavailable</c> rather than failing open.
/// </summary>
public sealed class DistributedCacheFailClosedTokenDenyList : ITokenDenyList
{
    private const string DefaultTokenKeyPrefix = "token_deny:";
    private const string DefaultPrincipalKeyPrefix = "user_deny:";

    private readonly IDistributedCache _cache;
    private readonly ILogger<DistributedCacheFailClosedTokenDenyList> _logger;
    private readonly string _tokenKeyPrefix;
    private readonly string _principalKeyPrefix;

    /// <summary>
    /// Initializes a new instance of the <see cref="DistributedCacheFailClosedTokenDenyList"/> class.
    /// </summary>
    /// <param name="cache">The distributed cache backing the revocation list.</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <param name="tokenKeyPrefix">Optional key prefix for revoked token JTIs (defaults to <c>"token_deny:"</c>).</param>
    /// <param name="principalKeyPrefix">Optional key prefix for globally revoked principals (defaults to <c>"user_deny:"</c>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="cache"/> is <see langword="null"/>.</exception>
    public DistributedCacheFailClosedTokenDenyList(
        IDistributedCache cache,
        ILogger<DistributedCacheFailClosedTokenDenyList>? logger = null,
        string tokenKeyPrefix = DefaultTokenKeyPrefix,
        string principalKeyPrefix = DefaultPrincipalKeyPrefix)
    {
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _logger = logger ?? NullLogger<DistributedCacheFailClosedTokenDenyList>.Instance;
        _tokenKeyPrefix = string.IsNullOrWhiteSpace(tokenKeyPrefix) ? DefaultTokenKeyPrefix : tokenKeyPrefix.Trim();
        _principalKeyPrefix = string.IsNullOrWhiteSpace(principalKeyPrefix) ? DefaultPrincipalKeyPrefix : principalKeyPrefix.Trim();
    }

    /// <inheritdoc />
    public async Task DenyTokenAsync(string jti, TimeSpan ttl, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jti) || ttl <= TimeSpan.Zero)
        {
            return;
        }

        var options = new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = ttl
        };

        try
        {
            await _cache.SetStringAsync(string.Concat(_tokenKeyPrefix, jti.Trim()), "revoked", options, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to write token JTI {Jti} into distributed revocation store.", jti);
            throw new TokenRevocationStoreUnavailableException("Unable to persist token revocation entry in distributed security store.", ex);
        }
    }

    /// <inheritdoc />
    public async Task<bool> IsTokenDeniedAsync(string jti, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jti))
        {
            return true;
        }

        try
        {
            var value = await _cache.GetStringAsync(string.Concat(_tokenKeyPrefix, jti.Trim()), cancellationToken).ConfigureAwait(false);
            return value is not null;
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Connectivity failure while checking revocation status for token JTI {Jti}. Enforcing fail-closed posture.", jti);
            throw new TokenRevocationStoreUnavailableException("Distributed token revocation verification store is unavailable (fail-closed posture enforced).", ex);
        }
    }

    /// <inheritdoc />
    public async Task DenyPrincipalAsync(string principalId, TimeSpan ttl, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(principalId) || ttl <= TimeSpan.Zero)
        {
            return;
        }

        var options = new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = ttl
        };

        try
        {
            await _cache.SetStringAsync(string.Concat(_principalKeyPrefix, principalId.Trim()), "revoked", options, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to write global revocation for principal {PrincipalId} into distributed revocation store.", principalId);
            throw new TokenRevocationStoreUnavailableException("Unable to persist principal revocation entry in distributed security store.", ex);
        }
    }

    /// <inheritdoc />
    public async Task<bool> IsPrincipalDeniedAsync(string principalId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(principalId))
        {
            return true;
        }

        try
        {
            var value = await _cache.GetStringAsync(string.Concat(_principalKeyPrefix, principalId.Trim()), cancellationToken).ConfigureAwait(false);
            return value is not null;
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Connectivity failure while checking revocation status for principal {PrincipalId}. Enforcing fail-closed posture.", principalId);
            throw new TokenRevocationStoreUnavailableException("Distributed principal revocation verification store is unavailable (fail-closed posture enforced).", ex);
        }
    }
}
