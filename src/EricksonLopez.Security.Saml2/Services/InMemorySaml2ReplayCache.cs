// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Services;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Saml2.Abstractions;

/// <summary>
/// Thread-safe, atomic in-memory implementation of <see cref="ISaml2ReplayCache"/> that fails closed at capacity without evicting active entries.
/// </summary>
public sealed class InMemorySaml2ReplayCache : ISaml2ReplayCache
{
    private readonly Dictionary<string, DateTimeOffset> _cache = new(StringComparer.Ordinal);
    private readonly Lock _syncRoot = new();
    private readonly TimeProvider _timeProvider;
    private int _opsSinceLastSweep;

    /// <summary>
    /// Gets or sets the maximum number of active unexpired replay entries permitted.
    /// </summary>
    /// <value>
    /// A positive integer specifying the capacity threshold (non-positive values reject all additions);
    /// when full of unexpired entries, new insertions fail closed without evicting active IDs.
    /// The default value when constructed via <see cref="InMemorySaml2ReplayCache(TimeProvider?, int)"/> is <c>50000</c>.
    /// </value>
    public int MaxCapacity { get; set; }

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemorySaml2ReplayCache"/> class.
    /// </summary>
    /// <param name="timeProvider">
    /// An optional <see cref="TimeProvider"/> for evaluating entry expirations; defaults to <see cref="TimeProvider.System"/> when <see langword="null"/>.
    /// </param>
    /// <param name="maxCapacity">
    /// The maximum number of active unexpired entries before failing closed. The default value is <c>50000</c>.
    /// </param>
    public InMemorySaml2ReplayCache(TimeProvider? timeProvider = null, int maxCapacity = 50_000)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        MaxCapacity = maxCapacity;
    }

    /// <summary>
    /// Atomically attempts to record a SAML assertion ID in the in-memory replay cache with the specified expiration timestamp.
    /// </summary>
    /// <param name="assertionId">The unique ID of the SAML assertion.</param>
    /// <param name="expiration">The UTC timestamp when the assertion expires.</param>
    /// <param name="cancellationToken">A cancellation token checked before the synchronous in-memory operation executes.</param>
    /// <returns>
    /// A completed <see cref="Task{TResult}"/> containing <see langword="true"/> if the assertion ID was newly added,
    /// or <see langword="false"/> if it is already active in the cache or <see cref="MaxCapacity"/> is exhausted.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="assertionId"/> is <see langword="null"/>, empty, or whitespace.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> has been canceled.</exception>
    public Task<bool> TryAddAsync(string assertionId, DateTimeOffset expiration, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(assertionId);
        cancellationToken.ThrowIfCancellationRequested();

        var now = _timeProvider.GetUtcNow();

        lock (_syncRoot)
        {
            if (MaxCapacity <= 0)
            {
                return Task.FromResult(false);
            }

            if (++_opsSinceLastSweep >= 1024)
            {
                _opsSinceLastSweep = 0;
                PruneExpiredLocked(now);
            }

            if (_cache.TryGetValue(assertionId, out var existingExp))
            {
                if (existingExp >= now)
                {
                    return Task.FromResult(false);
                }

                // Existing entry was strictly expired (existingExp < now); replace in place atomically.
                _cache[assertionId] = expiration;
                return Task.FromResult(true);
            }

            if (_cache.Count >= MaxCapacity)
            {
                PruneExpiredLocked(now);
                if (_cache.Count >= MaxCapacity)
                {
                    // / ANTI-09: Fail closed when full of active unexpired entries.
                    // Never evict unexpired replay tokens during a flood attack.
                    return Task.FromResult(false);
                }
            }

            _cache.Add(assertionId, expiration);
            return Task.FromResult(true);
        }
    }

    /// <summary>
    /// Checks whether an assertion ID is currently present in the in-memory cache and has not expired.
    /// </summary>
    /// <param name="assertionId">The unique ID of the SAML assertion.</param>
    /// <param name="cancellationToken">A cancellation token checked before the synchronous in-memory operation executes.</param>
    /// <returns>
    /// A completed <see cref="Task{TResult}"/> containing <see langword="true"/> if <paramref name="assertionId"/> is present and unexpired;
    /// otherwise, <see langword="false"/>.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="assertionId"/> is <see langword="null"/>, empty, or whitespace.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> has been canceled.</exception>
    public Task<bool> ContainsAsync(string assertionId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(assertionId);
        cancellationToken.ThrowIfCancellationRequested();

        var now = _timeProvider.GetUtcNow();
        lock (_syncRoot)
        {
            if (_cache.TryGetValue(assertionId, out var exp))
            {
                if (exp >= now)
                {
                    return Task.FromResult(true);
                }

                _cache.Remove(assertionId);
            }

            return Task.FromResult(false);
        }
    }

    /// <summary>
    /// Prunes strictly expired entries (<c>Expiration &lt; Now</c>) without evicting any active unexpired entries.
    /// </summary>
    public void Prune()
    {
        var now = _timeProvider.GetUtcNow();
        lock (_syncRoot)
        {
            PruneExpiredLocked(now);
        }
    }

    private void PruneExpiredLocked(DateTimeOffset now)
    {
        if (_cache.Count == 0)
        {
            return;
        }

        List<string>? expiredKeys = null;
        foreach (var kvp in _cache)
        {
            if (kvp.Value < now)
            {
                expiredKeys ??= new List<string>();
                expiredKeys.Add(kvp.Key);
            }
        }

        if (expiredKeys is not null)
        {
            foreach (var key in expiredKeys)
            {
                _cache.Remove(key);
            }
        }
    }
}
