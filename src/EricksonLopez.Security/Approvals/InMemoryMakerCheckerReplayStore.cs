// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Approvals;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Provides a thread-safe, capacity-bounded in-memory implementation of <see cref="IMakerCheckerReplayStore"/>
/// that prunes expired grant tombstones and fails closed under capacity saturation to prevent eviction-based replay attacks.
/// </summary>
public sealed class InMemoryMakerCheckerReplayStore : IMakerCheckerReplayStore
{
    /// <summary>
    /// Specifies the default maximum number of active unexpired grant identifiers retained simultaneously.
    /// </summary>
    public const int DefaultMaxCapacity = 50_000;

    private readonly Dictionary<string, DateTimeOffset> _consumedGrants;
    private readonly int _maxCapacity;
    private readonly TimeProvider _timeProvider;
    private readonly Lock _sync = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryMakerCheckerReplayStore"/> class.
    /// </summary>
    /// <param name="maxCapacity">Maximum number of active grant entries before fail-closed saturation kicks in.</param>
    /// <param name="timeProvider">Optional time provider for deterministic expiration pruning.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxCapacity"/> is less than or equal to zero.</exception>
    public InMemoryMakerCheckerReplayStore(
        int maxCapacity = DefaultMaxCapacity,
        TimeProvider? timeProvider = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxCapacity);

        _maxCapacity = maxCapacity;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _consumedGrants = new Dictionary<string, DateTimeOffset>(Math.Min(maxCapacity, 256), StringComparer.Ordinal);
    }

    /// <summary>
    /// Gets the current number of tracked grant tombstones in the replay cache.
    /// </summary>
    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _consumedGrants.Count;
            }
        }
    }

    /// <inheritdoc />
    public bool TryConsumeGrant(string grantId, DateTimeOffset expiresAtUtc)
    {
        if (string.IsNullOrWhiteSpace(grantId))
        {
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        if (expiresAtUtc < now)
        {
            return false;
        }

        lock (_sync)
        {
            if (_consumedGrants.ContainsKey(grantId))
            {
                return false;
            }

            if (_consumedGrants.Count >= _maxCapacity)
            {
                PruneExpiredLocked(now);
                if (_consumedGrants.Count >= _maxCapacity)
                {
                    // Fail-closed: never evict un-expired consumed nonces, which would reopen a replay window.
                    return false;
                }
            }

            _consumedGrants.Add(grantId, expiresAtUtc);
            return true;
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> TryConsumeGrantAsync(
        string grantId,
        DateTimeOffset expiresAtUtc,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(TryConsumeGrant(grantId, expiresAtUtc));
    }

    private void PruneExpiredLocked(DateTimeOffset now)
    {
        List<string>? expiredKeys = null;
        foreach (var kvp in _consumedGrants)
        {
            if (kvp.Value < now)
            {
                expiredKeys ??= [];
                expiredKeys.Add(kvp.Key);
            }
        }

        if (expiredKeys is not null)
        {
            for (int i = 0; i < expiredKeys.Count; i++)
            {
                _consumedGrants.Remove(expiredKeys[i]);
            }
        }
    }
}
