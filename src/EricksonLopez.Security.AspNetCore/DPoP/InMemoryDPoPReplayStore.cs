// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Provides a bounded, thread-safe, <see cref="TimeProvider"/>-aware in-memory <see cref="IDPoPReplayStore"/>
/// that sweeps expired entries on capacity pressure without ever evicting unexpired entries silently,
/// failing closed when genuinely saturated.
/// </summary>
public sealed class InMemoryDPoPReplayStore : IDPoPReplayStore
{
    private const int MaxAllowedJtiLength = 512;

    private readonly Lock _sync = new();
    private readonly Dictionary<string, DateTimeOffset> _entries;
    private readonly int _maxEntries;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryDPoPReplayStore"/> class.
    /// </summary>
    /// <param name="maxEntries">The hard upper bound on active unexpired JTI entries (defaults to 100,000).</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxEntries"/> is less than or equal to zero.</exception>
    public InMemoryDPoPReplayStore(int maxEntries = 100_000, TimeProvider? timeProvider = null)
    {
        if (maxEntries <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxEntries), maxEntries, "Maximum replay store entries must be greater than zero.");
        }

        _maxEntries = maxEntries;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _entries = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
    }

    /// <summary>
    /// Gets the configured hard upper bound on stored JTI entries.
    /// </summary>
    public int MaxEntries => _maxEntries;

    /// <summary>
    /// Gets the current count of tracked JTI entries in memory.
    /// </summary>
    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _entries.Count;
            }
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> TryAcquireJtiAsync(
        string jti,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(jti) || ttl <= TimeSpan.Zero)
        {
            return ValueTask.FromResult(false);
        }

        ReadOnlySpan<char> trimmed = jti.AsSpan().Trim();
        if (trimmed.Length > MaxAllowedJtiLength)
        {
            return ValueTask.FromResult(false);
        }

        var now = _timeProvider.GetUtcNow();
        var expiresAt = now.Add(ttl);

        lock (_sync)
        {
            var lookup = _entries.GetAlternateLookup<ReadOnlySpan<char>>();
            if (lookup.TryGetValue(trimmed, out var existingExpiry))
            {
                if (existingExpiry > now)
                {
                    return ValueTask.FromResult(false);
                }

                lookup[trimmed] = expiresAt;
                return ValueTask.FromResult(true);
            }

            if (_entries.Count >= _maxEntries)
            {
                SweepExpiredEntriesUnsynchronized(now);
                if (_entries.Count >= _maxEntries)
                {
                    // Fail closed when capacity is genuinely saturated by unexpired entries; never evict unexpired JTIs.
                    return ValueTask.FromResult(false);
                }
            }

            lookup[trimmed] = expiresAt;
            return ValueTask.FromResult(true);
        }
    }

    internal void ReleaseJti(string jti)
    {
        lock (_sync)
        {
            _entries.Remove(jti);
        }
    }

    private void SweepExpiredEntriesUnsynchronized(DateTimeOffset now)
    {
        List<string>? expiredKeys = null;
        foreach (var kvp in _entries)
        {
            if (kvp.Value <= now)
            {
                expiredKeys ??= new List<string>();
                expiredKeys.Add(kvp.Key);
            }
        }

        if (expiredKeys is null)
        {
            return;
        }

        for (int i = 0; i < expiredKeys.Count; i++)
        {
            _entries.Remove(expiredKeys[i]);
        }
    }
}
