// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa;

using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Provides a default in-memory, thread-safe implementation of <see cref="ITotpReplayStore"/> with bounded capacity limits and rate-limited expiration pruning.
/// </summary>
public sealed class InMemoryTotpReplayStore : ITotpReplayStore
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _consumedCodes = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;
    private readonly int _maxCapacity;
    private readonly int _pruneThreshold;
    private long _lastPruneTicks;

    /// <summary>
    /// Defines the default maximum capacity of consumed codes retained in memory.
    /// </summary>
    public const int MaxCapacity = 50_000;

    /// <summary>
    /// Gets the maximum number of active replay entries retained before failing closed.
    /// </summary>
    public int MaxEntries => _maxCapacity;

    internal ConcurrentDictionary<string, DateTimeOffset> ConsumedCodes => _consumedCodes;

    internal int ConsumedCodesCount => _consumedCodes.Count;

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryTotpReplayStore"/> class.
    /// </summary>
    /// <param name="maxCapacity">Maximum capacity of consumed codes retained in memory.</param>
    /// <param name="pruneThreshold">Threshold count beyond which routine expiration pruning runs.</param>
    /// <param name="timeProvider">Optional time provider used to evaluate entry expiration.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxCapacity"/> or <paramref name="pruneThreshold"/> is less than or equal to zero.</exception>
    public InMemoryTotpReplayStore(
        int maxCapacity = MaxCapacity,
        int pruneThreshold = 1000,
        TimeProvider? timeProvider = null)
    {
        if (maxCapacity <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxCapacity), "Maximum capacity must be greater than zero.");
        }

        if (pruneThreshold <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(pruneThreshold), "Prune threshold must be greater than zero.");
        }

        _maxCapacity = maxCapacity;
        _pruneThreshold = pruneThreshold;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public bool TryAdd(string key, DateTimeOffset expiresAt)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        var now = _timeProvider.GetUtcNow();
        if (_consumedCodes.Count >= _maxCapacity)
        {
            PruneExpiredCodes(now);
            if (_consumedCodes.Count >= _maxCapacity)
            {
                // Saturated cache cannot safely track replay without evicting active tokens.
                // Fail-closed to prevent replay attacks during DoS/memory flooding.
                return false;
            }
        }

        if (!_consumedCodes.TryAdd(key, expiresAt))
        {
            return false;
        }

        if (_consumedCodes.Count > _pruneThreshold)
        {
            PruneExpiredCodes(now);
        }

        return true;
    }

    /// <inheritdoc />
    public ValueTask<bool> TryAddAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<bool>(cancellationToken);
        }

        return ValueTask.FromResult(TryAdd(key, expiresAt));
    }

    internal void PruneExpiredCodes(DateTimeOffset now)
    {
        var nowTicks = now.UtcTicks;
        var lastTicks = Volatile.Read(ref _lastPruneTicks);

        if (nowTicks - lastTicks < TimeSpan.FromSeconds(1).Ticks && _consumedCodes.Count < _maxCapacity)
        {
            return;
        }

        // Stryker disable once Block,Statement : Concurrency race optimization where losing thread exits early
        if (Interlocked.CompareExchange(ref _lastPruneTicks, nowTicks, lastTicks) != lastTicks)
        {
            return;
        }

        foreach (var kvp in _consumedCodes)
        {
            if (kvp.Value < now)
            {
                _consumedCodes.TryRemove(kvp.Key, out _);
            }
        }
    }
}
