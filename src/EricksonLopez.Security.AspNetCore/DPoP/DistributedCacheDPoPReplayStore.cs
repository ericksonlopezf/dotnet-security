// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>
/// Provides a fail-closed distributed <see cref="IDPoPReplayStore"/> with a bounded in-process L1 atomic barrier,
/// 128-stripe in-process concurrency serialization, and pluggable cross-node atomic <see cref="IDistributedDPoPReplayBackend"/> support.
/// </summary>
/// <remarks>
/// <para>
/// Multi-Node Atomicity (<c>ANTI-09</c>): Standard <see cref="IDistributedCache"/> exposes separate
/// <c>GetAsync</c> and <c>SetAsync</c> calls without an atomic <c>SET NX PX</c> primitive. When initialized with <see cref="IDistributedCache"/>,
/// concurrent replay bursts within the same OS process are 100% serialized via a 128-stripe <see cref="SemaphoreSlim"/> lock array and the L1
/// <see cref="InMemoryDPoPReplayStore"/> barrier, but horizontally scaled multi-node active-active deployments MUST supply an
/// <see cref="IDistributedDPoPReplayBackend"/> implementation (for example, Redis <c>SET key 1 NX PX ttlMs</c>) to guarantee cross-node atomicity.
/// </para>
/// </remarks>
public sealed class DistributedCacheDPoPReplayStore : IDPoPReplayStore
{
    private const string DefaultKeyPrefix = "sec:dpop:jti:";
    private const int MaxAllowedJtiLength = 512;
    private const int StripeCount = 128; // Power of two for mask indexing

    private static readonly byte[] AcquiredMarker = [0x01];
    private static readonly SemaphoreSlim[] ProcessStripes = CreateProcessStripes();

    private readonly IDistributedCache? _cache;
    private readonly IDistributedDPoPReplayBackend? _atomicBackend;
    private readonly InMemoryDPoPReplayStore _localBarrier;
    private readonly ILogger<DistributedCacheDPoPReplayStore> _logger;
    private readonly string _keyPrefix;

    /// <summary>
    /// Initializes a new instance of the <see cref="DistributedCacheDPoPReplayStore"/> class backed by <see cref="IDistributedCache"/>.
    /// </summary>
    /// <param name="cache">The distributed cache backing JTI anti-replay tracking.</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <param name="keyPrefix">Cache key prefix (defaults to <c>"sec:dpop:jti:"</c>).</param>
    /// <param name="maxLocalBarrierEntries">Maximum entries in the in-process L1 anti-replay barrier (defaults to 100,000).</param>
    /// <exception cref="ArgumentNullException"><paramref name="cache"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxLocalBarrierEntries"/> is less than or equal to zero.</exception>
    public DistributedCacheDPoPReplayStore(
        IDistributedCache cache,
        TimeProvider? timeProvider = null,
        ILogger<DistributedCacheDPoPReplayStore>? logger = null,
        string keyPrefix = DefaultKeyPrefix,
        int maxLocalBarrierEntries = 100_000)
    {
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _localBarrier = new InMemoryDPoPReplayStore(maxLocalBarrierEntries, timeProvider);
        _logger = logger ?? NullLogger<DistributedCacheDPoPReplayStore>.Instance;
        _keyPrefix = string.IsNullOrWhiteSpace(keyPrefix) ? DefaultKeyPrefix : keyPrefix.Trim();
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DistributedCacheDPoPReplayStore"/> class backed by a cluster-atomic
    /// <see cref="IDistributedDPoPReplayBackend"/> (for example, Redis <c>SET NX PX</c>).
    /// </summary>
    /// <param name="atomicBackend">The atomic distributed compare-and-set replay backend.</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <param name="keyPrefix">Cache key prefix (defaults to <c>"sec:dpop:jti:"</c>).</param>
    /// <param name="maxLocalBarrierEntries">Maximum entries in the in-process L1 anti-replay barrier (defaults to 100,000).</param>
    /// <exception cref="ArgumentNullException"><paramref name="atomicBackend"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxLocalBarrierEntries"/> is less than or equal to zero.</exception>
    public DistributedCacheDPoPReplayStore(
        IDistributedDPoPReplayBackend atomicBackend,
        TimeProvider? timeProvider = null,
        ILogger<DistributedCacheDPoPReplayStore>? logger = null,
        string keyPrefix = DefaultKeyPrefix,
        int maxLocalBarrierEntries = 100_000)
    {
        _atomicBackend = atomicBackend ?? throw new ArgumentNullException(nameof(atomicBackend));
        _localBarrier = new InMemoryDPoPReplayStore(maxLocalBarrierEntries, timeProvider);
        _logger = logger ?? NullLogger<DistributedCacheDPoPReplayStore>.Instance;
        _keyPrefix = string.IsNullOrWhiteSpace(keyPrefix) ? DefaultKeyPrefix : keyPrefix.Trim();
    }

    /// <inheritdoc />
    public async ValueTask<bool> TryAcquireJtiAsync(
        string jti,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(jti) || ttl <= TimeSpan.Zero)
        {
            return false;
        }

        var trimmed = jti.Trim();
        if (trimmed.Length > MaxAllowedJtiLength)
        {
            return false;
        }

        var cacheEntryId = string.Concat(_keyPrefix, trimmed);
        var stripe = ProcessStripes[(uint)StringComparer.Ordinal.GetHashCode(cacheEntryId) & (StripeCount - 1)];
        await stripe.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            bool localAcquired = await _localBarrier.TryAcquireJtiAsync(trimmed, ttl, cancellationToken).ConfigureAwait(false);
            if (!localAcquired)
            {
                return false;
            }

            try
            {
                if (_atomicBackend is not null)
                {
                    return await _atomicBackend.TryStoreIfNotExistsAsync(cacheEntryId, ttl, cancellationToken).ConfigureAwait(false);
                }

                var existing = await _cache!.GetAsync(cacheEntryId, cancellationToken).ConfigureAwait(false);
                if (existing is { Length: > 0 })
                {
                    return false;
                }

                await _cache.SetAsync(
                    cacheEntryId,
                    AcquiredMarker,
                    new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl },
                    cancellationToken).ConfigureAwait(false);

                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                _localBarrier.ReleaseJti(trimmed);
                throw;
            }
            catch (Exception ex)
            {
                _localBarrier.ReleaseJti(trimmed);
                _logger.LogCritical(
                    ex,
                    "Distributed DPoP replay store failed while acquiring JTI {Jti}. Enforcing fail-closed rejection.",
                    trimmed);
                return false;
            }
        }
        finally
        {
            stripe.Release();
        }
    }

    private static SemaphoreSlim[] CreateProcessStripes()
    {
        var stripes = new SemaphoreSlim[StripeCount];
        for (int i = 0; i < StripeCount; i++)
        {
            stripes[i] = new SemaphoreSlim(1, 1);
        }

        return stripes;
    }
}
