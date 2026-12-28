// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Memory;

/// <summary>
/// Provides a thread-safe implementation of <see cref="IKeyRing"/> and <see cref="IEncryptionKeyProvider"/>.
/// Resolves active and historical cryptographic keys from an underlying <see cref="IKeyStore"/> with
/// expiration-capped caching, <see cref="TimeProvider"/> determinism, and immediate rotation/revocation eviction.
/// </summary>
public sealed class KeyRing : IKeyRing, IEncryptionKeyProvider, IDisposable
{
    private static readonly ConditionalWeakTable<IKeyStore, StoreRingRegistry> s_storeRegistries = new();

    private readonly IKeyStore _keyStore;
    private readonly TimeSpan? _instanceCacheTtl;
    private readonly TimeProvider _timeProvider;
    private readonly IDisposable? _revocationSubscription;
    private readonly WeakReference<KeyRing> _selfWeakRef;

    private readonly ConcurrentDictionary<KeyPurpose, (KeyMetadata Metadata, byte[] Bytes, DateTimeOffset Expires)> _activeKeyCache = new();
    private readonly ConcurrentDictionary<string, (KeyMetadata Metadata, byte[] Bytes, DateTimeOffset Expires)> _keyCache = new();
    private readonly Lock _cacheLock = new();
    private readonly ConcurrentDictionary<KeyPurpose, SemaphoreSlim> _purposeSemaphores = new();
    private long _revocationEpoch;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _revokedKeyTombstones = new();

    internal int MaxCacheCapacity { get; set; } = 1000;
    internal int PurposeSemaphoresCount => _purposeSemaphores.Count;
    internal int ActiveKeyCacheCount => _activeKeyCache.Count;
    internal int KeyCacheCount => _keyCache.Count;

    /// <summary>
    /// Gets or sets the global default time-to-live for in-memory cached cryptographic keys.
    /// Defaults to 30 seconds to minimize plaintext exposure in memory dumps.
    /// Set to <see cref="TimeSpan.Zero"/> to disable caching.
    /// Prefer configuring via <see cref="KeyRingOptions"/> in dependency injection containers.
    /// </summary>
    public static TimeSpan CacheTtl { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyRing"/> class.
    /// </summary>
    /// <param name="keyStore">The underlying persistent or in-memory key store.</param>
    /// <exception cref="ArgumentNullException"><paramref name="keyStore"/> is <see langword="null"/>.</exception>
    public KeyRing(IKeyStore keyStore)
        : this(keyStore, null, null, null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyRing"/> class with configuration options.
    /// </summary>
    /// <param name="keyStore">The underlying persistent or in-memory key store.</param>
    /// <param name="options">Optional configuration options specifying caching behaviors.</param>
    /// <exception cref="ArgumentNullException"><paramref name="keyStore"/> is <see langword="null"/>.</exception>
    public KeyRing(IKeyStore keyStore, KeyRingOptions? options)
        : this(keyStore, options, null, null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyRing"/> class with configuration options, revocation notifier, and optional clock.
    /// </summary>
    /// <param name="keyStore">The underlying persistent or in-memory key store.</param>
    /// <param name="options">Optional configuration options specifying caching behaviors.</param>
    /// <param name="revocationNotifier">Optional key revocation notifier for real-time cache invalidation.</param>
    /// <param name="timeProvider">Optional <see cref="TimeProvider"/> used for TTL and expiration checks (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="keyStore"/> is <see langword="null"/>.</exception>
    public KeyRing(
        IKeyStore keyStore,
        KeyRingOptions? options,
        IKeyRevocationNotifier? revocationNotifier,
        TimeProvider? timeProvider = null)
    {
        _keyStore = keyStore ?? throw new ArgumentNullException(nameof(keyStore));
        if (options is not null)
        {
            _instanceCacheTtl = options.CacheTtl;
        }

        _timeProvider = timeProvider ?? options?.TimeProvider ?? TimeProvider.System;
        _selfWeakRef = new WeakReference<KeyRing>(this);
        s_storeRegistries.GetValue(_keyStore, static _ => new StoreRingRegistry()).Register(_selfWeakRef);

        if (revocationNotifier is not null)
        {
            _revocationSubscription = revocationNotifier.Subscribe((keyId, version, purpose) =>
            {
                RecordRevocationTombstoneAndEvict(keyId, version, purpose);
            });
        }
    }

    private TimeSpan EffectiveCacheTtl => _instanceCacheTtl ?? CacheTtl;

    internal static void NotifyStoreActiveKeyChanged(IKeyStore keyStore, KeyPurpose purpose)
    {
        if (s_storeRegistries.TryGetValue(keyStore, out var registry))
        {
            registry.InvalidatePurpose(purpose);
        }
    }

    internal static int GetRegisteredRingCount(IKeyStore keyStore) =>
        s_storeRegistries.TryGetValue(keyStore, out var registry) ? registry.Count : 0;

    internal static void NotifyStoreKeyRevoked(IKeyStore keyStore, KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose)
    {
        if (s_storeRegistries.TryGetValue(keyStore, out var registry))
        {
            registry.RevokeKey(keyId, version, purpose);
        }
    }

    private void RecordRevocationTombstoneAndEvict(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose)
    {
        var cacheKey = $"{keyId.Value}:{version.Value}";
        var tombstoneTtl = EffectiveCacheTtl > TimeSpan.Zero ? EffectiveCacheTtl * 2 : TimeSpan.FromMinutes(5);
        _revokedKeyTombstones[cacheKey] = _timeProvider.GetUtcNow().Add(tombstoneTtl);

        InvalidateKey(keyId, version);
        InvalidateActiveKey(purpose);
    }

    /// <inheritdoc />
    public Result<CryptographicKey> GetActiveKey(KeyPurpose purpose) =>
        GetActiveKeyAsync(purpose).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc />
    public Result<CryptographicKey> GetKey(KeyIdentifier keyId, KeyVersion version) =>
        GetKeyAsync(keyId, version).AsTask().GetAwaiter().GetResult();

    internal void ClearCache()
    {
        Interlocked.Increment(ref _revocationEpoch);
        lock (_cacheLock)
        {
            foreach (var entry in _activeKeyCache.Values)
            {
                CryptographicOperations.ZeroMemory(entry.Bytes);
            }

            _activeKeyCache.Clear();

            foreach (var entry in _keyCache.Values)
            {
                CryptographicOperations.ZeroMemory(entry.Bytes);
            }

            _keyCache.Clear();
            _revokedKeyTombstones.Clear();
        }
    }

    /// <inheritdoc />
    public void InvalidateKey(KeyIdentifier keyId, KeyVersion version)
    {
        var cacheKey = $"{keyId.Value}:{version.Value}";
        Interlocked.Increment(ref _revocationEpoch);

        lock (_cacheLock)
        {
            _keyCache.TryRemove(cacheKey, out var entry);
            CryptographicOperations.ZeroMemory(entry.Bytes);

            foreach (var kvp in _activeKeyCache)
            {
                if (kvp.Value.Metadata.KeyId == keyId && kvp.Value.Metadata.Version == version)
                {
                    _activeKeyCache.TryRemove(kvp.Key, out var activeEntry);
                    CryptographicOperations.ZeroMemory(activeEntry.Bytes);
                }
            }
        }
    }

    /// <summary>
    /// Immediately evicts and scrubs either a specific <paramref name="version"/> of <paramref name="keyId"/> or,
    /// when <paramref name="version"/> is <see langword="null"/>, all cached versions of <paramref name="keyId"/>.
    /// </summary>
    /// <param name="keyId">The identifier of the key to evict.</param>
    /// <param name="version">Optional specific key version to evict; when <see langword="null"/>, evicts all versions of <paramref name="keyId"/>.</param>
    public void InvalidateKey(KeyIdentifier keyId, KeyVersion? version = null)
    {
        if (version.HasValue)
        {
            InvalidateKey(keyId, version.Value);
            return;
        }

        Interlocked.Increment(ref _revocationEpoch);
        var prefix = $"{keyId.Value}:";

        lock (_cacheLock)
        {
            foreach (var kvp in _keyCache)
            {
                if (kvp.Key.StartsWith(prefix, StringComparison.Ordinal))
                {
                    _keyCache.TryRemove(kvp.Key, out var removed);
                    CryptographicOperations.ZeroMemory(removed.Bytes);
                }
            }

            foreach (var kvp in _activeKeyCache)
            {
                if (kvp.Value.Metadata.KeyId == keyId)
                {
                    _activeKeyCache.TryRemove(kvp.Key, out var activeEntry);
                    CryptographicOperations.ZeroMemory(activeEntry.Bytes);
                }
            }
        }
    }

    /// <inheritdoc />
    public void InvalidateActiveKey(KeyPurpose purpose)
    {
        Interlocked.Increment(ref _revocationEpoch);
        lock (_cacheLock)
        {
            _activeKeyCache.TryRemove(purpose, out var entry);
            CryptographicOperations.ZeroMemory(entry.Bytes);
        }
    }

    /// <summary>
    /// Immediately evicts and scrubs any active cached key matching <paramref name="keyId"/> across all purposes.
    /// </summary>
    /// <param name="keyId">The key identifier whose active cached entry should be evicted.</param>
    public void InvalidateActiveKey(KeyIdentifier keyId)
    {
        Interlocked.Increment(ref _revocationEpoch);
        lock (_cacheLock)
        {
            foreach (var kvp in _activeKeyCache)
            {
                if (kvp.Value.Metadata.KeyId == keyId)
                {
                    _activeKeyCache.TryRemove(kvp.Key, out var entry);
                    CryptographicOperations.ZeroMemory(entry.Bytes);
                }
            }
        }
    }

    /// <inheritdoc />
    public void InvalidateAll()
    {
        ClearCache();
    }

    /// <summary>
    /// Unregisters this instance from the store ring registry, disposes any revocation subscription,
    /// scrubs and clears cached key material, and disposes internal synchronization semaphores.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        if (s_storeRegistries.TryGetValue(_keyStore, out var registry))
        {
            registry.Unregister(_selfWeakRef);
        }

        _revocationSubscription?.Dispose();
        ClearCache();

        foreach (var semaphore in _purposeSemaphores.Values)
        {
            semaphore.Dispose();
        }

        _purposeSemaphores.Clear();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> GetActiveKeyAsync(KeyPurpose purpose, CancellationToken cancellationToken = default)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_cacheLock)
        {
            if (TryCloneActiveCachedKeyUnderLock(purpose, now, out var cachedKey))
            {
                return cachedKey!;
            }
        }

        var semaphore = _purposeSemaphores.GetOrAdd(purpose, _ => new SemaphoreSlim(1, 1));
        await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            now = _timeProvider.GetUtcNow();
            lock (_cacheLock)
            {
                if (TryCloneActiveCachedKeyUnderLock(purpose, now, out var cachedKey))
                {
                    return cachedKey!;
                }
            }

            return await FetchAndCacheActiveKeyAsync(purpose, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            semaphore.Release();
        }
    }

    private bool TryCloneActiveCachedKeyUnderLock(KeyPurpose purpose, DateTimeOffset now, out CryptographicKey? key)
    {
        if (_activeKeyCache.TryGetValue(purpose, out var cached))
        {
            bool notExpired = cached.Expires > now &&
                              cached.Metadata.Status == KeyStatus.Active;
            if (notExpired)
            {
                var cachedKeyId = $"{cached.Metadata.KeyId.Value}:{cached.Metadata.Version.Value}";
                if (!_revokedKeyTombstones.ContainsKey(cachedKeyId))
                {
                    key = new CryptographicKey(cached.Metadata, SecretBuffer.FromSpan(cached.Bytes));
                    return true;
                }
            }
        }

        key = null;
        return false;
    }

    private async Task<Result<CryptographicKey>> FetchAndCacheActiveKeyAsync(KeyPurpose purpose, CancellationToken cancellationToken)
    {
        var epochBeforeFetch = Volatile.Read(ref _revocationEpoch);

        var metadataResult = await _keyStore.ListMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
        if (metadataResult.IsFailure)
        {
            return metadataResult.Error;
        }

        var now = _timeProvider.GetUtcNow();
        KeyMetadata? activeMetadata = null;
        KeyMetadata? expiredMetadata = null;

        foreach (var m in metadataResult.Value)
        {
            if (m.Purpose != purpose)
            {
                continue;
            }

            if (m.Status == KeyStatus.Active)
            {
                if (!m.ExpiresAtUtc.HasValue || m.ExpiresAtUtc.Value > now)
                {
                    if (activeMetadata is null || m.Version.Value > activeMetadata.Version.Value)
                    {
                        activeMetadata = m;
                    }
                }
                else if (expiredMetadata is null || m.Version.Value > expiredMetadata.Version.Value)
                {
                    expiredMetadata = m;
                }
            }
        }

        if (activeMetadata is null)
        {
            if (expiredMetadata is not null)
            {
                return SecurityError.KeyExpired(expiredMetadata.KeyId.Value);
            }

            return SecurityError.KeyNotFound($"Active key for purpose '{purpose}'");
        }

        var activeCacheKey = $"{activeMetadata.KeyId.Value}:{activeMetadata.Version.Value}";
        if (_revokedKeyTombstones.ContainsKey(activeCacheKey))
        {
            return SecurityError.KeyRevoked(activeMetadata.KeyId.Value, $"The active cryptographic key with identifier '{activeMetadata.KeyId}' has been revoked.");
        }

        var keyResult = await GetKeyAsync(activeMetadata.KeyId, activeMetadata.Version, cancellationToken).ConfigureAwait(false);
        if (keyResult.IsFailure)
        {
            return keyResult.Error;
        }

        if (EffectiveCacheTtl > TimeSpan.Zero)
        {
            var effectiveNow = _timeProvider.GetUtcNow();
            var effectiveExpiry = ComputeEffectiveExpiry(effectiveNow, EffectiveCacheTtl, activeMetadata.ExpiresAtUtc);
            if (effectiveExpiry > effectiveNow)
            {
                lock (_cacheLock)
                {
                    if (epochBeforeFetch == Volatile.Read(ref _revocationEpoch) && !_revokedKeyTombstones.ContainsKey(activeCacheKey))
                    {
                        var keyBytes = keyResult.Value.GetKeyBytes().ToArray();
                        _activeKeyCache.TryGetValue(purpose, out var oldEntry);
                        CryptographicOperations.ZeroMemory(oldEntry.Bytes);

                        _activeKeyCache[purpose] = (activeMetadata, keyBytes, effectiveExpiry);
                    }
                }
            }
        }

        if (_revokedKeyTombstones.ContainsKey(activeCacheKey))
        {
            keyResult.Value.Dispose();
            return SecurityError.KeyRevoked(activeMetadata.KeyId.Value, $"The active cryptographic key with identifier '{activeMetadata.KeyId}' has been revoked.");
        }

        return keyResult;
    }

    internal void PruneKeyCache(DateTimeOffset now)
    {
        lock (_cacheLock)
        {
            foreach (var kvp in _revokedKeyTombstones)
            {
                if (kvp.Value <= now)
                {
                    _revokedKeyTombstones.TryRemove(kvp.Key, out _);
                }
            }

            if (_revokedKeyTombstones.Count >= MaxCacheCapacity)
            {
                var overflowTombstones = _revokedKeyTombstones.Count - (int)(MaxCacheCapacity * 0.8);
                var oldestTombstones = _revokedKeyTombstones
                    .OrderBy(x => x.Value)
                    .Take(overflowTombstones)
                    .Select(x => x.Key)
                    .ToList();

                foreach (var k in oldestTombstones)
                {
                    _revokedKeyTombstones.TryRemove(k, out _);
                }
            }

            foreach (var kvp in _keyCache)
            {
                if (kvp.Value.Expires <= now)
                {
                    _keyCache.TryRemove(kvp.Key, out var removed);
                    CryptographicOperations.ZeroMemory(removed.Bytes);
                }
            }

            if (_keyCache.Count >= MaxCacheCapacity)
            {
                var overflowCount = _keyCache.Count - (int)(MaxCacheCapacity * 0.8);
                var oldestKeys = _keyCache
                    .OrderBy(x => x.Value.Expires)
                    .Take(overflowCount)
                    .Select(x => x.Key)
                    .ToList();

                foreach (var k in oldestKeys)
                {
                    _keyCache.TryRemove(k, out var removed);
                    CryptographicOperations.ZeroMemory(removed.Bytes);
                }
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
    {
        var cacheKey = $"{keyId.Value}:{version.Value}";

        if (_revokedKeyTombstones.ContainsKey(cacheKey))
        {
            return SecurityError.KeyRevoked(keyId.Value, $"The cryptographic key with identifier '{keyId}' is not usable because its status is 'Revoked'.");
        }

        var now = _timeProvider.GetUtcNow();
        lock (_cacheLock)
        {
            if (_keyCache.TryGetValue(cacheKey, out var cached) && cached.Expires > now)
            {
                return new CryptographicKey(cached.Metadata, SecretBuffer.FromSpan(cached.Bytes));
            }
        }

        var epochBeforeFetch = Volatile.Read(ref _revocationEpoch);

        var storeResult = await _keyStore.GetKeyAsync(keyId, version, cancellationToken).ConfigureAwait(false);
        if (storeResult.IsFailure)
        {
            return storeResult.Error;
        }

        var key = storeResult.Value;
        if (key.Metadata.Status is KeyStatus.Revoked or KeyStatus.Destroyed)
        {
            var tombstoneTtl = EffectiveCacheTtl > TimeSpan.Zero ? EffectiveCacheTtl * 2 : TimeSpan.FromMinutes(5);
            _revokedKeyTombstones[cacheKey] = _timeProvider.GetUtcNow().Add(tombstoneTtl);
            key.Dispose();
            return SecurityError.KeyRevoked(keyId.Value, $"The cryptographic key with identifier '{keyId}' is not usable because its status is '{key.Metadata.Status}'.");
        }

        if (_revokedKeyTombstones.ContainsKey(cacheKey))
        {
            key.Dispose();
            return SecurityError.KeyRevoked(keyId.Value, $"The cryptographic key with identifier '{keyId}' is not usable because it was revoked during resolution.");
        }

        if (_keyCache.Count >= MaxCacheCapacity)
        {
            PruneKeyCache(_timeProvider.GetUtcNow());
        }

        if (EffectiveCacheTtl > TimeSpan.Zero)
        {
            var effectiveNow = _timeProvider.GetUtcNow();
            var cacheExpiry = effectiveNow.Add(EffectiveCacheTtl);
            lock (_cacheLock)
            {
                if (epochBeforeFetch == Volatile.Read(ref _revocationEpoch) && !_revokedKeyTombstones.ContainsKey(cacheKey))
                {
                    var keyBytes = key.GetKeyBytes().ToArray();
                    _keyCache.TryGetValue(cacheKey, out var oldEntry);
                    CryptographicOperations.ZeroMemory(oldEntry.Bytes);

                    _keyCache[cacheKey] = (key.Metadata, keyBytes, cacheExpiry);
                }
            }
        }

        if (_revokedKeyTombstones.ContainsKey(cacheKey))
        {
            key.Dispose();
            return SecurityError.KeyRevoked(keyId.Value, $"The cryptographic key with identifier '{keyId}' is not usable because it was revoked during resolution.");
        }

        return key;
    }

    /// <inheritdoc />
    public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default) =>
        _keyStore.ListMetadataAsync(purpose, cancellationToken);

    /// <inheritdoc />
    public ValueTask<Result<CryptographicKey>> GetActiveEncryptionKeyAsync(KeyPurpose purpose = KeyPurpose.Encryption, CancellationToken cancellationToken = default) =>
        GetActiveKeyAsync(purpose, cancellationToken);

    /// <inheritdoc />
    public ValueTask<Result<CryptographicKey>> GetDecryptionKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default) =>
        GetKeyAsync(keyId, version, cancellationToken);

    private static DateTimeOffset ComputeEffectiveExpiry(DateTimeOffset now, TimeSpan cacheDuration, DateTimeOffset? keyExpiresAtUtc)
    {
        var ttlExpiry = now.Add(cacheDuration);
        if (keyExpiresAtUtc.HasValue && keyExpiresAtUtc.Value < ttlExpiry)
        {
            return keyExpiresAtUtc.Value;
        }

        return ttlExpiry;
    }

    private sealed class StoreRingRegistry
    {
        private readonly Lock _gate = new();
        private readonly List<WeakReference<KeyRing>> _rings = [];

        public int Count
        {
            get
            {
                lock (_gate)
                {
                    return _rings.Count;
                }
            }
        }

        public void Register(WeakReference<KeyRing> ringRef)
        {
            lock (_gate)
            {
                PruneDeadUnderLock();
                _rings.Add(ringRef);
            }
        }

        public void Unregister(WeakReference<KeyRing> ringRef)
        {
            lock (_gate)
            {
                _rings.Remove(ringRef);
            }
        }

        public void InvalidatePurpose(KeyPurpose purpose)
        {
            List<KeyRing> targets = SnapshotAliveRings();
            for (int i = 0; i < targets.Count; i++)
            {
                targets[i].InvalidateActiveKey(purpose);
            }
        }

        public void RevokeKey(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose)
        {
            List<KeyRing> targets = SnapshotAliveRings();
            for (int i = 0; i < targets.Count; i++)
            {
                targets[i].RecordRevocationTombstoneAndEvict(keyId, version, purpose);
            }
        }

        private List<KeyRing> SnapshotAliveRings()
        {
            var alive = new List<KeyRing>();
            lock (_gate)
            {
                for (int i = _rings.Count - 1; i >= 0; i--)
                {
                    if (_rings[i].TryGetTarget(out var ring))
                    {
                        alive.Add(ring);
                    }
                    else
                    {
                        _rings.RemoveAt(i);
                    }
                }
            }

            return alive;
        }

        private void PruneDeadUnderLock()
        {
            for (int i = _rings.Count - 1; i >= 0; i--)
            {
                if (!_rings[i].TryGetTarget(out _))
                {
                    _rings.RemoveAt(i);
                }
            }
        }
    }
}
