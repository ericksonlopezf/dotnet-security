// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Events;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.Memory;

/// <summary>
/// Orchestrates cryptographic key generation, rotation, retirement, and revocation workflows
/// with non-cancellable local revocation containment and immediate <see cref="KeyRing"/> active-key cache invalidation.
/// </summary>
public sealed class KeyLifecycleManager : IKeyLifecycleManager, IDisposable
{
    private readonly IKeyStore _keyStore;
    private readonly Action<ISecurityEvent>? _eventPublisher;
    private readonly bool _failOnAuditFailure;
    private readonly IKeyRevocationNotifier? _revocationNotifier;
    private readonly IKeyRing? _keyRing;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<KeyPurpose, SemaphoreSlim> _purposeSemaphores = new();

    internal int PurposeSemaphoresCount => _purposeSemaphores.Count;
    internal bool FailOnAuditFailure => _failOnAuditFailure;

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyLifecycleManager"/> class.
    /// </summary>
    /// <param name="keyStore">The key storage repository.</param>
    /// <param name="eventPublisher">Optional security event dispatcher delegate.</param>
    /// <param name="failOnAuditFailure">
    /// Indicates whether event publisher exceptions should fail the operation (<see langword="true"/>, fail-stop for regulated environments)
    /// or be handled in degraded mode with diagnostic activity logging (<see langword="false"/>, default).
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="keyStore"/> is <see langword="null"/>.</exception>
    public KeyLifecycleManager(
        IKeyStore keyStore,
        Action<ISecurityEvent>? eventPublisher = null,
        bool failOnAuditFailure = false)
        : this(keyStore, eventPublisher, failOnAuditFailure, null, null, null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyLifecycleManager"/> class with a revocation notifier, optional key ring, and optional time provider.
    /// </summary>
    /// <param name="keyStore">The key storage repository.</param>
    /// <param name="eventPublisher">Optional security event dispatcher delegate.</param>
    /// <param name="failOnAuditFailure">
    /// Indicates whether event publisher exceptions should fail the operation (<see langword="true"/>, fail-stop for regulated environments)
    /// or be handled in degraded mode with diagnostic activity logging (<see langword="false"/>, default).
    /// </param>
    /// <param name="revocationNotifier">Optional key revocation notifier for real-time cache invalidation.</param>
    /// <param name="keyRing">Optional key ring instance for direct active-key cache eviction on rotation.</param>
    /// <param name="timeProvider">Optional <see cref="TimeProvider"/> (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="keyStore"/> is <see langword="null"/>.</exception>
    public KeyLifecycleManager(
        IKeyStore keyStore,
        Action<ISecurityEvent>? eventPublisher,
        bool failOnAuditFailure,
        IKeyRevocationNotifier? revocationNotifier,
        IKeyRing? keyRing = null,
        TimeProvider? timeProvider = null)
    {
        _keyStore = keyStore ?? throw new ArgumentNullException(nameof(keyStore));
        _eventPublisher = eventPublisher;
        _failOnAuditFailure = failOnAuditFailure;
        _revocationNotifier = revocationNotifier;
        _keyRing = keyRing;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> GenerateAndActivateKeyAsync(
        KeyPurpose purpose,
        string algorithmId = "AES-256-GCM",
        TimeSpan? validityPeriod = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var semaphore = _purposeSemaphores.GetOrAdd(purpose, _ => new SemaphoreSlim(1, 1));
        await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var allKeysResult = await _keyStore.ListMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
            if (allKeysResult.IsFailure)
            {
                return allKeysResult.Error;
            }

            var now = _timeProvider.GetUtcNow();
            KeyMetadata? highest = null;
            foreach (var existing in allKeysResult.Value)
            {
                if (existing.Purpose != purpose)
                {
                    continue;
                }

                if (existing.Status == KeyStatus.Active && (!existing.ExpiresAtUtc.HasValue || existing.ExpiresAtUtc.Value > now))
                {
                    return SecurityError.SecurityPolicyViolation(
                        "KeyLifecycle.ActiveKeyExists",
                        $"An active key already exists for purpose '{purpose}' ('{existing.KeyId}:{existing.Version}'). Use RotateKeyAsync to rotate active keys.");
                }

                if (highest is null || existing.Version.Value > highest.Version.Value)
                {
                    highest = existing;
                }
            }

            var keyId = KeyIdentifier.Prefixed(purpose.ToString().ToLowerInvariant());
            var expiresAt = validityPeriod.HasValue ? now.Add(validityPeriod.Value) : (DateTimeOffset?)null;
            var version = highest is not null ? highest.Version.Next() : KeyVersion.Initial;

            var metadata = new KeyMetadata(
                KeyId: keyId,
                Version: version,
                Purpose: purpose,
                Status: KeyStatus.Active,
                AlgorithmId: algorithmId,
                CreatedAtUtc: now,
                ExpiresAtUtc: expiresAt);

            var keyBuffer = SecretBuffer.CreateRandom(32);
            var key = new CryptographicKey(metadata, keyBuffer);

            var saveResult = await _keyStore.SaveKeyAsync(key, cancellationToken).ConfigureAwait(false);
            if (saveResult.IsFailure)
            {
                key.Dispose();
                return saveResult.Error;
            }

            _keyRing?.InvalidateActiveKey(purpose);
            KeyRing.NotifyStoreActiveKeyChanged(_keyStore, purpose);

            return key;
        }
        finally
        {
            semaphore.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> RotateKeyAsync(
        KeyPurpose purpose,
        TimeSpan? validityPeriod = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var semaphore = _purposeSemaphores.GetOrAdd(purpose, _ => new SemaphoreSlim(1, 1));
        await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var metadataListResult = await _keyStore.ListMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
            if (metadataListResult.IsFailure)
            {
                return metadataListResult.Error;
            }

            var activeKeys = new List<KeyMetadata>();
            foreach (var m in metadataListResult.Value)
            {
                if (m.Purpose == purpose && m.Status == KeyStatus.Active)
                {
                    activeKeys.Add(m);
                }
            }

            activeKeys.Sort((a, b) => b.Version.Value.CompareTo(a.Version.Value));

            KeyIdentifier keyId;
            KeyVersion previousVersion;
            KeyVersion newVersion;
            string algorithmId = "AES-256-GCM";

            if (activeKeys.Count > 0)
            {
                var currentActive = activeKeys[0];
                keyId = currentActive.KeyId;
                previousVersion = currentActive.Version;
                newVersion = previousVersion.Next();
                algorithmId = currentActive.AlgorithmId;
            }
            else
            {
                keyId = KeyIdentifier.Prefixed(purpose.ToString().ToLowerInvariant());
                previousVersion = KeyVersion.Initial;
                newVersion = KeyVersion.Initial;
            }

            var now = _timeProvider.GetUtcNow();
            var expiresAt = validityPeriod.HasValue ? now.Add(validityPeriod.Value) : (DateTimeOffset?)null;

            var newMetadata = new KeyMetadata(
                KeyId: keyId,
                Version: newVersion,
                Purpose: purpose,
                Status: KeyStatus.Active,
                AlgorithmId: algorithmId,
                CreatedAtUtc: now,
                ExpiresAtUtc: expiresAt);

            var keyBuffer = SecretBuffer.CreateRandom(32);
            var newKey = new CryptographicKey(newMetadata, keyBuffer);

            var saveResult = await _keyStore.SaveKeyAsync(newKey, cancellationToken).ConfigureAwait(false);
            if (saveResult.IsFailure)
            {
                newKey.Dispose();
                return saveResult.Error;
            }

            // When fail-stop auditing is required, publish the audit event before retiring existing active keys
            // so an audit outage rolls back newKey cleanly without violating the irreversible Active -> Retired transition.
            if (_failOnAuditFailure && _eventPublisher is not null)
            {
                try
                {
                    _eventPublisher.Invoke(KeyRotatedEvent.Create(keyId, previousVersion, newVersion, purpose));
                }
                catch (Exception ex)
                {
                    using var activity = SecurityActivitySource.Instance.StartActivity("KeyLifecycleEventFailed");
                    activity?.SetStatus(ActivityStatusCode.Error, ex.Message);
                    await _keyStore.UpdateStatusAsync(keyId, newVersion, KeyStatus.Revoked, CancellationToken.None).ConfigureAwait(false);
                    newKey.Dispose();
                    return SecurityError.AuditFailed($"Audit event publication failed: {ex.Message}");
                }
            }

            foreach (var activeKey in activeKeys)
            {
                var updateStatusResult = await _keyStore.UpdateStatusAsync(
                    activeKey.KeyId,
                    activeKey.Version,
                    KeyStatus.Retired,
                    cancellationToken).ConfigureAwait(false);

                if (updateStatusResult.IsFailure)
                {
                    await _keyStore.UpdateStatusAsync(keyId, newVersion, KeyStatus.Revoked, CancellationToken.None).ConfigureAwait(false);
                    newKey.Dispose();
                    return updateStatusResult.Error;
                }
            }

            // Immediately evict retired active keys from all attached KeyRings so new encryptions never serve a Retired key (SEC-025).
            _keyRing?.InvalidateActiveKey(purpose);
            KeyRing.NotifyStoreActiveKeyChanged(_keyStore, purpose);

            if (!_failOnAuditFailure && _eventPublisher is not null)
            {
                try
                {
                    _eventPublisher.Invoke(KeyRotatedEvent.Create(keyId, previousVersion, newVersion, purpose));
                }
                catch (Exception ex)
                {
                    using var activity = SecurityActivitySource.Instance.StartActivity("KeyLifecycleEventFailed");
                    activity?.SetStatus(ActivityStatusCode.Error, ex.Message);
                }
            }

            // Omit high-cardinality security.key.version tag from metrics counter; retain bounded enum purpose tag.
            SecurityMeter.KeyRotationsTotal.Add(1, new KeyValuePair<string, object?>("security.key.purpose", purpose.ToString()));

            return newKey;
        }
        finally
        {
            semaphore.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result> RevokeKeyAsync(
        KeyIdentifier keyId,
        KeyVersion version,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);

        var keyResult = await _keyStore.GetKeyAsync(keyId, version, cancellationToken).ConfigureAwait(false);
        var purpose = KeyPurpose.Encryption;
        if (keyResult.IsSuccess)
        {
            using (keyResult.Value)
            {
                purpose = keyResult.Value.Metadata.Purpose;
            }
        }

        var updateResult = await _keyStore.UpdateStatusAsync(keyId, version, KeyStatus.Revoked, cancellationToken).ConfigureAwait(false);
        if (updateResult.IsFailure)
        {
            SecurityMeter.KeyRevocationsTotal.Add(
                1,
                new KeyValuePair<string, object?>("security.result", "failed"));
            return updateResult;
        }

        // (SEC-027): Once persistent revocation commits, local in-memory cache eviction MUST be non-cancellable
        // so a cancelled caller CancellationToken can NEVER leave a revoked key alive in KeyRing cache.
        _keyRing?.InvalidateKey(keyId, version);
        _keyRing?.InvalidateActiveKey(purpose);
        KeyRing.NotifyStoreKeyRevoked(_keyStore, keyId, version, purpose);

        if (_revocationNotifier is not null)
        {
            try
            {
                await _revocationNotifier.NotifyRevokedAsync(keyId, version, purpose, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                using var activity = SecurityActivitySource.Instance.StartActivity("KeyRevocationNotificationFailed");
                activity?.SetStatus(ActivityStatusCode.Error, ex.Message);
            }
        }

        try
        {
            _eventPublisher?.Invoke(KeyRevokedEvent.Create(keyId, version, purpose, reason));
        }
        catch (Exception ex)
        {
            using var activity = SecurityActivitySource.Instance.StartActivity("KeyLifecycleEventFailed");
            activity?.SetStatus(ActivityStatusCode.Error, ex.Message);
            if (_failOnAuditFailure)
            {
                return SecurityError.AuditFailed($"Audit event publication failed: {ex.Message}");
            }
        }

        SecurityMeter.KeyRevocationsTotal.Add(
            1,
            new KeyValuePair<string, object?>("security.result", "success"));

        return Result.Success();
    }

    /// <summary>
    /// Disposes all internal per-purpose synchronization semaphores and clears the semaphore registry.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        foreach (var semaphore in _purposeSemaphores.Values)
        {
            semaphore.Dispose();
        }

        _purposeSemaphores.Clear();
        GC.SuppressFinalize(this);
    }
}
