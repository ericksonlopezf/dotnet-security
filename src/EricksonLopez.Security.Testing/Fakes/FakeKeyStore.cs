// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Fakes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Memory;

/// <summary>
/// Provides an in-memory test double implementation of <see cref="IKeyStore"/> with lifecycle state-machine enforcement,
/// deterministic memory scrubbing on destruction, and simulated failure injection.
/// </summary>
/// <remarks>
/// <c>WARNING — TEST DOUBLE ONLY (INV-24):</c> This class stores cryptographic key material in unencrypted
/// in-process memory for automated unit and integration tests. Never register <see cref="FakeKeyStore"/> in production environments.
/// </remarks>
public sealed class FakeKeyStore : IKeyStore
{
    private readonly Dictionary<string, (KeyMetadata Metadata, byte[] KeyBytes)> _keys = new(StringComparer.Ordinal);
    private readonly Lock _sync = new();

    /// <summary>
    /// Gets or sets an optional simulated error to return on all operations.
    /// </summary>
    public Error? InjectedError { get; set; }

    /// <summary>
    /// Gets the number of keys currently stored.
    /// </summary>
    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _keys.Count;
            }
        }
    }

    private static string GetIndex(KeyIdentifier keyId, KeyVersion version) => $"{keyId.Value}:{version.Value}";

    /// <inheritdoc />
    public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (InjectedError is not null)
        {
            return ValueTask.FromResult<Result>(InjectedError);
        }

        var clonedBytes = key.GetKeyBytes().ToArray();
        var index = GetIndex(key.Metadata.KeyId, key.Metadata.Version);

        lock (_sync)
        {
            if (_keys.TryGetValue(index, out var existing))
            {
                CryptographicOperations.ZeroMemory(existing.KeyBytes);
            }

            _keys[index] = (key.Metadata, clonedBytes);
        }

        return ValueTask.FromResult(Result.Success());
    }

    /// <inheritdoc />
    public ValueTask<Result<CryptographicKey>> GetKeyAsync(
        KeyIdentifier keyId,
        KeyVersion version,
        CancellationToken cancellationToken = default)
    {
        if (InjectedError is not null)
        {
            return ValueTask.FromResult<Result<CryptographicKey>>(InjectedError);
        }

        var index = GetIndex(keyId, version);
        KeyMetadata metadata;
        byte[] snapshot;

        lock (_sync)
        {
            if (!_keys.TryGetValue(index, out var entry))
            {
                return ValueTask.FromResult<Result<CryptographicKey>>(SecurityError.KeyNotFound($"{keyId}:{version}"));
            }

            if (entry.Metadata.Status == KeyStatus.Destroyed)
            {
                return ValueTask.FromResult<Result<CryptographicKey>>(
                    Error.Failure(
                        "Security.KeyDestroyed",
                        $"The cryptographic key '{keyId}:{version}' has been permanently destroyed and its key material wiped."));
            }

            metadata = entry.Metadata;
            snapshot = entry.KeyBytes.ToArray();
        }

        var buffer = SecretBuffer.FromSpan(snapshot);
        CryptographicOperations.ZeroMemory(snapshot);
        return ValueTask.FromResult<Result<CryptographicKey>>(new CryptographicKey(metadata, buffer));
    }

    /// <inheritdoc />
    public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(
        KeyPurpose? purpose = null,
        CancellationToken cancellationToken = default)
    {
        if (InjectedError is not null)
        {
            return ValueTask.FromResult<Result<IReadOnlyList<KeyMetadata>>>(InjectedError);
        }

        List<KeyMetadata> snapshot;
        lock (_sync)
        {
            var query = _keys.Values.Select(v => v.Metadata);
            if (purpose.HasValue)
            {
                query = query.Where(m => m.Purpose == purpose.Value);
            }

            snapshot = query.OrderByDescending(m => m.Version.Value).ToList();
        }

        return ValueTask.FromResult<Result<IReadOnlyList<KeyMetadata>>>(
            Result<IReadOnlyList<KeyMetadata>>.Success(snapshot));
    }

    /// <inheritdoc />
    public ValueTask<Result> UpdateStatusAsync(
        KeyIdentifier keyId,
        KeyVersion version,
        KeyStatus newStatus,
        CancellationToken cancellationToken = default)
    {
        if (InjectedError is not null)
        {
            return ValueTask.FromResult<Result>(InjectedError);
        }

        var index = GetIndex(keyId, version);

        lock (_sync)
        {
            if (!_keys.TryGetValue(index, out var entry))
            {
                return ValueTask.FromResult<Result>(SecurityError.KeyNotFound($"{keyId}:{version}"));
            }

            var currentStatus = entry.Metadata.Status;
            if (!IsValidStatusTransition(currentStatus, newStatus))
            {
                return ValueTask.FromResult<Result>(
                    Error.Conflict(
                        "Security.InvalidKeyTransition",
                        $"Cannot transition key '{keyId}:{version}' from '{currentStatus}' to '{newStatus}'."));
            }

            var updatedMetadata = entry.Metadata with
            {
                Status = newStatus,
                RevokedAtUtc = newStatus == KeyStatus.Revoked && entry.Metadata.RevokedAtUtc is null
                    ? DateTimeOffset.UtcNow
                    : entry.Metadata.RevokedAtUtc,
            };

            var keyBytes = entry.KeyBytes;
            if (newStatus == KeyStatus.Destroyed)
            {
                CryptographicOperations.ZeroMemory(keyBytes);
                keyBytes = Array.Empty<byte>();
            }

            _keys[index] = (updatedMetadata, keyBytes);
        }

        return ValueTask.FromResult(Result.Success());
    }

    private static bool IsValidStatusTransition(KeyStatus current, KeyStatus next)
    {
        if (current == next)
        {
            return true;
        }

        return current switch
        {
            KeyStatus.Active => next is KeyStatus.Retired or KeyStatus.Revoked or KeyStatus.Destroyed,
            KeyStatus.Retired => next is KeyStatus.Revoked or KeyStatus.Destroyed,
            KeyStatus.Revoked => next == KeyStatus.Destroyed,
            KeyStatus.Destroyed => false,
            _ => false,
        };
    }

    /// <summary>
    /// Securely scrubs all stored key bytes, clears the store, and resets injected errors.
    /// </summary>
    public void Reset()
    {
        lock (_sync)
        {
            foreach (var entry in _keys.Values)
            {
                CryptographicOperations.ZeroMemory(entry.KeyBytes);
            }

            _keys.Clear();
            InjectedError = null;
        }
    }
}
