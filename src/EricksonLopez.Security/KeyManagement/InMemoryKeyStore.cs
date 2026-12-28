// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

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
/// Provides a thread-safe in-memory key store implementation of <see cref="IKeyStore"/> suitable for
/// testing, development, and containerized microservice deployments, enforcing atomic key cloning,
/// deterministic zeroization, and strict <see cref="KeyStatus"/> state-machine transitions.
/// </summary>
public sealed class InMemoryKeyStore : IKeyStore
{
    /// <summary>
    /// Specifies the maximum number of keys that can be stored in a single <see cref="InMemoryKeyStore"/> instance.
    /// Prevents unbounded memory growth if used as a long-lived store.
    /// </summary>
    public const int MaxKeys = 10_000;

    private readonly Lock _sync = new();
    private readonly Dictionary<string, (KeyMetadata Metadata, byte[] KeyBytes)> _storage = new(StringComparer.Ordinal);

    internal int MaxKeysCapacity { get; set; } = MaxKeys;
    internal int MaxRetries { get; set; } = 10;

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryKeyStore"/> class.
    /// </summary>
    /// <remarks>
    /// Fails closed in <c>Production</c>, <c>Prod</c>, or <c>Live</c> environments (<c>ASPNETCORE_ENVIRONMENT</c>
    /// or <c>DOTNET_ENVIRONMENT</c>) to prevent accidental key loss.
    /// </remarks>
    /// <exception cref="NotSupportedException">The execution environment is set to Production.</exception>
    public InMemoryKeyStore()
    {
        var aspnetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        var dotnetEnv = Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");
        if (IsProductionEnvironment(aspnetEnv) || IsProductionEnvironment(dotnetEnv))
        {
            throw new NotSupportedException("Cloud KeyStore Integration is pending v2.0. InMemoryKeyStore stub cannot be used in production to avoid data loss.");
        }
    }

    private static bool IsProductionEnvironment(string? env)
    {
        return string.Equals(env, "Production", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(env, "Prod", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(env, "Live", StringComparison.OrdinalIgnoreCase);
    }

    private static string GetKeyIndex(KeyIdentifier keyId, KeyVersion version) => $"{keyId.Value}:{version.Value}";

    internal bool AreStoredKeyBytesZeroedForTesting(KeyIdentifier keyId, KeyVersion version)
    {
        var index = GetKeyIndex(keyId, version);
        lock (_sync)
        {
            if (!_storage.TryGetValue(index, out var entry))
            {
                return true;
            }

            for (int i = 0; i < entry.KeyBytes.Length; i++)
            {
                if (entry.KeyBytes[i] != 0)
                {
                    return false;
                }
            }

            return true;
        }
    }

    /// <inheritdoc />
    public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<Result>(cancellationToken);
        }

        ArgumentNullException.ThrowIfNull(key);

        var index = GetKeyIndex(key.Metadata.KeyId, key.Metadata.Version);
        var keyBytes = key.GetKeyBytes().ToArray();

        if (key.Metadata.Status is KeyStatus.Revoked or KeyStatus.Destroyed)
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }

        lock (_sync)
        {
            bool exists = _storage.TryGetValue(index, out var existingEntry);
            if (!exists && _storage.Count >= MaxKeysCapacity)
            {
                CryptographicOperations.ZeroMemory(keyBytes);
                return ValueTask.FromResult(Result.Failure(SecurityError.StoreCapacityExceeded(
                    $"InMemoryKeyStore capacity exceeded ({MaxKeysCapacity} keys). " +
                    "This store is intended for testing and development only. " +
                    "For production use, configure a persistent cloud key store.")));
            }

            CryptographicOperations.ZeroMemory(existingEntry.KeyBytes);

            _storage[index] = (key.Metadata, keyBytes);
        }

        return ValueTask.FromResult(Result.Success());
    }

    /// <inheritdoc />
    public ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<Result<CryptographicKey>>(cancellationToken);
        }

        var index = GetKeyIndex(keyId, version);

        lock (_sync)
        {
            if (!_storage.TryGetValue(index, out var entry))
            {
                return ValueTask.FromResult<Result<CryptographicKey>>(SecurityError.KeyNotFound($"{keyId}:{version}"));
            }

            if (entry.Metadata.Status == KeyStatus.Destroyed)
            {
                return ValueTask.FromResult<Result<CryptographicKey>>(
                    SecurityError.KeyRevoked(
                        keyId.Value,
                        $"The cryptographic key with identifier '{keyId}' is not usable because its status is 'Destroyed'."));
            }

            var secretBuffer = SecretBuffer.FromSpan(entry.KeyBytes);
            var cryptographicKey = new CryptographicKey(entry.Metadata, secretBuffer);
            return ValueTask.FromResult<Result<CryptographicKey>>(cryptographicKey);
        }
    }

    /// <inheritdoc />
    public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<Result<IReadOnlyList<KeyMetadata>>>(cancellationToken);
        }

        lock (_sync)
        {
            var query = _storage.Values.Select(v => v.Metadata);
            if (purpose.HasValue)
            {
                query = query.Where(m => m.Purpose == purpose.Value);
            }

            IReadOnlyList<KeyMetadata> results = query.OrderByDescending(m => m.Version.Value).ToList();
            return ValueTask.FromResult<Result<IReadOnlyList<KeyMetadata>>>(Result<IReadOnlyList<KeyMetadata>>.Success(results));
        }
    }

    /// <inheritdoc />
    public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<Result>(cancellationToken);
        }

        var index = GetKeyIndex(keyId, version);
        int maxRetries = MaxRetries;

        lock (_sync)
        {
            if (maxRetries <= 0)
            {
                return ValueTask.FromResult<Result>(
                    Error.Failure(
                        "InMemoryKeyStore.UpdateStatusFailed",
                        $"Failed to update status for key '{keyId}:{version}' after {maxRetries} attempts due to concurrent modification."));
            }

            if (!_storage.TryGetValue(index, out var current))
            {
                return ValueTask.FromResult<Result>(SecurityError.KeyNotFound($"{keyId}:{version}"));
            }

            if (!IsValidStatusTransition(current.Metadata.Status, newStatus))
            {
                return ValueTask.FromResult<Result>(
                    Error.Failure(
                        "Security.InvalidKeyTransition",
                        $"Cannot change status of key '{keyId}:{version}' from state '{current.Metadata.Status}' to '{newStatus}'."));
            }

            var updatedMetadata = current.Metadata with
            {
                Status = newStatus,
                RevokedAtUtc = newStatus == KeyStatus.Revoked
                    ? (current.Metadata.RevokedAtUtc ?? DateTimeOffset.UtcNow)
                    : current.Metadata.RevokedAtUtc
            };

            byte[] finalKeyBytes = current.KeyBytes;
            if (newStatus is KeyStatus.Revoked or KeyStatus.Destroyed)
            {
                finalKeyBytes = new byte[current.KeyBytes.Length];
                CryptographicOperations.ZeroMemory(current.KeyBytes);
            }

            _storage[index] = (updatedMetadata, finalKeyBytes);
            return ValueTask.FromResult(Result.Success());
        }
    }

    private static bool IsValidStatusTransition(KeyStatus currentStatus, KeyStatus targetStatus)
    {
        if (currentStatus == targetStatus)
        {
            return true;
        }

        return currentStatus switch
        {
            KeyStatus.Active => targetStatus is KeyStatus.Retired or KeyStatus.Revoked or KeyStatus.Destroyed,
            KeyStatus.Retired => targetStatus is KeyStatus.Revoked or KeyStatus.Destroyed,
            KeyStatus.Revoked => false,
            KeyStatus.Destroyed => false,
            _ => false
        };
    }
}
