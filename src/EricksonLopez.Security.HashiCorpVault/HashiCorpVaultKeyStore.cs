// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.HashiCorpVault.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="IKeyStore"/> adapter backed by HashiCorp Vault Transit envelope encryption and KV v2 metadata storage.
/// </summary>
/// <remarks>
/// Connects directly to the HashiCorp Vault HTTPS API using AppRole or Token authentication.
/// Data Encryption Keys (DEKs) are wrapped under the configured Vault Transit Engine KEK with Base64 AAD <c>context</c>
/// binding before persisting wrapped ciphertext (<c>vault:v1:...</c>) and authenticated lifecycle metadata in KV v2.
/// </remarks>
public sealed class HashiCorpVaultKeyStore : IKeyStore, IDisposable
{
    private readonly IHashiCorpVaultClient _vaultClient;
    private readonly bool _ownsClient;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="HashiCorpVaultKeyStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The HashiCorp Vault options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Vault options contain non-HTTPS URLs or invalid mount, prefix, or namespace paths.</exception>
    /// <exception cref="InvalidOperationException">Options are missing a required Vault URL or authentication credentials.</exception>
    public HashiCorpVaultKeyStore(IOptions<HashiCorpVaultOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<HashiCorpVaultKeyStore>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="HashiCorpVaultKeyStore"/> class.
    /// </summary>
    /// <param name="options">The HashiCorp Vault options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Vault options contain non-HTTPS URLs or invalid mount/prefix paths.</exception>
    /// <exception cref="InvalidOperationException">Options are missing required Vault URL or authentication credentials.</exception>
    public HashiCorpVaultKeyStore(IOptions<HashiCorpVaultOptions> options, ILogger<HashiCorpVaultKeyStore> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);

        _vaultClient = new HashiCorpVaultClient(options.Value);
        _ownsClient = true;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="HashiCorpVaultKeyStore"/> class with an injected Vault client.
    /// </summary>
    /// <param name="vaultClient">The Vault client implementation.</param>
    internal HashiCorpVaultKeyStore(IHashiCorpVaultClient vaultClient)
    {
        ArgumentNullException.ThrowIfNull(vaultClient);
        _vaultClient = vaultClient;
        _ownsClient = false;
    }

    /// <inheritdoc />
    public async ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);

        var valResult = VaultPathValidator.ValidateKeyIdentifier(key.Metadata.KeyId);
        if (valResult.IsFailure)
        {
            return valResult.Error;
        }

        var plaintextDek = key.GetKeyBytes().ToArray();
        try
        {
            return await _vaultClient.WriteKeyDataAsync(
                key.Metadata.KeyId,
                key.Metadata.Version,
                key.Metadata,
                plaintextDek,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextDek);
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        var valResult = VaultPathValidator.ValidateKeyIdentifier(keyId);
        if (valResult.IsFailure)
        {
            return valResult.Error;
        }

        var readResult = await _vaultClient.ReadKeyDataAsync(keyId, version, cancellationToken).ConfigureAwait(false);
        if (readResult.IsFailure)
        {
            return readResult.Error;
        }

        var (metadata, rawBytes) = readResult.Value;
        try
        {
            var keyBuffer = SecretBuffer.FromSpan(rawBytes);
            return new CryptographicKey(metadata, keyBuffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawBytes);
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        return await _vaultClient.ListKeyMetadataAsync(purpose, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        if (!Enum.IsDefined(newStatus))
        {
            return SecurityError.SecurityPolicyViolation("InvalidKeyStatus", $"Undefined key status value '{newStatus}'.");
        }

        var valResult = VaultPathValidator.ValidateKeyIdentifier(keyId);
        if (valResult.IsFailure)
        {
            return valResult.Error;
        }

        return await _vaultClient.UpdateKeyStatusAsync(keyId, version, newStatus, cancellationToken).ConfigureAwait(false);
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Releases the internally created HashiCorp Vault HTTP client and marks this key store as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _ownsClient)
        {
            _vaultClient.Dispose();
        }
    }
}
