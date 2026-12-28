// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.HashiCorpVault.Internal;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="ISecretStore"/> adapter backed by the HashiCorp Vault KV v2 secrets engine.
/// </summary>
/// <remarks>
/// Connects directly to the HashiCorp Vault HTTPS API using AppRole or Token authentication.
/// Validates all secret names and mount/prefix options to prevent directory traversal and collisions.
/// </remarks>
public sealed class HashiCorpVaultSecretStore : ISecretStore, IDisposable
{
    private readonly HashiCorpVaultOptions _options;
    private readonly IHashiCorpVaultClient _vaultClient;
    private readonly bool _ownsClient;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="HashiCorpVaultSecretStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The HashiCorp Vault options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Vault options contain non-HTTPS URLs or invalid mount, prefix, or namespace paths.</exception>
    /// <exception cref="InvalidOperationException">Options are missing a required Vault URL or authentication credentials.</exception>
    public HashiCorpVaultSecretStore(IOptions<HashiCorpVaultOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<HashiCorpVaultSecretStore>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="HashiCorpVaultSecretStore"/> class.
    /// </summary>
    /// <param name="options">The HashiCorp Vault options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Vault options contain non-HTTPS URLs or invalid mount/prefix paths.</exception>
    /// <exception cref="InvalidOperationException">Options are missing required Vault URL or authentication credentials.</exception>
    public HashiCorpVaultSecretStore(IOptions<HashiCorpVaultOptions> options, ILogger<HashiCorpVaultSecretStore> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;

        _vaultClient = new HashiCorpVaultClient(_options);
        _ownsClient = true;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="HashiCorpVaultSecretStore"/> class with an injected Vault client.
    /// </summary>
    /// <param name="vaultClient">The Vault client implementation.</param>
    /// <param name="options">Optional Vault configuration options.</param>
    internal HashiCorpVaultSecretStore(IHashiCorpVaultClient vaultClient, HashiCorpVaultOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(vaultClient);
        _vaultClient = vaultClient;
        _options = options ?? new HashiCorpVaultOptions();
        VaultPathValidator.ValidateSecretPathPrefix(_options.SecretPathPrefix, nameof(options));
        _ownsClient = false;
    }

    internal string NormalizeKey(string secretName)
    {
        var prefix = _options.SecretPathPrefix;
        if (!string.IsNullOrEmpty(prefix) && !prefix.EndsWith('/'))
        {
            prefix += "/";
        }

        var disambiguated = VaultIdentifierNormalizer.NormalizeSecretPath(secretName.Trim());
        return $"{prefix}{disambiguated}";
    }

    /// <inheritdoc />
    public async ValueTask<Result<Redacted<string>>> GetSecretAsync(string secretName, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        // Strict path validation: reject directory traversal, control characters, leading/trailing slashes before any network request
        var validation = VaultPathValidator.ValidateSecretName(secretName);
        if (validation.IsFailure)
        {
            return validation.Error;
        }

        var normalized = NormalizeKey(secretName);
        var readResult = await _vaultClient.ReadKvSecretAsync(normalized, cancellationToken).ConfigureAwait(false);
        if (readResult.IsFailure)
        {
            return readResult.Error;
        }

        return new Redacted<string>(readResult.Value);
    }

    /// <inheritdoc />
    public async ValueTask<Result> SetSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        var validation = VaultPathValidator.ValidateSecretName(secretName);
        if (validation.IsFailure)
        {
            return validation.Error;
        }

        ArgumentNullException.ThrowIfNull(secretValue);

        var normalized = NormalizeKey(secretName);
        return await _vaultClient.WriteKvSecretAsync(normalized, secretValue, cancellationToken).ConfigureAwait(false);
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Releases the internally created HashiCorp Vault HTTP client and marks this secret store as disposed.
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
