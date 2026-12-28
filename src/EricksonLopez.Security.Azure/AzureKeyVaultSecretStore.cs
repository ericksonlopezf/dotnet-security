// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Azure;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Azure.Internal;
using global::Azure;
using global::Azure.Identity;
using global::Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="ISecretStore"/> adapter backed by Azure Key Vault Secrets.
/// </summary>
/// <remarks>
/// Connects directly to Azure Key Vault using <see cref="SecretClient"/> over HTTPS with collision-free secret naming.
/// </remarks>
public sealed class AzureKeyVaultSecretStore : ISecretStore
{
    private readonly AzureKeyVaultOptions _options;
    private readonly SecretClient _secretClient;

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultSecretStore"/> class using a pre-configured <see cref="SecretClient"/>.
    /// </summary>
    /// <param name="secretClient">The Azure Key Vault secret client.</param>
    /// <param name="options">Optional Azure Key Vault configuration options.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <exception cref="ArgumentNullException"><paramref name="secretClient"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><see cref="AzureKeyVaultOptions.VaultUri"/> in <paramref name="options"/> is not an absolute HTTPS URI.</exception>
    public AzureKeyVaultSecretStore(
        SecretClient secretClient,
        IOptions<AzureKeyVaultOptions>? options = null,
        ILogger<AzureKeyVaultSecretStore>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(secretClient);
        _ = logger;
        _secretClient = secretClient;
        _options = options?.Value ?? new AzureKeyVaultOptions();
        ValidateHttpsUri(_options.VaultUri, nameof(options));
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultSecretStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The Azure Key Vault configuration options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><see cref="AzureKeyVaultOptions.VaultUri"/> is not an absolute HTTPS URI.</exception>
    /// <exception cref="InvalidOperationException">Options lack both <see cref="AzureKeyVaultOptions.VaultUri"/> and <see cref="AzureKeyVaultOptions.SecretClient"/>.</exception>
    public AzureKeyVaultSecretStore(IOptions<AzureKeyVaultOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<AzureKeyVaultSecretStore>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultSecretStore"/> class.
    /// </summary>
    /// <param name="options">The Azure Key Vault configuration options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><see cref="AzureKeyVaultOptions.VaultUri"/> is not an absolute HTTPS URI.</exception>
    /// <exception cref="InvalidOperationException">Options lack both <see cref="AzureKeyVaultOptions.VaultUri"/> and <see cref="AzureKeyVaultOptions.SecretClient"/>.</exception>
    public AzureKeyVaultSecretStore(IOptions<AzureKeyVaultOptions> options, ILogger<AzureKeyVaultSecretStore> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;
        ValidateHttpsUri(_options.VaultUri, nameof(options));

        if (_options.SecretClient is not null)
        {
            _secretClient = _options.SecretClient;
        }
        else if (_options.VaultUri is not null)
        {
            var credential = _options.Credential ?? new DefaultAzureCredential();
            _secretClient = new SecretClient(_options.VaultUri, credential);
        }
        else
        {
            throw new InvalidOperationException(
                "AzureKeyVaultSecretStore requires either a configured VaultUri or a pre-configured SecretClient.");
        }
    }

    internal string NormalizeKey(string secretName) =>
        $"{_options.SecretPrefix}{AzureSecretNameNormalizer.NormalizeIdentifier(secretName)}";

    /// <inheritdoc />
    public async ValueTask<Result<Redacted<string>>> GetSecretAsync(string secretName, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(secretName))
        {
            return SecurityError.SecretNotFound("Empty secret name.");
        }

        var normalized = NormalizeKey(secretName);

        try
        {
            KeyVaultSecret secret = await _secretClient.GetSecretAsync(normalized, null, cancellationToken).ConfigureAwait(false);
            return new Redacted<string>(secret.Value);
        }
        catch (RequestFailedException ex) when (ex.Status == 403 && string.Equals(ex.ErrorCode, "SecretDisabled", StringComparison.OrdinalIgnoreCase))
        {
            return SecurityError.SecurityPolicyViolation(
                "AzureKeyVaultSecretDisabled",
                $"The secret '{secretName}' is disabled in Azure Key Vault.");
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return SecurityError.SecretNotFound(secretName);
        }
        catch (RequestFailedException ex)
        {
            return SecurityError.InvalidCiphertext($"Azure Key Vault request failed with status {ex.Status}: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result> SetSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(secretName))
        {
            return SecurityError.SecretNotFound("Empty secret name.");
        }

        ArgumentNullException.ThrowIfNull(secretValue);

        var normalized = NormalizeKey(secretName);

        try
        {
            await _secretClient.SetSecretAsync(normalized, secretValue, cancellationToken).ConfigureAwait(false);
            return Result.Success();
        }
        catch (RequestFailedException ex)
        {
            return SecurityError.InvalidCiphertext($"Azure Key Vault request failed with status {ex.Status}: {ex.Message}");
        }
    }

    private static void ValidateHttpsUri(Uri? uri, string paramName)
    {
        if (uri is not null && (!uri.IsAbsoluteUri || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Azure Key Vault URI must be an absolute HTTPS URI.", paramName);
        }
    }
}
