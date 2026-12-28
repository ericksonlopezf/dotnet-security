// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Aws;

using System;
using System.Threading;
using System.Threading.Tasks;
using Amazon;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Aws.Internal;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="ISecretStore"/> adapter backed by AWS Secrets Manager.
/// </summary>
/// <remarks>
/// Connects directly to AWS Secrets Manager using <see cref="IAmazonSecretsManager"/>
/// with collision-free secret identifier normalization.
/// </remarks>
public sealed class AwsSecretsManagerSecretStore : ISecretStore, IDisposable
{
    private readonly AwsSecurityOptions _options;
    private readonly IAmazonSecretsManager _secretsManagerClient;
    private readonly bool _ownsClient;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsSecretsManagerSecretStore"/> class using a pre-configured client.
    /// </summary>
    /// <param name="secretsManagerClient">The AWS Secrets Manager client.</param>
    /// <param name="options">Optional AWS security options.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <exception cref="ArgumentNullException"><paramref name="secretsManagerClient"/> is <see langword="null"/>.</exception>
    public AwsSecretsManagerSecretStore(
        IAmazonSecretsManager secretsManagerClient,
        IOptions<AwsSecurityOptions>? options = null,
        ILogger<AwsSecretsManagerSecretStore>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(secretsManagerClient);
        _ = logger;
        _secretsManagerClient = secretsManagerClient;
        _options = options?.Value ?? new AwsSecurityOptions();
        _ownsClient = false;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsSecretsManagerSecretStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The AWS security options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="options"/> is missing configured credentials, a pre-configured Secrets Manager client, and a non-empty secret prefix.
    /// </exception>
    public AwsSecretsManagerSecretStore(IOptions<AwsSecurityOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<AwsSecretsManagerSecretStore>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsSecretsManagerSecretStore"/> class.
    /// </summary>
    /// <param name="options">The AWS security options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">Options lack credentials, prefix, and pre-configured client.</exception>
    public AwsSecretsManagerSecretStore(IOptions<AwsSecurityOptions> options, ILogger<AwsSecretsManagerSecretStore> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;

        if (_options.SecretsManagerClient is null && _options.Credentials is null && string.IsNullOrWhiteSpace(_options.SecretPrefix))
        {
            throw new InvalidOperationException(
                "AwsSecretsManagerSecretStore requires configured Credentials, a pre-configured SecretsManagerClient, or valid SecretPrefix.");
        }

        if (_options.SecretsManagerClient is not null)
        {
            _secretsManagerClient = _options.SecretsManagerClient;
            _ownsClient = false;
        }
        else
        {
            var region = RegionEndpoint.GetBySystemName(_options.Region);
            _secretsManagerClient = _options.Credentials is not null
                ? new AmazonSecretsManagerClient(_options.Credentials, region)
                : new AmazonSecretsManagerClient(region);
            _ownsClient = true;
        }
    }

    internal string NormalizeKey(string secretName) =>
        $"{_options.SecretPrefix}{AwsSecretNameNormalizer.NormalizeIdentifier(secretName)}";

    /// <inheritdoc />
    public async ValueTask<Result<Redacted<string>>> GetSecretAsync(string secretName, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(secretName))
        {
            return SecurityError.SecretNotFound("Empty secret name.");
        }

        var normalized = NormalizeKey(secretName);

        try
        {
            var request = new GetSecretValueRequest { SecretId = normalized };
            var response = await _secretsManagerClient.GetSecretValueAsync(request, cancellationToken).ConfigureAwait(false);
            return new Redacted<string>(response.SecretString ?? string.Empty);
        }
        catch (ResourceNotFoundException)
        {
            return SecurityError.SecretNotFound(secretName);
        }
        catch (AmazonSecretsManagerException ex)
        {
            return SecurityError.InvalidCiphertext($"AWS Secrets Manager request failed: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result> SetSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(secretName))
        {
            return SecurityError.SecretNotFound("Empty secret name.");
        }

        ArgumentNullException.ThrowIfNull(secretValue);

        var normalized = NormalizeKey(secretName);

        try
        {
            var putRequest = new PutSecretValueRequest { SecretId = normalized, SecretString = secretValue };
            await _secretsManagerClient.PutSecretValueAsync(putRequest, cancellationToken).ConfigureAwait(false);
            return Result.Success();
        }
        catch (ResourceNotFoundException)
        {
            try
            {
                var createRequest = new CreateSecretRequest
                {
                    Name = normalized,
                    SecretString = secretValue,
                    KmsKeyId = !string.IsNullOrWhiteSpace(_options.KmsKeyId) ? _options.KmsKeyId : null
                };
                await _secretsManagerClient.CreateSecretAsync(createRequest, cancellationToken).ConfigureAwait(false);
                return Result.Success();
            }
            catch (AmazonSecretsManagerException ex)
            {
                return SecurityError.InvalidCiphertext($"AWS Secrets Manager create failed: {ex.Message}");
            }
        }
        catch (AmazonSecretsManagerException ex)
        {
            return SecurityError.InvalidCiphertext($"AWS Secrets Manager update failed: {ex.Message}");
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Releases any internally created AWS Secrets Manager client and marks this instance as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Externally supplied SDK clients are not disposed.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_ownsClient)
        {
            _secretsManagerClient.Dispose();
        }
    }
}
