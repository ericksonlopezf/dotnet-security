// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.GoogleCloud.Internal;
using Google.Api.Gax.ResourceNames;
using Google.Cloud.SecretManager.V1;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="ISecretStore"/> adapter backed by Google Cloud Secret Manager.
/// </summary>
/// <remarks>
/// Connects directly to Google Cloud Secret Manager using <see cref="SecretManagerServiceClient"/>
/// with collision-free secret identifier normalization.
/// </remarks>
public sealed class GoogleCloudSecretManagerStore : ISecretStore
{
    private readonly GoogleCloudSecurityOptions _options;
    private readonly SecretManagerServiceClient _client;

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudSecretManagerStore"/> class using a pre-configured client.
    /// </summary>
    /// <param name="client">The pre-configured Secret Manager client.</param>
    /// <param name="options">The Google Cloud security options.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <exception cref="ArgumentNullException"><paramref name="client"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    public GoogleCloudSecretManagerStore(
        SecretManagerServiceClient client,
        IOptions<GoogleCloudSecurityOptions> options,
        ILogger<GoogleCloudSecretManagerStore>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(options);
        _ = logger;

        _client = client;
        _options = options.Value;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudSecretManagerStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The Google Cloud security options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">
    /// Neither <see cref="GoogleCloudSecurityOptions.ProjectId"/> nor <see cref="GoogleCloudSecurityOptions.SecretManagerClient"/> is configured.
    /// </exception>
    public GoogleCloudSecretManagerStore(IOptions<GoogleCloudSecurityOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<GoogleCloudSecretManagerStore>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudSecretManagerStore"/> class.
    /// </summary>
    /// <param name="options">The Google Cloud security options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">Neither ProjectId nor pre-configured SecretManagerClient is provided.</exception>
    public GoogleCloudSecretManagerStore(IOptions<GoogleCloudSecurityOptions> options, ILogger<GoogleCloudSecretManagerStore> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;

        if (_options.SecretManagerClient is not null)
        {
            _client = _options.SecretManagerClient;
        }
        else if (!string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            _client = SecretManagerServiceClient.Create();
        }
        else
        {
            throw new InvalidOperationException(
                "GoogleCloudSecretManagerStore requires a configured ProjectId or a pre-configured SecretManagerClient.");
        }
    }

    internal string NormalizeKey(string secretName) =>
        $"{_options.SecretPrefix}{GoogleCloudSecretNameNormalizer.NormalizeIdentifier(secretName)}";

    /// <inheritdoc />
    public async ValueTask<Result<Redacted<string>>> GetSecretAsync(string secretName, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(secretName))
        {
            return SecurityError.SecretNotFound("Empty secret name.");
        }

        if (string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            return SecurityError.InvalidCiphertext("Google Cloud ProjectId is required for secret retrieval.");
        }

        var normalized = NormalizeKey(secretName);

        try
        {
            var secretVersionName = new SecretVersionName(_options.ProjectId, normalized, "latest");
            var response = await _client.AccessSecretVersionAsync(secretVersionName, cancellationToken).ConfigureAwait(false);
            var secretString = response.Payload.Data.ToStringUtf8();
            return new Redacted<string>(secretString);
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.NotFound)
        {
            return SecurityError.SecretNotFound(secretName);
        }
        catch (RpcException ex)
        {
            return SecurityError.InvalidCiphertext($"Google Cloud Secret Manager error ({ex.StatusCode}): {ex.Status.Detail}");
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

        if (string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            return SecurityError.InvalidCiphertext("Google Cloud ProjectId is required for secret storage.");
        }

        var normalized = NormalizeKey(secretName);
        var secretNameObj = new SecretName(_options.ProjectId, normalized);
        var payload = new SecretPayload { Data = ByteString.CopyFromUtf8(secretValue) };

        try
        {
            await _client.AddSecretVersionAsync(secretNameObj, payload, cancellationToken).ConfigureAwait(false);
            return Result.Success();
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.NotFound)
        {
            try
            {
                var projectName = new ProjectName(_options.ProjectId);
                var secret = new Secret
                {
                    Replication = new Replication { Automatic = new Replication.Types.Automatic() }
                };
                await _client.CreateSecretAsync(projectName, normalized, secret, cancellationToken).ConfigureAwait(false);
                await _client.AddSecretVersionAsync(secretNameObj, payload, cancellationToken).ConfigureAwait(false);
                return Result.Success();
            }
            catch (RpcException createEx)
            {
                return SecurityError.InvalidCiphertext($"Google Cloud Secret Manager create failed ({createEx.StatusCode}): {createEx.Status.Detail}");
            }
        }
        catch (RpcException ex)
        {
            return SecurityError.InvalidCiphertext($"Google Cloud Secret Manager update failed ({ex.StatusCode}): {ex.Status.Detail}");
        }
    }
}
