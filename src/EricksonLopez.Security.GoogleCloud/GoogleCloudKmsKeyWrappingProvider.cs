// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud;

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Memory;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="IKmsKeyWrappingProvider"/> backed by Google Cloud KMS (including Cloud HSM)
/// using <see cref="KeyManagementServiceClient.EncryptAsync(EncryptRequest, Google.Api.Gax.Grpc.CallSettings)"/>
/// and <see cref="KeyManagementServiceClient.DecryptAsync(DecryptRequest, Google.Api.Gax.Grpc.CallSettings)"/>
/// with <c>AdditionalAuthenticatedData</c> binding.
/// </summary>
public sealed class GoogleCloudKmsKeyWrappingProvider : IKmsKeyWrappingProvider
{
    private readonly GoogleCloudSecurityOptions _options;
    private readonly KeyManagementServiceClient _kmsClient;

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudKmsKeyWrappingProvider"/> class using a pre-configured KMS client.
    /// </summary>
    /// <param name="kmsClient">The Google Cloud KMS client.</param>
    /// <param name="options">The Google Cloud security options.</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <exception cref="ArgumentNullException"><paramref name="kmsClient"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    public GoogleCloudKmsKeyWrappingProvider(
        KeyManagementServiceClient kmsClient,
        IOptions<GoogleCloudSecurityOptions> options,
        ILogger<GoogleCloudKmsKeyWrappingProvider>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(kmsClient);
        ArgumentNullException.ThrowIfNull(options);
        _ = logger;

        _kmsClient = kmsClient;
        _options = options.Value;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudKmsKeyWrappingProvider"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The Google Cloud security options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">
    /// Neither <see cref="GoogleCloudSecurityOptions.KmsClient"/> nor <see cref="GoogleCloudSecurityOptions.ProjectId"/> is configured.
    /// </exception>
    public GoogleCloudKmsKeyWrappingProvider(IOptions<GoogleCloudSecurityOptions> options)
        : this(options, NullLogger<GoogleCloudKmsKeyWrappingProvider>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudKmsKeyWrappingProvider"/> class.
    /// </summary>
    /// <param name="options">The Google Cloud security options.</param>
    /// <param name="logger">The structured logger.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">Neither <see cref="GoogleCloudSecurityOptions.KmsClient"/> nor <see cref="GoogleCloudSecurityOptions.ProjectId"/> is configured.</exception>
    public GoogleCloudKmsKeyWrappingProvider(
        IOptions<GoogleCloudSecurityOptions> options,
        ILogger<GoogleCloudKmsKeyWrappingProvider> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);

        _options = options.Value;
        if (_options.KmsClient is not null)
        {
            _kmsClient = _options.KmsClient;
        }
        else if (!string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            _kmsClient = KeyManagementServiceClient.Create();
        }
        else
        {
            throw new InvalidOperationException(
                "GoogleCloudKmsKeyWrappingProvider requires a configured ProjectId or a pre-configured KmsClient.");
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<byte[]>> WrapKeyAsync(
        ReadOnlyMemory<byte> plaintextKey,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (plaintextKey.IsEmpty)
        {
            return SecurityError.InvalidKey("Plaintext key material to wrap cannot be empty.");
        }

        if (!TryResolveCryptoKeyName(out var cryptoKeyName, out var configError))
        {
            return SecurityError.EncryptionFailed(configError);
        }

        var request = new EncryptRequest
        {
            Name = cryptoKeyName,
            Plaintext = ByteString.CopyFrom(plaintextKey.Span)
        };

        if (!associatedData.IsEmpty)
        {
            request.AdditionalAuthenticatedData = ByteString.CopyFrom(associatedData.Span);
        }

        try
        {
            var response = await _kmsClient.EncryptAsync(request, cancellationToken).ConfigureAwait(false);
            if (response?.Ciphertext is null || response.Ciphertext.IsEmpty)
            {
                return SecurityError.EncryptionFailed("Google Cloud KMS returned an empty ciphertext payload.");
            }

            return response.Ciphertext.ToByteArray();
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.NotFound)
        {
            return SecurityError.KeyNotFound(cryptoKeyName, $"Google Cloud KMS CryptoKey not found: {ex.Status.Detail}");
        }
        catch (RpcException ex)
        {
            return SecurityError.EncryptionFailed($"Google Cloud KMS key wrap failed ({ex.StatusCode}): {ex.Status.Detail}");
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            ScrubByteString(request.Plaintext);
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(
        ReadOnlyMemory<byte> wrappedKey,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (wrappedKey.IsEmpty)
        {
            return SecurityError.InvalidCiphertext("Wrapped key ciphertext cannot be empty.");
        }

        if (!TryResolveCryptoKeyName(out var cryptoKeyName, out var configError))
        {
            return SecurityError.DecryptionFailed(configError);
        }

        var request = new DecryptRequest
        {
            Name = cryptoKeyName,
            Ciphertext = ByteString.CopyFrom(wrappedKey.Span)
        };

        if (!associatedData.IsEmpty)
        {
            request.AdditionalAuthenticatedData = ByteString.CopyFrom(associatedData.Span);
        }

        DecryptResponse? response = null;
        try
        {
            response = await _kmsClient.DecryptAsync(request, cancellationToken).ConfigureAwait(false);
            if (response?.Plaintext is null || response.Plaintext.IsEmpty)
            {
                return SecurityError.DecryptionFailed("Google Cloud KMS returned an empty unwrapped key payload.");
            }

            var rawBytes = response.Plaintext.ToByteArray();
            try
            {
                var buffer = SecretBuffer.FromSpan(rawBytes);
                return Result<ISecretBuffer>.Success(buffer);
            }
            finally
            // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
            {
                CryptographicOperations.ZeroMemory(rawBytes);
            }
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.InvalidArgument)
        {
            return SecurityError.AuthenticationTagMismatch(
                $"Google Cloud KMS key unwrap failed (invalid ciphertext or AAD mismatch): {ex.Status.Detail}");
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.NotFound)
        {
            return SecurityError.KeyNotFound(cryptoKeyName, $"Google Cloud KMS CryptoKey not found: {ex.Status.Detail}");
        }
        catch (RpcException ex)
        {
            return SecurityError.DecryptionFailed($"Google Cloud KMS key unwrap failed ({ex.StatusCode}): {ex.Status.Detail}");
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            if (response?.Plaintext is not null)
            {
                ScrubByteString(response.Plaintext);
            }
        }
    }

    private static void ScrubByteString(ByteString byteString)
    {
        if (!byteString.IsEmpty && MemoryMarshal.TryGetArray(byteString.Memory, out var segment) && segment.Array is not null)
        {
            CryptographicOperations.ZeroMemory(segment.AsSpan());
        }
    }

    private bool TryResolveCryptoKeyName(out string cryptoKeyName, out string errorDetails)
    {
        if (string.IsNullOrWhiteSpace(_options.ProjectId) ||
            string.IsNullOrWhiteSpace(_options.LocationId) ||
            string.IsNullOrWhiteSpace(_options.KeyRingId) ||
            string.IsNullOrWhiteSpace(_options.KmsCryptoKeyId))
        {
            cryptoKeyName = string.Empty;
            errorDetails = "Google Cloud ProjectId, LocationId, KeyRingId, and KmsCryptoKeyId must all be configured for KMS key wrapping.";
            return false;
        }

        cryptoKeyName = CryptoKeyName.FromProjectLocationKeyRingCryptoKey(
            _options.ProjectId.Trim(),
            _options.LocationId.Trim(),
            _options.KeyRingId.Trim(),
            _options.KmsCryptoKeyId.Trim()).ToString();
        errorDetails = string.Empty;
        return true;
    }
}
