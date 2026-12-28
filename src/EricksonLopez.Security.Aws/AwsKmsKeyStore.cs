// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Aws;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Amazon;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Aws.Internal;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using DecryptRequest = Amazon.KeyManagementService.Model.DecryptRequest;
using EncryptRequest = Amazon.KeyManagementService.Model.EncryptRequest;
using InvalidCiphertextException = Amazon.KeyManagementService.Model.InvalidCiphertextException;
using KeyMetadata = EricksonLopez.Security.Abstractions.Primitives.KeyMetadata;
using ResourceNotFoundException = Amazon.SecretsManager.Model.ResourceNotFoundException;
using Tag = Amazon.SecretsManager.Model.Tag;
using TagResourceRequest = Amazon.SecretsManager.Model.TagResourceRequest;

/// <summary>
/// Provides an <see cref="IKeyStore"/> adapter backed by AWS Key Management Service (KMS) envelope encryption and Secrets Manager.
/// </summary>
/// <remarks>
/// Wraps Data Encryption Keys (DEKs) under the configured AWS KMS Customer Managed Key (CMK) with authenticated
/// <c>EncryptionContext</c> binding (<c>key_id</c>, <c>key_version</c>, <c>key_purpose</c>, <c>algorithm_id</c>)
/// before persisting wrapped ciphertexts and lifecycle metadata in AWS Secrets Manager.
/// </remarks>
public sealed class AwsKmsKeyStore : IKeyStore, IDisposable
{
    private readonly AwsSecurityOptions _options;
    private readonly IAmazonSecretsManager _secretsManagerClient;
    private readonly IAmazonKeyManagementService _kmsClient;
    private readonly bool _ownsSecretsClient;
    private readonly bool _ownsKmsClient;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsKmsKeyStore"/> class using pre-configured SDK clients.
    /// </summary>
    /// <param name="kmsClient">The AWS KMS client used to wrap and unwrap data encryption keys.</param>
    /// <param name="secretsManagerClient">The AWS Secrets Manager client used to persist wrapped key envelopes.</param>
    /// <param name="options">The AWS security options.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="kmsClient"/>, <paramref name="secretsManagerClient"/>, or <paramref name="options"/> is <see langword="null"/>.
    /// </exception>
    public AwsKmsKeyStore(
        IAmazonKeyManagementService kmsClient,
        IAmazonSecretsManager secretsManagerClient,
        IOptions<AwsSecurityOptions> options,
        ILogger<AwsKmsKeyStore>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(kmsClient);
        ArgumentNullException.ThrowIfNull(secretsManagerClient);
        ArgumentNullException.ThrowIfNull(options);
        _ = logger;

        _kmsClient = kmsClient;
        _secretsManagerClient = secretsManagerClient;
        _options = options.Value;
        _ownsSecretsClient = false;
        _ownsKmsClient = false;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsKmsKeyStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The AWS security options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="options"/> is missing a configured KMS key identifier, AWS credentials, and pre-configured SDK clients.
    /// </exception>
    public AwsKmsKeyStore(IOptions<AwsSecurityOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<AwsKmsKeyStore>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AwsKmsKeyStore"/> class.
    /// </summary>
    /// <param name="options">The AWS security options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">Options are missing required KMS key ID, credentials, and SDK clients.</exception>
    public AwsKmsKeyStore(IOptions<AwsSecurityOptions> options, ILogger<AwsKmsKeyStore> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;

        if (_options.KmsClient is null && _options.SecretsManagerClient is null && _options.Credentials is null && string.IsNullOrWhiteSpace(_options.KmsKeyId))
        {
            throw new InvalidOperationException(
                "AwsKmsKeyStore requires configured KmsKeyId, Credentials, or pre-configured SDK clients.");
        }

        var region = RegionEndpoint.GetBySystemName(_options.Region);
        if (_options.SecretsManagerClient is not null)
        {
            _secretsManagerClient = _options.SecretsManagerClient;
            _ownsSecretsClient = false;
        }
        else
        {
            _secretsManagerClient = _options.Credentials is not null
                ? new AmazonSecretsManagerClient(_options.Credentials, region)
                : new AmazonSecretsManagerClient(region);
            _ownsSecretsClient = true;
        }

        if (_options.KmsClient is not null)
        {
            _kmsClient = _options.KmsClient;
            _ownsKmsClient = false;
        }
        else
        {
            _kmsClient = _options.Credentials is not null
                ? new AmazonKeyManagementServiceClient(_options.Credentials, region)
                : new AmazonKeyManagementServiceClient(region);
            _ownsKmsClient = true;
        }
    }

    internal string FormatKeySecretName(KeyIdentifier keyId, KeyVersion version) =>
        $"{_options.SecretPrefix}kms-keys/{AwsSecretNameNormalizer.NormalizeIdentifier(keyId.Value)}/v{version.Value}";

    internal static Dictionary<string, string> BuildEncryptionContext(KeyMetadata metadata) =>
        new(StringComparer.Ordinal)
        {
            ["key_id"] = metadata.KeyId.Value,
            ["key_version"] = metadata.Version.Value.ToString(CultureInfo.InvariantCulture),
            ["key_purpose"] = metadata.Purpose.ToString(),
            ["algorithm_id"] = metadata.AlgorithmId
        };

    private static List<Tag> CreateTagsFromMetadata(KeyMetadata metadata)
    {
        var tags = new List<Tag>
        {
            new() { Key = "KeyId", Value = metadata.KeyId.Value },
            new() { Key = "Version", Value = metadata.Version.Value.ToString(CultureInfo.InvariantCulture) },
            new() { Key = "Purpose", Value = metadata.Purpose.ToString() },
            new() { Key = "Status", Value = metadata.Status.ToString() },
            new() { Key = "AlgorithmId", Value = metadata.AlgorithmId },
            new() { Key = "CreatedAtUtc", Value = metadata.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture) }
        };

        if (metadata.ExpiresAtUtc.HasValue)
        {
            tags.Add(new Tag { Key = "ExpiresAtUtc", Value = metadata.ExpiresAtUtc.Value.ToString("O", CultureInfo.InvariantCulture) });
        }

        if (metadata.RevokedAtUtc.HasValue)
        {
            tags.Add(new Tag { Key = "RevokedAtUtc", Value = metadata.RevokedAtUtc.Value.ToString("O", CultureInfo.InvariantCulture) });
        }

        return tags;
    }

    internal static string SerializeKeyRecord(KeyMetadata metadata, byte[] wrappedKeyBytes)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("key_bytes", Convert.ToBase64String(wrappedKeyBytes));
            writer.WriteString("key_id", metadata.KeyId.Value);
            writer.WriteString("version", metadata.Version.Value.ToString(CultureInfo.InvariantCulture));
            writer.WriteString("purpose", metadata.Purpose.ToString());
            writer.WriteString("status", metadata.Status.ToString());
            writer.WriteString("algorithm", metadata.AlgorithmId);
            writer.WriteString("created_at", metadata.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture));
            if (metadata.ExpiresAtUtc.HasValue)
            {
                writer.WriteString("expires_at", metadata.ExpiresAtUtc.Value.ToString("O", CultureInfo.InvariantCulture));
            }

            if (metadata.RevokedAtUtc.HasValue)
            {
                writer.WriteString("revoked_at", metadata.RevokedAtUtc.Value.ToString("O", CultureInfo.InvariantCulture));
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    /// <inheritdoc />
    public async ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);

        var plaintextDek = key.GetKeyBytes().ToArray();
        byte[]? encryptedBlob = null;

        try
        {
            using var plaintextStream = new MemoryStream(plaintextDek, 0, plaintextDek.Length, writable: false, publiclyVisible: true);
            var encryptRequest = new EncryptRequest
            {
                KeyId = _options.KmsKeyId,
                Plaintext = plaintextStream,
                EncryptionContext = BuildEncryptionContext(key.Metadata)
            };

            var encryptResponse = await _kmsClient.EncryptAsync(encryptRequest, cancellationToken).ConfigureAwait(false);
            if (encryptResponse?.CiphertextBlob is null || encryptResponse.CiphertextBlob.Length == 0)
            {
                return SecurityError.EncryptionFailed("AWS KMS returned an empty ciphertext blob.");
            }

            encryptedBlob = encryptResponse.CiphertextBlob.ToArray();

            var secretName = FormatKeySecretName(key.Metadata.KeyId, key.Metadata.Version);
            var secretString = SerializeKeyRecord(key.Metadata, encryptedBlob);
            var tags = CreateTagsFromMetadata(key.Metadata);

            try
            {
                var putRequest = new PutSecretValueRequest { SecretId = secretName, SecretString = secretString };
                await _secretsManagerClient.PutSecretValueAsync(putRequest, cancellationToken).ConfigureAwait(false);

                var tagRequest = new TagResourceRequest { SecretId = secretName, Tags = tags };
                await _secretsManagerClient.TagResourceAsync(tagRequest, cancellationToken).ConfigureAwait(false);

                return Result.Success();
            }
            catch (ResourceNotFoundException)
            {
                try
                {
                    var createRequest = new CreateSecretRequest
                    {
                        Name = secretName,
                        SecretString = secretString,
                        KmsKeyId = !string.IsNullOrWhiteSpace(_options.KmsKeyId) ? _options.KmsKeyId : null,
                        Tags = tags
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
                return SecurityError.InvalidCiphertext($"AWS Secrets Manager save failed: {ex.Message}");
            }
        }
        catch (AmazonKeyManagementServiceException ex)
        {
            return SecurityError.InvalidCiphertext($"AWS KMS encrypt failed: {ex.Message}");
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(plaintextDek);
            if (encryptedBlob is not null)
            {
                CryptographicOperations.ZeroMemory(encryptedBlob);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        var secretName = FormatKeySecretName(keyId, version);
        byte[]? encryptedBytes = null;
        byte[]? rawBytes = null;
        DecryptResponse? decryptResponse = null;

        try
        {
            var request = new GetSecretValueRequest { SecretId = secretName };
            var response = await _secretsManagerClient.GetSecretValueAsync(request, cancellationToken).ConfigureAwait(false);

            if (string.IsNullOrWhiteSpace(response.SecretString))
            {
                return SecurityError.KeyNotFound($"{keyId}:{version}");
            }

            if (!TryParseKeyRecord(response.SecretString, keyId, version, out var metadata, out encryptedBytes, out var parseError))
            {
                return SecurityError.InvalidCiphertext(parseError);
            }

            using var ciphertextStream = new MemoryStream(encryptedBytes, 0, encryptedBytes.Length, writable: false, publiclyVisible: true);
            var decryptRequest = new DecryptRequest
            {
                CiphertextBlob = ciphertextStream,
                EncryptionContext = BuildEncryptionContext(metadata),
                KeyId = !string.IsNullOrWhiteSpace(_options.KmsKeyId) ? _options.KmsKeyId : null
            };

            decryptResponse = await _kmsClient.DecryptAsync(decryptRequest, cancellationToken).ConfigureAwait(false);
            if (decryptResponse?.Plaintext is null || decryptResponse.Plaintext.Length == 0)
            {
                return SecurityError.DecryptionFailed("AWS KMS returned an empty decrypted key payload.");
            }

            rawBytes = decryptResponse.Plaintext.ToArray();
            var buffer = SecretBuffer.FromSpan(rawBytes);
            return new CryptographicKey(metadata, buffer);
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("AWS Secrets Manager key record contains malformed JSON.");
        }
        catch (ResourceNotFoundException)
        {
            return SecurityError.KeyNotFound($"{keyId}:{version}");
        }
        catch (InvalidCiphertextException ex)
        {
            return SecurityError.AuthenticationTagMismatch(
                $"AWS KMS decryption failed (invalid ciphertext or EncryptionContext mismatch): {ex.Message}");
        }
        catch (AmazonSecretsManagerException ex)
        {
            return SecurityError.InvalidCiphertext($"AWS Secrets Manager retrieve failed: {ex.Message}");
        }
        catch (AmazonKeyManagementServiceException ex)
        {
            return SecurityError.InvalidCiphertext($"AWS retrieve/decrypt failed: {ex.Message}");
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            if (encryptedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(encryptedBytes);
            }

            if (rawBytes is not null)
            {
                CryptographicOperations.ZeroMemory(rawBytes);
            }

            if (decryptResponse?.Plaintext is not null && decryptResponse.Plaintext.TryGetBuffer(out var plaintextSegment))
            {
                CryptographicOperations.ZeroMemory(plaintextSegment.AsSpan());
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        var prefix = $"{_options.SecretPrefix}kms-keys/";
        var list = new List<KeyMetadata>();
        string? nextToken = null;

        try
        {
            do
            {
                var request = new ListSecretsRequest
                {
                    NextToken = nextToken,
                    Filters = new List<Filter>
                    {
                        new() { Key = FilterNameStringType.Name, Values = new List<string> { prefix } }
                    }
                };

                var response = await _secretsManagerClient.ListSecretsAsync(request, cancellationToken).ConfigureAwait(false);
                if (response is null)
                {
                    break;
                }

                nextToken = response.NextToken;

                if (response.SecretList is not null)
                {
                    foreach (var entry in response.SecretList)
                    {
                        if (entry.Name is null || !entry.Name.StartsWith(prefix, StringComparison.Ordinal))
                        {
                            continue;
                        }

                        if (!TryParseMetadataFromTags(entry, out var metadata, out var tagError))
                        {
                            return SecurityError.InvalidCiphertext(tagError);
                        }

                        if (purpose.HasValue && metadata.Purpose != purpose.Value)
                        {
                            continue;
                        }

                        list.Add(metadata);
                    }
                }
            }
            while (!string.IsNullOrEmpty(nextToken));

            IReadOnlyList<KeyMetadata> sorted = list.OrderByDescending(m => m.Version.Value).ToList();
            return Result<IReadOnlyList<KeyMetadata>>.Success(sorted);
        }
        catch (AmazonSecretsManagerException ex)
        {
            return SecurityError.InvalidCiphertext($"AWS Secrets Manager list failed: {ex.Message}");
        }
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

        var secretName = FormatKeySecretName(keyId, version);
        byte[]? encryptedBlob = null;

        try
        {
            var getRequest = new GetSecretValueRequest { SecretId = secretName };
            var getResponse = await _secretsManagerClient.GetSecretValueAsync(getRequest, cancellationToken).ConfigureAwait(false);

            if (string.IsNullOrWhiteSpace(getResponse.SecretString))
            {
                return SecurityError.KeyNotFound($"{keyId}:{version}");
            }

            // Zero Plaintext DEK Exposure: validate existing metadata and preserve already-encrypted KMS ciphertext blob without decrypting.
            if (!TryParseKeyRecord(getResponse.SecretString, keyId, version, out var existingMeta, out encryptedBlob, out var parseError))
            {
                return SecurityError.InvalidCiphertext(parseError);
            }

            if (!IsValidStatusTransition(existingMeta.Status, newStatus))
            {
                return Error.Failure(
                    "Security.InvalidKeyTransition",
                    $"Cannot change status of key '{keyId}:{version}' from state '{existingMeta.Status}' to '{newStatus}'.");
            }

            DateTimeOffset? revokedAt = newStatus == KeyStatus.Revoked
                ? (existingMeta.RevokedAtUtc ?? DateTimeOffset.UtcNow)
                : existingMeta.RevokedAtUtc;

            var updatedMetadata = new KeyMetadata(
                existingMeta.KeyId,
                existingMeta.Version,
                existingMeta.Purpose,
                newStatus,
                existingMeta.AlgorithmId,
                existingMeta.CreatedAtUtc,
                existingMeta.ExpiresAtUtc,
                revokedAt);

            var updatedSecretString = SerializeKeyRecord(updatedMetadata, encryptedBlob);
            var putRequest = new PutSecretValueRequest { SecretId = secretName, SecretString = updatedSecretString };
            await _secretsManagerClient.PutSecretValueAsync(putRequest, cancellationToken).ConfigureAwait(false);

            var tags = CreateTagsFromMetadata(updatedMetadata);
            var tagRequest = new TagResourceRequest { SecretId = secretName, Tags = tags };
            await _secretsManagerClient.TagResourceAsync(tagRequest, cancellationToken).ConfigureAwait(false);

            return Result.Success();
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("AWS Secrets Manager key record contains malformed JSON.");
        }
        catch (ResourceNotFoundException)
        {
            return SecurityError.KeyNotFound($"{keyId}:{version}");
        }
        catch (AmazonSecretsManagerException ex)
        {
            return SecurityError.InvalidCiphertext($"AWS Secrets Manager update failed: {ex.Message}");
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            if (encryptedBlob is not null)
            {
                CryptographicOperations.ZeroMemory(encryptedBlob);
            }
        }
    }

    internal static bool TryParseKeyRecord(
        string json,
        KeyIdentifier expectedKeyId,
        KeyVersion expectedVersion,
        out KeyMetadata metadata,
        out byte[] encryptedBytes,
        out string error)
    {
        metadata = default!;
        encryptedBytes = Array.Empty<byte>();

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            error = "AWS Secrets Manager key record root must be a JSON object.";
            return false;
        }

        if (!root.TryGetProperty("key_bytes", out var bytesProp) ||
            bytesProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(bytesProp.GetString()))
        {
            error = "AWS Secrets Manager key record is missing or has invalid 'key_bytes' ciphertext.";
            return false;
        }

        try
        {
            encryptedBytes = Convert.FromBase64String(bytesProp.GetString()!);
        }
        catch (FormatException)
        {
            error = "AWS Secrets Manager key record contains malformed Base64 'key_bytes'.";
            return false;
        }

        if (!root.TryGetProperty("key_id", out var idProp) ||
            idProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(idProp.GetString()))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = "AWS Secrets Manager key record is missing required 'key_id' metadata.";
            return false;
        }

        var parsedKeyId = new KeyIdentifier(idProp.GetString()!);

        if (parsedKeyId != expectedKeyId)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = $"AWS Secrets Manager key record KeyId '{parsedKeyId}' does not match requested KeyId '{expectedKeyId}'.";
            return false;
        }

        if (!root.TryGetProperty("version", out var vProp) ||
            vProp.ValueKind != JsonValueKind.String ||
            !int.TryParse(vProp.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var vNum) ||
            vNum < 1)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = "AWS Secrets Manager key record is missing or has an invalid 'version' metadata field.";
            return false;
        }

        var parsedVersion = new KeyVersion(vNum);
        if (parsedVersion != expectedVersion)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = $"AWS Secrets Manager key record Version '{parsedVersion.Value}' does not match requested Version '{expectedVersion.Value}'.";
            return false;
        }

        if (!root.TryGetProperty("purpose", out var pProp) ||
            pProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(pProp.GetString()) ||
            int.TryParse(pProp.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyPurpose>(pProp.GetString(), ignoreCase: false, out var purpose) ||
            !Enum.IsDefined(purpose))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = "AWS Secrets Manager key record is missing or has an invalid 'purpose' metadata field.";
            return false;
        }

        if (!root.TryGetProperty("status", out var sProp) ||
            sProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(sProp.GetString()) ||
            int.TryParse(sProp.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyStatus>(sProp.GetString(), ignoreCase: false, out var status) ||
            !Enum.IsDefined(status))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = "AWS Secrets Manager key record is missing or has an invalid 'status' metadata field.";
            return false;
        }

        if (!root.TryGetProperty("algorithm", out var aProp) ||
            aProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(aProp.GetString()))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = "AWS Secrets Manager key record is missing required 'algorithm' metadata.";
            return false;
        }

        if (!root.TryGetProperty("created_at", out var cProp) ||
            cProp.ValueKind != JsonValueKind.String ||
            !DateTimeOffset.TryParse(cProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var created))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(encryptedBytes);
            error = "AWS Secrets Manager key record is missing or has a malformed 'created_at' timestamp.";
            return false;
        }

        DateTimeOffset? expires = null;
        if (root.TryGetProperty("expires_at", out var eProp) && eProp.ValueKind != JsonValueKind.Null)
        {
            if (eProp.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(eProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedExpires))
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(encryptedBytes);
                error = "AWS Secrets Manager key record contains a malformed 'expires_at' timestamp.";
                return false;
            }

            expires = parsedExpires;
        }

        DateTimeOffset? revoked = null;
        if (root.TryGetProperty("revoked_at", out var rProp) && rProp.ValueKind != JsonValueKind.Null)
        {
            if (rProp.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(rProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedRevoked))
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(encryptedBytes);
                error = "AWS Secrets Manager key record contains a malformed 'revoked_at' timestamp.";
                return false;
            }

            revoked = parsedRevoked;
        }

        metadata = new KeyMetadata(parsedKeyId, parsedVersion, purpose, status, aProp.GetString()!, created, expires, revoked);
        error = string.Empty;
        return true;
    }

    internal static bool TryParseMetadataFromTags(
        SecretListEntry entry,
        out KeyMetadata metadata,
        out string error)
    {
        metadata = default!;
        if (entry.Tags is null || entry.Tags.Count == 0)
        {
            error = $"AWS Secrets Manager key secret '{entry.Name}' is missing required metadata tags.";
            return false;
        }

        var tagDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var tag in entry.Tags)
        {
            if (!string.IsNullOrEmpty(tag.Key) && tag.Value is not null)
            {
                tagDict[tag.Key] = tag.Value;
            }
        }

        if (!tagDict.TryGetValue("KeyId", out var keyIdVal) || string.IsNullOrWhiteSpace(keyIdVal))
        {
            error = $"AWS Secrets Manager key secret '{entry.Name}' is missing required 'KeyId' tag.";
            return false;
        }

        var parsedKeyId = new KeyIdentifier(keyIdVal);

        if (!tagDict.TryGetValue("Version", out var versionVal) ||
            !int.TryParse(versionVal, NumberStyles.None, CultureInfo.InvariantCulture, out var vNum) ||
            vNum < 1)
        {
            error = $"AWS Secrets Manager key secret '{entry.Name}' is missing or has an invalid 'Version' tag.";
            return false;
        }

        if (!tagDict.TryGetValue("Purpose", out var purposeVal) ||
            string.IsNullOrWhiteSpace(purposeVal) ||
            int.TryParse(purposeVal, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyPurpose>(purposeVal, ignoreCase: false, out var parsedPurpose) ||
            !Enum.IsDefined(parsedPurpose))
        {
            error = $"AWS Secrets Manager key secret '{entry.Name}' is missing or has an invalid 'Purpose' tag.";
            return false;
        }

        if (!tagDict.TryGetValue("Status", out var statusVal) ||
            string.IsNullOrWhiteSpace(statusVal) ||
            int.TryParse(statusVal, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyStatus>(statusVal, ignoreCase: false, out var parsedStatus) ||
            !Enum.IsDefined(parsedStatus))
        {
            error = $"AWS Secrets Manager key secret '{entry.Name}' is missing or has an invalid 'Status' tag.";
            return false;
        }

        if (!tagDict.TryGetValue("AlgorithmId", out var algoVal) || string.IsNullOrWhiteSpace(algoVal))
        {
            error = $"AWS Secrets Manager key secret '{entry.Name}' is missing required 'AlgorithmId' tag.";
            return false;
        }

        DateTimeOffset created;
        if (tagDict.TryGetValue("CreatedAtUtc", out var createdVal) && !string.IsNullOrWhiteSpace(createdVal))
        {
            if (!DateTimeOffset.TryParse(createdVal, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out created))
            {
                error = $"AWS Secrets Manager key secret '{entry.Name}' has a malformed 'CreatedAtUtc' tag.";
                return false;
            }
        }
        else if (entry.CreatedDate.HasValue)
        {
            created = new DateTimeOffset(entry.CreatedDate.Value);
        }
        else
        {
            error = $"AWS Secrets Manager key secret '{entry.Name}' is missing 'CreatedAtUtc' metadata.";
            return false;
        }

        DateTimeOffset? expires = null;
        if (tagDict.TryGetValue("ExpiresAtUtc", out var expiresVal) && !string.IsNullOrWhiteSpace(expiresVal))
        {
            if (!DateTimeOffset.TryParse(expiresVal, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedExpires))
            {
                error = $"AWS Secrets Manager key secret '{entry.Name}' has a malformed 'ExpiresAtUtc' tag.";
                return false;
            }

            expires = parsedExpires;
        }

        DateTimeOffset? revoked = null;
        if (tagDict.TryGetValue("RevokedAtUtc", out var revokedVal) && !string.IsNullOrWhiteSpace(revokedVal))
        {
            if (!DateTimeOffset.TryParse(revokedVal, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedRevoked))
            {
                error = $"AWS Secrets Manager key secret '{entry.Name}' has a malformed 'RevokedAtUtc' tag.";
                return false;
            }

            revoked = parsedRevoked;
        }

        metadata = new KeyMetadata(parsedKeyId, new KeyVersion(vNum), parsedPurpose, parsedStatus, algoVal, created, expires, revoked);
        error = string.Empty;
        return true;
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
            _ => false
        };
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Releases any internally created AWS KMS and Secrets Manager SDK clients and marks this instance as disposed.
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

        if (_ownsSecretsClient)
        {
            _secretsManagerClient.Dispose();
        }

        if (_ownsKmsClient)
        {
            _kmsClient.Dispose();
        }
    }
}
