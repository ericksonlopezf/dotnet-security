// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.GoogleCloud.Internal;
using EricksonLopez.Security.Memory;
using Google.Api.Gax.ResourceNames;
using Google.Cloud.Kms.V1;
using Google.Cloud.SecretManager.V1;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="IKeyStore"/> adapter backed by Google Cloud KMS envelope encryption and Secret Manager.
/// Supports Cloud HSM hardware-protected keys for workloads requiring FIPS 140-3 Level 3 root key protection.
/// </summary>
/// <remarks>
/// Wraps Data Encryption Keys (DEKs) with <see cref="KeyManagementServiceClient"/> using
/// <see cref="EncryptRequest.AdditionalAuthenticatedData"/> binding before storing ciphertext envelopes
/// in <see cref="SecretManagerServiceClient"/>. Plaintext DEK storage without KMS wrapping is prohibited.
/// </remarks>
public sealed class GoogleCloudKmsKeyStore : IKeyStore, IDisposable
{
    private readonly GoogleCloudSecurityOptions _options;
    private readonly KeyManagementServiceClient? _kmsClient;
    private readonly SecretManagerServiceClient _secretClient;
    private readonly TimeProvider _timeProvider;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudKmsKeyStore"/> class using pre-configured clients.
    /// </summary>
    /// <param name="kmsClient">Pre-configured KMS client used for envelope DEK encryption and decryption, or <see langword="null"/> if deferred.</param>
    /// <param name="secretClient">The Google Cloud Secret Manager client.</param>
    /// <param name="options">The Google Cloud security options.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <param name="timeProvider">Optional time provider; defaults to <see cref="TimeProvider.System"/> when <see langword="null"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="secretClient"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    public GoogleCloudKmsKeyStore(
        KeyManagementServiceClient? kmsClient,
        SecretManagerServiceClient secretClient,
        IOptions<GoogleCloudSecurityOptions> options,
        ILogger<GoogleCloudKmsKeyStore>? logger = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(secretClient);
        ArgumentNullException.ThrowIfNull(options);
        _ = logger;

        _kmsClient = kmsClient;
        _secretClient = secretClient;
        _options = options.Value;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudKmsKeyStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The Google Cloud security options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="options"/> lacks both <see cref="GoogleCloudSecurityOptions.ProjectId"/> and <see cref="GoogleCloudSecurityOptions.SecretManagerClient"/>.
    /// </exception>
    public GoogleCloudKmsKeyStore(IOptions<GoogleCloudSecurityOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<GoogleCloudKmsKeyStore>.Instance, null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="GoogleCloudKmsKeyStore"/> class.
    /// </summary>
    /// <param name="options">The Google Cloud security options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException">Options lack ProjectId and pre-configured SecretManagerClient.</exception>
    public GoogleCloudKmsKeyStore(
        IOptions<GoogleCloudSecurityOptions> options,
        ILogger<GoogleCloudKmsKeyStore> logger,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;
        _timeProvider = timeProvider ?? TimeProvider.System;

        if (_options.KmsClient is not null)
        {
            _kmsClient = _options.KmsClient;
        }
        else if (!string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            _kmsClient = KeyManagementServiceClient.Create();
        }

        if (_options.SecretManagerClient is not null)
        {
            _secretClient = _options.SecretManagerClient;
        }
        else if (!string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            _secretClient = SecretManagerServiceClient.Create();
        }
        else
        {
            throw new InvalidOperationException(
                "GoogleCloudKmsKeyStore requires configured ProjectId or a pre-configured SecretManagerClient.");
        }
    }

    internal string FormatKeySecretId(KeyIdentifier keyId, KeyVersion version) =>
        $"{_options.SecretPrefix}kms-key-{GoogleCloudSecretNameNormalizer.NormalizeIdentifier(keyId.Value)}-v{version.Value}";

    internal static ByteString BuildCanonicalAad(KeyMetadata metadata)
    {
        var canonical = string.Create(
            CultureInfo.InvariantCulture,
            $"EricksonLopez.Security.GoogleCloud.Envelope.v1|{metadata.KeyId.Value}|{metadata.Version.Value}|{metadata.Purpose}|{metadata.AlgorithmId}");
        return ByteString.CopyFromUtf8(canonical);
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

        if (string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            return SecurityError.EncryptionFailed("Google Cloud ProjectId is required for durable key storage.");
        }

        if (!TryResolveKmsCryptoKeyName(out var cryptoKeyName, out var kmsConfigError))
        {
            return SecurityError.EncryptionFailed(kmsConfigError);
        }

        var plaintextDek = key.GetKeyBytes().ToArray();
        byte[]? wrappedKeyBytes = null;
        ByteString? plaintextByteString = null;

        try
        {
            plaintextByteString = ByteString.CopyFrom(plaintextDek);
            var encryptRequest = new EncryptRequest
            {
                Name = cryptoKeyName,
                Plaintext = plaintextByteString,
                AdditionalAuthenticatedData = BuildCanonicalAad(key.Metadata)
            };

            var encryptResponse = await _kmsClient!.EncryptAsync(encryptRequest, cancellationToken).ConfigureAwait(false);
            if (encryptResponse?.Ciphertext is null || encryptResponse.Ciphertext.IsEmpty)
            {
                return SecurityError.EncryptionFailed("Google Cloud KMS returned an empty ciphertext payload.");
            }

            wrappedKeyBytes = encryptResponse.Ciphertext.ToByteArray();

            var secretId = FormatKeySecretId(key.Metadata.KeyId, key.Metadata.Version);
            var jsonPayload = SerializeKeyRecord(key.Metadata, wrappedKeyBytes);
            var secretName = new SecretName(_options.ProjectId, secretId);
            var payload = new SecretPayload { Data = ByteString.CopyFromUtf8(jsonPayload) };

            try
            {
                await _secretClient.AddSecretVersionAsync(secretName, payload, cancellationToken).ConfigureAwait(false);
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
                    secret.Labels["erickson-key-id"] = GoogleCloudSecretNameNormalizer.NormalizeLabelValue(key.Metadata.KeyId.Value);
                    secret.Labels["erickson-version"] = key.Metadata.Version.Value.ToString(CultureInfo.InvariantCulture);
                    secret.Labels["erickson-purpose"] = key.Metadata.Purpose.ToString().ToLowerInvariant();
                    secret.Labels["erickson-status"] = key.Metadata.Status.ToString().ToLowerInvariant();

                    await _secretClient.CreateSecretAsync(projectName, secretId, secret, cancellationToken).ConfigureAwait(false);
                    await _secretClient.AddSecretVersionAsync(secretName, payload, cancellationToken).ConfigureAwait(false);
                    return Result.Success();
                }
                catch (RpcException createEx)
                {
                    return SecurityError.InvalidCiphertext($"Google Cloud KMS key secret create failed ({createEx.StatusCode}): {createEx.Status.Detail}");
                }
            }
        }
        catch (RpcException ex)
        {
            return SecurityError.InvalidCiphertext($"Google Cloud KMS key save failed ({ex.StatusCode}): {ex.Status.Detail}");
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(plaintextDek);
            if (wrappedKeyBytes is not null)
            {
                CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            }

            if (plaintextByteString is not null)
            {
                ScrubByteString(plaintextByteString);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            return SecurityError.DecryptionFailed("Google Cloud ProjectId is required for key retrieval.");
        }

        if (!TryResolveKmsCryptoKeyName(out var cryptoKeyName, out var kmsConfigError))
        {
            return SecurityError.DecryptionFailed(kmsConfigError);
        }

        var secretId = FormatKeySecretId(keyId, version);
        var versionName = new SecretVersionName(_options.ProjectId, secretId, "latest");
        byte[]? wrappedBytes = null;
        byte[]? decryptedDek = null;
        DecryptResponse? decryptResponse = null;

        try
        {
            var response = await _secretClient.AccessSecretVersionAsync(versionName, cancellationToken).ConfigureAwait(false);
            var json = response.Payload.Data.ToStringUtf8();

            if (!TryParseKeyRecord(json, keyId, version, out var metadata, out wrappedBytes, out var parseError))
            {
                return SecurityError.InvalidCiphertext(parseError);
            }

            var decryptRequest = new DecryptRequest
            {
                Name = cryptoKeyName,
                Ciphertext = ByteString.CopyFrom(wrappedBytes),
                AdditionalAuthenticatedData = BuildCanonicalAad(metadata)
            };

            try
            {
                decryptResponse = await _kmsClient!.DecryptAsync(decryptRequest, cancellationToken).ConfigureAwait(false);
            }
            catch (RpcException decryptEx) when (decryptEx.StatusCode == StatusCode.InvalidArgument)
            {
                return SecurityError.AuthenticationTagMismatch(
                    $"Google Cloud KMS decryption failed (invalid ciphertext or AAD mismatch): {decryptEx.Status.Detail}");
            }
            catch (RpcException decryptEx)
            {
                return SecurityError.InvalidCiphertext($"Google Cloud KMS decryption failed: {decryptEx.Status.Detail}");
            }

            if (decryptResponse?.Plaintext is null || decryptResponse.Plaintext.IsEmpty)
            {
                return SecurityError.DecryptionFailed("Google Cloud KMS returned an empty unwrapped key payload.");
            }

            decryptedDek = decryptResponse.Plaintext.ToByteArray();
            var keyBuffer = SecretBuffer.FromSpan(decryptedDek);
            return new CryptographicKey(metadata, keyBuffer);
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("Google Cloud secret payload contains malformed JSON.");
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.NotFound)
        {
            return SecurityError.KeyNotFound($"{keyId}:{version}");
        }
        catch (RpcException ex)
        {
            return SecurityError.InvalidCiphertext($"Google Cloud KMS retrieve failed ({ex.StatusCode}): {ex.Status.Detail}");
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            if (wrappedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(wrappedBytes);
            }

            if (decryptedDek is not null)
            {
                CryptographicOperations.ZeroMemory(decryptedDek);
            }

            if (decryptResponse?.Plaintext is not null)
            {
                ScrubByteString(decryptResponse.Plaintext);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            return SecurityError.InvalidCiphertext("Google Cloud ProjectId is required.");
        }

        var projectName = new ProjectName(_options.ProjectId);
        var prefix = $"{_options.SecretPrefix}kms-key-";
        var results = new List<KeyMetadata>();

        try
        {
            var secrets = _secretClient.ListSecretsAsync(projectName);
            await foreach (var secret in secrets.WithCancellation(cancellationToken).ConfigureAwait(false))
            {
                var secretId = secret.SecretName?.SecretId;
                if (secretId is null || !secretId.StartsWith(prefix, StringComparison.Ordinal))
                {
                    continue;
                }

                if (!secret.Labels.TryGetValue("erickson-key-id", out var keyIdVal) ||
                    string.IsNullOrWhiteSpace(keyIdVal) ||
                    !secret.Labels.TryGetValue("erickson-version", out var versionVal) ||
                    !int.TryParse(versionVal, NumberStyles.None, CultureInfo.InvariantCulture, out var vNum) ||
                    vNum < 1 ||
                    !secret.Labels.TryGetValue("erickson-purpose", out var purposeVal) ||
                    string.IsNullOrWhiteSpace(purposeVal) ||
                    int.TryParse(purposeVal, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
                    !Enum.TryParse<KeyPurpose>(purposeVal, ignoreCase: true, out var parsedPurpose) ||
                    !Enum.IsDefined(parsedPurpose) ||
                    !secret.Labels.TryGetValue("erickson-status", out var statusVal) ||
                    string.IsNullOrWhiteSpace(statusVal) ||
                    int.TryParse(statusVal, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
                    !Enum.TryParse<KeyStatus>(statusVal, ignoreCase: true, out var parsedStatus) ||
                    !Enum.IsDefined(parsedStatus))
                {
                    return SecurityError.InvalidCiphertext(
                        $"Google Cloud Secret Manager key secret '{secretId}' has missing or corrupted metadata labels.");
                }

                var parsedKeyId = new KeyIdentifier(keyIdVal);

                if (purpose.HasValue && parsedPurpose != purpose.Value)
                {
                    continue;
                }

                var meta = new KeyMetadata(
                    parsedKeyId,
                    new KeyVersion(vNum),
                    parsedPurpose,
                    parsedStatus,
                    "AES-256-GCM",
                    secret.CreateTime?.ToDateTimeOffset() ?? _timeProvider.GetUtcNow());

                results.Add(meta);
            }

            IReadOnlyList<KeyMetadata> sorted = results.OrderByDescending(m => m.Version.Value).ToList();
            return Result<IReadOnlyList<KeyMetadata>>.Success(sorted);
        }
        catch (RpcException ex)
        {
            return SecurityError.InvalidCiphertext($"Google Cloud Secret Manager list failed ({ex.StatusCode}): {ex.Status.Detail}");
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

        if (string.IsNullOrWhiteSpace(_options.ProjectId))
        {
            return SecurityError.InvalidCiphertext("Google Cloud ProjectId is required.");
        }

        var secretId = FormatKeySecretId(keyId, version);
        var versionName = new SecretVersionName(_options.ProjectId, secretId, "latest");
        byte[]? encryptedBlob = null;

        try
        {
            // Zero Plaintext DEK Exposure: retrieve existing secret payload to preserve encrypted key_bytes without decrypting.
            var response = await _secretClient.AccessSecretVersionAsync(versionName, cancellationToken).ConfigureAwait(false);
            var json = response.Payload.Data.ToStringUtf8();

            if (!TryParseKeyRecord(json, keyId, version, out var existingMeta, out encryptedBlob, out var parseError))
            {
                return SecurityError.InvalidCiphertext(parseError);
            }

            if (!IsValidStatusTransition(existingMeta.Status, newStatus))
            {
                return Error.Failure(
                    "Security.InvalidKeyTransition",
                    $"Cannot change status of key '{keyId}:{version}' from state '{existingMeta.Status}' to '{newStatus}'.");
            }

            var updatedMeta = new KeyMetadata(
                existingMeta.KeyId,
                existingMeta.Version,
                existingMeta.Purpose,
                newStatus,
                existingMeta.AlgorithmId,
                existingMeta.CreatedAtUtc,
                existingMeta.ExpiresAtUtc,
                newStatus == KeyStatus.Revoked ? (existingMeta.RevokedAtUtc ?? _timeProvider.GetUtcNow()) : existingMeta.RevokedAtUtc);

            var jsonPayload = SerializeKeyRecord(updatedMeta, encryptedBlob);
            var secretName = new SecretName(_options.ProjectId, secretId);
            var payload = new SecretPayload { Data = ByteString.CopyFromUtf8(jsonPayload) };

            await _secretClient.AddSecretVersionAsync(secretName, payload, cancellationToken).ConfigureAwait(false);

            try
            {
                var secret = await _secretClient.GetSecretAsync(secretName, cancellationToken).ConfigureAwait(false);
                if (secret is not null)
                {
                    secret.Labels["erickson-status"] = newStatus.ToString().ToLowerInvariant();
                    var updateMask = new Google.Protobuf.WellKnownTypes.FieldMask { Paths = { "labels" } };
                    await _secretClient.UpdateSecretAsync(secret, updateMask, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (RpcException)
            {
                // Label sync failure after version commit is non-fatal because authoritative metadata is inside the KMS-bound JSON record.
            }

            return Result.Success();
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("Stored Google Cloud secret payload contains malformed JSON.");
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.NotFound)
        {
            return SecurityError.KeyNotFound($"{keyId}:{version}");
        }
        catch (RpcException ex)
        {
            return SecurityError.InvalidCiphertext($"Google Cloud KMS status update failed ({ex.StatusCode}): {ex.Status.Detail}");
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
        out byte[] wrappedKeyBytes,
        out string error)
    {
        metadata = default!;
        wrappedKeyBytes = Array.Empty<byte>();

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            error = "Google Cloud secret payload root must be a JSON object.";
            return false;
        }

        if (!root.TryGetProperty("key_bytes", out var bytesProp) ||
            bytesProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(bytesProp.GetString()))
        {
            error = "Google Cloud secret payload missing or invalid cryptographic key bytes.";
            return false;
        }

        try
        {
            wrappedKeyBytes = Convert.FromBase64String(bytesProp.GetString()!);
        }
        catch (FormatException)
        {
            error = "Google Cloud secret payload contains malformed Base64 key bytes.";
            return false;
        }

        if (!root.TryGetProperty("key_id", out var idProp) ||
            idProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(idProp.GetString()))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = "Google Cloud secret payload is missing required 'key_id' metadata.";
            return false;
        }

        var parsedKeyId = new KeyIdentifier(idProp.GetString()!);

        if (parsedKeyId != expectedKeyId)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = $"Google Cloud secret payload KeyId '{parsedKeyId}' does not match requested KeyId '{expectedKeyId}'.";
            return false;
        }

        if (!root.TryGetProperty("version", out var vProp) ||
            vProp.ValueKind != JsonValueKind.String ||
            !int.TryParse(vProp.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var vNum) ||
            vNum < 1)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = "Google Cloud secret payload is missing or has an invalid 'version' metadata field.";
            return false;
        }

        var parsedVersion = new KeyVersion(vNum);
        if (parsedVersion != expectedVersion)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = $"Google Cloud secret payload Version '{parsedVersion.Value}' does not match requested Version '{expectedVersion.Value}'.";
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
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = "Google Cloud secret payload is missing or has an invalid 'purpose' metadata field.";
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
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = "Google Cloud secret payload is missing or has an invalid 'status' metadata field.";
            return false;
        }

        if (!root.TryGetProperty("algorithm", out var aProp) ||
            aProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(aProp.GetString()))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = "Google Cloud secret payload is missing required 'algorithm' metadata.";
            return false;
        }

        if (!root.TryGetProperty("created_at", out var cProp) ||
            cProp.ValueKind != JsonValueKind.String ||
            !DateTimeOffset.TryParse(cProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var created))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(wrappedKeyBytes);
            error = "Google Cloud secret payload is missing or has a malformed 'created_at' timestamp.";
            return false;
        }

        DateTimeOffset? expires = null;
        if (root.TryGetProperty("expires_at", out var eProp) && eProp.ValueKind != JsonValueKind.Null)
        {
            if (eProp.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(eProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedExpires))
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(wrappedKeyBytes);
                error = "Google Cloud secret payload contains a malformed 'expires_at' timestamp.";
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
                CryptographicOperations.ZeroMemory(wrappedKeyBytes);
                error = "Google Cloud secret payload contains a malformed 'revoked_at' timestamp.";
                return false;
            }

            revoked = parsedRevoked;
        }

        metadata = new KeyMetadata(parsedKeyId, parsedVersion, purpose, status, aProp.GetString()!, created, expires, revoked);
        error = string.Empty;
        return true;
    }

    private bool TryResolveKmsCryptoKeyName(out string cryptoKeyName, out string error)
    {
        if (_kmsClient is null ||
            string.IsNullOrWhiteSpace(_options.ProjectId) ||
            string.IsNullOrWhiteSpace(_options.LocationId) ||
            string.IsNullOrWhiteSpace(_options.KeyRingId) ||
            string.IsNullOrWhiteSpace(_options.KmsCryptoKeyId))
        {
            cryptoKeyName = string.Empty;
            error = "GoogleCloudKmsKeyStore requires a configured KmsClient, ProjectId, LocationId, KeyRingId, and KmsCryptoKeyId; plaintext DEK storage without KMS envelope wrapping is prohibited.";
            return false;
        }

        cryptoKeyName = Google.Cloud.Kms.V1.CryptoKeyName.FromProjectLocationKeyRingCryptoKey(
            _options.ProjectId.Trim(),
            _options.LocationId.Trim(),
            _options.KeyRingId.Trim(),
            _options.KmsCryptoKeyId.Trim()).ToString();
        error = string.Empty;
        return true;
    }

    private static void ScrubByteString(ByteString byteString)
    {
        if (!byteString.IsEmpty && MemoryMarshal.TryGetArray(byteString.Memory, out var segment) && segment.Array is not null)
        {
            CryptographicOperations.ZeroMemory(segment.AsSpan());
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
            _ => false
        };
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Marks this key store instance as disposed so subsequent operations throw <see cref="ObjectDisposedException"/>.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Underlying Google Cloud SDK clients are not disposed by this store.
    /// </remarks>
    public void Dispose()
    {
        Interlocked.Exchange(ref _disposed, 1);
    }
}
