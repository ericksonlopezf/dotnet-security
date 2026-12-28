// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Azure;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Azure.Internal;
using EricksonLopez.Security.Memory;
using global::Azure;
using global::Azure.Identity;
using global::Azure.Security.KeyVault.Keys;
using global::Azure.Security.KeyVault.Keys.Cryptography;
using global::Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an <see cref="IKeyStore"/> adapter backed by Azure Key Vault envelope encryption.
/// </summary>
/// <remarks>
/// Wraps Data Encryption Keys (DEKs) under an Azure Key Vault Key Encryption Key (KEK) via
/// <see cref="CryptographyClient"/> (<see cref="KeyWrapAlgorithm.RsaOaep256"/> by default) or
/// <see cref="IKmsKeyWrappingProvider"/> before persisting wrapped ciphertext and authenticated
/// lifecycle metadata tags in Azure Key Vault Secrets via <see cref="SecretClient"/>.
/// Raw unwrapped DEKs are never written to Key Vault Secrets.
/// </remarks>
public sealed class AzureKeyVaultKeyStore : IKeyStore, IDisposable
{
    internal const string ProviderWrapAlgorithmTag = "KmsKeyWrappingProvider";
    private static ReadOnlySpan<byte> EnvelopeMacKeyLabel => "azkv-envelope-mac-key-v1"u8;

    private readonly AzureKeyVaultOptions _options;
    private readonly SecretClient _secretClient;
    private readonly CryptographyClient? _cryptographyClient;
    private readonly IKmsKeyWrappingProvider? _keyWrappingProvider;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultKeyStore"/> class using a pre-configured <see cref="SecretClient"/>.
    /// </summary>
    /// <param name="secretClient">The Azure Key Vault secret client.</param>
    /// <param name="options">Optional Azure Key Vault configuration options supplying the KEK wrapper.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <exception cref="ArgumentNullException"><paramref name="secretClient"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A configured Key Vault URI in <paramref name="options"/> is not an absolute HTTPS URI.</exception>
    public AzureKeyVaultKeyStore(
        SecretClient secretClient,
        IOptions<AzureKeyVaultOptions>? options = null,
        ILogger<AzureKeyVaultKeyStore>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(secretClient);
        _ = logger;
        _secretClient = secretClient;
        _options = options?.Value ?? new AzureKeyVaultOptions();
        ValidateHttpsUri(_options.VaultUri, nameof(options));
        ValidateHttpsUri(_options.KeyEncryptionKeyId, nameof(options));

        _keyWrappingProvider = _options.KeyWrappingProvider;
        _cryptographyClient = ResolveCryptographyClient(_options);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultKeyStore"/> class using pre-configured
    /// <see cref="SecretClient"/> and <see cref="CryptographyClient"/> instances.
    /// </summary>
    /// <param name="secretClient">The Azure Key Vault secret client used to persist wrapped DEK envelopes.</param>
    /// <param name="cryptographyClient">The Azure Key Vault cryptography client used to wrap and unwrap DEKs.</param>
    /// <param name="options">Optional Azure Key Vault configuration options.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <exception cref="ArgumentNullException"><paramref name="secretClient"/> or <paramref name="cryptographyClient"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A configured Key Vault URI in <paramref name="options"/> is not an absolute HTTPS URI.</exception>
    public AzureKeyVaultKeyStore(
        SecretClient secretClient,
        CryptographyClient cryptographyClient,
        IOptions<AzureKeyVaultOptions>? options = null,
        ILogger<AzureKeyVaultKeyStore>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(secretClient);
        ArgumentNullException.ThrowIfNull(cryptographyClient);
        _ = logger;
        _secretClient = secretClient;
        _cryptographyClient = cryptographyClient;
        _options = options?.Value ?? new AzureKeyVaultOptions();
        ValidateHttpsUri(_options.VaultUri, nameof(options));
        ValidateHttpsUri(_options.KeyEncryptionKeyId, nameof(options));
        _keyWrappingProvider = _options.KeyWrappingProvider;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultKeyStore"/> class using a pre-configured
    /// <see cref="SecretClient"/> and <see cref="IKmsKeyWrappingProvider"/>.
    /// </summary>
    /// <param name="secretClient">The Azure Key Vault secret client used to persist wrapped DEK envelopes.</param>
    /// <param name="keyWrappingProvider">The KMS key wrapping provider used to wrap and unwrap DEKs with AAD binding.</param>
    /// <param name="options">Optional Azure Key Vault configuration options.</param>
    /// <param name="logger">Optional logger accepted for dependency injection compatibility.</param>
    /// <exception cref="ArgumentNullException"><paramref name="secretClient"/> or <paramref name="keyWrappingProvider"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A configured Key Vault URI in <paramref name="options"/> is not an absolute HTTPS URI.</exception>
    public AzureKeyVaultKeyStore(
        SecretClient secretClient,
        IKmsKeyWrappingProvider keyWrappingProvider,
        IOptions<AzureKeyVaultOptions>? options = null,
        ILogger<AzureKeyVaultKeyStore>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(secretClient);
        ArgumentNullException.ThrowIfNull(keyWrappingProvider);
        _ = logger;
        _secretClient = secretClient;
        _keyWrappingProvider = keyWrappingProvider;
        _options = options?.Value ?? new AzureKeyVaultOptions();
        ValidateHttpsUri(_options.VaultUri, nameof(options));
        ValidateHttpsUri(_options.KeyEncryptionKeyId, nameof(options));
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultKeyStore"/> class with a default no-op logger.
    /// </summary>
    /// <param name="options">The Azure Key Vault configuration options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A configured Key Vault URI is not an absolute HTTPS URI.</exception>
    /// <exception cref="InvalidOperationException">Options lack both <see cref="AzureKeyVaultOptions.VaultUri"/> and <see cref="AzureKeyVaultOptions.SecretClient"/>.</exception>
    public AzureKeyVaultKeyStore(IOptions<AzureKeyVaultOptions> options)
        : this(options, Microsoft.Extensions.Logging.Abstractions.NullLogger<AzureKeyVaultKeyStore>.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureKeyVaultKeyStore"/> class.
    /// </summary>
    /// <param name="options">The Azure Key Vault configuration options.</param>
    /// <param name="logger">The logger for diagnostics and operational warnings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> or <paramref name="logger"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A configured Key Vault URI is not an absolute HTTPS URI.</exception>
    /// <exception cref="InvalidOperationException">Options lack both <see cref="AzureKeyVaultOptions.VaultUri"/> and <see cref="AzureKeyVaultOptions.SecretClient"/>.</exception>
    public AzureKeyVaultKeyStore(IOptions<AzureKeyVaultOptions> options, ILogger<AzureKeyVaultKeyStore> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;
        ValidateHttpsUri(_options.VaultUri, nameof(options));
        ValidateHttpsUri(_options.KeyEncryptionKeyId, nameof(options));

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
                "AzureKeyVaultKeyStore requires either a configured VaultUri or a pre-configured SecretClient.");
        }

        _keyWrappingProvider = _options.KeyWrappingProvider;
        _cryptographyClient = ResolveCryptographyClient(_options);
    }

    internal string FormatKeySecretName(KeyIdentifier keyId, KeyVersion version) =>
        $"{_options.SecretPrefix}key-{AzureSecretNameNormalizer.NormalizeIdentifier(keyId.Value)}-v{version.Value}";

    /// <inheritdoc />
    public async ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);

        if (_keyWrappingProvider is null && _cryptographyClient is null)
        {
            return SecurityError.EncryptionFailed(
                "AzureKeyVaultKeyStore requires a configured CryptographyClient, KeyEncryptionKeyId, KeyEncryptionKeyName, or KeyWrappingProvider for envelope DEK wrapping.");
        }

        var plaintextDek = key.GetKeyBytes().ToArray();
        byte[]? wrappedDek = null;

        try
        {
            var aadBytes = BuildCanonicalAad(key.Metadata);
            var bindingBase64 = ComputeEnvelopeBindingBase64(plaintextDek, aadBytes);
            string wrapAlgorithmTag;

            if (_keyWrappingProvider is not null)
            {
                var wrapResult = await _keyWrappingProvider.WrapKeyAsync(plaintextDek, aadBytes, cancellationToken).ConfigureAwait(false);
                if (wrapResult.IsFailure)
                {
                    return wrapResult.Error;
                }

                wrappedDek = wrapResult.Value;
                if (wrappedDek is null || wrappedDek.Length == 0)
                {
                    return SecurityError.EncryptionFailed("KeyWrappingProvider returned empty wrapped key material.");
                }

                wrapAlgorithmTag = ProviderWrapAlgorithmTag;
            }
            else
            {
                WrapResult wrapResponse = await _cryptographyClient!
                    .WrapKeyAsync(_options.KeyWrapAlgorithm, plaintextDek, cancellationToken)
                    .ConfigureAwait(false);

                if (wrapResponse?.EncryptedKey is null || wrapResponse.EncryptedKey.Length == 0)
                {
                    return SecurityError.EncryptionFailed("Azure Key Vault CryptographyClient returned empty wrapped key material.");
                }

                wrappedDek = wrapResponse.EncryptedKey;
                wrapAlgorithmTag = _options.KeyWrapAlgorithm.ToString();
            }

            var secretName = FormatKeySecretName(key.Metadata.KeyId, key.Metadata.Version);
            var wrappedBase64 = Convert.ToBase64String(wrappedDek);
            var secret = new KeyVaultSecret(secretName, wrappedBase64);

            secret.Properties.Tags["KeyId"] = key.Metadata.KeyId.Value;
            secret.Properties.Tags["Version"] = key.Metadata.Version.Value.ToString(CultureInfo.InvariantCulture);
            secret.Properties.Tags["Purpose"] = key.Metadata.Purpose.ToString();
            secret.Properties.Tags["Status"] = key.Metadata.Status.ToString();
            secret.Properties.Tags["AlgorithmId"] = key.Metadata.AlgorithmId;
            secret.Properties.Tags["CreatedAtUtc"] = key.Metadata.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture);
            secret.Properties.Tags["WrapAlgorithm"] = wrapAlgorithmTag;
            secret.Properties.Tags["EnvelopeBinding"] = bindingBase64;

            if (key.Metadata.ExpiresAtUtc.HasValue)
            {
                secret.Properties.ExpiresOn = key.Metadata.ExpiresAtUtc.Value;
                secret.Properties.Tags["ExpiresAtUtc"] = key.Metadata.ExpiresAtUtc.Value.ToString("O", CultureInfo.InvariantCulture);
            }

            if (key.Metadata.RevokedAtUtc.HasValue)
            {
                secret.Properties.Tags["RevokedAtUtc"] = key.Metadata.RevokedAtUtc.Value.ToString("O", CultureInfo.InvariantCulture);
            }

            // Active and Retired keys remain Enabled so historical ciphertexts can be decrypted.
            // Only Revoked keys are disabled.
            secret.Properties.Enabled = key.Metadata.Status != KeyStatus.Revoked;

            await _secretClient.SetSecretAsync(secret, cancellationToken).ConfigureAwait(false);
            return Result.Success();
        }
        catch (RequestFailedException ex)
        {
            return SecurityError.EncryptionFailed($"Azure Key Vault request failed with status {ex.Status}: {ex.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextDek);
            if (wrappedDek is not null)
            {
                CryptographicOperations.ZeroMemory(wrappedDek);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        if (_keyWrappingProvider is null && _cryptographyClient is null)
        {
            return SecurityError.DecryptionFailed(
                "AzureKeyVaultKeyStore requires a configured CryptographyClient, KeyEncryptionKeyId, KeyEncryptionKeyName, or KeyWrappingProvider for envelope DEK unwrapping.");
        }

        byte[]? wrappedBytes = null;
        byte[]? storedBindingBytes = null;

        try
        {
            var secretName = FormatKeySecretName(keyId, version);
            KeyVaultSecret secret = await _secretClient.GetSecretAsync(secretName, null, cancellationToken).ConfigureAwait(false);

            if (string.IsNullOrWhiteSpace(secret.Value))
            {
                return SecurityError.InvalidCiphertext("Azure Key Vault secret value is empty.");
            }

            if (!TryParseMetadataFromProperties(secret.Properties, keyId, version, out var metadata, out var metadataError))
            {
                return SecurityError.InvalidCiphertext(metadataError);
            }

            if (!secret.Properties.Tags.TryGetValue("WrapAlgorithm", out var wrapAlgStr) ||
                string.IsNullOrWhiteSpace(wrapAlgStr) ||
                !secret.Properties.Tags.TryGetValue("EnvelopeBinding", out var storedBindingBase64) ||
                string.IsNullOrWhiteSpace(storedBindingBase64))
            {
                return SecurityError.InvalidCiphertext("Azure Key Vault key record is missing required envelope wrapping or metadata binding tags.");
            }

            try
            {
                wrappedBytes = Convert.FromBase64String(secret.Value);
                storedBindingBytes = Convert.FromBase64String(storedBindingBase64);
            }
            catch (FormatException)
            {
                return SecurityError.InvalidCiphertext("Azure Key Vault key record contains malformed Base64 envelope payload.");
            }

            if (wrappedBytes.Length == 0 || storedBindingBytes.Length != HMACSHA256.HashSizeInBytes)
            {
                return SecurityError.InvalidCiphertext("Azure Key Vault key record contains invalid envelope payload dimensions.");
            }

            var aadBytes = BuildCanonicalAad(metadata);

            if (_keyWrappingProvider is not null)
            {
                if (!string.Equals(wrapAlgStr, ProviderWrapAlgorithmTag, StringComparison.Ordinal))
                {
                    return SecurityError.InvalidCiphertext("Azure Key Vault key record wrap algorithm does not match configured KeyWrappingProvider.");
                }

                var unwrapResult = await _keyWrappingProvider.UnwrapKeyAsync(wrappedBytes, aadBytes, cancellationToken).ConfigureAwait(false);
                if (unwrapResult.IsFailure)
                {
                    return unwrapResult.Error;
                }

                using var unwrappedBuffer = unwrapResult.Value;
                if (!VerifyEnvelopeBinding(unwrappedBuffer.Span, aadBytes, storedBindingBytes))
                {
                    return SecurityError.AuthenticationTagMismatch("Azure Key Vault envelope metadata binding verification failed.");
                }

                var keyBuffer = SecretBuffer.FromSpan(unwrappedBuffer.Span);
                return new CryptographicKey(metadata, keyBuffer);
            }
            else
            {
                if (string.Equals(wrapAlgStr, ProviderWrapAlgorithmTag, StringComparison.Ordinal) ||
                    new KeyWrapAlgorithm(wrapAlgStr) != _options.KeyWrapAlgorithm)
                {
                    return SecurityError.InvalidCiphertext(
                        $"Azure Key Vault key record wrap algorithm '{wrapAlgStr}' does not match configured algorithm '{_options.KeyWrapAlgorithm}'.");
                }

                UnwrapResult unwrapResponse = await _cryptographyClient!
                    .UnwrapKeyAsync(_options.KeyWrapAlgorithm, wrappedBytes, cancellationToken)
                    .ConfigureAwait(false);

                if (unwrapResponse?.Key is null || unwrapResponse.Key.Length == 0)
                {
                    return SecurityError.DecryptionFailed("Azure Key Vault CryptographyClient returned empty unwrapped key material.");
                }

                var rawDek = unwrapResponse.Key;
                try
                {
                    if (!VerifyEnvelopeBinding(rawDek, aadBytes, storedBindingBytes))
                    {
                        return SecurityError.AuthenticationTagMismatch("Azure Key Vault envelope metadata binding verification failed.");
                    }

                    var buffer = SecretBuffer.FromSpan(rawDek);
                    return new CryptographicKey(metadata, buffer);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(rawDek);
                }
            }
        }
        catch (RequestFailedException ex) when (ex.Status == 403 && string.Equals(ex.ErrorCode, "SecretDisabled", StringComparison.OrdinalIgnoreCase))
        {
            return SecurityError.KeyRevoked($"{keyId}:{version}", "The cryptographic key in Azure Key Vault is disabled or revoked.");
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return SecurityError.KeyNotFound($"{keyId}:{version}");
        }
        catch (RequestFailedException ex)
        {
            return SecurityError.InvalidCiphertext($"Azure Key Vault request failed with status {ex.Status}: {ex.Message}");
        }
        finally
        {
            if (wrappedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(wrappedBytes);
            }

            if (storedBindingBytes is not null)
            {
                CryptographicOperations.ZeroMemory(storedBindingBytes);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            var results = new List<KeyMetadata>();
            await foreach (SecretProperties properties in _secretClient.GetPropertiesOfSecretsAsync(cancellationToken).ConfigureAwait(false))
            {
                if (properties.Tags.ContainsKey("KeyId") && properties.Tags.ContainsKey("Version"))
                {
                    if (!TryParseMetadataFromProperties(properties, expectedKeyId: null, expectedVersion: null, out var meta, out var metadataError))
                    {
                        return SecurityError.InvalidCiphertext(metadataError);
                    }

                    if (!purpose.HasValue || meta.Purpose == purpose.Value)
                    {
                        results.Add(meta);
                    }
                }
            }

            IReadOnlyList<KeyMetadata> ordered = results.OrderByDescending(m => m.Version.Value).ToList();
            return Result<IReadOnlyList<KeyMetadata>>.Success(ordered);
        }
        catch (RequestFailedException ex)
        {
            return SecurityError.InvalidCiphertext($"Azure Key Vault request failed with status {ex.Status}: {ex.Message}");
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

        try
        {
            var secretName = FormatKeySecretName(keyId, version);
            SecretProperties? targetProperties = null;

            await foreach (SecretProperties candidate in _secretClient.GetPropertiesOfSecretVersionsAsync(secretName, cancellationToken).ConfigureAwait(false))
            {
                if (targetProperties is null ||
                    (candidate.UpdatedOn ?? candidate.CreatedOn ?? DateTimeOffset.MinValue) >=
                    (targetProperties.UpdatedOn ?? targetProperties.CreatedOn ?? DateTimeOffset.MinValue))
                {
                    targetProperties = candidate;
                }
            }

            if (targetProperties is null)
            {
                return SecurityError.KeyNotFound($"{keyId}:{version}");
            }

            if (!TryParseMetadataFromProperties(targetProperties, keyId, version, out var currentMetadata, out var metadataError))
            {
                return SecurityError.InvalidCiphertext(metadataError);
            }

            if (!IsValidStatusTransition(currentMetadata.Status, newStatus))
            {
                return Error.Failure(
                    "Security.InvalidKeyTransition",
                    $"Cannot change status of key '{keyId}:{version}' from state '{currentMetadata.Status}' to '{newStatus}'.");
            }

            targetProperties.Tags["Status"] = newStatus.ToString();
            if (newStatus == KeyStatus.Revoked)
            {
                targetProperties.Tags["RevokedAtUtc"] = (currentMetadata.RevokedAtUtc ?? DateTimeOffset.UtcNow).ToString("O", CultureInfo.InvariantCulture);
            }

            // Active and Retired remain enabled for historical decryption; Revoked and Destroyed are disabled.
            targetProperties.Enabled = newStatus is not (KeyStatus.Revoked or KeyStatus.Destroyed);

            await _secretClient.UpdateSecretPropertiesAsync(targetProperties, cancellationToken).ConfigureAwait(false);
            return Result.Success();
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return SecurityError.KeyNotFound($"{keyId}:{version}");
        }
        catch (RequestFailedException ex)
        {
            return SecurityError.InvalidCiphertext($"Azure Key Vault request failed with status {ex.Status}: {ex.Message}");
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

    internal static bool TryParseMetadataFromProperties(
        SecretProperties properties,
        KeyIdentifier? expectedKeyId,
        KeyVersion? expectedVersion,
        out KeyMetadata metadata,
        out string error)
    {
        ArgumentNullException.ThrowIfNull(properties);
        metadata = default!;

        if (!properties.Tags.TryGetValue("KeyId", out var keyIdStr) || string.IsNullOrWhiteSpace(keyIdStr))
        {
            error = "Azure Key Vault key record is missing required 'KeyId' metadata tag.";
            return false;
        }

        var parsedKeyId = new KeyIdentifier(keyIdStr);

        if (expectedKeyId.HasValue && parsedKeyId != expectedKeyId.Value)
        {
            error = $"Azure Key Vault key record KeyId '{parsedKeyId}' does not match requested KeyId '{expectedKeyId.Value}'.";
            return false;
        }

        if (!properties.Tags.TryGetValue("Version", out var versionStr) ||
            !int.TryParse(versionStr, NumberStyles.None, CultureInfo.InvariantCulture, out var vNum) ||
            vNum < 1)
        {
            error = "Azure Key Vault key record is missing or has an invalid 'Version' metadata tag.";
            return false;
        }

        var parsedVersion = new KeyVersion(vNum);
        if (expectedVersion.HasValue && parsedVersion != expectedVersion.Value)
        {
            error = $"Azure Key Vault key record Version '{parsedVersion.Value}' does not match requested Version '{expectedVersion.Value.Value}'.";
            return false;
        }

        if (!properties.Tags.TryGetValue("Purpose", out var purposeStr) ||
            string.IsNullOrWhiteSpace(purposeStr) ||
            int.TryParse(purposeStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyPurpose>(purposeStr, ignoreCase: false, out var purpose) ||
            !Enum.IsDefined(purpose))
        {
            error = "Azure Key Vault key record is missing or has an invalid 'Purpose' metadata tag.";
            return false;
        }

        if (!properties.Tags.TryGetValue("Status", out var statusStr) ||
            string.IsNullOrWhiteSpace(statusStr) ||
            int.TryParse(statusStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyStatus>(statusStr, ignoreCase: false, out var status) ||
            !Enum.IsDefined(status))
        {
            error = "Azure Key Vault key record is missing or has an invalid 'Status' metadata tag.";
            return false;
        }

        if (!properties.Tags.TryGetValue("AlgorithmId", out var algorithmId) || string.IsNullOrWhiteSpace(algorithmId))
        {
            error = "Azure Key Vault key record is missing required 'AlgorithmId' metadata tag.";
            return false;
        }

        DateTimeOffset createdAt;
        if (properties.Tags.TryGetValue("CreatedAtUtc", out var createdStr) && !string.IsNullOrWhiteSpace(createdStr))
        {
            if (!DateTimeOffset.TryParse(createdStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out createdAt))
            {
                error = "Azure Key Vault key record contains a malformed 'CreatedAtUtc' metadata tag.";
                return false;
            }
        }
        else if (properties.CreatedOn.HasValue)
        {
            createdAt = properties.CreatedOn.Value;
        }
        else
        {
            error = "Azure Key Vault key record is missing required 'CreatedAtUtc' metadata.";
            return false;
        }

        DateTimeOffset? expiresAt = properties.ExpiresOn;
        if (properties.Tags.TryGetValue("ExpiresAtUtc", out var expiresStr) && !string.IsNullOrWhiteSpace(expiresStr))
        {
            if (!DateTimeOffset.TryParse(expiresStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedExpires))
            {
                error = "Azure Key Vault key record contains a malformed 'ExpiresAtUtc' metadata tag.";
                return false;
            }

            expiresAt = parsedExpires;
        }

        DateTimeOffset? revokedAt = null;
        if (properties.Tags.TryGetValue("RevokedAtUtc", out var revokedStr) && !string.IsNullOrWhiteSpace(revokedStr))
        {
            if (!DateTimeOffset.TryParse(revokedStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedRevoked))
            {
                error = "Azure Key Vault key record contains a malformed 'RevokedAtUtc' metadata tag.";
                return false;
            }

            revokedAt = parsedRevoked;
        }

        metadata = new KeyMetadata(parsedKeyId, parsedVersion, purpose, status, algorithmId, createdAt, expiresAt, revokedAt);
        error = string.Empty;
        return true;
    }

    internal static byte[] BuildCanonicalAad(KeyMetadata metadata)
    {
        var canonical = string.Create(
            CultureInfo.InvariantCulture,
            $"EricksonLopez.Security.Azure.Envelope.v1|{metadata.KeyId.Value}|{metadata.Version.Value}|{metadata.Purpose}|{metadata.AlgorithmId}");
        return Encoding.UTF8.GetBytes(canonical);
    }

    internal static string ComputeEnvelopeBindingBase64(ReadOnlySpan<byte> plaintextDek, ReadOnlySpan<byte> canonicalAad)
    {
        Span<byte> subkey = stackalloc byte[HMACSHA256.HashSizeInBytes];
        Span<byte> mac = stackalloc byte[HMACSHA256.HashSizeInBytes];
        try
        {
            HMACSHA256.HashData(plaintextDek, EnvelopeMacKeyLabel, subkey);
            HMACSHA256.HashData(subkey, canonicalAad, mac);
            return Convert.ToBase64String(mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(subkey);
            CryptographicOperations.ZeroMemory(mac);
        }
    }

    private static bool VerifyEnvelopeBinding(ReadOnlySpan<byte> plaintextDek, ReadOnlySpan<byte> canonicalAad, ReadOnlySpan<byte> expectedBinding)
    {
        Span<byte> subkey = stackalloc byte[HMACSHA256.HashSizeInBytes];
        Span<byte> computedMac = stackalloc byte[HMACSHA256.HashSizeInBytes];
        try
        {
            HMACSHA256.HashData(plaintextDek, EnvelopeMacKeyLabel, subkey);
            HMACSHA256.HashData(subkey, canonicalAad, computedMac);
            return CryptographicOperations.FixedTimeEquals(computedMac, expectedBinding);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(subkey);
            CryptographicOperations.ZeroMemory(computedMac);
        }
    }

    private static CryptographyClient? ResolveCryptographyClient(AzureKeyVaultOptions options)
    {
        if (options.CryptographyClient is not null)
        {
            return options.CryptographyClient;
        }

        if (options.KeyEncryptionKeyId is not null)
        {
            var credential = options.Credential ?? new DefaultAzureCredential();
            return new CryptographyClient(options.KeyEncryptionKeyId, credential);
        }

        if (!string.IsNullOrWhiteSpace(options.KeyEncryptionKeyName))
        {
            var kekName = options.KeyEncryptionKeyName.Trim();
            if (options.KeyClient is not null)
            {
                return options.KeyClient.GetCryptographyClient(kekName);
            }

            if (options.VaultUri is not null)
            {
                var credential = options.Credential ?? new DefaultAzureCredential();
                var keyClient = new KeyClient(options.VaultUri, credential);
                return keyClient.GetCryptographyClient(kekName);
            }
        }

        return null;
    }

    private static void ValidateHttpsUri(Uri? uri, string paramName)
    {
        if (uri is not null && (!uri.IsAbsoluteUri || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Azure Key Vault URI must be an absolute HTTPS URI.", paramName);
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Marks this key store instance as disposed so subsequent operations throw <see cref="ObjectDisposedException"/>.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Underlying Azure SDK clients are not disposed by this store.
    /// </remarks>
    public void Dispose()
    {
        Interlocked.Exchange(ref _disposed, 1);
    }
}
