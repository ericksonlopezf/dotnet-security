// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.HashiCorpVault.Internal;

// Provides a production HTTP client for communicating with the HashiCorp Vault HTTP API.
// Enforces HTTPS transport, Transit KMS envelope encryption with AAD context binding,
// VaultPathValidator mount/prefix sanitization, bounded 1 MiB response reads, and Native AOT Utf8JsonWriter serialization.
internal sealed class HashiCorpVaultClient : IHashiCorpVaultClient
{
    internal const int MaxResponseBytes = 1024 * 1024;
    private static ReadOnlySpan<byte> EnvelopeMacKeyLabel => "hcvault-envelope-mac-key-v1"u8;

    private readonly HashiCorpVaultOptions _options;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly SemaphoreSlim _authLock = new(1, 1);
    private string? _clientToken;
    private DateTimeOffset _tokenExpiresAtUtc = DateTimeOffset.MinValue;
    private int _disposed;

    private sealed record KvKeyEnvelope(
        KeyMetadata Metadata,
        string TransitCiphertext,
        string EnvelopeBindingBase64);

    internal DateTimeOffset TokenExpiresAtUtc => _tokenExpiresAtUtc;
    internal string? ClientToken => _clientToken;

    public HashiCorpVaultClient(HashiCorpVaultOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;

        if (_options.VaultUrl is null)
        {
            throw new InvalidOperationException("HashiCorpVaultOptions.VaultUrl must be configured for live Vault connections.");
        }

        ValidateVaultUri(_options.VaultUrl, _options.AllowInsecureHttpForLocalTesting, nameof(options));

        VaultPathValidator.ValidateMountPath(_options.KvMountPath, nameof(options.KvMountPath));
        VaultPathValidator.ValidateMountPath(_options.TransitMountPath, nameof(options.TransitMountPath));
        VaultPathValidator.ValidateMountPath(_options.TransitKeyName, nameof(options.TransitKeyName));
        VaultPathValidator.ValidateMountPath(_options.AppRoleMountPath, nameof(options.AppRoleMountPath));
        VaultPathValidator.ValidateSecretPathPrefix(_options.SecretPathPrefix, nameof(options.SecretPathPrefix));
        VaultPathValidator.ValidateNamespace(_options.Namespace, nameof(options.Namespace));

        if (string.IsNullOrWhiteSpace(_options.Token) &&
            (string.IsNullOrWhiteSpace(_options.RoleId) || string.IsNullOrWhiteSpace(_options.SecretId)))
        {
            throw new InvalidOperationException(
                "HashiCorpVault authentication requires either a static Token or both RoleId and SecretId (AppRole).");
        }

        var normalizedBaseUri = EnsureTrailingSlash(_options.VaultUrl);

        if (_options.HttpClient is not null)
        {
            if (_options.HttpClient.BaseAddress is not null)
            {
                ValidateVaultUri(_options.HttpClient.BaseAddress, _options.AllowInsecureHttpForLocalTesting, nameof(options));
            }
            else
            {
                _options.HttpClient.BaseAddress = normalizedBaseUri;
            }

            _httpClient = _options.HttpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _httpClient = new HttpClient
            {
                BaseAddress = normalizedBaseUri,
                Timeout = TimeSpan.FromSeconds(30)
            };
            _ownsHttpClient = true;
        }

        if (!string.IsNullOrWhiteSpace(_options.Token))
        {
            _clientToken = _options.Token;
            _tokenExpiresAtUtc = DateTimeOffset.MaxValue;
        }
    }

    internal static byte[] BuildCanonicalAad(KeyMetadata metadata)
    {
        var canonical = string.Create(
            CultureInfo.InvariantCulture,
            $"EricksonLopez.Security.HashiCorpVault.Envelope.v1|{metadata.KeyId.Value}|{metadata.Version.Value}|{metadata.Purpose}|{metadata.AlgorithmId}");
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

    private static ByteArrayContent CreateJsonContent(byte[] utf8JsonBytes)
    {
        var content = new ByteArrayContent(utf8JsonBytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }

    internal static byte[] SerializeAppRoleLogin(string roleId, string secretId)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("role_id", roleId);
            writer.WriteString("secret_id", secretId);
            writer.WriteEndObject();
        }

        return buffer.WrittenMemory.ToArray();
    }

    internal static byte[] SerializeKvSecretWrite(string secretValue)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteStartObject("data");
            writer.WriteString("value", secretValue);
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return buffer.WrittenMemory.ToArray();
    }

    internal static byte[] SerializeTransitEncryptRequest(ReadOnlySpan<byte> plaintextDek, string base64Context)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteBase64String("plaintext", plaintextDek);
            writer.WriteString("context", base64Context);
            writer.WriteEndObject();
        }

        return buffer.WrittenMemory.ToArray();
    }

    internal static byte[] SerializeTransitDecryptRequest(string transitCiphertext, string base64Context)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("ciphertext", transitCiphertext);
            writer.WriteString("context", base64Context);
            writer.WriteEndObject();
        }

        return buffer.WrittenMemory.ToArray();
    }

    internal static byte[] SerializeKeyDataWrite(KeyMetadata metadata, string transitCiphertext, string envelopeBindingBase64)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteStartObject("data");
            writer.WriteString("ciphertext", transitCiphertext);
            writer.WriteString("envelope_binding", envelopeBindingBase64);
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
            writer.WriteEndObject();
        }

        return buffer.WrittenMemory.ToArray();
    }

    private async ValueTask<string> EnsureTokenAsync(CancellationToken cancellationToken)
    {
        var cached = _clientToken;
        if (cached is not null && DateTimeOffset.UtcNow < _tokenExpiresAtUtc)
        {
            return cached;
        }

        await _authLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        byte[]? jsonBytes = null;
        byte[]? responseBytes = null;
        try
        {
            ThrowIfDisposed();

            cached = _clientToken;
            if (cached is not null && DateTimeOffset.UtcNow < _tokenExpiresAtUtc)
            {
                return cached;
            }

            var appRoleLoginPath = $"v1/auth/{Uri.EscapeDataString(_options.AppRoleMountPath)}/login";
            jsonBytes = SerializeAppRoleLogin(_options.RoleId ?? string.Empty, _options.SecretId ?? string.Empty);

            using var request = new HttpRequestMessage(HttpMethod.Post, appRoleLoginPath)
            {
                Content = CreateJsonContent(jsonBytes)
            };

            if (!string.IsNullOrWhiteSpace(_options.Namespace))
            {
                request.Headers.Add("X-Vault-Namespace", _options.Namespace);
            }

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var bodyResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
            if (bodyResult.IsFailure)
            {
                throw new InvalidOperationException(bodyResult.Error.Description);
            }

            responseBytes = bodyResult.Value;

            if (!response.IsSuccessStatusCode)
            {
                var errorBody = Encoding.UTF8.GetString(responseBytes);
                throw new InvalidOperationException($"HashiCorp Vault AppRole login failed ({response.StatusCode}): {errorBody}");
            }

            using var doc = JsonDocument.Parse(responseBytes);
            var root = doc.RootElement;
            if (root.TryGetProperty("auth", out var authElement) &&
                authElement.ValueKind == JsonValueKind.Object &&
                authElement.TryGetProperty("client_token", out var tokenElement) &&
                tokenElement.ValueKind == JsonValueKind.String)
            {
                var token = tokenElement.GetString();
                if (string.IsNullOrWhiteSpace(token))
                {
                    throw new InvalidOperationException("HashiCorp Vault AppRole response did not contain a valid client_token.");
                }

                _clientToken = token;
                var leaseDuration = 3600;
                if (authElement.TryGetProperty("lease_duration", out var leaseProp) &&
                    leaseProp.ValueKind == JsonValueKind.Number &&
                    leaseProp.TryGetInt32(out var lease))
                {
                    leaseDuration = lease;
                }

                _tokenExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(Math.Max(30, leaseDuration - 30));
                return _clientToken;
            }

            throw new InvalidOperationException("HashiCorp Vault AppRole response lacked the 'auth' object.");
        }
        finally
        {
            if (jsonBytes is not null)
            {
                CryptographicOperations.ZeroMemory(jsonBytes);
            }

            if (responseBytes is not null)
            {
                CryptographicOperations.ZeroMemory(responseBytes);
            }

            _authLock.Release();
        }
    }

    private async ValueTask<HttpRequestMessage> CreateAuthenticatedRequestAsync(HttpMethod method, string path, CancellationToken cancellationToken)
    {
        var token = await EnsureTokenAsync(cancellationToken).ConfigureAwait(false);
        var request = new HttpRequestMessage(method, path);
        request.Headers.Add("X-Vault-Token", token);

        if (!string.IsNullOrWhiteSpace(_options.Namespace))
        {
            request.Headers.Add("X-Vault-Namespace", _options.Namespace);
        }

        return request;
    }

    public async ValueTask<Result<string>> ReadKvSecretAsync(string secretName, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        var valResult = VaultPathValidator.ValidateSecretName(secretName);
        if (valResult.IsFailure)
        {
            return valResult.Error;
        }

        var escapedSecret = VaultPathValidator.EscapePath(secretName);
        var path = $"v1/{Uri.EscapeDataString(_options.KvMountPath)}/data/{escapedSecret}";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Get, path, cancellationToken).ConfigureAwait(false);

        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return SecurityError.SecretNotFound(secretName);
        }

        var bodyResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (bodyResult.IsFailure)
        {
            return bodyResult.Error;
        }

        var responseBytes = bodyResult.Value;
        try
        {
            if (!response.IsSuccessStatusCode)
            {
                var err = Encoding.UTF8.GetString(responseBytes);
                return SecurityError.InvalidCiphertext($"Vault read failed with status {response.StatusCode}: {err}");
            }

            using var doc = JsonDocument.Parse(responseBytes);
            if (doc.RootElement.TryGetProperty("data", out var dataObj) &&
                dataObj.ValueKind == JsonValueKind.Object &&
                dataObj.TryGetProperty("data", out var innerData) &&
                innerData.ValueKind == JsonValueKind.Object)
            {
                if (innerData.TryGetProperty("value", out var valueProp))
                {
                    return Result<string>.Success(valueProp.ValueKind == JsonValueKind.String ? (valueProp.GetString() ?? string.Empty) : string.Empty);
                }

                return Result<string>.Success(innerData.GetRawText());
            }

            return SecurityError.SecretNotFound(secretName);
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("Vault KV secret response contained malformed JSON.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(responseBytes);
        }
    }

    public async ValueTask<Result> WriteKvSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        var valResult = VaultPathValidator.ValidateSecretName(secretName);
        if (valResult.IsFailure)
        {
            return valResult.Error;
        }

        var escapedSecret = VaultPathValidator.EscapePath(secretName);
        var path = $"v1/{Uri.EscapeDataString(_options.KvMountPath)}/data/{escapedSecret}";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Post, path, cancellationToken).ConfigureAwait(false);

        var jsonBytes = SerializeKvSecretWrite(secretValue);
        try
        {
            request.Content = CreateJsonContent(jsonBytes);

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var errResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
                var err = errResult.IsSuccess ? Encoding.UTF8.GetString(errResult.Value) : errResult.Error.Description;
                return SecurityError.InvalidCiphertext($"Vault write failed with status {response.StatusCode}: {err}");
            }

            return Result.Success();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    public async ValueTask<Result> WriteKeyDataAsync(
        KeyIdentifier keyId,
        KeyVersion version,
        KeyMetadata metadata,
        byte[] keyBytes,
        CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        var valKey = VaultPathValidator.ValidateKeyIdentifier(keyId);
        if (valKey.IsFailure)
        {
            return valKey.Error;
        }

        var canonicalAad = BuildCanonicalAad(metadata);
        var base64Context = Convert.ToBase64String(canonicalAad);

        var encryptResult = await TransitEncryptAsync(keyBytes, base64Context, cancellationToken).ConfigureAwait(false);
        if (encryptResult.IsFailure)
        {
            return encryptResult.Error;
        }

        var bindingBase64 = ComputeEnvelopeBindingBase64(keyBytes, canonicalAad);
        var keySegment = VaultIdentifierNormalizer.NormalizeSegment(keyId.Value);
        return await WriteKvKeyEnvelopeBySegmentAsync(keySegment, version, metadata, encryptResult.Value, bindingBase64, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<Result<VaultKeyData>> ReadKeyDataAsync(
        KeyIdentifier keyId,
        KeyVersion version,
        CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        var valKey = VaultPathValidator.ValidateKeyIdentifier(keyId);
        if (valKey.IsFailure)
        {
            return valKey.Error;
        }

        var keySegment = VaultIdentifierNormalizer.NormalizeSegment(keyId.Value);
        var envelopeResult = await ReadKvKeyEnvelopeBySegmentAsync(
            keySegment,
            version,
            expectedKeyId: keyId,
            notFoundLabel: $"{keyId}:{version}",
            cancellationToken).ConfigureAwait(false);

        if (envelopeResult.IsFailure)
        {
            return envelopeResult.Error;
        }

        var envelope = envelopeResult.Value;
        byte[]? storedBindingBytes;
        try
        {
            storedBindingBytes = Convert.FromBase64String(envelope.EnvelopeBindingBase64);
        }
        catch (FormatException)
        {
            return SecurityError.InvalidCiphertext("Vault key record contains malformed Base64 envelope_binding.");
        }

        if (storedBindingBytes.Length != HMACSHA256.HashSizeInBytes)
        {
            CryptographicOperations.ZeroMemory(storedBindingBytes);
            return SecurityError.InvalidCiphertext("Vault key record contains invalid envelope_binding length.");
        }

        try
        {
            var canonicalAad = BuildCanonicalAad(envelope.Metadata);
            var base64Context = Convert.ToBase64String(canonicalAad);

            var decryptResult = await TransitDecryptAsync(envelope.TransitCiphertext, base64Context, cancellationToken).ConfigureAwait(false);
            if (decryptResult.IsFailure)
            {
                return decryptResult.Error;
            }

            var plaintextDek = decryptResult.Value;
            if (!VerifyEnvelopeBinding(plaintextDek, canonicalAad, storedBindingBytes))
            {
                CryptographicOperations.ZeroMemory(plaintextDek);
                return SecurityError.AuthenticationTagMismatch("HashiCorp Vault envelope metadata binding verification failed.");
            }

            return Result<VaultKeyData>.Success(new VaultKeyData(envelope.Metadata, plaintextDek));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(storedBindingBytes);
        }
    }

    public async ValueTask<Result> UpdateKeyStatusAsync(
        KeyIdentifier keyId,
        KeyVersion version,
        KeyStatus newStatus,
        CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        if (!Enum.IsDefined(newStatus))
        {
            return SecurityError.SecurityPolicyViolation("InvalidKeyStatus", $"Undefined key status value '{newStatus}'.");
        }

        var valKey = VaultPathValidator.ValidateKeyIdentifier(keyId);
        if (valKey.IsFailure)
        {
            return valKey.Error;
        }

        // Zero Plaintext DEK Exposure: read and re-write the KV v2 envelope preserving Transit ciphertext verbatim without invoking Transit decrypt/encrypt.
        var keySegment = VaultIdentifierNormalizer.NormalizeSegment(keyId.Value);
        var envelopeResult = await ReadKvKeyEnvelopeBySegmentAsync(
            keySegment,
            version,
            expectedKeyId: keyId,
            notFoundLabel: $"{keyId}:{version}",
            cancellationToken).ConfigureAwait(false);

        if (envelopeResult.IsFailure)
        {
            return envelopeResult.Error;
        }

        var envelope = envelopeResult.Value;
        if (!IsValidStatusTransition(envelope.Metadata.Status, newStatus))
        {
            return Error.Failure(
                "Security.InvalidKeyTransition",
                $"Cannot change status of key '{keyId}:{version}' from state '{envelope.Metadata.Status}' to '{newStatus}'.");
        }

        DateTimeOffset? revokedAt = newStatus == KeyStatus.Revoked
            ? (envelope.Metadata.RevokedAtUtc ?? DateTimeOffset.UtcNow)
            : envelope.Metadata.RevokedAtUtc;

        var updatedMetadata = envelope.Metadata with
        {
            Status = newStatus,
            RevokedAtUtc = revokedAt
        };

        return await WriteKvKeyEnvelopeBySegmentAsync(
            keySegment,
            version,
            updatedMetadata,
            envelope.TransitCiphertext,
            envelope.EnvelopeBindingBase64,
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListKeyMetadataAsync(KeyPurpose? purpose, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        var mount = Uri.EscapeDataString(_options.KvMountPath);
        var prefix = BuildEscapedPrefixWithSlash();

        var path = $"v1/{mount}/metadata/{prefix}keys?list=true";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Get, path, cancellationToken).ConfigureAwait(false);

        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            IReadOnlyList<KeyMetadata> empty = Array.Empty<KeyMetadata>();
            return Result<IReadOnlyList<KeyMetadata>>.Success(empty);
        }

        var bodyResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (bodyResult.IsFailure)
        {
            return bodyResult.Error;
        }

        var responseBytes = bodyResult.Value;
        List<string> discoveredEntries;
        try
        {
            if (!response.IsSuccessStatusCode)
            {
                var err = Encoding.UTF8.GetString(responseBytes);
                return SecurityError.InvalidCiphertext($"Vault list keys failed with status {response.StatusCode}: {err}");
            }

            discoveredEntries = ExtractListedKeys(responseBytes);
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("Vault list keys response contained malformed JSON.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(responseBytes);
        }

        var targets = new List<(string KeySegment, KeyVersion Version)>();
        foreach (var rawEntry in discoveredEntries)
        {
            if (string.IsNullOrWhiteSpace(rawEntry))
            {
                continue;
            }

            if (rawEntry.EndsWith('/') && !rawEntry.TrimEnd('/').Contains('/', StringComparison.Ordinal))
            {
                var folderSegment = rawEntry.TrimEnd('/');
                var versionsResult = await ListVersionsForSegmentAsync(mount, prefix, folderSegment, cancellationToken).ConfigureAwait(false);
                if (versionsResult.IsFailure)
                {
                    return versionsResult.Error;
                }

                targets.AddRange(versionsResult.Value);
            }
            else if (TryParseListedSegmentAndVersion(rawEntry, out var parsedSegment, out var parsedVersion))
            {
                targets.Add((parsedSegment, parsedVersion));
            }
            else
            {
                return SecurityError.InvalidCiphertext($"Vault key listing returned malformed key path entry '{rawEntry}'.");
            }
        }

        var results = new List<KeyMetadata>(targets.Count);
        foreach (var (segment, ver) in targets)
        {
            // Zero Plaintext DEK Exposure: inspect KV v2 metadata without invoking Transit /decrypt, and fail closed on corrupted records.
            var envelopeResult = await ReadKvKeyEnvelopeBySegmentAsync(
                segment,
                ver,
                expectedKeyId: null,
                notFoundLabel: $"{segment}:{ver}",
                cancellationToken).ConfigureAwait(false);

            if (envelopeResult.IsFailure)
            {
                return envelopeResult.Error;
            }

            var meta = envelopeResult.Value.Metadata;
            if (!purpose.HasValue || meta.Purpose == purpose.Value)
            {
                results.Add(meta);
            }
        }

        IReadOnlyList<KeyMetadata> sorted = results.OrderByDescending(m => m.Version.Value).ToList();
        return Result<IReadOnlyList<KeyMetadata>>.Success(sorted);
    }

    private async ValueTask<Result<IReadOnlyList<(string KeySegment, KeyVersion Version)>>> ListVersionsForSegmentAsync(
        string escapedMount,
        string escapedPrefix,
        string keySegment,
        CancellationToken cancellationToken)
    {
        var path = $"v1/{escapedMount}/metadata/{escapedPrefix}keys/{Uri.EscapeDataString(keySegment)}?list=true";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Get, path, cancellationToken).ConfigureAwait(false);
        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return Result<IReadOnlyList<(string, KeyVersion)>>.Success(Array.Empty<(string, KeyVersion)>());
        }

        var bodyResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (bodyResult.IsFailure)
        {
            return bodyResult.Error;
        }

        var bytes = bodyResult.Value;
        try
        {
            if (!response.IsSuccessStatusCode)
            {
                var err = Encoding.UTF8.GetString(bytes);
                return SecurityError.InvalidCiphertext($"Vault list key versions failed with status {response.StatusCode}: {err}");
            }

            var entries = ExtractListedKeys(bytes);
            var list = new List<(string, KeyVersion)>(entries.Count);
            foreach (var verEntry in entries)
            {
                var trimmed = verEntry.Trim('/');
                if (trimmed.StartsWith('v') &&
                    int.TryParse(trimmed.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out var vNum) &&
                    vNum >= 1)
                {
                    list.Add((keySegment, new KeyVersion(vNum)));
                }
                else
                {
                    return SecurityError.InvalidCiphertext($"Vault key version listing returned malformed version '{verEntry}'.");
                }
            }

            return Result<IReadOnlyList<(string, KeyVersion)>>.Success(list);
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("Vault key version listing response contained malformed JSON.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static List<string> ExtractListedKeys(byte[] responseBytes)
    {
        using var doc = JsonDocument.Parse(responseBytes);
        var list = new List<string>();
        if (doc.RootElement.TryGetProperty("data", out var dataObj) &&
            dataObj.ValueKind == JsonValueKind.Object &&
            dataObj.TryGetProperty("keys", out var keysArr) &&
            keysArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var elem in keysArr.EnumerateArray())
            {
                if (elem.ValueKind == JsonValueKind.String && elem.GetString() is { } s)
                {
                    list.Add(s);
                }
            }
        }

        return list;
    }

    private static bool TryParseListedSegmentAndVersion(string rawEntry, out string keySegment, out KeyVersion version)
    {
        keySegment = string.Empty;
        version = default;

        var raw = rawEntry.TrimEnd('/');
        var slashIndex = raw.LastIndexOf('/');
        if (slashIndex <= 0 || slashIndex >= raw.Length - 2)
        {
            return false;
        }

        var segmentPart = raw[..slashIndex];
        var verPart = raw[(slashIndex + 1)..];
        if (segmentPart.Contains('/', StringComparison.Ordinal) ||
            !verPart.StartsWith('v') ||
            !int.TryParse(verPart.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out var parsedV) ||
            parsedV < 1)
        {
            return false;
        }

        keySegment = segmentPart;
        version = new KeyVersion(parsedV);
        return true;
    }

    private async ValueTask<Result<string>> TransitEncryptAsync(
        ReadOnlyMemory<byte> plaintextDek,
        string base64Context,
        CancellationToken cancellationToken)
    {
        var transitPath = $"v1/{Uri.EscapeDataString(_options.TransitMountPath)}/encrypt/{Uri.EscapeDataString(_options.TransitKeyName)}";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Post, transitPath, cancellationToken).ConfigureAwait(false);

        var requestBytes = SerializeTransitEncryptRequest(plaintextDek.Span, base64Context);
        byte[]? responseBytes = null;
        try
        {
            request.Content = CreateJsonContent(requestBytes);
            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

            var bodyResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
            if (bodyResult.IsFailure)
            {
                return bodyResult.Error;
            }

            responseBytes = bodyResult.Value;

            if (!response.IsSuccessStatusCode)
            {
                var err = Encoding.UTF8.GetString(responseBytes);
                return SecurityError.EncryptionFailed($"Vault Transit encrypt failed with status {response.StatusCode}: {err}");
            }

            using var doc = JsonDocument.Parse(responseBytes);
            if (doc.RootElement.TryGetProperty("data", out var dataObj) &&
                dataObj.ValueKind == JsonValueKind.Object &&
                dataObj.TryGetProperty("ciphertext", out var ctProp) &&
                ctProp.ValueKind == JsonValueKind.String &&
                ctProp.GetString() is { } ciphertext &&
                ciphertext.StartsWith("vault:", StringComparison.Ordinal))
            {
                return Result<string>.Success(ciphertext);
            }

            return SecurityError.EncryptionFailed("Vault Transit encrypt response did not contain a valid 'vault:' ciphertext envelope.");
        }
        catch (JsonException)
        {
            return SecurityError.EncryptionFailed("Vault Transit encrypt response contained malformed JSON.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(requestBytes);
            if (responseBytes is not null)
            {
                CryptographicOperations.ZeroMemory(responseBytes);
            }
        }
    }

    private async ValueTask<Result<byte[]>> TransitDecryptAsync(
        string transitCiphertext,
        string base64Context,
        CancellationToken cancellationToken)
    {
        var transitPath = $"v1/{Uri.EscapeDataString(_options.TransitMountPath)}/decrypt/{Uri.EscapeDataString(_options.TransitKeyName)}";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Post, transitPath, cancellationToken).ConfigureAwait(false);

        var requestBytes = SerializeTransitDecryptRequest(transitCiphertext, base64Context);
        byte[]? responseBytes = null;
        try
        {
            request.Content = CreateJsonContent(requestBytes);
            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

            var bodyResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
            if (bodyResult.IsFailure)
            {
                return bodyResult.Error;
            }

            responseBytes = bodyResult.Value;

            if (response.StatusCode == HttpStatusCode.BadRequest)
            {
                var err = Encoding.UTF8.GetString(responseBytes);
                return SecurityError.AuthenticationTagMismatch($"Vault Transit decrypt rejected ciphertext or AAD context: {err}");
            }

            if (!response.IsSuccessStatusCode)
            {
                var err = Encoding.UTF8.GetString(responseBytes);
                return SecurityError.DecryptionFailed($"Vault Transit decrypt failed with status {response.StatusCode}: {err}");
            }

            using var doc = JsonDocument.Parse(responseBytes);
            if (doc.RootElement.TryGetProperty("data", out var dataObj) &&
                dataObj.ValueKind == JsonValueKind.Object &&
                dataObj.TryGetProperty("plaintext", out var ptProp) &&
                ptProp.ValueKind == JsonValueKind.String &&
                !string.IsNullOrWhiteSpace(ptProp.GetString()))
            {
                byte[] plaintextDek;
                try
                {
                    plaintextDek = Convert.FromBase64String(ptProp.GetString()!);
                }
                catch (FormatException)
                {
                    return SecurityError.DecryptionFailed("Vault Transit decrypt response contained malformed Base64 plaintext.");
                }

                if (plaintextDek.Length == 0)
                {
                    return SecurityError.DecryptionFailed("Vault Transit decrypt response returned empty key material.");
                }

                return Result<byte[]>.Success(plaintextDek);
            }

            return SecurityError.DecryptionFailed("Vault Transit decrypt response did not contain a valid 'plaintext' property.");
        }
        catch (JsonException)
        {
            return SecurityError.DecryptionFailed("Vault Transit decrypt response contained malformed JSON.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(requestBytes);
            if (responseBytes is not null)
            {
                CryptographicOperations.ZeroMemory(responseBytes);
            }
        }
    }

    private async ValueTask<Result> WriteKvKeyEnvelopeBySegmentAsync(
        string normalizedKeySegment,
        KeyVersion version,
        KeyMetadata metadata,
        string transitCiphertext,
        string envelopeBindingBase64,
        CancellationToken cancellationToken)
    {
        var prefix = BuildEscapedPrefixWithSlash();
        var keyPath = $"v1/{Uri.EscapeDataString(_options.KvMountPath)}/data/{prefix}keys/{Uri.EscapeDataString(normalizedKeySegment)}/v{version.Value}";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Post, keyPath, cancellationToken).ConfigureAwait(false);

        var jsonBytes = SerializeKeyDataWrite(metadata, transitCiphertext, envelopeBindingBase64);
        try
        {
            request.Content = CreateJsonContent(jsonBytes);

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var errResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
                var err = errResult.IsSuccess ? Encoding.UTF8.GetString(errResult.Value) : errResult.Error.Description;
                return SecurityError.InvalidCiphertext($"Vault key write failed with status {response.StatusCode}: {err}");
            }

            return Result.Success();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    private async ValueTask<Result<KvKeyEnvelope>> ReadKvKeyEnvelopeBySegmentAsync(
        string normalizedKeySegment,
        KeyVersion expectedVersion,
        KeyIdentifier? expectedKeyId,
        string notFoundLabel,
        CancellationToken cancellationToken)
    {
        var prefix = BuildEscapedPrefixWithSlash();
        var keyPath = $"v1/{Uri.EscapeDataString(_options.KvMountPath)}/data/{prefix}keys/{Uri.EscapeDataString(normalizedKeySegment)}/v{expectedVersion.Value}";
        using var request = await CreateAuthenticatedRequestAsync(HttpMethod.Get, keyPath, cancellationToken).ConfigureAwait(false);

        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return SecurityError.KeyNotFound(notFoundLabel);
        }

        var bodyResult = await ReadBoundedContentBytesAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (bodyResult.IsFailure)
        {
            return bodyResult.Error;
        }

        var responseBytes = bodyResult.Value;
        try
        {
            if (!response.IsSuccessStatusCode)
            {
                var err = Encoding.UTF8.GetString(responseBytes);
                return SecurityError.InvalidCiphertext($"Vault key read failed with status {response.StatusCode}: {err}");
            }

            using var doc = JsonDocument.Parse(responseBytes);
            if (!doc.RootElement.TryGetProperty("data", out var dataObj) ||
                dataObj.ValueKind != JsonValueKind.Object ||
                !dataObj.TryGetProperty("data", out var innerData) ||
                innerData.ValueKind != JsonValueKind.Object)
            {
                return SecurityError.KeyNotFound(notFoundLabel);
            }

            if (!TryParseKvKeyEnvelope(innerData, expectedKeyId, expectedVersion, out var envelope, out var parseError))
            {
                return SecurityError.InvalidCiphertext(parseError);
            }

            return Result<KvKeyEnvelope>.Success(envelope);
        }
        catch (JsonException)
        {
            return SecurityError.InvalidCiphertext("Vault KV key record contained malformed JSON.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(responseBytes);
        }
    }

    private static bool TryParseKvKeyEnvelope(
        JsonElement innerData,
        KeyIdentifier? expectedKeyId,
        KeyVersion expectedVersion,
        [NotNullWhen(true)] out KvKeyEnvelope? envelope,
        out string error)
    {
        envelope = null;

        if (!innerData.TryGetProperty("ciphertext", out var ctProp) ||
            ctProp.ValueKind != JsonValueKind.String ||
            ctProp.GetString() is not { } transitCiphertext ||
            !transitCiphertext.StartsWith("vault:", StringComparison.Ordinal))
        {
            error = "Vault KV key record is missing a valid Transit 'ciphertext' ('vault:...') envelope.";
            return false;
        }

        if (!innerData.TryGetProperty("envelope_binding", out var bindingProp) ||
            bindingProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(bindingProp.GetString()))
        {
            error = "Vault KV key record is missing required 'envelope_binding' metadata authenticator.";
            return false;
        }

        if (!innerData.TryGetProperty("key_id", out var idProp) ||
            idProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(idProp.GetString()))
        {
            error = "Vault KV key record is missing required 'key_id' metadata.";
            return false;
        }

        KeyIdentifier parsedKeyId;
        try
        {
            parsedKeyId = new KeyIdentifier(idProp.GetString()!);
        }
        catch (ArgumentException)
        {
            error = "Vault KV key record contains an invalid 'key_id' value.";
            return false;
        }

        if (expectedKeyId.HasValue && parsedKeyId != expectedKeyId.Value)
        {
            error = $"Vault KV key record KeyId '{parsedKeyId}' does not match requested KeyId '{expectedKeyId.Value}'.";
            return false;
        }

        if (!innerData.TryGetProperty("version", out var vProp) ||
            vProp.ValueKind != JsonValueKind.String ||
            !int.TryParse(vProp.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var vNum) ||
            vNum < 1)
        {
            error = "Vault KV key record is missing or has an invalid 'version' metadata field.";
            return false;
        }

        var parsedVersion = new KeyVersion(vNum);
        if (parsedVersion != expectedVersion)
        {
            error = $"Vault KV key record Version '{parsedVersion.Value}' does not match requested Version '{expectedVersion.Value}'.";
            return false;
        }

        if (!innerData.TryGetProperty("purpose", out var pProp) ||
            pProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(pProp.GetString()) ||
            int.TryParse(pProp.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyPurpose>(pProp.GetString(), ignoreCase: false, out var purpose) ||
            !Enum.IsDefined(purpose))
        {
            error = "Vault KV key record is missing or has an invalid 'purpose' metadata field.";
            return false;
        }

        if (!innerData.TryGetProperty("status", out var sProp) ||
            sProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(sProp.GetString()) ||
            int.TryParse(sProp.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out _) ||
            !Enum.TryParse<KeyStatus>(sProp.GetString(), ignoreCase: false, out var status) ||
            !Enum.IsDefined(status))
        {
            error = "Vault KV key record is missing or has an invalid 'status' metadata field.";
            return false;
        }

        if (!innerData.TryGetProperty("algorithm", out var aProp) ||
            aProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(aProp.GetString()))
        {
            error = "Vault KV key record is missing required 'algorithm' metadata.";
            return false;
        }

        if (!innerData.TryGetProperty("created_at", out var cProp) ||
            cProp.ValueKind != JsonValueKind.String ||
            !DateTimeOffset.TryParse(cProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var created))
        {
            error = "Vault KV key record is missing or has a malformed 'created_at' timestamp.";
            return false;
        }

        DateTimeOffset? expires = null;
        if (innerData.TryGetProperty("expires_at", out var eProp) && eProp.ValueKind != JsonValueKind.Null)
        {
            if (eProp.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(eProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedExpires))
            {
                error = "Vault KV key record contains a malformed 'expires_at' timestamp.";
                return false;
            }

            expires = parsedExpires;
        }

        DateTimeOffset? revoked = null;
        if (innerData.TryGetProperty("revoked_at", out var rProp) && rProp.ValueKind != JsonValueKind.Null)
        {
            if (rProp.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(rProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedRevoked))
            {
                error = "Vault KV key record contains a malformed 'revoked_at' timestamp.";
                return false;
            }

            revoked = parsedRevoked;
        }

        var metadata = new KeyMetadata(parsedKeyId, parsedVersion, purpose, status, aProp.GetString()!, created, expires, revoked);
        envelope = new KvKeyEnvelope(metadata, transitCiphertext, bindingProp.GetString()!);
        error = string.Empty;
        return true;
    }

    private static async ValueTask<Result<byte[]>> ReadBoundedContentBytesAsync(HttpContent? content, CancellationToken cancellationToken)
    {
        if (content is null)
        {
            return Result<byte[]>.Success(Array.Empty<byte>());
        }

        if (content.Headers.ContentLength.HasValue && content.Headers.ContentLength.Value > MaxResponseBytes)
        {
            return SecurityError.PayloadTooLarge(
                $"HashiCorp Vault HTTP response Content-Length ({content.Headers.ContentLength.Value}) exceeds the {MaxResponseBytes}-byte limit.");
        }

        using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var chunk = ArrayPool<byte>.Shared.Rent(8192);
        using var ms = new MemoryStream();
        try
        {
            var totalRead = 0;
            while (true)
            {
                var read = await stream.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > MaxResponseBytes)
                {
                    if (ms.TryGetBuffer(out var overflowBuf))
                    {
                        CryptographicOperations.ZeroMemory(overflowBuf.AsSpan());
                    }

                    return SecurityError.PayloadTooLarge(
                        $"HashiCorp Vault HTTP response stream exceeded the maximum permitted size of {MaxResponseBytes} bytes.");
                }

                ms.Write(chunk, 0, read);
            }

            var output = ms.ToArray();
            if (ms.TryGetBuffer(out var internalBuf))
            {
                CryptographicOperations.ZeroMemory(internalBuf.AsSpan());
            }

            return Result<byte[]>.Success(output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
            ArrayPool<byte>.Shared.Return(chunk);
        }
    }

    private string BuildEscapedPrefixWithSlash()
    {
        var prefix = VaultPathValidator.EscapePath(_options.SecretPathPrefix);
        if (!string.IsNullOrEmpty(prefix) && !prefix.EndsWith('/'))
        {
            prefix += "/";
        }

        return prefix;
    }

    private static void ValidateVaultUri(Uri uri, bool allowInsecureLoopbackHttp, string paramName)
    {
        if (!uri.IsAbsoluteUri)
        {
            throw new ArgumentException("HashiCorp Vault URI must be an absolute URI.", paramName);
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (allowInsecureLoopbackHttp &&
            string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            uri.IsLoopback)
        {
            return;
        }

        throw new ArgumentException(
            "HashiCorp Vault URI must use HTTPS. Cleartext http:// is permitted strictly for loopback addresses when AllowInsecureHttpForLocalTesting is explicitly enabled.",
            paramName);
    }

    private static Uri EnsureTrailingSlash(Uri uri)
    {
        var text = uri.AbsoluteUri;
        return text.EndsWith('/') ? uri : new Uri(text + "/", UriKind.Absolute);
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

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _clientToken = null;
            _tokenExpiresAtUtc = DateTimeOffset.MinValue;
            _authLock.Dispose();
            if (_ownsHttpClient)
            {
                _httpClient.Dispose();
            }
        }
    }
}
