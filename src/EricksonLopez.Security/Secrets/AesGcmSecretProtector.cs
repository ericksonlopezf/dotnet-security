// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Secrets;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Memory;

/// <summary>
/// Provides an envelope-based secret protector that encrypts sensitive payloads with AEAD using active keys
/// from <see cref="IEncryptionKeyProvider"/>, cryptographically binding envelope header metadata (<c>FormatVersion = 2</c>)
/// and caller associated data into the AEAD authentication tag while maintaining dual-read compatibility with <c>FormatVersion = 1</c>.
/// </summary>
public sealed class AesGcmSecretProtector : ISecretProtector
{
    /// <summary>
    /// Gets the header-authenticated envelope format version emitted by new protection operations.
    /// </summary>
    public const byte HeaderAuthenticatedFormatVersion = 2;

    private const byte LegacyFormatVersion = 1;

    private readonly IEncryptionKeyProvider _keyProvider;
    private readonly IAuthenticatedEncryptionEngine _engine;
    private readonly ISecurityEnvelopeSerializer _serializer;

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmSecretProtector"/> class.
    /// </summary>
    /// <param name="keyProvider">The encryption key provider.</param>
    /// <param name="engine">The optional authenticated encryption engine (defaults to AES-GCM).</param>
    /// <param name="serializer">The optional binary envelope serializer.</param>
    /// <exception cref="ArgumentNullException"><paramref name="keyProvider"/> is <see langword="null"/>.</exception>
    public AesGcmSecretProtector(
        IEncryptionKeyProvider keyProvider,
        IAuthenticatedEncryptionEngine? engine = null,
        ISecurityEnvelopeSerializer? serializer = null)
    {
        _keyProvider = keyProvider ?? throw new ArgumentNullException(nameof(keyProvider));
        _engine = engine ?? AesGcmEncryptionEngine.Shared;
        _serializer = serializer ?? BinarySecurityEnvelopeSerializer.Shared;
    }

    /// <inheritdoc />
    public async ValueTask<Result<byte[]>> ProtectAsync(
        ReadOnlyMemory<byte> secret,
        KeyPurpose purpose = KeyPurpose.SecretProtection,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        if (purpose != KeyPurpose.SecretProtection && purpose != KeyPurpose.Encryption)
        {
            return SecurityError.KeyPurposeMismatch(KeyPurpose.SecretProtection.ToString(), purpose.ToString());
        }

        if (expectedAssociatedData.Span.Length > BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes)
        {
            return SecurityError.PayloadTooLarge($"Associated data size ({expectedAssociatedData.Span.Length} bytes) exceeds maximum {BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes} bytes.");
        }

        if (secret.Length > BinarySecurityEnvelopeSerializer.MaxCiphertextPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Secret payload size ({secret.Length} bytes) exceeds maximum {BinarySecurityEnvelopeSerializer.MaxCiphertextPayloadBytes} bytes.");
        }

        var keyResult = await _keyProvider.GetActiveEncryptionKeyAsync(purpose, cancellationToken).ConfigureAwait(false);
        if (keyResult.IsFailure)
        {
            return keyResult.Error;
        }

        using var key = keyResult.Value;
        return ProtectWithResolvedKey(secret.Span, key, expectedAssociatedData.Span);
    }

    /// <inheritdoc />
    public async ValueTask<Result<byte[]>> UnprotectAsync(
        ReadOnlyMemory<byte> protectedData,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        var deserializeResult = _serializer.Deserialize(protectedData.Span);
        if (deserializeResult.IsFailure)
        {
            return deserializeResult.Error;
        }

        var envelope = deserializeResult.Value;

        if (envelope.Algorithm != _engine.Algorithm)
        {
            return SecurityError.UnsupportedAlgorithm(
                envelope.Algorithm.ToString(),
                $"The envelope algorithm '{envelope.Algorithm}' is not supported by engine '{_engine.Algorithm}'.");
        }

        var keyResult = await _keyProvider.GetDecryptionKeyAsync(envelope.KeyId, envelope.KeyVersion, cancellationToken).ConfigureAwait(false);
        if (keyResult.IsFailure)
        {
            return keyResult.Error;
        }

        using var key = keyResult.Value;
        return UnprotectWithResolvedKey(envelope, key, expectedAssociatedData);
    }

    /// <inheritdoc />
    public async ValueTask<Result<ISecretBuffer>> UnprotectToSecretBufferAsync(
        ReadOnlyMemory<byte> protectedData,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        var deserializeResult = _serializer.Deserialize(protectedData.Span);
        if (deserializeResult.IsFailure)
        {
            return deserializeResult.Error;
        }

        var envelope = deserializeResult.Value;

        if (envelope.Algorithm != _engine.Algorithm)
        {
            return SecurityError.UnsupportedAlgorithm(
                envelope.Algorithm.ToString(),
                $"The envelope algorithm '{envelope.Algorithm}' is not supported by engine '{_engine.Algorithm}'.");
        }

        var keyResult = await _keyProvider.GetDecryptionKeyAsync(envelope.KeyId, envelope.KeyVersion, cancellationToken).ConfigureAwait(false);
        if (keyResult.IsFailure)
        {
            return keyResult.Error;
        }

        using var key = keyResult.Value;
        if (key.Metadata.Purpose != KeyPurpose.SecretProtection && key.Metadata.Purpose != KeyPurpose.Encryption)
        {
            return SecurityError.KeyPurposeMismatch(KeyPurpose.SecretProtection.ToString(), key.Metadata.Purpose.ToString());
        }

        if (!TryValidateAndBuildAad(envelope, expectedAssociatedData, out byte[] effectiveAad, out var aadError))
        {
            return aadError;
        }

        var destination = envelope.Ciphertext.Length == 0 ? SecretBuffer.Empty : new SecretBuffer(envelope.Ciphertext.Length);

        var decryptResult = _engine.Decrypt(
            ciphertext: envelope.Ciphertext.Span,
            key: key.GetKeyBytes(),
            nonce: envelope.Nonce.Span,
            tag: envelope.Tag.Span,
            associatedData: effectiveAad,
            plaintextDestination: destination.GetWritableSpan(),
            out _);

        if (decryptResult.IsFailure)
        {
            destination.Dispose();
            return decryptResult.Error;
        }

        return Result<ISecretBuffer>.Success(destination);
    }

    /// <inheritdoc />
    public Result<byte[]> Protect(
        ReadOnlySpan<byte> secret,
        KeyPurpose purpose = KeyPurpose.SecretProtection,
        AuthenticatedContext expectedAssociatedData = default)
    {
        if (purpose != KeyPurpose.SecretProtection && purpose != KeyPurpose.Encryption)
        {
            return SecurityError.KeyPurposeMismatch(KeyPurpose.SecretProtection.ToString(), purpose.ToString());
        }

        if (expectedAssociatedData.Span.Length > BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes)
        {
            return SecurityError.PayloadTooLarge($"Associated data size ({expectedAssociatedData.Span.Length} bytes) exceeds maximum {BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes} bytes.");
        }

        if (secret.Length > BinarySecurityEnvelopeSerializer.MaxCiphertextPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Secret payload size ({secret.Length} bytes) exceeds maximum {BinarySecurityEnvelopeSerializer.MaxCiphertextPayloadBytes} bytes.");
        }

        Result<CryptographicKey> keyResult;
        if (_keyProvider is IKeyRing keyRing)
        {
            keyResult = keyRing.GetActiveKey(purpose);
        }
        else
        {
            keyResult = _keyProvider.GetActiveEncryptionKeyAsync(purpose).AsTask().GetAwaiter().GetResult();
        }

        if (keyResult.IsFailure)
        {
            return keyResult.Error;
        }

        using var key = keyResult.Value;
        return ProtectWithResolvedKey(secret, key, expectedAssociatedData.Span);
    }

    /// <inheritdoc />
    public Result<byte[]> Unprotect(ReadOnlySpan<byte> protectedData, AuthenticatedContext expectedAssociatedData = default)
    {
        var deserializeResult = _serializer.Deserialize(protectedData);
        if (deserializeResult.IsFailure)
        {
            return deserializeResult.Error;
        }

        var envelope = deserializeResult.Value;

        if (envelope.Algorithm != _engine.Algorithm)
        {
            return SecurityError.UnsupportedAlgorithm(
                envelope.Algorithm.ToString(),
                $"The envelope algorithm '{envelope.Algorithm}' is not supported by engine '{_engine.Algorithm}'.");
        }

        Result<CryptographicKey> keyResult;
        if (_keyProvider is IKeyRing keyRing)
        {
            keyResult = keyRing.GetKey(envelope.KeyId, envelope.KeyVersion);
        }
        else
        {
            keyResult = _keyProvider.GetDecryptionKeyAsync(envelope.KeyId, envelope.KeyVersion).AsTask().GetAwaiter().GetResult();
        }

        if (keyResult.IsFailure)
        {
            return keyResult.Error;
        }

        using var key = keyResult.Value;
        return UnprotectWithResolvedKey(envelope, key, expectedAssociatedData);
    }

    /// <summary>
    /// Encrypts <paramref name="secret"/> using AES-256-GCM and encodes the serialized envelope as canonical unpadded RFC 4648 §5 Base64Url.
    /// </summary>
    /// <param name="secret">The plaintext secret bytes.</param>
    /// <param name="purpose">The cryptographic key purpose.</param>
    /// <param name="expectedAssociatedData">Optional external authenticated associated data.</param>
    /// <returns>A <see cref="Result{TValue}"/> containing the canonical Base64Url ciphertext envelope.</returns>
    public Result<string> ProtectToBase64Url(
        ReadOnlySpan<byte> secret,
        KeyPurpose purpose = KeyPurpose.SecretProtection,
        AuthenticatedContext expectedAssociatedData = default)
    {
        var protectedBytes = Protect(secret, purpose, expectedAssociatedData);
        if (protectedBytes.IsFailure)
        {
            return protectedBytes.Error;
        }

        return CanonicalBase64Url.Encode(protectedBytes.Value);
    }

    /// <summary>
    /// Decodes a canonical unpadded Base64Url ciphertext envelope (rejecting non-zero RFC 4648 §3.5 trailing padding bits
    /// and embedded whitespace) and decrypts the underlying <see cref="SecurityEnvelope"/>.
    /// </summary>
    /// <param name="base64UrlEnvelope">The canonical unpadded Base64Url envelope string.</param>
    /// <param name="expectedAssociatedData">Optional external authenticated associated data.</param>
    /// <returns>A <see cref="Result{TValue}"/> containing the decrypted plaintext bytes.</returns>
    public Result<byte[]> UnprotectFromBase64Url(
        string base64UrlEnvelope,
        AuthenticatedContext expectedAssociatedData = default)
    {
        if (string.IsNullOrWhiteSpace(base64UrlEnvelope))
        {
            return SecurityError.InvalidCiphertext("Ciphertext Base64Url envelope cannot be null or whitespace.");
        }

        byte[] decoded;
        try
        {
            decoded = CanonicalBase64Url.DecodeStrict(base64UrlEnvelope.AsSpan());
        }
        catch (FormatException)
        {
            return SecurityError.InvalidCiphertext("Ciphertext envelope is not canonical RFC 4648 Base64Url.");
        }

        return Unprotect(decoded, expectedAssociatedData);
    }

    private Result<byte[]> ProtectWithResolvedKey(
        ReadOnlySpan<byte> secret,
        CryptographicKey key,
        ReadOnlySpan<byte> callerAad)
    {
        byte[] compositeAad = BuildCompositeHeaderAad(
            HeaderAuthenticatedFormatVersion,
            _engine.Algorithm,
            key.Metadata.KeyId,
            key.Metadata.Version,
            callerAad);

        var encryptResult = _engine.Encrypt(secret, key.GetKeyBytes(), compositeAad);
        if (encryptResult.IsFailure)
        {
            return encryptResult.Error;
        }

        var encryptedData = encryptResult.Value;
        var envelope = new SecurityEnvelope(
            FormatVersion: HeaderAuthenticatedFormatVersion,
            Algorithm: _engine.Algorithm,
            KeyId: key.Metadata.KeyId,
            KeyVersion: key.Metadata.Version,
            Nonce: encryptedData.Nonce,
            Tag: encryptedData.Tag,
            Ciphertext: encryptedData.Ciphertext,
            AssociatedData: callerAad.IsEmpty ? ReadOnlyMemory<byte>.Empty : callerAad.ToArray());

        return _serializer.Serialize(envelope);
    }

    private Result<byte[]> UnprotectWithResolvedKey(
        SecurityEnvelope envelope,
        CryptographicKey key,
        AuthenticatedContext expectedAssociatedData)
    {
        if (key.Metadata.Purpose != KeyPurpose.SecretProtection && key.Metadata.Purpose != KeyPurpose.Encryption)
        {
            return SecurityError.KeyPurposeMismatch(KeyPurpose.SecretProtection.ToString(), key.Metadata.Purpose.ToString());
        }

        if (!TryValidateAndBuildAad(envelope, expectedAssociatedData, out byte[] effectiveAad, out var aadError))
        {
            return aadError;
        }

        var destination = new byte[envelope.Ciphertext.Length];
        var decryptResult = _engine.Decrypt(
            ciphertext: envelope.Ciphertext.Span,
            key: key.GetKeyBytes(),
            nonce: envelope.Nonce.Span,
            tag: envelope.Tag.Span,
            associatedData: effectiveAad,
            plaintextDestination: destination,
            out _);

        if (decryptResult.IsFailure)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(destination);
            return decryptResult.Error;
        }

        return destination;
    }

    private static bool TryValidateAndBuildAad(
        SecurityEnvelope envelope,
        AuthenticatedContext expectedAssociatedData,
        out byte[] effectiveAad,
        out Error error)
    {
        if (envelope.HasAssociatedData)
        {
            if (expectedAssociatedData.IsEmpty || !expectedAssociatedData.Equals(AuthenticatedContext.FromBytes(envelope.AssociatedData.Span)))
            {
                effectiveAad = [];
                error = SecurityError.AssociatedDataMismatch(
                    "The authenticated associated data (AAD) provided does not match the authenticated context in the secret envelope.");
                return false;
            }
        }
        else if (!expectedAssociatedData.IsEmpty)
        {
            effectiveAad = [];
            error = SecurityError.AssociatedDataMismatch(
                "The secret envelope does not contain authenticated associated data (AAD), but associated data was expected.");
            return false;
        }

        if (envelope.FormatVersion == HeaderAuthenticatedFormatVersion)
        {
            effectiveAad = BuildCompositeHeaderAad(
                envelope.FormatVersion,
                envelope.Algorithm,
                envelope.KeyId,
                envelope.KeyVersion,
                expectedAssociatedData.Span);
            error = default!;
            return true;
        }

        if (envelope.FormatVersion == LegacyFormatVersion)
        {
            effectiveAad = envelope.HasAssociatedData ? envelope.AssociatedData.ToArray() : [];
            error = default!;
            return true;
        }

        effectiveAad = [];
        error = SecurityError.InvalidCiphertext($"Unsupported envelope format version '{envelope.FormatVersion}'.");
        return false;
    }

    /// <summary>
    /// Builds a length-prefixed composite AAD frame binding envelope metadata and caller AAD:
    /// <c>["EL.ENV.V2" (9B) | FormatVersion (1B) | Algorithm (1B) | KeyIdByteLen (4LE) | KeyIdUtf8 | KeyVersion (4LE) | CallerAadLen (4LE) | CallerAad]</c>.
    /// </summary>
    private static byte[] BuildCompositeHeaderAad(
        byte formatVersion,
        AeadAlgorithm algorithm,
        KeyIdentifier keyId,
        KeyVersion keyVersion,
        ReadOnlySpan<byte> callerAad)
    {
        ReadOnlySpan<byte> domainPrefix = "EL.ENV.V2"u8;
        int keyIdByteCount = Encoding.UTF8.GetByteCount(keyId.Value);
        int totalLen = domainPrefix.Length + 1 + 1 + sizeof(int) + keyIdByteCount + sizeof(int) + sizeof(int) + callerAad.Length;

        var frame = new byte[totalLen];
        int offset = 0;

        domainPrefix.CopyTo(frame);
        offset += domainPrefix.Length;

        frame[offset++] = formatVersion;
        frame[offset++] = (byte)algorithm;

        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(offset, sizeof(int)), keyIdByteCount);
        offset += sizeof(int);

        Encoding.UTF8.GetBytes(keyId.Value, frame.AsSpan(offset, keyIdByteCount));
        offset += keyIdByteCount;

        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(offset, sizeof(int)), keyVersion.Value);
        offset += sizeof(int);

        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(offset, sizeof(int)), callerAad.Length);
        offset += sizeof(int);

        if (!callerAad.IsEmpty)
        {
            callerAad.CopyTo(frame.AsSpan(offset));
        }

        return frame;
    }
}
