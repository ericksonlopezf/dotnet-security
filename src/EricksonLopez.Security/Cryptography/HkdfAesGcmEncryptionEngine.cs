// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography;

using System;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;

/// <summary>
/// Provides HKDF-enhanced AES-256-GCM authenticated encryption that derives a unique per-nonce
/// 256-bit subkey for every encryption operation via HKDF-SHA512, providing per-operation key separation
/// within the 96-bit random nonce bound.
/// </summary>
public sealed class HkdfAesGcmEncryptionEngine : IAuthenticatedEncryptionEngine
{
    private const int ExpectedKeyBytes = 32;   // 256 bits
    private const int ExpectedNonceBytes = 12; // 96 bits
    private const int ExpectedTagBytes = 16;   // 128 bits
    private const string KdfInfoLabel = "EricksonLopez.Security.HKDF.AES-256-GCM.v1";

    private readonly bool _requireAssociatedData;

    /// <summary>
    /// Gets the maximum allowed payload size in bytes (256 MiB) enforced by the engine
    /// on Encrypt and Decrypt operations to prevent asymmetric memory exhaustion DoS attacks.
    /// </summary>
    public const int MaxRecommendedPayloadBytes = 256 * 1024 * 1024; // 256 MiB

    /// <summary>
    /// Gets the shared singleton instance of <see cref="HkdfAesGcmEncryptionEngine"/> with optional AAD.
    /// </summary>
    public static readonly HkdfAesGcmEncryptionEngine Shared = new(requireAssociatedData: false);

    /// <summary>
    /// Gets the strict shared singleton instance of <see cref="HkdfAesGcmEncryptionEngine"/> that enforces non-empty AAD on every call.
    /// </summary>
    public static readonly HkdfAesGcmEncryptionEngine StrictAad = new(requireAssociatedData: true);

    /// <summary>
    /// Initializes a new instance of the <see cref="HkdfAesGcmEncryptionEngine"/> class.
    /// </summary>
    /// <param name="requireAssociatedData">When <see langword="true"/>, empty associated data is rejected fail-closed with <c>Security.AssociatedDataMismatch</c>.</param>
    public HkdfAesGcmEncryptionEngine(bool requireAssociatedData = false)
    {
        _requireAssociatedData = requireAssociatedData;
    }

    /// <summary>
    /// Gets a value indicating whether non-empty associated data (AAD) is mandatory on all encrypt and decrypt operations.
    /// </summary>
    public bool RequireAssociatedData => _requireAssociatedData;

    /// <inheritdoc />
    public AeadAlgorithm Algorithm => AeadAlgorithm.HkdfAes256Gcm;

    /// <summary>
    /// Gets a value indicating whether this engine provides true quantum resistance.
    /// </summary>
    public static bool IsQuantumResistant => false;

    /// <summary>
    /// Gets the cryptographic substrate name backing this engine.
    /// </summary>
    public static string SubstrateDescription => "HKDF-SHA512 + AES-256-GCM Per-Nonce Subkey Isolation (ADR-025)";

    /// <inheritdoc />
    public int KeySizeBytes => ExpectedKeyBytes;

    /// <inheritdoc />
    public int NonceSizeBytes => ExpectedNonceBytes;

    /// <inheritdoc />
    public int TagSizeBytes => ExpectedTagBytes;

    private static void DeriveHybridKey(ReadOnlySpan<byte> rootKey, ReadOnlySpan<byte> nonce, Span<byte> destination)
    {
        Span<byte> info = stackalloc byte[Encoding.UTF8.GetByteCount(KdfInfoLabel)];
        Encoding.UTF8.GetBytes(KdfInfoLabel, info);

        HKDF.DeriveKey(
            hashAlgorithmName: HashAlgorithmName.SHA512,
            ikm: rootKey,
            output: destination,
            salt: nonce,
            info: info);
    }

    /// <inheritdoc />
    public Result<EncryptedData> Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (key.Length != ExpectedKeyBytes)
        {
            return SecurityError.InvalidKey($"HKDF AES-256-GCM requires a 256-bit (32-byte) key. Received {key.Length} bytes.");
        }

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Associated data (AAD) is mandatory when RequireAssociatedData is enabled.");
        }

        if (plaintext.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        var nonceBytes = new byte[ExpectedNonceBytes];
        RandomNumberGenerator.Fill(nonceBytes);

        return EncryptCore(plaintext, key, nonceBytes, associatedData);
    }

    /// <inheritdoc />
    public Result Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        Span<byte> nonceDestination,
        Span<byte> ciphertextDestination,
        Span<byte> tagDestination,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (key.Length != ExpectedKeyBytes)
        {
            return SecurityError.InvalidKey($"HKDF AES-256-GCM requires a 32-byte key. Received {key.Length} bytes.");
        }

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Associated data (AAD) is mandatory when RequireAssociatedData is enabled.");
        }

        if (plaintext.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        if (nonceDestination.Length < ExpectedNonceBytes)
        {
            return SecurityError.InvalidNonce($"HKDF AES-256-GCM requires a 12-byte nonce buffer. Received {nonceDestination.Length} bytes.");
        }

        if (tagDestination.Length < ExpectedTagBytes)
        {
            return SecurityError.BufferTooSmall($"Tag destination buffer must be at least 16 bytes. Received {tagDestination.Length} bytes.");
        }

        if (ciphertextDestination.Length < plaintext.Length)
        {
            return SecurityError.BufferTooSmall($"Ciphertext destination buffer must be at least {plaintext.Length} bytes.");
        }

        var nonceSpan = nonceDestination[..ExpectedNonceBytes];
        var cipherSpan = ciphertextDestination[..plaintext.Length];
        var tagSpan = tagDestination[..ExpectedTagBytes];

        if (HasUnsafeEncryptOverlap(plaintext, associatedData, nonceSpan, cipherSpan, tagSpan))
        {
            return SecurityError.SecurityPolicyViolation("AeadBufferAliasing", "Input and output buffers must not overlap unsafely.");
        }

        RandomNumberGenerator.Fill(nonceSpan);

        return EncryptSpanCore(plaintext, key, nonceSpan, cipherSpan, tagSpan, associatedData);
    }

    /// <inheritdoc />
    public Result Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> associatedData,
        Span<byte> plaintextDestination,
        out int bytesWritten)
    {
        bytesWritten = 0;

        if (key.Length != ExpectedKeyBytes)
        {
            return SecurityError.InvalidKey($"HKDF AES-256-GCM requires a 32-byte key. Received {key.Length} bytes.");
        }

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Associated data (AAD) is mandatory when RequireAssociatedData is enabled.");
        }

        if (ciphertext.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Ciphertext payload size ({ciphertext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        if (nonce.Length != ExpectedNonceBytes)
        {
            return SecurityError.InvalidNonce($"HKDF AES-256-GCM requires a 12-byte nonce. Received {nonce.Length} bytes.");
        }

        if (tag.Length != ExpectedTagBytes)
        {
            return SecurityError.AuthenticationTagMismatch($"Authentication tag must be 16 bytes. Received {tag.Length} bytes.");
        }

        if (plaintextDestination.Length < ciphertext.Length)
        {
            return SecurityError.BufferTooSmall($"Destination buffer ({plaintextDestination.Length} bytes) is smaller than ciphertext ({ciphertext.Length} bytes).");
        }

        var plainSpan = plaintextDestination[..ciphertext.Length];
        if (HasUnsafeDecryptOverlap(ciphertext, nonce, tag, associatedData, plainSpan))
        {
            return SecurityError.SecurityPolicyViolation("AeadBufferAliasing", "Plaintext destination buffer must not alias nonce, tag, associated data, or partially overlap ciphertext.");
        }

        Span<byte> hybridKey = stackalloc byte[ExpectedKeyBytes];
        DeriveHybridKey(key, nonce, hybridKey);

        try
        {
            using var aesGcm = new AesGcm(hybridKey, ExpectedTagBytes);
            aesGcm.Decrypt(
                nonce: nonce,
                ciphertext: ciphertext,
                tag: tag,
                plaintext: plainSpan,
                associatedData: associatedData);

            bytesWritten = ciphertext.Length;
            return Result.Success();
        }
        catch (CryptographicException)
        {
            // Stryker disable once Statement : Defense-in-depth wiping after BCL AesGcm scrub
            CryptographicOperations.ZeroMemory(plainSpan);
            return SecurityError.AuthenticationTagMismatch("Authentication tag verification failed. The ciphertext or associated data may have been tampered with.");
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(hybridKey);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into a packed envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// bound to mandatory non-empty <paramref name="associatedData"/>.
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedData">Mandatory non-empty associated data bytes.</param>
    /// <returns>A <see cref="Result{T}"/> containing the packed AEAD envelope bytes on success, or a typed security error.</returns>
    public Result<byte[]> EncryptWithAssociatedData(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData)
    {
        if (associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data (AAD) cannot be empty.");
        }

        if (plaintext.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        var packed = new byte[ExpectedNonceBytes + ExpectedTagBytes + plaintext.Length];
        var encResult = Encrypt(
            plaintext,
            key,
            packed.AsSpan(0, ExpectedNonceBytes),
            packed.AsSpan(ExpectedNonceBytes + ExpectedTagBytes, plaintext.Length),
            packed.AsSpan(ExpectedNonceBytes, ExpectedTagBytes),
            associatedData);

        if (encResult.IsFailure)
        {
            return encResult.Error;
        }

        return packed;
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into a packed envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// bound to mandatory non-empty <paramref name="associatedDataContext"/>.
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedDataContext">Mandatory non-empty UTF-8 context string bound as AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the packed AEAD envelope bytes on success, or a typed security error.</returns>
    public Result<byte[]> EncryptWithAssociatedData(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        string? associatedDataContext)
    {
        if (string.IsNullOrWhiteSpace(associatedDataContext))
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data context (AAD) cannot be null or whitespace.");
        }

        var aadBytes = Encoding.UTF8.GetBytes(associatedDataContext.Trim());
        return EncryptWithAssociatedData(plaintext, key, aadBytes);
    }

    /// <summary>
    /// Decrypts and authenticates a packed envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// bound to mandatory non-empty <paramref name="associatedData"/>.
    /// </summary>
    /// <param name="packedPayload">The packed AEAD envelope bytes.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedData">Mandatory non-empty associated data bytes.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext bytes on success, or a typed security error.</returns>
    public Result<byte[]> DecryptWithAssociatedData(
        ReadOnlySpan<byte> packedPayload,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData)
    {
        if (associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data (AAD) cannot be empty.");
        }

        if (packedPayload.Length < ExpectedNonceBytes + ExpectedTagBytes)
        {
            return SecurityError.InvalidCiphertext("Packed AEAD payload is truncated or malformed.");
        }

        int cipherLen = packedPayload.Length - ExpectedNonceBytes - ExpectedTagBytes;
        if (cipherLen > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Ciphertext payload size ({cipherLen} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        var plaintext = new byte[cipherLen];
        var decResult = Decrypt(
            ciphertext: packedPayload.Slice(ExpectedNonceBytes + ExpectedTagBytes, cipherLen),
            key: key,
            nonce: packedPayload.Slice(0, ExpectedNonceBytes),
            tag: packedPayload.Slice(ExpectedNonceBytes, ExpectedTagBytes),
            associatedData: associatedData,
            plaintextDestination: plaintext,
            out _);

        if (decResult.IsFailure)
        {
            return decResult.Error;
        }

        return plaintext;
    }

    /// <summary>
    /// Decrypts and authenticates a packed envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// bound to mandatory non-empty <paramref name="associatedDataContext"/>.
    /// </summary>
    /// <param name="packedPayload">The packed AEAD envelope bytes.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedDataContext">Mandatory non-empty UTF-8 context string bound as AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted plaintext bytes on success, or a typed security error.</returns>
    public Result<byte[]> DecryptWithAssociatedData(
        ReadOnlySpan<byte> packedPayload,
        ReadOnlySpan<byte> key,
        string? associatedDataContext)
    {
        if (string.IsNullOrWhiteSpace(associatedDataContext))
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data context (AAD) cannot be null or whitespace.");
        }

        var aadBytes = Encoding.UTF8.GetBytes(associatedDataContext.Trim());
        return DecryptWithAssociatedData(packedPayload, key, aadBytes);
    }

    /// <summary>
    /// Encrypts a non-empty UTF-8 string into a Base64-encoded packed AEAD envelope bound to mandatory non-empty <paramref name="associatedData"/>.
    /// </summary>
    /// <param name="plaintext">The non-empty UTF-8 string to encrypt.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedData">Mandatory non-empty associated data bytes.</param>
    /// <returns>A <see cref="Result{T}"/> containing the Base64 ciphertext string on success, or a typed security error.</returns>
    public Result<string> EncryptStringWithAssociatedData(
        string plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData)
    {
        if (string.IsNullOrEmpty(plaintext))
        {
            return SecurityError.SecurityPolicyViolation("HkdfAesGcm.Plaintext", "Plaintext string cannot be null or empty.");
        }

        var utf8 = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            var packedResult = EncryptWithAssociatedData(utf8, key, associatedData);
            if (packedResult.IsFailure)
            {
                return packedResult.Error;
            }

            return Convert.ToBase64String(packedResult.Value);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Encrypts a non-empty UTF-8 string into a Base64-encoded packed AEAD envelope bound to mandatory non-empty <paramref name="associatedDataContext"/>.
    /// </summary>
    /// <param name="plaintext">The non-empty UTF-8 string to encrypt.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedDataContext">Mandatory non-empty UTF-8 context string bound as AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the Base64 ciphertext string on success, or a typed security error.</returns>
    public Result<string> EncryptStringWithAssociatedData(
        string plaintext,
        ReadOnlySpan<byte> key,
        string? associatedDataContext)
    {
        if (string.IsNullOrWhiteSpace(associatedDataContext))
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data context (AAD) cannot be null or whitespace.");
        }

        var aadBytes = Encoding.UTF8.GetBytes(associatedDataContext.Trim());
        return EncryptStringWithAssociatedData(plaintext, key, aadBytes);
    }

    /// <summary>
    /// Decrypts and authenticates a Base64-encoded packed AEAD envelope back into a UTF-8 string using mandatory non-empty <paramref name="associatedData"/>.
    /// </summary>
    /// <param name="ciphertextBase64">The Base64-encoded packed AEAD envelope.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedData">Mandatory non-empty associated data bytes.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success, or a typed security error.</returns>
    public Result<string> DecryptStringWithAssociatedData(
        string ciphertextBase64,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData)
    {
        if (associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data (AAD) cannot be empty.");
        }

        if (string.IsNullOrWhiteSpace(ciphertextBase64))
        {
            return SecurityError.InvalidCiphertext("Ciphertext Base64 string cannot be null or whitespace.");
        }

        byte[] packed;
        try
        {
            packed = Convert.FromBase64String(ciphertextBase64);
        }
        catch (FormatException)
        {
            return SecurityError.InvalidCiphertext("Ciphertext string is not valid Base64.");
        }

        var decryptedResult = DecryptWithAssociatedData(packed, key, associatedData);
        if (decryptedResult.IsFailure)
        {
            return decryptedResult.Error;
        }

        var plainBytes = decryptedResult.Value;
        try
        {
            return Encoding.UTF8.GetString(plainBytes);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Decrypts and authenticates a Base64-encoded packed AEAD envelope back into a UTF-8 string using mandatory non-empty <paramref name="associatedDataContext"/>.
    /// </summary>
    /// <param name="ciphertextBase64">The Base64-encoded packed AEAD envelope.</param>
    /// <param name="key">The 32-byte root encryption key.</param>
    /// <param name="associatedDataContext">Mandatory non-empty UTF-8 context string bound as AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success, or a typed security error.</returns>
    public Result<string> DecryptStringWithAssociatedData(
        string ciphertextBase64,
        ReadOnlySpan<byte> key,
        string? associatedDataContext)
    {
        if (string.IsNullOrWhiteSpace(associatedDataContext))
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data context (AAD) cannot be null or whitespace.");
        }

        var aadBytes = Encoding.UTF8.GetBytes(associatedDataContext.Trim());
        return DecryptStringWithAssociatedData(ciphertextBase64, key, aadBytes);
    }

    private static Result<EncryptedData> EncryptCore(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        byte[] nonceBytes,
        ReadOnlySpan<byte> associatedData)
    {
        Span<byte> hybridKey = stackalloc byte[ExpectedKeyBytes];
        DeriveHybridKey(key, nonceBytes, hybridKey);
        var ciphertextBytes = new byte[plaintext.Length];
        var tagBytes = new byte[ExpectedTagBytes];

        try
        {
            using var aesGcm = new AesGcm(hybridKey, ExpectedTagBytes);
            aesGcm.Encrypt(
                nonce: nonceBytes,
                plaintext: plaintext,
                ciphertext: ciphertextBytes,
                tag: tagBytes,
                associatedData: associatedData);

            return new EncryptedData(ciphertextBytes, tagBytes, nonceBytes);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(hybridKey);
        }
        // Stryker restore all
    }

    private static Result EncryptSpanCore(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        Span<byte> cipherSpan,
        Span<byte> tagSpan,
        ReadOnlySpan<byte> associatedData)
    {
        Span<byte> hybridKey = stackalloc byte[ExpectedKeyBytes];
        DeriveHybridKey(key, nonce, hybridKey);

        try
        {
            using var aesGcm = new AesGcm(hybridKey, ExpectedTagBytes);
            aesGcm.Encrypt(
                nonce: nonce,
                plaintext: plaintext,
                ciphertext: cipherSpan,
                tag: tagSpan,
                associatedData: associatedData);

            return Result.Success();
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(hybridKey);
        }
        // Stryker restore all
    }

    private static bool HasUnsafeEncryptOverlap(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        Span<byte> nonceSpan,
        Span<byte> cipherSpan,
        Span<byte> tagSpan)
    {
        if (nonceSpan.Overlaps(tagSpan) ||
            nonceSpan.Overlaps(cipherSpan) ||
            nonceSpan.Overlaps(plaintext) ||
            nonceSpan.Overlaps(associatedData))
        {
            return true;
        }

        if (tagSpan.Overlaps(cipherSpan) ||
            tagSpan.Overlaps(plaintext) ||
            tagSpan.Overlaps(associatedData))
        {
            return true;
        }

        if (cipherSpan.Overlaps(associatedData))
        {
            return true;
        }

        return plaintext.Overlaps(cipherSpan, out int cipherOffset) && cipherOffset != 0;
    }

    private static bool HasUnsafeDecryptOverlap(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> associatedData,
        Span<byte> plainSpan)
    {
        if (plainSpan.Overlaps(nonce) ||
            plainSpan.Overlaps(tag) ||
            plainSpan.Overlaps(associatedData))
        {
            return true;
        }

        return ciphertext.Overlaps(plainSpan, out int plainOffset) && plainOffset != 0;
    }
}
