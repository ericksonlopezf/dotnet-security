// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Encryption;

using System;
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Randomness;
using EricksonLopez.Security.Cryptography.Randomness;

/// <summary>
/// Provides high-performance, zero-allocation AES-GCM (256-bit) authenticated encryption
/// with collision-free length-prefixed associated data framing.
/// </summary>
public sealed class AesGcmAuthenticatedEncryptionEngine : IAuthenticatedEncryptionEngine
{
    private const int KeySize = 32; // AES-256
    private const int NonceSize = 12; // AesGcm.NonceByteSizes.MaxSize
    private const int TagSize = 16; // AesGcm.TagByteSizes.MaxSize
    private const int MaxPackedAssociatedDataBytes = 64 * 1024;

    private readonly ICryptographicRandomNumberGenerator _random;

    [ThreadStatic]
    private static ThreadHandleSlot? t_slot;

    /// <summary>
    /// Gets the maximum allowed payload size in bytes (256 MiB) enforced on Encrypt and Decrypt
    /// operations to prevent asymmetric memory exhaustion DoS attacks.
    /// </summary>
    public const int MaxRecommendedPayloadBytes = 256 * 1024 * 1024;

    /// <summary>
    /// Gets the default thread-safe shared singleton instance backed by OS CSPRNG randomness.
    /// </summary>
    public static readonly AesGcmAuthenticatedEncryptionEngine Shared = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmAuthenticatedEncryptionEngine"/> class backed by the default OS CSPRNG.
    /// </summary>
    public AesGcmAuthenticatedEncryptionEngine()
        : this(new CryptographicRandomNumberGenerator())
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmAuthenticatedEncryptionEngine"/> class with a custom random number generator.
    /// </summary>
    /// <param name="random">The cryptographic random number generator used to generate fresh nonces.</param>
    /// <exception cref="ArgumentNullException"><paramref name="random"/> is <see langword="null"/>.</exception>
    public AesGcmAuthenticatedEncryptionEngine(ICryptographicRandomNumberGenerator random)
    {
        _random = random ?? throw new ArgumentNullException(nameof(random));
    }

    /// <summary>
    /// Gets the AEAD algorithm implemented by this engine (<see cref="AeadAlgorithm.Aes256Gcm"/>).
    /// </summary>
    public AeadAlgorithm Algorithm => AeadAlgorithm.Aes256Gcm;

    /// <summary>
    /// Gets the required key size in bytes (32 bytes / 256 bits).
    /// </summary>
    public int KeySizeBytes => KeySize;

    /// <summary>
    /// Gets the required nonce (initialization vector) size in bytes (12 bytes / 96 bits).
    /// </summary>
    public int NonceSizeBytes => NonceSize;

    /// <summary>
    /// Gets the authentication tag size in bytes (16 bytes / 128 bits).
    /// </summary>
    public int TagSizeBytes => TagSize;

    /// <summary>
    /// Disposes any thread-local cached <see cref="AesGcm"/> handle and scrubs blinded key state on the calling thread.
    /// </summary>
    public static void PurgeCurrentThreadCache()
    {
        t_slot?.Dispose();
    }

    /// <summary>
    /// Encodes ordered context segments into a collision-free length-prefixed binary Associated Data frame
    /// (<c>[segmentCount:int32LE][byteLen0:int32LE][utf8Bytes0]...</c>).
    /// </summary>
    /// <param name="segments">The ordered non-null context segments to bind into AEAD AAD.</param>
    /// <returns>A canonical length-prefixed byte array suitable for AEAD associated data.</returns>
    /// <exception cref="ArgumentException"><paramref name="segments"/> is empty, contains a <see langword="null"/> element, or exceeds 64 KiB.</exception>
    public static byte[] PackAssociatedData(params ReadOnlySpan<string> segments)
    {
        if (segments.IsEmpty)
        {
            throw new ArgumentException("At least one associated data segment must be provided.", nameof(segments));
        }

        long totalBytes = sizeof(int);
        for (int i = 0; i < segments.Length; i++)
        {
            if (segments[i] is null)
            {
                throw new ArgumentException("Associated data segments cannot contain null values.", nameof(segments));
            }

            totalBytes += sizeof(int) + Encoding.UTF8.GetByteCount(segments[i]);
            if (totalBytes > MaxPackedAssociatedDataBytes)
            {
                throw new ArgumentException($"Packed associated data cannot exceed {MaxPackedAssociatedDataBytes} bytes.", nameof(segments));
            }
        }

        var buffer = new byte[(int)totalBytes];
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(0, sizeof(int)), segments.Length);
        int offset = sizeof(int);

        for (int i = 0; i < segments.Length; i++)
        {
            int byteLen = Encoding.UTF8.GetBytes(segments[i], buffer.AsSpan(offset + sizeof(int)));
            BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(offset, sizeof(int)), byteLen);
            offset += sizeof(int) + byteLen;
        }

        return buffer;
    }

    /// <inheritdoc/>
    public Result<EncryptedData> Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (key.Length != KeySize)
        {
            return Result<EncryptedData>.Failure(SecurityError.InvalidKey($"AES-GCM requires a {KeySize}-byte key. Received {key.Length} bytes."));
        }

        if (plaintext.Length > MaxRecommendedPayloadBytes)
        {
            return Result<EncryptedData>.Failure(SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes."));
        }

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];
        var nonce = new byte[NonceSize];

        _random.Fill(nonce);

        var aes = RentThreadHandle(key);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return Result<EncryptedData>.Success(new EncryptedData(ciphertext, tag, nonce));
    }

    /// <inheritdoc/>
    public Result Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        Span<byte> nonceDestination,
        Span<byte> ciphertextDestination,
        Span<byte> tagDestination,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (key.Length != KeySize)
        {
            return Result.Failure(SecurityError.InvalidKey($"AES-GCM requires a {KeySize}-byte key. Received {key.Length} bytes."));
        }

        if (plaintext.Length > MaxRecommendedPayloadBytes)
        {
            return Result.Failure(SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes."));
        }

        if (nonceDestination.Length < NonceSize)
        {
            return Result.Failure(SecurityError.InvalidNonce($"AES-GCM requires a {NonceSize}-byte nonce destination. Received {nonceDestination.Length} bytes."));
        }

        if (tagDestination.Length < TagSize)
        {
            return Result.Failure(SecurityError.BufferTooSmall($"AES-GCM requires at least a {TagSize}-byte tag destination. Received {tagDestination.Length} bytes."));
        }

        if (ciphertextDestination.Length < plaintext.Length)
        {
            return Result.Failure(SecurityError.BufferTooSmall("Ciphertext destination span is too small."));
        }

        var nonceSpan = nonceDestination[..NonceSize];
        var cipherSpan = ciphertextDestination[..plaintext.Length];
        var tagSpan = tagDestination[..TagSize];

        if (HasUnsafeEncryptOverlap(plaintext, associatedData, nonceSpan, cipherSpan, tagSpan))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation("AeadBufferAliasing", "Input and output buffers must not overlap unsafely."));
        }

        _random.Fill(nonceSpan);

        var aes = RentThreadHandle(key);
        aes.Encrypt(nonceSpan, plaintext, cipherSpan, tagSpan, associatedData);
        return Result.Success();
    }

    /// <inheritdoc/>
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

        if (key.Length != KeySize)
        {
            return Result.Failure(SecurityError.InvalidKey($"AES-GCM requires a {KeySize}-byte key. Received {key.Length} bytes."));
        }

        if (ciphertext.Length > MaxRecommendedPayloadBytes)
        {
            return Result.Failure(SecurityError.PayloadTooLarge($"Ciphertext payload size ({ciphertext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes."));
        }

        if (nonce.Length != NonceSize)
        {
            return Result.Failure(SecurityError.InvalidNonce($"AES-GCM requires a {NonceSize}-byte nonce. Received {nonce.Length} bytes."));
        }

        if (tag.Length != TagSize)
        {
            return Result.Failure(SecurityError.AuthenticationTagMismatch($"AES-GCM requires a {TagSize}-byte authentication tag. Received {tag.Length} bytes."));
        }

        if (plaintextDestination.Length < ciphertext.Length)
        {
            return Result.Failure(SecurityError.BufferTooSmall("Plaintext destination span is too small."));
        }

        var plainSpan = plaintextDestination[..ciphertext.Length];
        if (HasUnsafeDecryptOverlap(ciphertext, nonce, tag, associatedData, plainSpan))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation("AeadBufferAliasing", "Plaintext destination buffer must not alias nonce, tag, associated data, or partially overlap ciphertext."));
        }

        return DecryptCore(ciphertext, key, nonce, tag, associatedData, plainSpan, out bytesWritten);
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> binding ordered <paramref name="contextSegments"/> via collision-free length-prefixed AAD framing.
    /// </summary>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="contextSegments">Ordered non-null context segments bound into AEAD AAD.</param>
    /// <returns>A <see cref="Result{EncryptedData}"/> containing the encrypted payload or a failure error.</returns>
    public Result<EncryptedData> EncryptWithPackedAssociatedData(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        params ReadOnlySpan<string> contextSegments)
    {
        if (!TryPackSegments(contextSegments, out var packedAad, out var error))
        {
            return Result<EncryptedData>.Failure(error);
        }

        return Encrypt(plaintext, key, packedAad);
    }

    /// <summary>
    /// Decrypts and authenticates <paramref name="ciphertext"/> against ordered <paramref name="contextSegments"/> encoded with length-prefixed AAD framing.
    /// </summary>
    /// <param name="ciphertext">The encrypted payload bytes.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="nonce">The 12-byte initialization nonce.</param>
    /// <param name="tag">The 16-byte authentication tag.</param>
    /// <param name="plaintextDestination">The destination buffer for decrypted bytes.</param>
    /// <param name="bytesWritten">The number of decrypted bytes written to <paramref name="plaintextDestination"/>.</param>
    /// <param name="contextSegments">Ordered non-null context segments bound into AEAD AAD.</param>
    /// <returns>A <see cref="Result"/> indicating success or authentication/validation failure.</returns>
    public Result DecryptWithPackedAssociatedData(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintextDestination,
        out int bytesWritten,
        params ReadOnlySpan<string> contextSegments)
    {
        bytesWritten = 0;
        if (!TryPackSegments(contextSegments, out var packedAad, out var error))
        {
            return Result.Failure(error);
        }

        return Decrypt(ciphertext, key, nonce, tag, packedAad, plaintextDestination, out bytesWritten);
    }

    /// <summary>
    /// Encrypts a <see cref="decimal"/> value using invariant string formatting and AES-256-GCM.
    /// </summary>
    /// <param name="value">The decimal value to encrypt.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="associatedData">Optional authenticated associated data.</param>
    /// <returns>A <see cref="Result{EncryptedData}"/> containing the encrypted decimal payload.</returns>
    public Result<EncryptedData> EncryptDecimal(
        decimal value,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData = default)
    {
        var formatted = value.ToString(CultureInfo.InvariantCulture);
        var plainBytes = Encoding.UTF8.GetBytes(formatted);
        try
        {
            return Encrypt(plainBytes, key, associatedData);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>
    /// Decrypts and authenticates an <see cref="EncryptedData"/> payload back into a <see cref="decimal"/> value.
    /// </summary>
    /// <param name="encryptedData">The encrypted payload containing ciphertext, tag, and nonce.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="associatedData">Optional authenticated associated data.</param>
    /// <returns>A <see cref="Result{Decimal}"/> containing the decrypted decimal value or an error.</returns>
    public Result<decimal> DecryptDecimal(
        EncryptedData encryptedData,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData = default)
    {
        var ciphertext = encryptedData.Ciphertext.Span;
        if (ciphertext.Length > MaxRecommendedPayloadBytes)
        {
            return Result<decimal>.Failure(SecurityError.PayloadTooLarge($"Ciphertext payload size ({ciphertext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes."));
        }

        var plainBytes = new byte[ciphertext.Length];
        try
        {
            var decryptResult = Decrypt(
                ciphertext,
                key,
                encryptedData.Nonce.Span,
                encryptedData.Tag.Span,
                associatedData,
                plainBytes,
                out int bytesWritten);

            if (decryptResult.IsFailure)
            {
                return Result<decimal>.Failure(decryptResult.Error);
            }

            var text = Encoding.UTF8.GetString(plainBytes, 0, bytesWritten);
            if (!decimal.TryParse(text, NumberStyles.Number, CultureInfo.InvariantCulture, out var parsed))
            {
                return Result<decimal>.Failure(SecurityError.DecryptionFailed("Decrypted payload is not a valid decimal representation."));
            }

            return Result<decimal>.Success(parsed);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>
    /// Encrypts a UTF-8 plaintext string into a packed Base64 envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>.
    /// </summary>
    /// <param name="plaintext">The plaintext string to encrypt.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <returns>The Base64-encoded envelope, or <see cref="string.Empty"/> when <paramref name="plaintext"/> is empty.</returns>
    /// <exception cref="CryptographicException">The encryption operation failed or the key length is invalid.</exception>
    public string EncryptToPackedBase64(string? plaintext, ReadOnlySpan<byte> key)
    {
        if (string.IsNullOrEmpty(plaintext))
        {
            return string.Empty;
        }

        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            var payload = new byte[NonceSize + TagSize + plainBytes.Length];
            var nonceSpan = payload.AsSpan(0, NonceSize);
            var tagSpan = payload.AsSpan(NonceSize, TagSize);
            var cipherSpan = payload.AsSpan(NonceSize + TagSize, plainBytes.Length);

            var result = Encrypt(plainBytes, key, nonceSpan, cipherSpan, tagSpan);
            if (result.IsFailure)
            {
                throw new CryptographicException(result.Error.Description);
            }

            return Convert.ToBase64String(payload);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>
    /// Encrypts a non-empty UTF-8 plaintext string into a packed Base64 envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// bound to mandatory non-empty <paramref name="associatedData"/>.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to encrypt.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="associatedData">Mandatory non-empty associated data bytes.</param>
    /// <returns>A <see cref="Result{T}"/> containing the Base64-encoded envelope on success, or a typed security error.</returns>
    public Result<string> EncryptToPackedBase64(string plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> associatedData)
    {
        if (string.IsNullOrEmpty(plaintext))
        {
            return SecurityError.SecurityPolicyViolation("AesGcm.Plaintext", "Plaintext string cannot be null or empty.");
        }

        if (associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data (AAD) cannot be empty.");
        }

        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            var payload = new byte[NonceSize + TagSize + plainBytes.Length];
            var result = Encrypt(
                plainBytes,
                key,
                payload.AsSpan(0, NonceSize),
                payload.AsSpan(NonceSize + TagSize, plainBytes.Length),
                payload.AsSpan(NonceSize, TagSize),
                associatedData);

            if (result.IsFailure)
            {
                return result.Error;
            }

            return Convert.ToBase64String(payload);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>
    /// Encrypts a non-empty UTF-8 plaintext string into a packed Base64 envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// bound to mandatory non-empty <paramref name="associatedDataContext"/>.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to encrypt.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="associatedDataContext">Mandatory non-empty UTF-8 context string bound as AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the Base64-encoded envelope on success, or a typed security error.</returns>
    public Result<string> EncryptToPackedBase64(string plaintext, ReadOnlySpan<byte> key, string? associatedDataContext)
    {
        if (string.IsNullOrWhiteSpace(associatedDataContext))
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data context (AAD) cannot be null or whitespace.");
        }

        var aadBytes = Encoding.UTF8.GetBytes(associatedDataContext);
        return EncryptToPackedBase64(plaintext, key, aadBytes);
    }

    /// <summary>
    /// Encrypts a non-empty UTF-8 plaintext string into a packed Base64 envelope bound to ordered <paramref name="contextSegments"/>
    /// encoded using collision-free length-prefixed AAD framing.
    /// </summary>
    /// <param name="plaintext">The non-empty plaintext string to encrypt.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="contextSegments">Ordered non-null context segments bound into AEAD AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the Base64-encoded envelope on success, or a typed security error.</returns>
    public Result<string> EncryptToPackedBase64WithSegments(
        string plaintext,
        ReadOnlySpan<byte> key,
        params ReadOnlySpan<string> contextSegments)
    {
        if (!TryPackSegments(contextSegments, out var packedAad, out var error))
        {
            return error;
        }

        return EncryptToPackedBase64(plaintext, key, packedAad);
    }

    /// <summary>
    /// Decrypts a packed Base64 envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c> back into a UTF-8 string.
    /// </summary>
    /// <param name="ciphertextBase64">The Base64-encoded envelope.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <returns>The decrypted plaintext string, or <see cref="string.Empty"/> when <paramref name="ciphertextBase64"/> is empty.</returns>
    /// <exception cref="CryptographicException">The payload is invalid Base64, truncated, tampered with, or key is invalid.</exception>
    public string DecryptFromPackedBase64(string? ciphertextBase64, ReadOnlySpan<byte> key)
    {
        if (string.IsNullOrEmpty(ciphertextBase64))
        {
            return string.Empty;
        }

        byte[] payload;
        try
        {
            payload = Convert.FromBase64String(ciphertextBase64);
        }
        catch (FormatException ex)
        {
            throw new CryptographicException("Encrypted payload is invalid or corrupted Base64.", ex);
        }

        if (payload.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Encrypted payload is invalid or truncated.");
        }

        var nonce = payload.AsSpan(0, NonceSize);
        var tag = payload.AsSpan(NonceSize, TagSize);
        var cipherBytes = payload.AsSpan(NonceSize + TagSize);
        var plainBytes = new byte[cipherBytes.Length];

        try
        {
            var decryptResult = Decrypt(cipherBytes, key, nonce, tag, default, plainBytes, out int bytesWritten);
            if (decryptResult.IsFailure)
            {
                throw new CryptographicException(decryptResult.Error.Description);
            }

            return Encoding.UTF8.GetString(plainBytes, 0, bytesWritten);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>
    /// Decrypts and authenticates a packed Base64 envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// back into a UTF-8 string bound to mandatory non-empty <paramref name="associatedData"/>.
    /// </summary>
    /// <param name="ciphertextBase64">The Base64-encoded envelope.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="associatedData">Mandatory non-empty associated data bytes.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success, or a typed security error.</returns>
    public Result<string> DecryptFromPackedBase64(string ciphertextBase64, ReadOnlySpan<byte> key, ReadOnlySpan<byte> associatedData)
    {
        if (associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data (AAD) cannot be empty.");
        }

        if (string.IsNullOrWhiteSpace(ciphertextBase64))
        {
            return SecurityError.InvalidCiphertext("Ciphertext Base64 string cannot be null or whitespace.");
        }

        byte[] payload;
        try
        {
            payload = Convert.FromBase64String(ciphertextBase64);
        }
        catch (FormatException)
        {
            return SecurityError.InvalidCiphertext("Ciphertext string is not valid Base64.");
        }

        if (payload.Length < NonceSize + TagSize)
        {
            return SecurityError.InvalidCiphertext("Encrypted payload is invalid or truncated.");
        }

        var nonce = payload.AsSpan(0, NonceSize);
        var tag = payload.AsSpan(NonceSize, TagSize);
        var cipherBytes = payload.AsSpan(NonceSize + TagSize);
        if (cipherBytes.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Ciphertext payload size ({cipherBytes.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        var plainBytes = new byte[cipherBytes.Length];

        try
        {
            var decryptResult = Decrypt(cipherBytes, key, nonce, tag, associatedData, plainBytes, out int bytesWritten);
            if (decryptResult.IsFailure)
            {
                return decryptResult.Error;
            }

            return Encoding.UTF8.GetString(plainBytes, 0, bytesWritten);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>
    /// Decrypts and authenticates a packed Base64 envelope <c>[Nonce(12B) | Tag(16B) | Ciphertext(NB)]</c>
    /// back into a UTF-8 string bound to mandatory non-empty <paramref name="associatedDataContext"/>.
    /// </summary>
    /// <param name="ciphertextBase64">The Base64-encoded envelope.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="associatedDataContext">Mandatory non-empty UTF-8 context string bound as AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success, or a typed security error.</returns>
    public Result<string> DecryptFromPackedBase64(string ciphertextBase64, ReadOnlySpan<byte> key, string? associatedDataContext)
    {
        if (string.IsNullOrWhiteSpace(associatedDataContext))
        {
            return SecurityError.AssociatedDataMismatch("Mandatory associated data context (AAD) cannot be null or whitespace.");
        }

        var aadBytes = Encoding.UTF8.GetBytes(associatedDataContext);
        return DecryptFromPackedBase64(ciphertextBase64, key, aadBytes);
    }

    /// <summary>
    /// Decrypts and authenticates a packed Base64 envelope back into a UTF-8 string against ordered <paramref name="contextSegments"/>
    /// encoded using collision-free length-prefixed AAD framing.
    /// </summary>
    /// <param name="ciphertextBase64">The Base64-encoded envelope.</param>
    /// <param name="key">The 32-byte (256-bit) encryption key.</param>
    /// <param name="contextSegments">Ordered non-null context segments bound into AEAD AAD.</param>
    /// <returns>A <see cref="Result{T}"/> containing the decrypted UTF-8 string on success, or a typed security error.</returns>
    public Result<string> DecryptFromPackedBase64WithSegments(
        string ciphertextBase64,
        ReadOnlySpan<byte> key,
        params ReadOnlySpan<string> contextSegments)
    {
        if (!TryPackSegments(contextSegments, out var packedAad, out var error))
        {
            return error;
        }

        return DecryptFromPackedBase64(ciphertextBase64, key, packedAad);
    }

    private static bool TryPackSegments(ReadOnlySpan<string> segments, out byte[] packedAad, out Error error)
    {
        if (segments.IsEmpty)
        {
            packedAad = [];
            error = SecurityError.AssociatedDataMismatch("At least one associated data segment must be provided.");
            return false;
        }

        for (int i = 0; i < segments.Length; i++)
        {
            if (segments[i] is null)
            {
                packedAad = [];
                error = SecurityError.AssociatedDataMismatch("Associated data segments cannot contain null values.");
                return false;
            }
        }

        try
        {
            packedAad = PackAssociatedData(segments);
            error = default!;
            return true;
        }
        catch (ArgumentException ex)
        {
            packedAad = [];
            error = SecurityError.PayloadTooLarge(ex.Message);
            return false;
        }
    }

    private static Result DecryptCore(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> associatedData,
        Span<byte> plainSpan,
        out int bytesWritten)
    {
        try
        {
            var aes = RentThreadHandle(key);
            aes.Decrypt(nonce, ciphertext, tag, plainSpan, associatedData);
            bytesWritten = ciphertext.Length;
            return Result.Success();
        }
        catch (CryptographicException)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(plainSpan);
            bytesWritten = 0;
            return Result.Failure(SecurityError.AuthenticationTagMismatch("Data tampering detected or invalid key."));
        }
    }

    private static AesGcm RentThreadHandle(ReadOnlySpan<byte> key)
    {
        long epoch = CryptographicKey.InvalidationEpoch;
        var slot = t_slot;
        if (slot is null)
        {
            slot = new ThreadHandleSlot();
            t_slot = slot;
        }
        else if (slot.Handle is not null && slot.ObservedEpoch == epoch)
        {
            int diff = 0;
            for (int i = 0; i < KeySize; i++)
            {
                diff |= (slot.BlindedKey[i] ^ slot.Mask[i]) ^ key[i];
            }

            if (diff == 0)
            {
                return slot.Handle;
            }
        }

        slot.Dispose();
        RandomNumberGenerator.Fill(slot.Mask);
        for (int i = 0; i < KeySize; i++)
        {
            slot.BlindedKey[i] = (byte)(key[i] ^ slot.Mask[i]);
        }

        var handle = new AesGcm(key, TagSize);
        slot.Handle = handle;
        slot.ObservedEpoch = epoch;
        return handle;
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

    private sealed class ThreadHandleSlot : IDisposable
    {
        public long ObservedEpoch;
        public readonly byte[] BlindedKey = new byte[KeySize];
        public readonly byte[] Mask = new byte[KeySize];
        public AesGcm? Handle;

        public void Dispose()
        {
            Handle?.Dispose();
            Handle = null;
            ObservedEpoch = 0;
            CryptographicOperations.ZeroMemory(BlindedKey);
            CryptographicOperations.ZeroMemory(Mask);
        }
    }
}
