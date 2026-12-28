// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Diagnostics;

/// <summary>
/// Provides an authenticated encryption engine implementing ChaCha20-Poly1305 (<see cref="AeadAlgorithm.ChaCha20Poly1305"/>).
/// Utilizes a 256-bit key, 96-bit nonce, and 128-bit authentication tag.
/// </summary>
public sealed class ChaCha20Poly1305EncryptionEngine : IAuthenticatedEncryptionEngine
{
    private const int ExpectedKeyBytes = 32;   // 256 bits
    private const int ExpectedNonceBytes = 12; // 96 bits
    private const int ExpectedTagBytes = 16;   // 128 bits
    private const string AlgorithmTagValue = "chacha20-poly1305";

    private static readonly KeyValuePair<string, object?> s_algorithmTag =
        new(SecurityActivitySource.TagAlgorithm, AlgorithmTagValue);

    [ThreadStatic]
    private static ThreadHandleSlot? t_slot;

    /// <summary>
    /// Gets the maximum allowed payload size in bytes (256 MiB) enforced by the engine
    /// on Encrypt and Decrypt operations to prevent asymmetric memory exhaustion DoS attacks.
    /// </summary>
    public const int MaxRecommendedPayloadBytes = 256 * 1024 * 1024; // 256 MiB

    /// <summary>
    /// Initializes a new instance of the <see cref="ChaCha20Poly1305EncryptionEngine"/> class.
    /// </summary>
    public ChaCha20Poly1305EncryptionEngine()
    {
    }

    /// <summary>
    /// Gets the shared singleton instance of <see cref="ChaCha20Poly1305EncryptionEngine"/>.
    /// </summary>
    public static readonly ChaCha20Poly1305EncryptionEngine Shared = new();

    /// <inheritdoc />
    public AeadAlgorithm Algorithm => AeadAlgorithm.ChaCha20Poly1305;

    /// <inheritdoc />
    public int KeySizeBytes => ExpectedKeyBytes;

    /// <inheritdoc />
    public int NonceSizeBytes => ExpectedNonceBytes;

    /// <inheritdoc />
    public int TagSizeBytes => ExpectedTagBytes;

    internal static bool? s_isSupportedOverride;

    /// <summary>
    /// Gets a value indicating whether ChaCha20-Poly1305 is supported on the current platform.
    /// </summary>
    public static bool IsSupported => s_isSupportedOverride ?? ChaCha20Poly1305.IsSupported;

    /// <summary>
    /// Disposes any thread-local cached <see cref="ChaCha20Poly1305"/> handle and scrubs blinded key state on the calling thread.
    /// </summary>
    public static void PurgeCurrentThreadCache()
    {
        t_slot?.Dispose();
    }

    /// <inheritdoc />
    public Result<EncryptedData> Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (!IsSupported)
        {
            return SecurityError.UnsupportedAlgorithm("ChaCha20Poly1305");
        }

        if (key.Length != ExpectedKeyBytes)
        {
            return SecurityError.InvalidKey($"ChaCha20-Poly1305 requires a 32-byte key. Received {key.Length} bytes.");
        }

        if (plaintext.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        using var activity = SecurityActivitySource.Instance.HasListeners()
            ? SecurityActivitySource.Instance.StartActivity(SecurityActivitySource.EncryptOperation, ActivityKind.Internal)
            : null;
        activity?.SetTag(SecurityActivitySource.TagAlgorithm, AlgorithmTagValue);

        var nonceBytes = new byte[ExpectedNonceBytes];
        RandomNumberGenerator.Fill(nonceBytes);

        return EncryptCore(plaintext, key, nonceBytes, associatedData, activity);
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
        if (!IsSupported)
        {
            return SecurityError.UnsupportedAlgorithm("ChaCha20Poly1305");
        }

        if (key.Length != ExpectedKeyBytes)
        {
            return SecurityError.InvalidKey($"ChaCha20-Poly1305 requires a 32-byte key. Received {key.Length} bytes.");
        }

        if (plaintext.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        if (nonceDestination.Length < ExpectedNonceBytes)
        {
            return SecurityError.InvalidNonce($"ChaCha20-Poly1305 requires a 12-byte nonce buffer. Received {nonceDestination.Length} bytes.");
        }

        if (tagDestination.Length < ExpectedTagBytes)
        {
            return SecurityError.BufferTooSmall($"Tag destination buffer must be at least 16 bytes. Received {tagDestination.Length} bytes.");
        }

        if (ciphertextDestination.Length < plaintext.Length)
        {
            return SecurityError.BufferTooSmall($"Ciphertext destination buffer must be at least {plaintext.Length} bytes. Received {ciphertextDestination.Length} bytes.");
        }

        var nonceSpan = nonceDestination[..ExpectedNonceBytes];
        var cipherSpan = ciphertextDestination[..plaintext.Length];
        var tagSpan = tagDestination[..ExpectedTagBytes];

        if (HasUnsafeEncryptOverlap(plaintext, associatedData, nonceSpan, cipherSpan, tagSpan))
        {
            return SecurityError.SecurityPolicyViolation("AeadBufferAliasing", "Input and output buffers must not overlap unsafely.");
        }

        using var activity = SecurityActivitySource.Instance.HasListeners()
            ? SecurityActivitySource.Instance.StartActivity(SecurityActivitySource.EncryptOperation, ActivityKind.Internal)
            : null;
        activity?.SetTag(SecurityActivitySource.TagAlgorithm, AlgorithmTagValue);

        RandomNumberGenerator.Fill(nonceSpan);

        var cipher = RentThreadHandle(key);
        cipher.Encrypt(
            nonce: nonceSpan,
            plaintext: plaintext,
            ciphertext: cipherSpan,
            tag: tagSpan,
            associatedData: associatedData);

        if (SecurityMeter.EncryptTotal.Enabled)
        {
            SecurityMeter.EncryptTotal.Add(1, s_algorithmTag);
        }

        activity?.SetTag(SecurityActivitySource.TagResult, "success");
        return Result.Success();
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

        if (!IsSupported)
        {
            return SecurityError.UnsupportedAlgorithm("ChaCha20Poly1305");
        }

        if (key.Length != ExpectedKeyBytes)
        {
            return SecurityError.InvalidKey($"ChaCha20-Poly1305 requires a 32-byte key. Received {key.Length} bytes.");
        }

        if (ciphertext.Length > MaxRecommendedPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Ciphertext payload size ({ciphertext.Length} bytes) exceeds the maximum allowed payload size of {MaxRecommendedPayloadBytes} bytes.");
        }

        if (nonce.Length != ExpectedNonceBytes)
        {
            return SecurityError.InvalidNonce($"ChaCha20-Poly1305 requires a 12-byte nonce. Received {nonce.Length} bytes.");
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

        using var activity = SecurityActivitySource.Instance.HasListeners()
            ? SecurityActivitySource.Instance.StartActivity(SecurityActivitySource.DecryptOperation, ActivityKind.Internal)
            : null;
        activity?.SetTag(SecurityActivitySource.TagAlgorithm, AlgorithmTagValue);

        try
        {
            var cipher = RentThreadHandle(key);
            cipher.Decrypt(
                nonce: nonce,
                ciphertext: ciphertext,
                tag: tag,
                plaintext: plainSpan,
                associatedData: associatedData);

            bytesWritten = ciphertext.Length;
            if (SecurityMeter.DecryptTotal.Enabled)
            {
                SecurityMeter.DecryptTotal.Add(1, s_algorithmTag);
            }

            activity?.SetTag(SecurityActivitySource.TagResult, "success");
            return Result.Success();
        }
        catch (CryptographicException ex)
        {
            // Stryker disable once Statement : Defense-in-depth wiping after BCL ChaCha20Poly1305 scrub
            CryptographicOperations.ZeroMemory(plainSpan);

            activity?.SetStatus(ActivityStatusCode.Error, ex.Message);
            activity?.SetTag(SecurityActivitySource.TagResult, "failure");
            activity?.SetTag(SecurityActivitySource.TagErrorCode, "AuthenticationTagMismatch");
            return SecurityError.AuthenticationTagMismatch("Authentication tag verification failed. The ciphertext may have been tampered with.");
        }
    }

    private static Result<EncryptedData> EncryptCore(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        byte[] nonceBytes,
        ReadOnlySpan<byte> associatedData,
        Activity? activity)
    {
        var ciphertextBytes = new byte[plaintext.Length];
        var tagBytes = new byte[ExpectedTagBytes];

        var cipher = RentThreadHandle(key);
        cipher.Encrypt(
            nonce: nonceBytes,
            plaintext: plaintext,
            ciphertext: ciphertextBytes,
            tag: tagBytes,
            associatedData: associatedData);

        if (SecurityMeter.EncryptTotal.Enabled)
        {
            SecurityMeter.EncryptTotal.Add(1, s_algorithmTag);
        }

        activity?.SetTag(SecurityActivitySource.TagResult, "success");
        return new EncryptedData(ciphertextBytes, tagBytes, nonceBytes);
    }

    private static ChaCha20Poly1305 RentThreadHandle(ReadOnlySpan<byte> key)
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
            for (int i = 0; i < ExpectedKeyBytes; i++)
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
        for (int i = 0; i < ExpectedKeyBytes; i++)
        {
            slot.BlindedKey[i] = (byte)(key[i] ^ slot.Mask[i]);
        }

        var handle = new ChaCha20Poly1305(key);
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
        public readonly byte[] BlindedKey = new byte[ExpectedKeyBytes];
        public readonly byte[] Mask = new byte[ExpectedKeyBytes];
        public ChaCha20Poly1305? Handle;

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
