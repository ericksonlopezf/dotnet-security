// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Secrets;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Memory;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides versioned text-envelope (<c>v1.&lt;base64url&gt;</c>) and binary-envelope AES-256-GCM secret protection
/// with HKDF-SHA256 per-version/per-purpose subkey derivation, external AAD binding, live synchronized master-key
/// rotation, minimum decryption key version anti-rollback enforcement, and deterministic <c>ZeroMemory</c> buffer scrubbing.
/// </summary>
public sealed class VersionedAesGcmSecretProtector : IVersionedSecretProtector, IDisposable
{
    private const byte FormatVersionByte = 0x01;
    private const string EnvelopePrefix = "v1.";
    private const int KeySizeBytes = 32;
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;
    private const int HeaderSizeBytes = 3; // 1B format version + 2B uint16 big-endian keyVersion

    /// <summary>
    /// Gets the maximum allowed plaintext/ciphertext payload length (64 MiB) enforced before buffer allocation.
    /// </summary>
    public const int MaxPayloadBytes = 64 * 1024 * 1024;

    private readonly ReaderWriterLockSlim _lock = new(LockRecursionPolicy.NoRecursion);
    private readonly Dictionary<int, byte[]> _keysByVersion;
    private readonly string _hkdfDomainPrefix;
    private readonly bool _requireAssociatedData;
    private int _activeKeyVersion;
    private int _minimumDecryptionKeyVersion;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="VersionedAesGcmSecretProtector"/> class from <see cref="IOptions{TOptions}"/>.
    /// </summary>
    /// <param name="options">The configured <see cref="VersionedSecretProtectorOptions"/> wrapper.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    public VersionedAesGcmSecretProtector(IOptions<VersionedSecretProtectorOptions> options)
        : this((options ?? throw new ArgumentNullException(nameof(options))).Value)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="VersionedAesGcmSecretProtector"/> class.
    /// </summary>
    /// <param name="options">The configured <see cref="VersionedSecretProtectorOptions"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">No master keys are configured, a key version is invalid, a key is not 32 bytes, or <see cref="VersionedSecretProtectorOptions.HkdfDomainPrefix"/> is empty.</exception>
    public VersionedAesGcmSecretProtector(VersionedSecretProtectorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(options.HkdfDomainPrefix))
        {
            throw new ArgumentException("HkdfDomainPrefix cannot be null or whitespace.", nameof(options));
        }

        if (options.MasterKeys.Count == 0)
        {
            throw new ArgumentException("At least one 256-bit master encryption key must be configured.", nameof(options));
        }

        var copiedRing = new Dictionary<int, byte[]>(options.MasterKeys.Count);
        int maxVersion = 0;

        foreach (var kvp in options.MasterKeys)
        {
            if (kvp.Key is < 1 or > ushort.MaxValue)
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            foreach (var k in copiedRing.Values) CryptographicOperations.ZeroMemory(k);
                throw new ArgumentException($"Master key version '{kvp.Key}' must be between 1 and 65535.", nameof(options));
            }

            if (kvp.Value is null || kvp.Value.Length != KeySizeBytes)
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            foreach (var k in copiedRing.Values) CryptographicOperations.ZeroMemory(k);
                throw new ArgumentException($"Master key version '{kvp.Key}' must be exactly 32 bytes (256 bits).", nameof(options));
            }

            copiedRing[kvp.Key] = (byte[])kvp.Value.Clone();
            if (kvp.Key > maxVersion)
            {
                maxVersion = kvp.Key;
            }
        }

        int resolvedActiveVersion = options.ActiveKeyVersion ?? maxVersion;
        if (!copiedRing.ContainsKey(resolvedActiveVersion))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            foreach (var k in copiedRing.Values) CryptographicOperations.ZeroMemory(k);
            throw new ArgumentException(
                $"Configured ActiveKeyVersion '{resolvedActiveVersion}' does not exist in MasterKeys.",
                nameof(options));
        }

        if (options.MinimumDecryptionKeyVersion < 1 || options.MinimumDecryptionKeyVersion > resolvedActiveVersion)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            foreach (var k in copiedRing.Values) CryptographicOperations.ZeroMemory(k);
            throw new ArgumentException(
                $"MinimumDecryptionKeyVersion '{options.MinimumDecryptionKeyVersion}' must be between 1 and ActiveKeyVersion '{resolvedActiveVersion}'.",
                nameof(options));
        }

        _keysByVersion = copiedRing;
        _activeKeyVersion = resolvedActiveVersion;
        _minimumDecryptionKeyVersion = options.MinimumDecryptionKeyVersion;
        _hkdfDomainPrefix = options.HkdfDomainPrefix.Trim();
        _requireAssociatedData = options.RequireAssociatedData;
    }

    /// <inheritdoc />
    public int ActiveKeyVersion => Volatile.Read(ref _activeKeyVersion);

    /// <summary>
    /// Gets or sets the minimum key version permitted for decryption (<c>1..ActiveKeyVersion</c>).
    /// Ciphertexts encrypted under a version lower than this floor fail closed with <c>Security.KeyVersionMismatch</c>.
    /// </summary>
    /// <exception cref="ObjectDisposedException">This protector has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than 1 or greater than <see cref="ActiveKeyVersion"/>.</exception>
    public int MinimumDecryptionKeyVersion
    {
        get => Volatile.Read(ref _minimumDecryptionKeyVersion);
        set => SetMinimumDecryptionKeyVersion(value);
    }

    /// <inheritdoc />
    public bool RequireAssociatedData => _requireAssociatedData;

    /// <summary>
    /// Gets a value indicating whether this instance has been disposed.
    /// </summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>
    /// Atomically updates the minimum permitted decryption key version under write lock.
    /// </summary>
    /// <param name="minimumVersion">The minimum allowed key version (<c>1..ActiveKeyVersion</c>).</param>
    /// <exception cref="ObjectDisposedException">This protector has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="minimumVersion"/> is less than 1 or greater than <see cref="ActiveKeyVersion"/>.</exception>
    public void SetMinimumDecryptionKeyVersion(int minimumVersion)
    {
        EnterWriteLockOrThrowDisposed();
        try
        {
            if (minimumVersion < 1 || minimumVersion > _activeKeyVersion)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(minimumVersion),
                    minimumVersion,
                    $"Minimum decryption key version must be between 1 and active key version {_activeKeyVersion}.");
            }

            Volatile.Write(ref _minimumDecryptionKeyVersion, minimumVersion);
        }
        finally
        {
            _lock.ExitWriteLock();
        }
    }

    /// <summary>
    /// Atomically installs and activates a new 256-bit master key version under write lock, optionally scrubbing
    /// and blocking all versions older than <paramref name="newVersion"/> without racing in-flight encryption or decryption calls.
    /// </summary>
    /// <param name="newVersion">The strictly increasing master key version (<c>ActiveKeyVersion + 1 .. 65535</c>).</param>
    /// <param name="newMasterKey">The 32-byte (256-bit) master key material.</param>
    /// <param name="purgeRetiredKeys">When <see langword="true"/>, zeroes and removes all older key versions and advances <see cref="MinimumDecryptionKeyVersion"/> to <paramref name="newVersion"/>.</param>
    /// <exception cref="ObjectDisposedException">This protector has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="newVersion"/> is not strictly greater than <see cref="ActiveKeyVersion"/> or exceeds 65,535.</exception>
    /// <exception cref="ArgumentException"><paramref name="newMasterKey"/> is not 32 bytes.</exception>
    public void RotateMasterKey(int newVersion, ReadOnlySpan<byte> newMasterKey, bool purgeRetiredKeys = false)
    {
        if (newMasterKey.Length != KeySizeBytes)
        {
            throw new ArgumentException($"Master key must be exactly {KeySizeBytes} bytes (256 bits).", nameof(newMasterKey));
        }

        EnterWriteLockOrThrowDisposed();
        try
        {
            if (newVersion <= _activeKeyVersion || newVersion > ushort.MaxValue)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(newVersion),
                    newVersion,
                    $"Rotated key version must be greater than current active version {_activeKeyVersion} and at most {ushort.MaxValue}.");
            }

            _keysByVersion.TryGetValue(newVersion, out var existing);
            CryptographicOperations.ZeroMemory(existing);

            _keysByVersion[newVersion] = newMasterKey.ToArray();
            Volatile.Write(ref _activeKeyVersion, newVersion);

            if (purgeRetiredKeys)
            {
                var toRemove = new List<int>();
                foreach (var kvp in _keysByVersion)
                {
                    if (kvp.Key < newVersion)
                    {
                        CryptographicOperations.ZeroMemory(kvp.Value);
                        toRemove.Add(kvp.Key);
                    }
                }

                for (int i = 0; i < toRemove.Count; i++)
                {
                    _keysByVersion.Remove(toRemove[i]);
                }

                Volatile.Write(ref _minimumDecryptionKeyVersion, newVersion);
            }
        }
        finally
        {
            _lock.ExitWriteLock();
        }
    }

    /// <inheritdoc />
    public Result<VersionedSecretEnvelope> Protect(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        AuthenticatedContext associatedData) =>
        Protect(plaintext, purpose, associatedData.Span);

    /// <inheritdoc />
    public Result<VersionedSecretEnvelope> Protect(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData)
    {
        ThrowIfDisposed();

        var bytesResult = ProtectCore(plaintext, purpose, associatedData, out int keyVersion);
        if (bytesResult.IsFailure)
        {
            return bytesResult.Error;
        }

        var envelopeText = string.Concat(EnvelopePrefix, Base64UrlEncode(bytesResult.Value));
        return new VersionedSecretEnvelope(envelopeText, keyVersion);
    }

    /// <inheritdoc />
    public Result<VersionedSecretEnvelope> Protect(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        string? associatedDataContext)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return Protect(plaintext, purpose, aadBytes);
    }

    /// <inheritdoc />
    public Result<VersionedSecretEnvelope> ProtectString(
        string plaintext,
        string purpose,
        AuthenticatedContext associatedData) =>
        ProtectString(plaintext, purpose, associatedData.Span);

    /// <inheritdoc />
    public Result<VersionedSecretEnvelope> ProtectString(
        string plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData)
    {
        ThrowIfDisposed();

        if (string.IsNullOrEmpty(plaintext))
        {
            return SecurityError.SecurityPolicyViolation("SecretProtection.Plaintext", "Plaintext string cannot be null or empty.");
        }

        var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            return Protect(plaintextBytes, purpose, associatedData);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public Result<VersionedSecretEnvelope> ProtectString(
        string plaintext,
        string purpose,
        string? associatedDataContext)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return ProtectString(plaintext, purpose, aadBytes);
    }

    /// <inheritdoc />
    public Result<byte[]> ProtectToBytes(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        AuthenticatedContext associatedData) =>
        ProtectToBytes(plaintext, purpose, associatedData.Span);

    /// <inheritdoc />
    public Result<byte[]> ProtectToBytes(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData)
    {
        ThrowIfDisposed();
        return ProtectCore(plaintext, purpose, associatedData, out _);
    }

    /// <inheritdoc />
    public Result<byte[]> ProtectToBytes(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        string? associatedDataContext)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return ProtectCore(plaintext, purpose, aadBytes, out _);
    }

    /// <inheritdoc />
    public Result<byte[]> ProtectStringToBytes(
        string plaintext,
        string purpose,
        AuthenticatedContext associatedData) =>
        ProtectStringToBytes(plaintext, purpose, associatedData.Span);

    /// <inheritdoc />
    public Result<byte[]> ProtectStringToBytes(
        string plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData)
    {
        ThrowIfDisposed();

        if (string.IsNullOrEmpty(plaintext))
        {
            return SecurityError.SecurityPolicyViolation("SecretProtection.Plaintext", "Plaintext string cannot be null or empty.");
        }

        var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            return ProtectCore(plaintextBytes, purpose, associatedData, out _);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public Result<byte[]> ProtectStringToBytes(
        string plaintext,
        string purpose,
        string? associatedDataContext)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return ProtectStringToBytes(plaintext, purpose, aadBytes);
    }

    /// <inheritdoc />
    public Result<byte[]> Unprotect(
        string ciphertextEnvelope,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0) =>
        Unprotect(ciphertextEnvelope, purpose, associatedData.Span, expectedKeyVersion);

    /// <inheritdoc />
    public Result<byte[]> Unprotect(
        string ciphertextEnvelope,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0)
    {
        var bufferResult = UnprotectToSecretBuffer(ciphertextEnvelope, purpose, associatedData, expectedKeyVersion);
        if (bufferResult.IsFailure)
        {
            return bufferResult.Error;
        }

        using var secretBuffer = bufferResult.Value;
        return secretBuffer.Span.ToArray();
    }

    /// <inheritdoc />
    public Result<byte[]> Unprotect(
        string ciphertextEnvelope,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return Unprotect(ciphertextEnvelope, purpose, aadBytes, expectedKeyVersion);
    }

    /// <inheritdoc />
    public Result<ISecretBuffer> UnprotectToSecretBuffer(
        string ciphertextEnvelope,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0) =>
        UnprotectToSecretBuffer(ciphertextEnvelope, purpose, associatedData.Span, expectedKeyVersion);

    /// <inheritdoc />
    public Result<ISecretBuffer> UnprotectToSecretBuffer(
        string ciphertextEnvelope,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        if (string.IsNullOrWhiteSpace(purpose))
        {
            return SecurityError.SecurityPolicyViolation("SecretProtection.Purpose", "Cryptographic purpose cannot be null or whitespace.");
        }

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("External AuthenticatedContext (AAD) is mandatory and cannot be empty.");
        }

        if (string.IsNullOrWhiteSpace(ciphertextEnvelope) ||
            !ciphertextEnvelope.StartsWith(EnvelopePrefix, StringComparison.Ordinal))
        {
            return SecurityError.InvalidCiphertext("Invalid versioned AEAD ciphertext envelope prefix.");
        }

        byte[] payload;
        try
        {
            payload = Base64UrlDecode(ciphertextEnvelope.AsSpan(EnvelopePrefix.Length));
        }
        catch (FormatException)
        {
            return SecurityError.InvalidCiphertext("Ciphertext envelope payload is not valid Base64Url.");
        }

        return UnprotectPayloadToSecretBuffer(payload, purpose, associatedData, expectedKeyVersion);
    }

    /// <inheritdoc />
    public Result<ISecretBuffer> UnprotectToSecretBuffer(
        string ciphertextEnvelope,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return UnprotectToSecretBuffer(ciphertextEnvelope, purpose, aadBytes, expectedKeyVersion);
    }

    /// <inheritdoc />
    public Result<byte[]> UnprotectFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0) =>
        UnprotectFromBytes(ciphertextPayload, purpose, associatedData.Span, expectedKeyVersion);

    /// <inheritdoc />
    public Result<byte[]> UnprotectFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        var bufferResult = UnprotectPayloadToSecretBuffer(ciphertextPayload, purpose, associatedData, expectedKeyVersion);
        if (bufferResult.IsFailure)
        {
            return bufferResult.Error;
        }

        using var secretBuffer = bufferResult.Value;
        return secretBuffer.Span.ToArray();
    }

    /// <inheritdoc />
    public Result<byte[]> UnprotectFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return UnprotectFromBytes(ciphertextPayload, purpose, aadBytes, expectedKeyVersion);
    }

    /// <inheritdoc />
    public Result<string> UnprotectString(
        string ciphertextEnvelope,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0) =>
        UnprotectString(ciphertextEnvelope, purpose, associatedData.Span, expectedKeyVersion);

    /// <inheritdoc />
    public Result<string> UnprotectString(
        string ciphertextEnvelope,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0)
    {
        var bufferResult = UnprotectToSecretBuffer(ciphertextEnvelope, purpose, associatedData, expectedKeyVersion);
        if (bufferResult.IsFailure)
        {
            return bufferResult.Error;
        }

        using var secretBuffer = bufferResult.Value;
        return Encoding.UTF8.GetString(secretBuffer.Span);
    }

    /// <inheritdoc />
    public Result<string> UnprotectString(
        string ciphertextEnvelope,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return UnprotectString(ciphertextEnvelope, purpose, aadBytes, expectedKeyVersion);
    }

    /// <inheritdoc />
    public Result<string> UnprotectStringFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        AuthenticatedContext associatedData,
        int expectedKeyVersion = 0) =>
        UnprotectStringFromBytes(ciphertextPayload, purpose, associatedData.Span, expectedKeyVersion);

    /// <inheritdoc />
    public Result<string> UnprotectStringFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        var bufferResult = UnprotectPayloadToSecretBuffer(ciphertextPayload, purpose, associatedData, expectedKeyVersion);
        if (bufferResult.IsFailure)
        {
            return bufferResult.Error;
        }

        using var secretBuffer = bufferResult.Value;
        return Encoding.UTF8.GetString(secretBuffer.Span);
    }

    /// <inheritdoc />
    public Result<string> UnprotectStringFromBytes(
        ReadOnlySpan<byte> ciphertextPayload,
        string purpose,
        string? associatedDataContext,
        int expectedKeyVersion = 0)
    {
        ThrowIfDisposed();

        if (!TryEncodeAssociatedDataContext(associatedDataContext, out var aadBytes, out var error))
        {
            return error;
        }

        return UnprotectStringFromBytes(ciphertextPayload, purpose, aadBytes, expectedKeyVersion);
    }

    /// <summary>
    /// Synchronously acquires the exclusive write lock, scrubs all master encryption key material from memory,
    /// and releases lock resources.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Subsequent protection, unprotection, or rotation calls
    /// throw <see cref="ObjectDisposedException"/>.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _lock.EnterWriteLock();
        try
        {
            foreach (var k in _keysByVersion.Values) CryptographicOperations.ZeroMemory(k);
            _keysByVersion.Clear();
        }
        finally
        {
            _lock.ExitWriteLock();
            _lock.Dispose();
        }
    }

    private Result<byte[]> ProtectCore(
        ReadOnlySpan<byte> plaintext,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        out int keyVersion)
    {
        keyVersion = 0;

        if (string.IsNullOrWhiteSpace(purpose))
        {
            return SecurityError.SecurityPolicyViolation("SecretProtection.Purpose", "Cryptographic purpose cannot be null or whitespace.");
        }

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("External AuthenticatedContext (AAD) is mandatory and cannot be empty.");
        }

        if (plaintext.Length > MaxPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Plaintext payload size ({plaintext.Length} bytes) exceeds maximum allowed size ({MaxPayloadBytes} bytes).");
        }

        var normalizedPurpose = purpose.Trim().ToUpperInvariant();
        Span<byte> subKey = stackalloc byte[KeySizeBytes];

        EnterReadLockOrThrowDisposed();
        try
        {
            keyVersion = _activeKeyVersion;
            DeriveSubKeyUnderLock(_keysByVersion[keyVersion], keyVersion, normalizedPurpose, subKey);
        }
        finally
        {
            _lock.ExitReadLock();
        }

        try
        {
            long totalBytesLong = (long)HeaderSizeBytes + NonceSizeBytes + TagSizeBytes + plaintext.Length;
            var payload = new byte[(int)totalBytesLong];
            payload[0] = FormatVersionByte;
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(1, 2), (ushort)keyVersion);

            var nonceSpan = payload.AsSpan(HeaderSizeBytes, NonceSizeBytes);
            var tagSpan = payload.AsSpan(HeaderSizeBytes + NonceSizeBytes, TagSizeBytes);
            var cipherSpan = payload.AsSpan(HeaderSizeBytes + NonceSizeBytes + TagSizeBytes, plaintext.Length);

            RandomNumberGenerator.Fill(nonceSpan);
            using var aesGcm = new AesGcm(subKey, TagSizeBytes);
            aesGcm.Encrypt(nonceSpan, plaintext, cipherSpan, tagSpan, associatedData);
            return payload;
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(subKey);
        }
        // Stryker restore all
    }

    private Result<ISecretBuffer> UnprotectPayloadToSecretBuffer(
        ReadOnlySpan<byte> payload,
        string purpose,
        ReadOnlySpan<byte> associatedData,
        int expectedKeyVersion)
    {
        if (string.IsNullOrWhiteSpace(purpose))
        {
            return SecurityError.SecurityPolicyViolation("SecretProtection.Purpose", "Cryptographic purpose cannot be null or whitespace.");
        }

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return SecurityError.AssociatedDataMismatch("External AuthenticatedContext (AAD) is mandatory and cannot be empty.");
        }

        if (payload.Length < HeaderSizeBytes + NonceSizeBytes + TagSizeBytes)
        {
            return SecurityError.InvalidCiphertext("Ciphertext envelope payload is truncated.");
        }

        int cipherLen = payload.Length - HeaderSizeBytes - NonceSizeBytes - TagSizeBytes;
        if (cipherLen > MaxPayloadBytes)
        {
            return SecurityError.PayloadTooLarge($"Ciphertext payload size ({cipherLen} bytes) exceeds maximum allowed size ({MaxPayloadBytes} bytes).");
        }

        if (payload[0] != FormatVersionByte)
        {
            return SecurityError.UnsupportedAlgorithm(
                $"v{payload[0]}",
                $"Unsupported versioned AEAD envelope format byte '0x{payload[0]:X2}'.");
        }

        int envelopeKeyVersion = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(1, 2));
        if (expectedKeyVersion < 0)
        {
            return SecurityError.KeyVersionMismatch(expectedKeyVersion, envelopeKeyVersion);
        }

        if (expectedKeyVersion > 0 && envelopeKeyVersion != expectedKeyVersion)
        {
            return SecurityError.KeyVersionMismatch(expectedKeyVersion, envelopeKeyVersion);
        }

        var normalizedPurpose = purpose.Trim().ToUpperInvariant();
        Span<byte> subKey = stackalloc byte[KeySizeBytes];

        EnterReadLockOrThrowDisposed();
        try
        {
            if (envelopeKeyVersion < _minimumDecryptionKeyVersion)
            {
                return SecurityError.KeyVersionMismatch(_minimumDecryptionKeyVersion, envelopeKeyVersion);
            }

            if (!_keysByVersion.TryGetValue(envelopeKeyVersion, out var masterKey))
            {
                return SecurityError.KeyNotFound(
                    $"v{envelopeKeyVersion}",
                    $"Master encryption key version '{envelopeKeyVersion}' is not loaded in the key ring.");
            }

            DeriveSubKeyUnderLock(masterKey, envelopeKeyVersion, normalizedPurpose, subKey);
        }
        finally
        {
            _lock.ExitReadLock();
        }

        var destination = cipherLen == 0 ? SecretBuffer.Empty : new SecretBuffer(cipherLen);

        try
        {
            var nonceSpan = payload.Slice(HeaderSizeBytes, NonceSizeBytes);
            var tagSpan = payload.Slice(HeaderSizeBytes + NonceSizeBytes, TagSizeBytes);
            var cipherSpan = payload.Slice(HeaderSizeBytes + NonceSizeBytes + TagSizeBytes, cipherLen);

            using var aesGcm = new AesGcm(subKey, TagSizeBytes);
            aesGcm.Decrypt(nonceSpan, cipherSpan, tagSpan, destination.GetWritableSpan(), associatedData);
            return Result<ISecretBuffer>.Success(destination);
        }
        catch (CryptographicException)
        {
            destination.Dispose();
            return SecurityError.AuthenticationTagMismatch("AEAD authentication tag or contextual AAD verification failed.");
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(subKey);
        }
        // Stryker restore all
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
    }

    private void EnterReadLockOrThrowDisposed()
    {
        ThrowIfDisposed();
        _lock.EnterReadLock();

        if (Volatile.Read(ref _disposed) != 0)
        {
            _lock.ExitReadLock();
            throw new ObjectDisposedException(nameof(VersionedAesGcmSecretProtector));
        }
    }

    private void EnterWriteLockOrThrowDisposed()
    {
        ThrowIfDisposed();
        _lock.EnterWriteLock();

        if (Volatile.Read(ref _disposed) != 0)
        {
            _lock.ExitWriteLock();
            throw new ObjectDisposedException(nameof(VersionedAesGcmSecretProtector));
        }
    }

    private bool TryEncodeAssociatedDataContext(string? associatedDataContext, out byte[] aadBytes, out Error error)
    {
        if (string.IsNullOrWhiteSpace(associatedDataContext))
        {
            aadBytes = Array.Empty<byte>();
            if (_requireAssociatedData)
            {
                error = SecurityError.AssociatedDataMismatch("External associated data context (AAD) is mandatory and cannot be null or whitespace.");
                return false;
            }

            error = default!;
            return true;
        }

        aadBytes = Encoding.UTF8.GetBytes(associatedDataContext.Trim());
        error = default!;
        return true;
    }

    private void DeriveSubKeyUnderLock(byte[] masterKey, int keyVersion, string normalizedPurpose, Span<byte> destination)
    {
        Span<byte> salt = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(salt, keyVersion);
        var info = Encoding.UTF8.GetBytes($"{_hkdfDomainPrefix}:{normalizedPurpose}");
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, destination, salt, info);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        CanonicalBase64Url.Encode(bytes);

    private static byte[] Base64UrlDecode(ReadOnlySpan<char> chars) =>
        CanonicalBase64Url.DecodeStrict(chars);
}
