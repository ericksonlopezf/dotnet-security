// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Memory;

/// <summary>
/// Provides a local, self-hosted AEAD Key Encryption Key (KEK) implementation of <see cref="IKmsKeyWrappingProvider"/>
/// using HKDF-SHA256 per-operation subkey isolation, AES-256-GCM authenticated encryption, and lock-synchronized
/// KEK rotation and disposal to prevent zeroed-key races.
/// </summary>
/// <remarks>
/// Suitable for development, deterministic automated testing, and self-hosted deployments where an external Cloud KMS is not provisioned.
/// </remarks>
public sealed class LocalAesGcmKmsKeyWrappingProvider : IKmsKeyWrappingProvider, IDisposable
{
    private const byte FormatVersionByte = 0x01;
    private const int KekSizeBytes = 32;
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;
    private const string KdfInfoLabel = "EricksonLopez.Security.KMS.LocalKek.v1";

    private readonly ReaderWriterLockSlim _lock = new(LockRecursionPolicy.NoRecursion);
    private readonly byte[] _kek;
    private readonly bool _requireAssociatedData;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="LocalAesGcmKmsKeyWrappingProvider"/> class with a 256-bit KEK.
    /// </summary>
    /// <param name="keyEncryptionKey">The 32-byte (256-bit) Key Encryption Key material.</param>
    /// <param name="requireAssociatedData">When <see langword="true"/>, empty AAD is rejected fail-closed.</param>
    /// <exception cref="ArgumentException"><paramref name="keyEncryptionKey"/> is not exactly 32 bytes.</exception>
    public LocalAesGcmKmsKeyWrappingProvider(ReadOnlySpan<byte> keyEncryptionKey, bool requireAssociatedData = false)
    {
        if (keyEncryptionKey.Length != KekSizeBytes)
        {
            throw new ArgumentException($"Local KMS Key Encryption Key (KEK) must be exactly {KekSizeBytes} bytes (256 bits). Received {keyEncryptionKey.Length} bytes.", nameof(keyEncryptionKey));
        }

        _kek = keyEncryptionKey.ToArray();
        _requireAssociatedData = requireAssociatedData;
    }

    /// <summary>
    /// Gets a value indicating whether non-empty associated data is required on wrap and unwrap operations.
    /// </summary>
    public bool RequireAssociatedData => _requireAssociatedData;

    /// <summary>
    /// Gets a value indicating whether this instance has been disposed and its KEK wiped from memory.
    /// </summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>
    /// Creates an ephemeral in-memory <see cref="LocalAesGcmKmsKeyWrappingProvider"/> backed by 256 bits of CSPRNG entropy.
    /// </summary>
    /// <param name="requireAssociatedData">When <see langword="true"/>, empty AAD is rejected fail-closed.</param>
    /// <returns>A newly initialized <see cref="LocalAesGcmKmsKeyWrappingProvider"/>.</returns>
    public static LocalAesGcmKmsKeyWrappingProvider CreateEphemeral(bool requireAssociatedData = false)
    {
        Span<byte> randomKek = stackalloc byte[KekSizeBytes];
        RandomNumberGenerator.Fill(randomKek);
        try
        {
            return new LocalAesGcmKmsKeyWrappingProvider(randomKek, requireAssociatedData);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(randomKek);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Atomically scrubs the existing KEK and installs <paramref name="newKeyEncryptionKey"/> under an exclusive write lock,
    /// ensuring no concurrent <see cref="WrapKeyAsync"/> or <see cref="UnwrapKeyAsync"/> caller ever observes zeroed or torn key bytes.
    /// </summary>
    /// <param name="newKeyEncryptionKey">The replacement 32-byte (256-bit) Key Encryption Key material.</param>
    /// <exception cref="ObjectDisposedException">This provider has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="newKeyEncryptionKey"/> is not 32 bytes.</exception>
    public void RotateKek(ReadOnlySpan<byte> newKeyEncryptionKey)
    {
        if (newKeyEncryptionKey.Length != KekSizeBytes)
        {
            throw new ArgumentException($"Local KMS Key Encryption Key (KEK) must be exactly {KekSizeBytes} bytes (256 bits). Received {newKeyEncryptionKey.Length} bytes.", nameof(newKeyEncryptionKey));
        }

        EnterWriteLockOrThrowDisposed();
        try
        {
            // Stryker disable once Statement : Defense-in-depth scrub immediately before full overwrite
            CryptographicOperations.ZeroMemory(_kek);
            newKeyEncryptionKey.CopyTo(_kek);
        }
        finally
        {
            _lock.ExitWriteLock();
        }
    }

    /// <inheritdoc />
    public ValueTask<Result<byte[]>> WrapKeyAsync(
        ReadOnlyMemory<byte> plaintextKey,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();

        if (plaintextKey.IsEmpty)
        {
            return ValueTask.FromResult<Result<byte[]>>(
                SecurityError.InvalidKey("Plaintext key material to wrap cannot be empty."));
        }

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return ValueTask.FromResult<Result<byte[]>>(
                SecurityError.AssociatedDataMismatch("Associated data (AAD) is mandatory for this KMS key wrapping provider."));
        }

        var envelope = new byte[1 + NonceSizeBytes + TagSizeBytes + plaintextKey.Length];
        envelope[0] = FormatVersionByte;

        var nonceSpan = envelope.AsSpan(1, NonceSizeBytes);
        var tagSpan = envelope.AsSpan(1 + NonceSizeBytes, TagSizeBytes);
        var cipherSpan = envelope.AsSpan(1 + NonceSizeBytes + TagSizeBytes, plaintextKey.Length);

        RandomNumberGenerator.Fill(nonceSpan);

        Span<byte> derivedKey = stackalloc byte[KekSizeBytes];
        EnterReadLockOrThrowDisposed();
        try
        {
            DeriveOperationKeyUnderLock(nonceSpan, derivedKey);
        }
        finally
        {
            _lock.ExitReadLock();
        }

        try
        {
            using var aesGcm = new AesGcm(derivedKey, TagSizeBytes);
            aesGcm.Encrypt(nonceSpan, plaintextKey.Span, cipherSpan, tagSpan, associatedData.Span);
            return ValueTask.FromResult(Result<byte[]>.Success(envelope));
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(derivedKey);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(
        ReadOnlyMemory<byte> wrappedKey,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();

        if (_requireAssociatedData && associatedData.IsEmpty)
        {
            return ValueTask.FromResult<Result<ISecretBuffer>>(
                SecurityError.AssociatedDataMismatch("Associated data (AAD) is mandatory for this KMS key wrapping provider."));
        }

        if (wrappedKey.Length <= 1 + NonceSizeBytes + TagSizeBytes)
        {
            return ValueTask.FromResult<Result<ISecretBuffer>>(
                SecurityError.InvalidCiphertext("Wrapped key envelope is empty or truncated."));
        }

        var span = wrappedKey.Span;
        if (span[0] != FormatVersionByte)
        {
            return ValueTask.FromResult<Result<ISecretBuffer>>(
                SecurityError.UnsupportedAlgorithm($"v{span[0]}", $"Unsupported local KMS envelope format version '0x{span[0]:X2}'."));
        }

        int keyLength = span.Length - 1 - NonceSizeBytes - TagSizeBytes;
        var nonceSpan = span.Slice(1, NonceSizeBytes);
        var tagSpan = span.Slice(1 + NonceSizeBytes, TagSizeBytes);
        var cipherSpan = span.Slice(1 + NonceSizeBytes + TagSizeBytes, keyLength);

        Span<byte> derivedKey = stackalloc byte[KekSizeBytes];
        EnterReadLockOrThrowDisposed();
        try
        {
            DeriveOperationKeyUnderLock(nonceSpan, derivedKey);
        }
        finally
        {
            _lock.ExitReadLock();
        }

        var destination = new SecretBuffer(keyLength);

        try
        {
            using var aesGcm = new AesGcm(derivedKey, TagSizeBytes);
            aesGcm.Decrypt(nonceSpan, cipherSpan, tagSpan, destination.GetWritableSpan(), associatedData.Span);
            return ValueTask.FromResult(Result<ISecretBuffer>.Success(destination));
        }
        catch (CryptographicException)
        {
            destination.Dispose();
            return ValueTask.FromResult<Result<ISecretBuffer>>(
                SecurityError.AuthenticationTagMismatch("KMS key unwrapping failed: authentication tag or AAD mismatch."));
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(derivedKey);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Synchronously acquires the exclusive write lock, scrubs the Key Encryption Key from memory, and disposes lock resources.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Subsequent wrap, unwrap, or rotation calls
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
            CryptographicOperations.ZeroMemory(_kek);
        }
        finally
        {
            _lock.ExitWriteLock();
            _lock.Dispose();
        }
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
            throw new ObjectDisposedException(nameof(LocalAesGcmKmsKeyWrappingProvider));
        }
    }

    private void EnterWriteLockOrThrowDisposed()
    {
        ThrowIfDisposed();
        _lock.EnterWriteLock();

        if (Volatile.Read(ref _disposed) != 0)
        {
            _lock.ExitWriteLock();
            throw new ObjectDisposedException(nameof(LocalAesGcmKmsKeyWrappingProvider));
        }
    }

    private void DeriveOperationKeyUnderLock(ReadOnlySpan<byte> nonce, Span<byte> destination)
    {
        int labelBytes = Encoding.UTF8.GetByteCount(KdfInfoLabel);
        Span<byte> info = stackalloc byte[labelBytes + 1];
        Encoding.UTF8.GetBytes(KdfInfoLabel, info[..labelBytes]);
        info[labelBytes] = FormatVersionByte;
        HKDF.DeriveKey(HashAlgorithmName.SHA256, _kek, destination, nonce, info);
    }
}
