// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Memory;

using System;
using System.Buffers;
using System.Security.Cryptography;
using System.Threading;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Provides a high-performance, memory-scrubbing byte buffer that wipes its memory with
/// <see cref="CryptographicOperations.ZeroMemory(Span{byte})"/> when disposed.
/// Allocates from <see cref="ArrayPool{T}.Shared"/> for efficiency and low GC pressure.
/// </summary>
public sealed class SecretBuffer : ISecretBuffer
{
    private byte[]? _rentedBuffer;
    private readonly int _length;
    private readonly bool _isEmptySentinel;
    // FINDING-CRIT-02 (resolved): volatile guarantees memory visibility on ARM64 and weak-memory
    // architectures so that a Dispose() on Thread A is immediately visible to Thread B reading
    // _disposed in Span / GetWritableSpan.
    private volatile bool _disposed;

    private static readonly SecretBuffer _empty = new(isEmptySentinel: true);

    /// <summary>
    /// Gets a singleton instance of an empty <see cref="SecretBuffer"/>.
    /// Disposal of the empty singleton is a safe no-op.
    /// </summary>
    public static SecretBuffer Empty => _empty;

    /// <inheritdoc />
    public int Length
    {
        get
        {
            if (_isEmptySentinel) return 0;
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _length;
        }
    }

    /// <inheritdoc />
    public bool IsDisposed => _disposed;

    // Gets the underlying rented buffer for zero-memory wiping assertions.
    // Internal diagnostic hook to avoid brittle reflection in unit tests.
    internal byte[]? DangerousRentedBufferForTesting => _rentedBuffer;

    /// <inheritdoc />
    public ReadOnlySpan<byte> Span
    {
        get
        {
            if (_isEmptySentinel) return ReadOnlySpan<byte>.Empty;
            var buffer = _rentedBuffer;
            ObjectDisposedException.ThrowIf(_disposed, this);
            return buffer.AsSpan(0, _length);
        }
    }

    private SecretBuffer(bool isEmptySentinel)
    {
        _isEmptySentinel = isEmptySentinel;
        _length = 0;
        _rentedBuffer = [];
        _disposed = false;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="SecretBuffer"/> class by renting a buffer from the array pool.
    /// </summary>
    /// <param name="length">The required length in bytes.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is less than or equal to zero.</exception>
    public SecretBuffer(int length)
    {
        if (length <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, "Secret buffer length must be greater than zero.");
        }

        _length = length;
        _rentedBuffer = ArrayPool<byte>.Shared.Rent(length);
        // Ensure the entire rented buffer capacity is clean before use, eliminating slack space leakage (VULN-006)
        CryptographicOperations.ZeroMemory(_rentedBuffer);
    }

    /// <summary>
    /// Creates a new <see cref="SecretBuffer"/> by copying bytes from a source span.
    /// </summary>
    /// <param name="source">The source byte span.</param>
    /// <returns>A new <see cref="SecretBuffer"/> containing a copy of the source bytes.</returns>
    /// <exception cref="ArgumentException"><paramref name="source"/> is empty.</exception>
    public static SecretBuffer FromSpan(ReadOnlySpan<byte> source)
    {
        if (source.IsEmpty)
        {
            throw new ArgumentException("Source span cannot be empty.", nameof(source));
        }

        var buffer = new SecretBuffer(source.Length);
        source.CopyTo(buffer.GetWritableSpan());
        return buffer;
    }

    /// <summary>
    /// Creates a new <see cref="SecretBuffer"/> populated with cryptographically strong random bytes.
    /// </summary>
    /// <param name="length">The number of random bytes.</param>
    /// <returns>A new <see cref="SecretBuffer"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is less than or equal to zero.</exception>
    public static SecretBuffer CreateRandom(int length)
    {
        var buffer = new SecretBuffer(length);
        RandomNumberGenerator.Fill(buffer.GetWritableSpan());
        return buffer;
    }

    /// <summary>
    /// Creates a new <see cref="SecretBuffer"/> by encoding the provided character span into UTF-8.
    /// </summary>
    /// <param name="chars">The character span containing sensitive text.</param>
    /// <returns>A new <see cref="SecretBuffer"/> containing the UTF-8 bytes.</returns>
    /// <exception cref="ArgumentException"><paramref name="chars"/> is empty.</exception>
    public static SecretBuffer FromUtf8(ReadOnlySpan<char> chars)
    {
        if (chars.IsEmpty)
        {
            throw new ArgumentException("Source characters cannot be empty.", nameof(chars));
        }

        int byteCount = System.Text.Encoding.UTF8.GetByteCount(chars);
        var buffer = new SecretBuffer(byteCount);
        System.Text.Encoding.UTF8.GetBytes(chars, buffer.GetWritableSpan());
        return buffer;
    }

    /// <summary>
    /// Returns a writable span over the secret buffer for initial population.
    /// Access should be limited strictly to construction/initialization.
    /// </summary>
    /// <returns>A writable span.</returns>
    /// <exception cref="ObjectDisposedException">The buffer has been disposed.</exception>
    public Span<byte> GetWritableSpan()
    {
        if (_isEmptySentinel) return Span<byte>.Empty;
        var buffer = _rentedBuffer;
        ObjectDisposedException.ThrowIf(_disposed, this);
        return buffer.AsSpan(0, _length);
    }

    /// <summary>
    /// Performs constant-time comparison of this secret buffer against another byte span.
    /// </summary>
    /// <param name="other">The other byte span.</param>
    /// <returns><see langword="true"/> if equal in constant time; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">The buffer has been disposed.</exception>
    public bool FixedTimeEquals(ReadOnlySpan<byte> other)
    {
        if (_isEmptySentinel)
        {
            return other.IsEmpty;
        }
        var buffer = _rentedBuffer;
        ObjectDisposedException.ThrowIf(_disposed, this);
        return CryptographicOperations.FixedTimeEquals(buffer.AsSpan(0, _length), other);
    }

    /// <summary>
    /// Finalizes an instance of the <see cref="SecretBuffer"/> class.
    /// Ensures the rented buffer is zeroed out if <see cref="Dispose"/> was omitted.
    /// </summary>
    ~SecretBuffer()
    {
        DisposeCore(fromFinalizer: true);
    }

    /// <summary>
    /// Zeroes out the underlying rented memory buffer, returns it to <see cref="ArrayPool{T}.Shared"/>,
    /// and advances <see cref="CryptographicKey.InvalidationEpoch"/>.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times (or calling it on <see cref="Empty"/>) is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        DisposeCore(fromFinalizer: false);
        GC.SuppressFinalize(this);
    }

    internal void DisposeCore(bool fromFinalizer)
    {
        if (_isEmptySentinel)
        {
            return;
        }

        _disposed = true;
        var buffer = Interlocked.Exchange(ref _rentedBuffer, null);
        if (buffer is null)
        {
            return;
        }

        try
        {
            if (buffer.Length > 0)
            {
                CryptographicOperations.ZeroMemory(buffer);
                if (!fromFinalizer)
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }
        }
        finally
        {
            CryptographicKey.BumpInvalidationEpoch();
        }
    }

    /// <inheritdoc />
    public override string ToString() => "[REDACTED SECRET BUFFER]";
}
