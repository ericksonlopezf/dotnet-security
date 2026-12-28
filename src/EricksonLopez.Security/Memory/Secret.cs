// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Memory;

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using System.Threading;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Represents a typed secret value wrapper implementing <see cref="ISecret{T}"/> that redacts sensitive values
/// in <see cref="ToString"/>, prevents accidental JSON serialization of <see cref="Value"/>, and performs
/// deterministic memory scrubbing on byte[], char[], and disposable inner values.
/// </summary>
/// <typeparam name="T">The underlying secret type.</typeparam>
[DebuggerDisplay("[REDACTED SECRET]")]
public sealed class Secret<T> : ISecret<T>
{
    private T? _value;
    private int _disposed;
    private readonly int _length;

    /// <inheritdoc />
    [JsonIgnore]
    public T Value
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _value!;
        }
    }

    /// <inheritdoc />
    public int Length
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _length;
        }
    }

    /// <inheritdoc />
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>
    /// Initializes a new instance of the <see cref="Secret{T}"/> class.
    /// </summary>
    /// <param name="value">The sensitive value.</param>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
    /// <remarks>
    /// <para>
    /// String limitation (SEC-GC-001): When <typeparamref name="T"/> is <see cref="string"/>,
    /// <see cref="Dispose"/> nullifies the reference but cannot perform <c>ZeroMemory</c> on the immutable
    /// string bytes in the managed GC heap. For cryptographic secrets that require deterministic
    /// zeroization, prefer <see cref="SecretBuffer"/> or <see cref="SecretBuffer.FromUtf8"/>.
    /// </para>
    /// </remarks>
    public Secret(T value)
    {
        if (value is null)
        {
            throw new ArgumentNullException(nameof(value));
        }

        _value = value;
        _length = value switch
        {
            string s => s.Length,
            byte[] b => b.Length,
            char[] c => c.Length,
            ISecret sec => sec.Length,
            _ => 1
        };
    }

    /// <summary>
    /// Finalizes an instance of the <see cref="Secret{T}"/> class.
    /// Ensures best-effort memory scrubbing of owned arrays if <see cref="Dispose"/> was not called explicitly.
    /// </summary>
    ~Secret()
    {
        DisposeCore(disposing: false);
    }

    /// <summary>
    /// Scrubs owned <c>byte[]</c> or <c>char[]</c> buffers (or disposes an underlying <see cref="IDisposable"/> value)
    /// and clears the stored secret reference.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        DisposeCore(disposing: true);
        GC.SuppressFinalize(this);
    }

    internal void DisposeCore(bool disposing = true)
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        var value = _value;
        _value = default;

        if (value is byte[] bytes)
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
        else if (value is char[] chars)
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(chars.AsSpan()));
        }
        else if (disposing && value is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }

    /// <inheritdoc />
    public override string ToString() => "[REDACTED SECRET]";
}
