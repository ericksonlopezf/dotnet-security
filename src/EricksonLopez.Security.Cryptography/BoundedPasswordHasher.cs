// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Passwords;

/// <summary>
/// Decorates an <see cref="IPasswordHasher"/> (such as 64 MiB Argon2id) with a reference-counted <see cref="SemaphoreSlim"/> concurrency gate
/// to prevent container OOM kills, thread-pool starvation, and mid-flight semaphore disposal races under credential-stuffing bursts.
/// </summary>
public sealed class BoundedPasswordHasher : IAsyncPasswordHasher, IDisposable
{
    private readonly IPasswordHasher _inner;
    private readonly SemaphoreSlim _gate;
    private readonly TimeSpan _acquireTimeout;
    private readonly bool _ownsInner;
    private int _activeUsers = 1;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="BoundedPasswordHasher"/> class.
    /// </summary>
    /// <param name="inner">The inner KDF password hasher.</param>
    /// <param name="options">Optional concurrency options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inner"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><see cref="BoundedPasswordHasherOptions.MaxConcurrency"/> or <see cref="BoundedPasswordHasherOptions.AcquireTimeout"/> is non-positive.</exception>
    public BoundedPasswordHasher(
        IPasswordHasher inner,
        BoundedPasswordHasherOptions? options = null)
        : this(inner, options, ownsInner: false)
    {
    }

    internal BoundedPasswordHasher(
        IPasswordHasher inner,
        BoundedPasswordHasherOptions? options,
        bool ownsInner)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        var resolved = options ?? new BoundedPasswordHasherOptions();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(resolved.MaxConcurrency);
        if (resolved.AcquireTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "AcquireTimeout must be greater than zero.");
        }

        _gate = new SemaphoreSlim(resolved.MaxConcurrency, resolved.MaxConcurrency);
        _acquireTimeout = resolved.AcquireTimeout;
        _ownsInner = ownsInner;
    }

    /// <inheritdoc />
    public PasswordHashAlgorithm Algorithm => _inner.Algorithm;

    /// <summary>
    /// Gets the current number of available KDF execution slots.
    /// </summary>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    public int AvailableSlots
    {
        get
        {
            EnterOperation();
            try
            {
                return _gate.CurrentCount;
            }
            finally
            {
                ExitOperation();
            }
        }
    }

    /// <summary>
    /// Computes a salted password hash synchronously using the bounded concurrency gate.
    /// </summary>
    /// <param name="password">The plaintext password character span. Must not exceed 256 characters.</param>
    /// <returns>A standardized, self-describing password hash string.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="password"/> length exceeds 256 characters.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains invalid Unicode characters or embedded NUL characters.</exception>
    /// <exception cref="TimeoutException">Acquiring a concurrency slot timed out before <see cref="BoundedPasswordHasherOptions.AcquireTimeout"/> elapsed.</exception>
    public string HashPassword(ReadOnlySpan<char> password)
    {
        EnterOperation();
        try
        {
            if (!_gate.Wait(_acquireTimeout))
            {
                throw new TimeoutException("Password hashing concurrency gate timed out under heavy load.");
            }

            try
            {
                return _inner.HashPassword(password);
            }
            finally
            {
                _gate.Release();
            }
        }
        finally
        {
            ExitOperation();
        }
    }

    /// <summary>
    /// Computes a salted password hash synchronously using the bounded concurrency gate.
    /// </summary>
    /// <param name="password">The plaintext password string. Must not exceed 256 characters.</param>
    /// <returns>The encoded password hash.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="password"/> length exceeds 256 characters.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains invalid Unicode characters or embedded NUL characters.</exception>
    /// <exception cref="TimeoutException">Acquiring a concurrency slot timed out before <see cref="BoundedPasswordHasherOptions.AcquireTimeout"/> elapsed.</exception>
    public string HashPassword(string password)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(password);
        return HashPassword(password.AsSpan());
    }

    /// <summary>
    /// Asynchronously computes a cryptographically salted password hash while respecting the bounded concurrency gate.
    /// </summary>
    /// <param name="password">The plaintext password to hash. Must not exceed 256 characters.</param>
    /// <param name="ct">A token to monitor for cancellation requests during gate acquisition and execution.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the encoded password hash string.
    /// </returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="password"/> length exceeds 256 characters.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains invalid Unicode characters or embedded NUL characters.</exception>
    /// <exception cref="TimeoutException">Acquiring a concurrency slot timed out before <see cref="BoundedPasswordHasherOptions.AcquireTimeout"/> elapsed.</exception>
    /// <exception cref="OperationCanceledException">The operation was canceled via <paramref name="ct"/>.</exception>
    public async ValueTask<string> HashPasswordAsync(string password, CancellationToken ct = default)
    {
        EnterOperation();
        try
        {
            ArgumentNullException.ThrowIfNull(password);

            if (!await _gate.WaitAsync(_acquireTimeout, ct).ConfigureAwait(false))
            {
                throw new TimeoutException("Password hashing concurrency gate timed out under heavy load.");
            }

            try
            {
                return await Task.Run(() => _inner.HashPassword(password.AsSpan()), ct).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }
        finally
        {
            ExitOperation();
        }
    }

    /// <summary>
    /// Verifies a plaintext password against a stored hashed password using the bounded concurrency gate and constant-time evaluation.
    /// </summary>
    /// <param name="password">The candidate password character span to verify.</param>
    /// <param name="hashedPassword">The stored hashed password string to evaluate.</param>
    /// <returns>A <see cref="PasswordVerificationResult"/> indicating success, success with rehash required, or failure.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="TimeoutException">Acquiring a concurrency slot timed out before <see cref="BoundedPasswordHasherOptions.AcquireTimeout"/> elapsed.</exception>
    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        EnterOperation();
        try
        {
            if (!_gate.Wait(_acquireTimeout))
            {
                throw new TimeoutException("Password verification concurrency gate timed out under heavy load.");
            }

            try
            {
                return _inner.VerifyPassword(password, hashedPassword);
            }
            finally
            {
                _gate.Release();
            }
        }
        finally
        {
            ExitOperation();
        }
    }

    /// <summary>
    /// Verifies a plaintext password synchronously using the bounded concurrency gate.
    /// </summary>
    /// <param name="password">The candidate plaintext password.</param>
    /// <param name="hashedPassword">The stored password hash.</param>
    /// <returns>The <see cref="PasswordVerificationResult"/>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="TimeoutException">Acquiring a concurrency slot timed out before <see cref="BoundedPasswordHasherOptions.AcquireTimeout"/> elapsed.</exception>
    public PasswordVerificationResult VerifyPassword(string password, string hashedPassword)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(password);
        return VerifyPassword(password.AsSpan(), hashedPassword);
    }

    /// <summary>
    /// Asynchronously verifies a plaintext password against a stored password hash while respecting the bounded concurrency gate.
    /// </summary>
    /// <param name="password">The candidate plaintext password.</param>
    /// <param name="hashedPassword">The stored password hash string.</param>
    /// <param name="ct">A token to monitor for cancellation requests during gate acquisition and execution.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the <see cref="PasswordVerificationResult"/>.
    /// </returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> or <paramref name="hashedPassword"/> is <see langword="null"/>.</exception>
    /// <exception cref="TimeoutException">Acquiring a concurrency slot timed out before <see cref="BoundedPasswordHasherOptions.AcquireTimeout"/> elapsed.</exception>
    /// <exception cref="OperationCanceledException">The operation was canceled via <paramref name="ct"/>.</exception>
    public async ValueTask<PasswordVerificationResult> VerifyPasswordAsync(
        string password,
        string hashedPassword,
        CancellationToken ct = default)
    {
        EnterOperation();
        try
        {
            ArgumentNullException.ThrowIfNull(password);
            ArgumentNullException.ThrowIfNull(hashedPassword);

            if (!await _gate.WaitAsync(_acquireTimeout, ct).ConfigureAwait(false))
            {
                throw new TimeoutException("Password verification concurrency gate timed out under heavy load.");
            }

            try
            {
                return await Task.Run(() => _inner.VerifyPassword(password.AsSpan(), hashedPassword), ct).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }
        finally
        {
            ExitOperation();
        }
    }

    /// <summary>
    /// Determines whether the given stored password hash requires rehashing due to parameter updates or algorithm evolution.
    /// </summary>
    /// <param name="hashedPassword">The stored hash string to evaluate.</param>
    /// <returns><see langword="true"/> if the hash should be regenerated with current parameters; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    public bool NeedsRehash(string hashedPassword)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _inner.NeedsRehash(hashedPassword);
    }

    /// <summary>
    /// Marks this instance as disposed and releases the underlying concurrency semaphore (and inner hasher if owned)
    /// once all in-flight operations complete.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent; subsequent calls return immediately without effect.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        ExitOperation();
    }

    private void EnterOperation()
    {
        while (true)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            int current = Volatile.Read(ref _activeUsers);
            ObjectDisposedException.ThrowIf(current <= 0, this);

            if (Interlocked.CompareExchange(ref _activeUsers, current + 1, current) == current)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    ExitOperation();
                    throw new ObjectDisposedException(nameof(BoundedPasswordHasher));
                }

                return;
            }
        }
    }

    private void ExitOperation()
    {
        if (Interlocked.Decrement(ref _activeUsers) == 0)
        {
            _gate.Dispose();
            if (_ownsInner && _inner is IDisposable disposableInner)
            {
                disposableInner.Dispose();
            }
        }
    }
}
