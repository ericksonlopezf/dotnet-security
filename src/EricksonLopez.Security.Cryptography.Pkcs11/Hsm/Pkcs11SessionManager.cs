// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Hsm;

using System;
using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;

/// <summary>
/// Encapsulates and manages the lifecycle of a PKCS#11 cryptographic session.
/// </summary>
/// <remarks>
/// Ensures thread-safe serialized Cryptoki access, PIN buffer zeroization, and idempotent session teardown.
/// </remarks>
public sealed unsafe class Pkcs11SessionManager : IDisposable
{
    private const int MaxPinCharLength = 1024;

    private readonly Pkcs11NativeLibrary _lib;
    private readonly CULong _sessionId;
    private bool _isLoggedIn;
    private int _disposed;

    /// <summary>
    /// Gets the synchronization lock for serializing operations across this session.
    /// </summary>
    public Lock SyncLock { get; } = new();

    private Pkcs11SessionManager(Pkcs11NativeLibrary lib, CULong sessionId)
    {
        _lib = lib;
        _sessionId = sessionId;
    }

    /// <summary>
    /// Gets the underlying unmanaged PKCS#11 session handle.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    public CULong SessionId
    {
        get
        {
            ThrowIfDisposed();
            return _sessionId;
        }
    }

    internal Pkcs11NativeLibrary Library
    {
        get
        {
            ThrowIfDisposed();
            return _lib;
        }
    }

    /// <summary>
    /// Opens a new serial read/write session on the specified slot using the provided native library.
    /// </summary>
    /// <param name="lib">The loaded PKCS#11 native library containing the Cryptoki function pointers.</param>
    /// <param name="slotId">The cryptographic slot identifier where the session will be opened.</param>
    /// <returns>A successful <see cref="Result{T}"/> containing the initialized <see cref="Pkcs11SessionManager"/>, or an error if session creation fails.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="lib"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="lib"/> has been disposed.</exception>
    public static Result<Pkcs11SessionManager> OpenSession(Pkcs11NativeLibrary lib, uint slotId) =>
        OpenSession(lib, new CULong(slotId));

    /// <summary>
    /// Opens a new serial read/write session on the specified slot using the provided native library.
    /// </summary>
    /// <param name="lib">The loaded PKCS#11 native library containing the Cryptoki function pointers.</param>
    /// <param name="slotId">The native-width cryptographic slot identifier where the session will be opened.</param>
    /// <returns>A successful <see cref="Result{T}"/> containing the initialized <see cref="Pkcs11SessionManager"/>, or an error if session creation fails.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="lib"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="lib"/> has been disposed.</exception>
    public static Result<Pkcs11SessionManager> OpenSession(Pkcs11NativeLibrary lib, CULong slotId)
    {
        ArgumentNullException.ThrowIfNull(lib);

        if (lib.C_OpenSession == null)
        {
            return Result<Pkcs11SessionManager>.Failure(SecurityError.EncryptionFailed("PKCS#11 library does not export C_OpenSession."));
        }

        CULong sessionId = default;
        var flags = new CULong(Pkcs11Constants.CKF_SERIAL_SESSION | Pkcs11Constants.CKF_RW_SESSION);
        var rv = lib.C_OpenSession(slotId, flags, IntPtr.Zero, IntPtr.Zero, &sessionId);

        if (rv.Value != Pkcs11Constants.CKR_OK)
        {
            return Result<Pkcs11SessionManager>.Failure(SecurityError.EncryptionFailed($"Failed to open PKCS#11 session. RV: 0x{rv.Value:X}"));
        }

        return Result<Pkcs11SessionManager>.Success(new Pkcs11SessionManager(lib, sessionId));
    }

    /// <summary>
    /// Authenticates a normal user to the HSM slot using a string PIN, deterministically scrubbing transient UTF-8 PIN bytes.
    /// </summary>
    /// <param name="userPin">The user PIN string.</param>
    /// <returns>A successful <see cref="Result"/> if authentication succeeds; otherwise, an error indicating login failure.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="userPin"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException">The session or native library has been disposed.</exception>
    public Result Login(string userPin)
    {
        ArgumentNullException.ThrowIfNull(userPin);
        return Login(userPin.AsSpan());
    }

    /// <summary>
    /// Authenticates a normal user to the HSM slot using a character span PIN, encoding directly into a transient buffer
    /// that is scrubbed via <see cref="CryptographicOperations.ZeroMemory"/> before returning.
    /// </summary>
    /// <param name="userPin">The character span representing the user PIN.</param>
    /// <returns>A successful <see cref="Result"/> if authentication succeeds; otherwise, an error indicating login failure.</returns>
    /// <exception cref="ObjectDisposedException">The session or native library has been disposed.</exception>
    public Result Login(ReadOnlySpan<char> userPin)
    {
        ThrowIfDisposed();
        _lib.ThrowIfDisposed();

        if (userPin.Length > MaxPinCharLength)
        {
            return Result.Failure(SecurityError.PayloadTooLarge("HSM PIN exceeds maximum permitted length."));
        }

        var maxByteCount = Encoding.UTF8.GetMaxByteCount(userPin.Length);
        byte[]? rented = null;
        Span<byte> utf8Buffer = maxByteCount <= 256
            ? stackalloc byte[256]
            : (rented = ArrayPool<byte>.Shared.Rent(maxByteCount));

        try
        {
            var written = Encoding.UTF8.GetBytes(userPin, utf8Buffer);
            return Login(utf8Buffer[..written]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8Buffer);
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    /// <summary>
    /// Authenticates a normal user to the HSM slot using the provided UTF-8 or raw PIN bytes.
    /// </summary>
    /// <param name="pin">The UTF-8 or raw byte sequence representing the user PIN.</param>
    /// <returns>A successful <see cref="Result"/> if authentication succeeds; otherwise, an error indicating login failure.</returns>
    /// <exception cref="ObjectDisposedException">The session or native library has been disposed.</exception>
    public Result Login(ReadOnlySpan<byte> pin)
    {
        ThrowIfDisposed();
        _lib.ThrowIfDisposed();

        lock (SyncLock)
        {
            ThrowIfDisposed();

            if (_lib.C_Login == null)
            {
                return Result.Failure(SecurityError.EncryptionFailed("PKCS#11 library does not export C_Login."));
            }

            fixed (byte* pPin = pin)
            {
                var rv = _lib.C_Login(_sessionId, new CULong(Pkcs11Constants.CKU_USER), pPin, new CULong((nuint)pin.Length));

                if (rv.Value != Pkcs11Constants.CKR_OK && rv.Value != Pkcs11Constants.CKR_USER_ALREADY_LOGGED_IN)
                {
                    return Result.Failure(SecurityError.EncryptionFailed($"HSM Login failed. RV: 0x{rv.Value:X}"));
                }

                if (rv.Value == Pkcs11Constants.CKR_OK)
                {
                    _isLoggedIn = true;
                }

                return Result.Success();
            }
        }
    }

    internal void ThrowIfDisposed() =>
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Atomically logs out (if logged in) and closes the PKCS#11 session handle.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent; subsequent calls complete immediately without contacting the HSM.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            lock (SyncLock)
            {
                if (_isLoggedIn && _lib.C_Logout != null)
                {
                    _lib.C_Logout(_sessionId);
                }

                if (_sessionId.Value != 0 && _lib.C_CloseSession != null)
                {
                    _lib.C_CloseSession(_sessionId);
                }
            }
        }
    }
}
