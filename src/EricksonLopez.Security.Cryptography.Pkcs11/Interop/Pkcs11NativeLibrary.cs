// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

/// <summary>
/// Provides Native AOT compatible dynamic loading for PKCS#11 unmanaged libraries using unmanaged function pointers.
/// </summary>
public sealed unsafe class Pkcs11NativeLibrary : IDisposable
{
    private readonly IPkcs11DynamicLinker _linker;
    private readonly bool _ownsInitialization;
    private readonly delegate* unmanaged[Cdecl]<IntPtr, CULong> _cInitialize;
    private readonly delegate* unmanaged[Cdecl]<IntPtr, CULong> _cFinalize;
    private readonly delegate* unmanaged[Cdecl]<CULong, CULong, IntPtr, IntPtr, CULong*, CULong> _cOpenSession;
    private readonly delegate* unmanaged[Cdecl]<CULong, CULong> _cCloseSession;
    private readonly delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong> _cLogin;
    private readonly delegate* unmanaged[Cdecl]<CULong, CULong> _cLogout;
    private readonly delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> _cSignInit;
    private readonly delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong> _cSign;
    private readonly delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> _cVerifyInit;
    private readonly delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong, CULong> _cVerify;
    private readonly delegate* unmanaged[Cdecl]<CULong, CK_ATTRIBUTE*, CULong, CULong> _cFindObjectsInit;
    private readonly delegate* unmanaged[Cdecl]<CULong, CULong*, CULong, CULong*, CULong> _cFindObjects;
    private readonly delegate* unmanaged[Cdecl]<CULong, CULong> _cFindObjectsFinal;

    private IntPtr _handle;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="Pkcs11NativeLibrary"/> class by loading the native library at the specified absolute path and resolving entry points.
    /// </summary>
    /// <param name="libraryPath">The fully qualified absolute file path to the native PKCS#11 shared library.</param>
    /// <exception cref="ArgumentException"><paramref name="libraryPath"/> is null, whitespace, or not a fully qualified path.</exception>
    /// <exception cref="DllNotFoundException">The native library at <paramref name="libraryPath"/> could not be loaded.</exception>
    /// <exception cref="EntryPointNotFoundException">One or more required PKCS#11 function symbols were not exported by the library.</exception>
    /// <exception cref="InvalidOperationException"><c>C_Initialize</c> returned an unexpected PKCS#11 error code.</exception>
    public Pkcs11NativeLibrary(string libraryPath)
        : this(libraryPath, SystemPkcs11DynamicLinker.Instance)
    {
    }

    internal Pkcs11NativeLibrary(string libraryPath, IPkcs11DynamicLinker linker)
    {
        ArgumentNullException.ThrowIfNull(linker);
        ArgumentException.ThrowIfNullOrWhiteSpace(libraryPath);

        if (!Path.IsPathFullyQualified(libraryPath))
        {
            throw new ArgumentException(
                "PKCS#11 library path must be a fully qualified absolute path to prevent DLL search-order hijacking.",
                nameof(libraryPath));
        }

        _linker = linker;

        if (!_linker.TryLoad(libraryPath, out var handle) || handle == IntPtr.Zero)
        {
            throw new DllNotFoundException($"Failed to load PKCS#11 provider library at '{libraryPath}'.");
        }

        _handle = handle;

        try
        {
            _cInitialize = (delegate* unmanaged[Cdecl]<IntPtr, CULong>)GetExport(handle, "C_Initialize");
            _cFinalize = (delegate* unmanaged[Cdecl]<IntPtr, CULong>)GetExport(handle, "C_Finalize");
            _cOpenSession = (delegate* unmanaged[Cdecl]<CULong, CULong, IntPtr, IntPtr, CULong*, CULong>)GetExport(handle, "C_OpenSession");
            _cCloseSession = (delegate* unmanaged[Cdecl]<CULong, CULong>)GetExport(handle, "C_CloseSession");
            _cLogin = (delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong>)GetExport(handle, "C_Login");
            _cLogout = (delegate* unmanaged[Cdecl]<CULong, CULong>)GetExport(handle, "C_Logout");
            _cSignInit = (delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong>)GetExport(handle, "C_SignInit");
            _cSign = (delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong>)GetExport(handle, "C_Sign");
            _cVerifyInit = (delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong>)GetExport(handle, "C_VerifyInit");
            _cVerify = (delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong, CULong>)GetExport(handle, "C_Verify");
            _cFindObjectsInit = (delegate* unmanaged[Cdecl]<CULong, CK_ATTRIBUTE*, CULong, CULong>)GetExport(handle, "C_FindObjectsInit");
            _cFindObjects = (delegate* unmanaged[Cdecl]<CULong, CULong*, CULong, CULong*, CULong>)GetExport(handle, "C_FindObjects");
            _cFindObjectsFinal = (delegate* unmanaged[Cdecl]<CULong, CULong>)GetExport(handle, "C_FindObjectsFinal");

            var rv = InvokeInitializePlatformAbi(_cInitialize, OperatingSystem.IsWindows());
            if (rv.Value == Pkcs11Constants.CKR_OK)
            {
                _ownsInitialization = true;
            }
            else if (rv.Value == Pkcs11Constants.CKR_CRYPTOKI_ALREADY_INITIALIZED)
            {
                _ownsInitialization = false;
            }
            else
            {
                throw new InvalidOperationException($"PKCS#11 C_Initialize failed. RV: 0x{rv.Value:X}");
            }
        }
        catch
        {
            var leakedHandle = Interlocked.Exchange(ref _handle, IntPtr.Zero);
            if (leakedHandle != IntPtr.Zero)
            {
                _linker.Free(leakedHandle);
            }

            throw;
        }
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Pkcs11NativeLibrary"/> class with explicit unmanaged Cdecl function pointers for testing or static binding.
    /// </summary>
    /// <param name="initialize">Pointer to <c>C_Initialize</c>.</param>
    /// <param name="finalize">Pointer to <c>C_Finalize</c>.</param>
    /// <param name="openSession">Pointer to <c>C_OpenSession</c>.</param>
    /// <param name="closeSession">Pointer to <c>C_CloseSession</c>.</param>
    /// <param name="login">Pointer to <c>C_Login</c>.</param>
    /// <param name="logout">Pointer to <c>C_Logout</c>.</param>
    /// <param name="signInit">Pointer to <c>C_SignInit</c>.</param>
    /// <param name="sign">Pointer to <c>C_Sign</c>.</param>
    /// <param name="findObjectsInit">Optional pointer to <c>C_FindObjectsInit</c>.</param>
    /// <param name="findObjects">Optional pointer to <c>C_FindObjects</c>.</param>
    /// <param name="findObjectsFinal">Optional pointer to <c>C_FindObjectsFinal</c>.</param>
    /// <param name="verifyInit">Optional pointer to <c>C_VerifyInit</c>.</param>
    /// <param name="verify">Optional pointer to <c>C_Verify</c>.</param>
    public Pkcs11NativeLibrary(
        delegate* unmanaged[Cdecl]<IntPtr, CULong> initialize,
        delegate* unmanaged[Cdecl]<IntPtr, CULong> finalize,
        delegate* unmanaged[Cdecl]<CULong, CULong, IntPtr, IntPtr, CULong*, CULong> openSession,
        delegate* unmanaged[Cdecl]<CULong, CULong> closeSession,
        delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong> login,
        delegate* unmanaged[Cdecl]<CULong, CULong> logout,
        delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> signInit,
        delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong> sign,
        delegate* unmanaged[Cdecl]<CULong, CK_ATTRIBUTE*, CULong, CULong> findObjectsInit = null,
        delegate* unmanaged[Cdecl]<CULong, CULong*, CULong, CULong*, CULong> findObjects = null,
        delegate* unmanaged[Cdecl]<CULong, CULong> findObjectsFinal = null,
        delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> verifyInit = null,
        delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong, CULong> verify = null)
    {
        _linker = SystemPkcs11DynamicLinker.Instance;
        _handle = IntPtr.Zero;
        _ownsInitialization = false;
        _cInitialize = initialize;
        _cFinalize = finalize;
        _cOpenSession = openSession;
        _cCloseSession = closeSession;
        _cLogin = login;
        _cLogout = logout;
        _cSignInit = signInit;
        _cSign = sign;
        _cVerifyInit = verifyInit;
        _cVerify = verify;
        _cFindObjectsInit = findObjectsInit;
        _cFindObjects = findObjects;
        _cFindObjectsFinal = findObjectsFinal;
    }

    internal bool OwnsInitialization => _ownsInitialization;

    internal delegate* unmanaged[Cdecl]<IntPtr, CULong> C_Initialize
    {
        get { ThrowIfDisposed(); return _cInitialize; }
    }

    internal delegate* unmanaged[Cdecl]<IntPtr, CULong> C_Finalize
    {
        get { ThrowIfDisposed(); return _cFinalize; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CULong, IntPtr, IntPtr, CULong*, CULong> C_OpenSession
    {
        get { ThrowIfDisposed(); return _cOpenSession; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CULong> C_CloseSession
    {
        get { ThrowIfDisposed(); return _cCloseSession; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong> C_Login
    {
        get { ThrowIfDisposed(); return _cLogin; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CULong> C_Logout
    {
        get { ThrowIfDisposed(); return _cLogout; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> C_SignInit
    {
        get { ThrowIfDisposed(); return _cSignInit; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong> C_Sign
    {
        get { ThrowIfDisposed(); return _cSign; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> C_VerifyInit
    {
        get { ThrowIfDisposed(); return _cVerifyInit; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong, CULong> C_Verify
    {
        get { ThrowIfDisposed(); return _cVerify; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CK_ATTRIBUTE*, CULong, CULong> C_FindObjectsInit
    {
        get { ThrowIfDisposed(); return _cFindObjectsInit; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CULong*, CULong, CULong*, CULong> C_FindObjects
    {
        get { ThrowIfDisposed(); return _cFindObjects; }
    }

    internal delegate* unmanaged[Cdecl]<CULong, CULong> C_FindObjectsFinal
    {
        get { ThrowIfDisposed(); return _cFindObjectsFinal; }
    }

    internal void ThrowIfDisposed() =>
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    /// <summary>
    /// Atomically finalizes Cryptoki (only if initialized by this instance) and unloads the native module handle.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent; subsequent calls complete immediately without unloading again.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            var handle = Interlocked.Exchange(ref _handle, IntPtr.Zero);
            if (handle != IntPtr.Zero)
            {
                if (_ownsInitialization && _cFinalize != null)
                {
                    _cFinalize(IntPtr.Zero);
                }

                _linker.Free(handle);
            }
        }
    }

    internal static CULong InvokeInitializePlatformAbi(
        delegate* unmanaged[Cdecl]<IntPtr, CULong> cInitialize,
        bool useWindowsPackedAbi)
    {
        if (useWindowsPackedAbi)
        {
            var winInitArgs = new CK_C_INITIALIZE_ARGS { flags = new CULong(Pkcs11Constants.CKF_OS_LOCKING_OK) };
            return cInitialize((IntPtr)(&winInitArgs));
        }

        var unixInitArgs = new CK_C_INITIALIZE_ARGS_UNIX { flags = new CULong(Pkcs11Constants.CKF_OS_LOCKING_OK) };
        return cInitialize((IntPtr)(&unixInitArgs));
    }

    private IntPtr GetExport(IntPtr handle, string name)
    {
        if (_linker.TryGetExport(handle, name, out var address) && address != IntPtr.Zero)
        {
            return address;
        }

        throw new EntryPointNotFoundException($"The PKCS#11 library does not export the required function '{name}'.");
    }
}
