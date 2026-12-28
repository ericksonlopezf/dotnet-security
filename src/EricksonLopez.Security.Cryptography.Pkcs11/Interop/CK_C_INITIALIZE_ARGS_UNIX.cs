// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.Runtime.InteropServices;

/// <summary>
/// Represents the Unix/POSIX naturally aligned initialization argument structure (<c>CK_C_INITIALIZE_ARGS</c> without <c>#pragma pack(1)</c>).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CK_C_INITIALIZE_ARGS_UNIX
{
    /// <summary>
    /// Function pointer for creating a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr CreateMutex;

    /// <summary>
    /// Function pointer for destroying a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr DestroyMutex;

    /// <summary>
    /// Function pointer for locking a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr LockMutex;

    /// <summary>
    /// Function pointer for unlocking a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr UnlockMutex;

    /// <summary>
    /// Flags specifying library initialization options (<c>CKF_OS_LOCKING_OK</c>).
    /// </summary>
    public CULong flags;

    /// <summary>
    /// Reserved pointer; must be <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr pReserved;
}
