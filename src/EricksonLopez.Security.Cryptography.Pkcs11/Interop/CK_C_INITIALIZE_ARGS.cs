// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

/// <summary>
/// Represents the initialization argument structure (<c>CK_C_INITIALIZE_ARGS</c>) using Windows Cryptoki 1-byte packing (<c>#pragma pack(push, cryptoki, 1)</c>).
/// </summary>
/// <remarks>
/// On Unix/POSIX platforms, the naturally aligned ABI layout (<c>CK_C_INITIALIZE_ARGS_UNIX</c>) is marshaled automatically at the native boundary.
/// <c>default(CK_C_INITIALIZE_ARGS)</c> has zeroed pointers and zero flags.
/// </remarks>
[SuppressMessage("Performance", "CA1815:Override equals and operator equals on value types", Justification = "Unmanaged C ABI interop blit structure.")]
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct CK_C_INITIALIZE_ARGS
{
    /// <summary>
    /// Gets or sets the unmanaged function pointer for creating a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr CreateMutex;

    /// <summary>
    /// Gets or sets the unmanaged function pointer for destroying a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr DestroyMutex;

    /// <summary>
    /// Gets or sets the unmanaged function pointer for locking a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr LockMutex;

    /// <summary>
    /// Gets or sets the unmanaged function pointer for unlocking a mutex, or <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr UnlockMutex;

    /// <summary>
    /// Gets or sets the flags specifying library initialization options (such as <see cref="Pkcs11Constants.CKF_OS_LOCKING_OK"/>).
    /// </summary>
    public CULong flags;

    /// <summary>
    /// Gets or sets the reserved pointer; must be <see cref="IntPtr.Zero"/>.
    /// </summary>
    public IntPtr pReserved;
}
