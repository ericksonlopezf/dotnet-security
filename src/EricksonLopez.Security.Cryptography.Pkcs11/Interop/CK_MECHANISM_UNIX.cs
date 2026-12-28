// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.Runtime.InteropServices;

/// <summary>
/// Represents the Unix/POSIX naturally aligned PKCS#11 mechanism structure (<c>CK_MECHANISM</c> without <c>#pragma pack(1)</c>).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CK_MECHANISM_UNIX
{
    /// <summary>
    /// Gets or sets the mechanism type identifier.
    /// </summary>
    public CULong mechanism;

    /// <summary>
    /// Gets or sets a pointer to parameter data required by the mechanism, or <see cref="IntPtr.Zero"/> if none.
    /// </summary>
    public IntPtr pParameter;

    /// <summary>
    /// Gets or sets the length in bytes of the parameter data pointed to by <see cref="pParameter"/>.
    /// </summary>
    public CULong ulParameterLen;
}
