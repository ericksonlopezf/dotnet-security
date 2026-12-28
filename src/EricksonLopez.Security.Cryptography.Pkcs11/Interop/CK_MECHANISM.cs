// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

/// <summary>
/// Represents a PKCS#11 mechanism structure (<c>CK_MECHANISM</c>) using Windows Cryptoki 1-byte packing (<c>#pragma pack(push, cryptoki, 1)</c>).
/// </summary>
/// <remarks>
/// On Unix/POSIX platforms, the naturally aligned ABI layout (<c>CK_MECHANISM_UNIX</c>) is marshaled automatically at the native boundary.
/// <c>default(CK_MECHANISM)</c> has zeroed mechanism identifier, pointer, and parameter length.
/// </remarks>
[SuppressMessage("Performance", "CA1815:Override equals and operator equals on value types", Justification = "Unmanaged C ABI interop blit structure.")]
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct CK_MECHANISM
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
