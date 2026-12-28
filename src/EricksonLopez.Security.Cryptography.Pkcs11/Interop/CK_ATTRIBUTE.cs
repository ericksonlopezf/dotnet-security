// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

/// <summary>
/// Represents a PKCS#11 attribute structure (<c>CK_ATTRIBUTE</c>) using Windows Cryptoki 1-byte packing (<c>#pragma pack(push, cryptoki, 1)</c>).
/// </summary>
/// <remarks>
/// On Unix/POSIX platforms, the naturally aligned ABI layout (<c>CK_ATTRIBUTE_UNIX</c>) is marshaled automatically at the native boundary.
/// <c>default(CK_ATTRIBUTE)</c> has zeroed fields (<see cref="IntPtr.Zero"/> pointer and zero length).
/// </remarks>
[SuppressMessage("Performance", "CA1815:Override equals and operator equals on value types", Justification = "Unmanaged C ABI interop blit structure.")]
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct CK_ATTRIBUTE
{
    /// <summary>
    /// Gets or sets the attribute type identifier (<c>CK_ATTRIBUTE_TYPE</c>).
    /// </summary>
    public CULong type;

    /// <summary>
    /// Gets or sets a pointer to the attribute value buffer.
    /// </summary>
    public IntPtr pValue;

    /// <summary>
    /// Gets or sets the length in bytes of the attribute value buffer.
    /// </summary>
    public CULong ulValueLen;
}
