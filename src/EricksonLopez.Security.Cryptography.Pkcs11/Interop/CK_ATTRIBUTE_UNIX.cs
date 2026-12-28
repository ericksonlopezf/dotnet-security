// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.Runtime.InteropServices;

/// <summary>
/// Represents the Unix/POSIX naturally aligned PKCS#11 attribute structure (<c>CK_ATTRIBUTE</c> without <c>#pragma pack(1)</c>).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CK_ATTRIBUTE_UNIX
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
