// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;

/// <summary>
/// Abstracts OS dynamic library loading operations for PKCS#11 modules to enable deterministic lifecycle verification.
/// </summary>
internal interface IPkcs11DynamicLinker
{
    bool TryLoad(string libraryPath, out IntPtr handle);

    bool TryGetExport(IntPtr handle, string name, out IntPtr address);

    void Free(IntPtr handle);
}
