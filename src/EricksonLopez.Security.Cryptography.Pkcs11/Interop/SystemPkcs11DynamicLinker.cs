// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

using System;
using System.Runtime.InteropServices;

/// <summary>
/// Default OS dynamic linker backed by <see cref="NativeLibrary"/>.
/// </summary>
internal sealed class SystemPkcs11DynamicLinker : IPkcs11DynamicLinker
{
    public static readonly SystemPkcs11DynamicLinker Instance = new();

    private SystemPkcs11DynamicLinker()
    {
    }

    public bool TryLoad(string libraryPath, out IntPtr handle) =>
        NativeLibrary.TryLoad(libraryPath, out handle);

    public bool TryGetExport(IntPtr handle, string name, out IntPtr address) =>
        NativeLibrary.TryGetExport(handle, name, out address);

    public void Free(IntPtr handle) =>
        NativeLibrary.Free(handle);
}
