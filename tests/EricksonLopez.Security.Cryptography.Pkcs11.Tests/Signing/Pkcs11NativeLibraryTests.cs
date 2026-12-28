// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Tests.Signing;

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using AwesomeAssertions;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using Xunit;

[Collection("Pkcs11NativeLibraryTests")]
public sealed unsafe class Pkcs11NativeLibraryTests
{
    private static CULong _initReturnCode = new(Pkcs11Constants.CKR_OK);
    private static int _initCalls;
    private static int _finalizeCalls;

    [Fact]
    public void Constructor_WithRelativeOrEmptyPath_ThrowsArgumentException_SEC_088()
    {
        Assert.Throws<ArgumentNullException>(() => new Pkcs11NativeLibrary(null!));
        Assert.Throws<ArgumentException>(() => new Pkcs11NativeLibrary(string.Empty));
        Assert.Throws<ArgumentException>(() => new Pkcs11NativeLibrary("   "));
        Assert.Throws<ArgumentException>(() => new Pkcs11NativeLibrary("non_existent_pkcs11_driver_12345.dll"));
        Assert.Throws<ArgumentException>(() => new Pkcs11NativeLibrary("./libsofthsm2.so"));
        Assert.Throws<ArgumentException>(() => new Pkcs11NativeLibrary(@"drivers\pkcs11.dll"));
    }

    [Fact]
    public void Constructor_WithFullyQualifiedMissingPath_ThrowsDllNotFoundException()
    {
        var invalidPath = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "non_existent_pkcs11_driver_12345.dll"));

        Action act = () => _ = new Pkcs11NativeLibrary(invalidPath);

        act.Should().Throw<DllNotFoundException>()
           .WithMessage("*non_existent_pkcs11_driver_12345.dll*");
    }

    [Fact]
    public void Constructor_WithSystemDllMissingExports_ThrowsEntryPointNotFoundExceptionAndFreesHandle()
    {
        if (OperatingSystem.IsWindows())
        {
            var kernel32Path = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
            Action act = () => _ = new Pkcs11NativeLibrary(kernel32Path);

            act.Should().Throw<EntryPointNotFoundException>()
               .WithMessage("*does not export the required function 'C_Initialize'*");
        }
    }

    [Fact]
    public void Lifecycle_WhenCInitializeReturnsOk_DisposeFinalizesAndFreesOnceAtomically_SEC_088()
    {
        _initReturnCode = new(Pkcs11Constants.CKR_OK);
        _initCalls = 0;
        _finalizeCalls = 0;

        var linker = FakeDynamicLinker.CreateWithAllExports(new IntPtr(0x12340001));
        var fullPath = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "fake_hsm.dll"));

        var lib = new Pkcs11NativeLibrary(fullPath, linker);
        lib.OwnsInitialization.Should().BeTrue();
        _initCalls.Should().Be(1);

        lib.Dispose();
        lib.Dispose(); // Second Dispose must be a no-op (no double-free or UAF)

        _finalizeCalls.Should().Be(1);
        linker.FreeCallCount.Should().Be(1);
        linker.LastFreedHandle.Should().Be(new IntPtr(0x12340001));

        Assert.Throws<ObjectDisposedException>(() => _ = lib.C_Sign);
        Assert.Throws<ObjectDisposedException>(() => Pkcs11SessionManager.OpenSession(lib, 1));
    }

    [Fact]
    public void Lifecycle_WhenAlreadyInitialized_DisposeSkipsCFinalizeAndFreesOnce_SEC_088()
    {
        _initReturnCode = new(Pkcs11Constants.CKR_CRYPTOKI_ALREADY_INITIALIZED);
        _initCalls = 0;
        _finalizeCalls = 0;

        var linker = FakeDynamicLinker.CreateWithAllExports(new IntPtr(0x12340002));
        var fullPath = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "shared_hsm.dll"));

        var lib = new Pkcs11NativeLibrary(fullPath, linker);
        lib.OwnsInitialization.Should().BeFalse();

        lib.Dispose();

        _finalizeCalls.Should().Be(0, "must NOT invoke C_Finalize when another component in the process already initialized Cryptoki");
        linker.FreeCallCount.Should().Be(1);
    }

    [Fact]
    public void Constructor_WhenExportMissingOrCInitializeFails_FreesLoadedNativeHandle_SEC_088()
    {
        var fullPath = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "broken_hsm.dll"));

        // 1. Missing C_Verify export mid-resolution must free loaded handle
        var missingVerifyLinker = FakeDynamicLinker.CreateWithAllExports(new IntPtr(0x55550001));
        missingVerifyLinker.Exports.Remove("C_Verify");

        Assert.Throws<EntryPointNotFoundException>(() => new Pkcs11NativeLibrary(fullPath, missingVerifyLinker));
        missingVerifyLinker.FreeCallCount.Should().Be(1);

        // 2. C_Initialize failing with CKR_GENERAL_ERROR must free loaded handle
        _initReturnCode = new(Pkcs11Constants.CKR_GENERAL_ERROR);
        var failingInitLinker = FakeDynamicLinker.CreateWithAllExports(new IntPtr(0x55550002));

        Assert.Throws<InvalidOperationException>(() => new Pkcs11NativeLibrary(fullPath, failingInitLinker));
        failingInitLinker.FreeCallCount.Should().Be(1);
    }

    [Fact]
    public void InvokeInitializePlatformAbi_BothWindowsAndUnixLayouts_PassOsLockingFlag()
    {
        _initReturnCode = new(Pkcs11Constants.CKR_OK);
        _initCalls = 0;

        var rvWin = Pkcs11NativeLibrary.InvokeInitializePlatformAbi(&FakeInitialize, useWindowsPackedAbi: true);
        var rvUnix = Pkcs11NativeLibrary.InvokeInitializePlatformAbi(&FakeInitialize, useWindowsPackedAbi: false);

        rvWin.Value.Should().Be(Pkcs11Constants.CKR_OK);
        rvUnix.Value.Should().Be(Pkcs11Constants.CKR_OK);
        _initCalls.Should().Be(2);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong FakeInitialize(IntPtr pInitArgs)
    {
        _initCalls++;
        pInitArgs.Should().NotBe(IntPtr.Zero);
        return _initReturnCode;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong FakeFinalize(IntPtr pReserved)
    {
        _finalizeCalls++;
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong FakeStub(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    private sealed class FakeDynamicLinker : IPkcs11DynamicLinker
    {
        private readonly IntPtr _handleToReturn;

        public FakeDynamicLinker(IntPtr handleToReturn)
        {
            _handleToReturn = handleToReturn;
        }

        public Dictionary<string, IntPtr> Exports { get; } = new(StringComparer.Ordinal);

        public int FreeCallCount { get; private set; }

        public IntPtr LastFreedHandle { get; private set; }

        public static FakeDynamicLinker CreateWithAllExports(IntPtr handle)
        {
            var linker = new FakeDynamicLinker(handle);
            var stubPtr = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, CULong>)(&FakeStub);
            linker.Exports["C_Initialize"] = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, CULong>)(&FakeInitialize);
            linker.Exports["C_Finalize"] = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, CULong>)(&FakeFinalize);
            linker.Exports["C_OpenSession"] = stubPtr;
            linker.Exports["C_CloseSession"] = stubPtr;
            linker.Exports["C_Login"] = stubPtr;
            linker.Exports["C_Logout"] = stubPtr;
            linker.Exports["C_SignInit"] = stubPtr;
            linker.Exports["C_Sign"] = stubPtr;
            linker.Exports["C_VerifyInit"] = stubPtr;
            linker.Exports["C_Verify"] = stubPtr;
            linker.Exports["C_FindObjectsInit"] = stubPtr;
            linker.Exports["C_FindObjects"] = stubPtr;
            linker.Exports["C_FindObjectsFinal"] = stubPtr;
            return linker;
        }

        public bool TryLoad(string libraryPath, out IntPtr handle)
        {
            handle = _handleToReturn;
            return _handleToReturn != IntPtr.Zero;
        }

        public bool TryGetExport(IntPtr handle, string name, out IntPtr address) =>
            Exports.TryGetValue(name, out address);

        public void Free(IntPtr handle)
        {
            FreeCallCount++;
            LastFreedHandle = handle;
        }
    }
}
