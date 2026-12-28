// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Tests;

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using EricksonLopez.Security.Cryptography.Pkcs11.Signing;
using Xunit;

[Collection("Pkcs11GapClosure")]
public sealed unsafe class Pkcs11GapClosureMutationTests
{
    private static CULong _initReturn = new(Pkcs11Constants.CKR_OK);
    private static CULong _lastInitFlags;
    private static int _finalizeCount;
    private static int _logoutCount;
    private static int _closeSessionCount;
    private static CULong _findObjectsRv = new(Pkcs11Constants.CKR_OK);
    private static CULong _findObjectsCount = new(1);
    private static bool _expectWindowsAbi = true;
    private static bool _abiCheckFailed;
    private static CULong _querySignRv = new(Pkcs11Constants.CKR_OK);
    private static CULong _querySignLen = new(32);
    private static CULong _signRv = new(Pkcs11Constants.CKR_OK);
    private static CULong _signLen = new(32);
    private static int _drainSignCount;
    private static int _totalSignCalls;
    private static CULong _expectedMaxSignBuffer;

    public Pkcs11GapClosureMutationTests()
    {
        _initReturn = new(Pkcs11Constants.CKR_OK);
        _lastInitFlags = default;
        _finalizeCount = 0;
        _logoutCount = 0;
        _closeSessionCount = 0;
        _findObjectsRv = new(Pkcs11Constants.CKR_OK);
        _findObjectsCount = new(1);
        _expectWindowsAbi = true;
        _abiCheckFailed = false;
        _querySignRv = new(Pkcs11Constants.CKR_OK);
        _querySignLen = new(32);
        _signRv = new(Pkcs11Constants.CKR_OK);
        _signLen = new(32);
        _drainSignCount = 0;
        _totalSignCalls = 0;
        _expectedMaxSignBuffer = default;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubInit(IntPtr pArgs)
    {
        if (pArgs != IntPtr.Zero)
        {
            _lastInitFlags = ((CK_C_INITIALIZE_ARGS*)pArgs)->flags;
        }

        return _initReturn;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubFinalize(IntPtr p)
    {
        Interlocked.Increment(ref _finalizeCount);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubOpenSession(CULong slot, CULong flags, IntPtr p1, IntPtr p2, CULong* pSession)
    {
        if (pSession != null)
        {
            *pSession = new CULong(55);
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubCloseSession(CULong session)
    {
        Interlocked.Increment(ref _closeSessionCount);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubLogin(CULong session, CULong userType, byte* pPin, CULong pinLen) =>
        new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubLogout(CULong session)
    {
        Interlocked.Increment(ref _logoutCount);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubFindObjectsInit(CULong session, CK_ATTRIBUTE* pTemplate, CULong count)
    {
        if (count.Value != 2 || pTemplate == null)
        {
            _abiCheckFailed = true;
            return new(Pkcs11Constants.CKR_ARGUMENTS_BAD);
        }

        if (_expectWindowsAbi)
        {
            if (pTemplate[0].type.Value != Pkcs11Constants.CKA_CLASS ||
                pTemplate[0].pValue == IntPtr.Zero ||
                pTemplate[0].ulValueLen.Value != (uint)sizeof(CULong) ||
                pTemplate[1].type.Value != Pkcs11Constants.CKA_LABEL)
            {
                _abiCheckFailed = true;
            }
        }
        else
        {
            var unix = (CK_ATTRIBUTE_UNIX*)pTemplate;
            if (unix[0].type.Value != Pkcs11Constants.CKA_CLASS ||
                unix[0].pValue == IntPtr.Zero ||
                unix[0].ulValueLen.Value != (uint)sizeof(CULong) ||
                unix[1].type.Value != Pkcs11Constants.CKA_LABEL)
            {
                _abiCheckFailed = true;
            }
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubFindObjects(CULong session, CULong* phObject, CULong maxCount, CULong* pulObjectCount)
    {
        if (_findObjectsRv.Value != Pkcs11Constants.CKR_OK)
        {
            return _findObjectsRv;
        }

        if (pulObjectCount != null)
        {
            *pulObjectCount = _findObjectsCount;
        }

        if (phObject != null && _findObjectsCount.Value > 0)
        {
            phObject[0] = new CULong(101);
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubFindObjectsFinal(CULong session) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubSignInit(CULong session, CK_MECHANISM* pMech, CULong keyHandle) =>
        new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubSign(CULong session, byte* pData, CULong dataLen, byte* pSig, CULong* pSigLen)
    {
        Interlocked.Increment(ref _totalSignCalls);
        if (pSig == null)
        {
            if (_querySignRv.Value == Pkcs11Constants.CKR_OK && pSigLen != null)
            {
                *pSigLen = _querySignLen;
            }

            return _querySignRv;
        }

        if (_expectedMaxSignBuffer.Value > 0 && pSigLen != null && pSigLen->Value != _expectedMaxSignBuffer.Value)
        {
            return new(Pkcs11Constants.CKR_BUFFER_TOO_SMALL);
        }

        Interlocked.Increment(ref _drainSignCount);

        if (_signRv.Value != Pkcs11Constants.CKR_OK)
        {
            if (_signRv.Value == Pkcs11Constants.CKR_BUFFER_TOO_SMALL && pSigLen != null)
            {
                *pSigLen = _signLen;
            }

            return _signRv;
        }

        if (pSigLen != null)
        {
            *pSigLen = _signLen;
            if (_signLen.Value <= 2048)
            {
                pSig[0] = 0x42;
            }
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubVerifyInit(CULong session, CK_MECHANISM* pMech, CULong keyHandle) =>
        new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong StubVerify(CULong session, byte* pData, CULong dataLen, byte* pSig, CULong sigLen) =>
        new(Pkcs11Constants.CKR_OK);

    private sealed class StubLinker : IPkcs11DynamicLinker
    {
        public bool LoadResult { get; set; } = true;
        public IntPtr LoadHandle { get; set; } = new(0x1234);
        public string? ZeroExportName { get; set; }
        public int FreeCount { get; private set; }
        private readonly Dictionary<string, IntPtr> _exports = new(StringComparer.Ordinal)
        {
            ["C_Initialize"] = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, CULong>)&StubInit,
            ["C_Finalize"] = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, CULong>)&StubFinalize,
            ["C_OpenSession"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CULong, IntPtr, IntPtr, CULong*, CULong>)&StubOpenSession,
            ["C_CloseSession"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CULong>)&StubCloseSession,
            ["C_Login"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong>)&StubLogin,
            ["C_Logout"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CULong>)&StubLogout,
            ["C_SignInit"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong>)&StubSignInit,
            ["C_Sign"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong>)&StubSign,
            ["C_VerifyInit"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong>)&StubVerifyInit,
            ["C_Verify"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong, CULong>)&StubVerify,
            ["C_FindObjectsInit"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CK_ATTRIBUTE*, CULong, CULong>)&StubFindObjectsInit,
            ["C_FindObjects"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CULong*, CULong, CULong*, CULong>)&StubFindObjects,
            ["C_FindObjectsFinal"] = (IntPtr)(delegate* unmanaged[Cdecl]<CULong, CULong>)&StubFindObjectsFinal,
        };

        public bool TryLoad(string path, out IntPtr handle)
        {
            handle = LoadHandle;
            return LoadResult;
        }

        public bool TryGetExport(IntPtr handle, string name, out IntPtr address)
        {
            if (string.Equals(name, ZeroExportName, StringComparison.Ordinal))
            {
                address = IntPtr.Zero;
                return true;
            }

            return _exports.TryGetValue(name, out address);
        }

        public void Free(IntPtr handle) => FreeCount++;
    }

    private static Pkcs11NativeLibrary CreateStubLib() => new(
        initialize: &StubInit,
        finalize: &StubFinalize,
        openSession: &StubOpenSession,
        closeSession: &StubCloseSession,
        login: &StubLogin,
        logout: &StubLogout,
        signInit: &StubSignInit,
        sign: &StubSign,
        findObjectsInit: &StubFindObjectsInit,
        findObjects: &StubFindObjects,
        findObjectsFinal: &StubFindObjectsFinal,
        verifyInit: &StubVerifyInit,
        verify: &StubVerify);

    [Fact]
    public void Pkcs11NativeLibrary_GuardsAbiPropertiesAndDisposal_KillMutants()
    {
        var linker = new StubLinker();
        var absPath = OperatingSystem.IsWindows() ? @"C:\fake\pkcs11.dll" : "/fake/pkcs11.so";

        // Null path -> ArgumentNullException, null linker, whitespace path, relative path message
        Assert.Throws<ArgumentNullException>(() => new Pkcs11NativeLibrary(null!, linker));
        Assert.Throws<ArgumentNullException>(() => new Pkcs11NativeLibrary(absPath, null!));
        Assert.Throws<ArgumentException>(() => new Pkcs11NativeLibrary("   ", linker))
            .Message.Should().NotContain("fully qualified");
        var relEx = Assert.Throws<ArgumentException>(() => new Pkcs11NativeLibrary("relative.dll", linker));
        relEx.Message.Should().Contain("fully qualified absolute path");

        // TryLoad returns true with IntPtr.Zero -> DllNotFoundException (not EntryPointNotFound)
        linker.LoadResult = true;
        linker.LoadHandle = IntPtr.Zero;
        Assert.Throws<DllNotFoundException>(() => new Pkcs11NativeLibrary(absPath, linker));

        // TryGetExport returns true with IntPtr.Zero -> EntryPointNotFoundException
        linker.LoadHandle = new IntPtr(0x5555);
        linker.ZeroExportName = "C_Sign";
        Assert.Throws<EntryPointNotFoundException>(() => new Pkcs11NativeLibrary(absPath, linker))
            .Message.Should().Contain("C_Sign");
        linker.ZeroExportName = null;

        // C_Initialize error code included in InvalidOperationException message
        _initReturn = new(0x00001234u);
        var initEx = Assert.Throws<InvalidOperationException>(() => new Pkcs11NativeLibrary(absPath, linker));
        initEx.Message.Should().Contain("0x1234");
        _initReturn = new(Pkcs11Constants.CKR_OK);

        // InvokeInitializePlatformAbi sets CKF_OS_LOCKING_OK for both Windows and Unix
        _lastInitFlags = default;
        Pkcs11NativeLibrary.InvokeInitializePlatformAbi(&StubInit, useWindowsPackedAbi: true).Value.Should().Be(Pkcs11Constants.CKR_OK);
        _lastInitFlags.Value.Should().Be(Pkcs11Constants.CKF_OS_LOCKING_OK);

        _lastInitFlags = default;
        Pkcs11NativeLibrary.InvokeInitializePlatformAbi(&StubInit, useWindowsPackedAbi: false).Value.Should().Be(Pkcs11Constants.CKR_OK);
        _lastInitFlags.Value.Should().Be(Pkcs11Constants.CKF_OS_LOCKING_OK);

        // Owning instance calls C_Finalize and Free strictly once across repeated Dispose()
        int baselineFree = linker.FreeCount;
        using (var ownedLib = new Pkcs11NativeLibrary(absPath, linker))
        {
            ownedLib.OwnsInitialization.Should().BeTrue();
            ownedLib.Dispose();
            ownedLib.Dispose();
        }

        _finalizeCount.Should().Be(1);
        linker.FreeCount.Should().Be(baselineFree + 1);

        // Internal stub ctor does NOT own initialization; all 12 function pointer getters throw ObjectDisposedException after Dispose
        var stubLib = CreateStubLib();
        stubLib.OwnsInitialization.Should().BeFalse();
        stubLib.Dispose();
        stubLib.Dispose();
        _finalizeCount.Should().Be(1);

        static void AssertDisposed(Action act) => Assert.Throws<ObjectDisposedException>(act);
        AssertDisposed(() => { _ = stubLib.C_Initialize; });
        AssertDisposed(() => { _ = stubLib.C_Finalize; });
        AssertDisposed(() => { _ = stubLib.C_OpenSession; });
        AssertDisposed(() => { _ = stubLib.C_CloseSession; });
        AssertDisposed(() => { _ = stubLib.C_Login; });
        AssertDisposed(() => { _ = stubLib.C_Logout; });
        AssertDisposed(() => { _ = stubLib.C_SignInit; });
        AssertDisposed(() => { _ = stubLib.C_VerifyInit; });
        AssertDisposed(() => { _ = stubLib.C_Verify; });
        AssertDisposed(() => { _ = stubLib.C_FindObjectsInit; });
        AssertDisposed(() => { _ = stubLib.C_FindObjects; });
        AssertDisposed(() => { _ = stubLib.C_FindObjectsFinal; });
    }

    [Fact]
    public void Pkcs11SessionManager_GuardsPinLimitsLockRaceAndDispose_KillMutants()
    {
        using var lib = CreateStubLib();
        using var disposedLib = CreateStubLib();
        disposedLib.Dispose();

        Assert.Throws<ArgumentNullException>(() => Pkcs11SessionManager.OpenSession(null!, 0u));
        Assert.Throws<ObjectDisposedException>(() => Pkcs11SessionManager.OpenSession(disposedLib, 0u));

        // Login with PIN == 1024 succeeds (kills > vs >=), 1025 fails PayloadTooLarge
        using var session = Pkcs11SessionManager.OpenSession(lib, 0u).Value;
        session.Login(new string('x', 1024).AsSpan()).IsSuccess.Should().BeTrue();
        session.Login(new string('x', 1025).AsSpan()).Error.Code.Should().Be("Security.PayloadTooLarge");

        // Dispose twice logs out and closes strictly once
        session.Dispose();
        session.Dispose();
        _logoutCount.Should().Be(1);
        _closeSessionCount.Should().Be(1);

        // Post-dispose Library, Login(char) even with >1024 length, Login(byte) before acquiring lock throw ObjectDisposedException
        Assert.Throws<ObjectDisposedException>(() => _ = session.Library);
        Assert.Throws<ObjectDisposedException>(() => session.Login("1234".AsSpan()));
        Assert.Throws<ObjectDisposedException>(() => session.Login(new string('x', 1025).AsSpan()));
        Assert.Throws<ObjectDisposedException>(() => session.Login("1234"u8));
        AssertThrowsWithoutAcquiringLock(session.SyncLock, () => session.Login("1234"u8));

        // Session referencing a separately disposed library throws ObjectDisposedException (kills L122 & L159!)
        var libForDisposing = CreateStubLib();
        var orphanSession = Pkcs11SessionManager.OpenSession(libForDisposing, 0u).Value;
        libForDisposing.Dispose();
        Assert.Throws<ObjectDisposedException>(() => orphanSession.Login("1234".AsSpan()));
        Assert.Throws<ObjectDisposedException>(() => orphanSession.Login(new string('x', 1025).AsSpan()));
        Assert.Throws<ObjectDisposedException>(() => orphanSession.Login("1234"u8));
        AssertThrowsWithoutAcquiringLock(orphanSession.SyncLock, () => orphanSession.Login("1234"u8));

        // Lock-race inside Login(ReadOnlySpan<byte>) checks ThrowIfDisposed after acquiring SyncLock (kills L163 & L164!)
        using var raceLib1 = CreateStubLib();
        using var raceSess1 = Pkcs11SessionManager.OpenSession(raceLib1, 0u).Value;
        RunAfterLockDisposal(raceSess1.SyncLock, () => raceSess1.Dispose(), () => raceSess1.Login("1234"u8));

        using var raceLib2 = CreateStubLib();
        var raceSess2 = Pkcs11SessionManager.OpenSession(raceLib2, 0u).Value;
        RunAfterLockDisposal(raceSess2.SyncLock, () => raceLib2.Dispose(), () => raceSess2.Login("1234"u8));
    }

    [Fact]
    public void Pkcs11DigitalSignatureEngine_GuardsZeroingBoundsAbiAndRaces_KillMutants()
    {
        using var lib = CreateStubLib();
        using var session = Pkcs11SessionManager.OpenSession(lib, 0u).Value;

        Assert.Throws<ArgumentNullException>(() => new Pkcs11DigitalSignatureEngine(null!));
        Assert.Throws<ArgumentNullException>(() => new Pkcs11DigitalSignatureEngine(null!, session));
        Assert.Throws<ArgumentNullException>(() => new Pkcs11DigitalSignatureEngine(lib, null!));

        // Default single-arg constructor disables numeric handle fallback
        _findObjectsCount = new(0);
        var defaultEngine = new Pkcs11DigitalSignatureEngine(session);
        defaultEngine.Sign("hi"u8, new KeyIdentifier("42"), new byte[64], out _).Error.Code.Should().Be("Security.KeyNotFound");
        _findObjectsCount = new(1);

        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        // Pre-filled 0xAA destination must be zeroed on ALL failure paths
        var dest = new byte[64];
        void ResetDest() => Array.Fill(dest, (byte)0xAA);

        // Step 1 rvQuery failure -> zeroed
        ResetDest();
        _querySignRv = new(0x00000030u); // CKR_DEVICE_ERROR
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).IsFailure.Should().BeTrue();
        dest.Should().OnlyContain(b => b == 0);

        // queriedLen > 2048 -> zeroed
        ResetDest();
        _querySignRv = new(Pkcs11Constants.CKR_OK);
        _querySignLen = new(2049);
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).Error.Code.Should().Be("Security.PayloadTooLarge");
        dest.Should().OnlyContain(b => b == 0);

        // queriedLen > dest.Length -> DrainActiveSignOperation called & dest zeroed
        ResetDest();
        _querySignLen = new(128);
        _drainSignCount = 0;
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).Error.Code.Should().Be("Security.BufferTooSmall");
        _drainSignCount.Should().Be(1);
        dest.Should().OnlyContain(b => b == 0);

        // Step 2 CKR_BUFFER_TOO_SMALL with sigLen == 0 does NOT drain (_totalSignCalls == 2 vs 3) & zeroes dest
        ResetDest();
        _querySignLen = new(32);
        _signRv = new(Pkcs11Constants.CKR_BUFFER_TOO_SMALL);
        _signLen = new(0);
        _drainSignCount = 0;
        _totalSignCalls = 0;
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).Error.Code.Should().Be("Security.BufferTooSmall");
        _drainSignCount.Should().Be(1);
        _totalSignCalls.Should().Be(2);
        dest.Should().OnlyContain(b => b == 0);

        // Step 2 CKR_BUFFER_TOO_SMALL with sigLen == 2048 DOES drain (2 non-null calls) & zeroes dest
        ResetDest();
        _signLen = new(2048);
        _drainSignCount = 0;
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).Error.Code.Should().Be("Security.BufferTooSmall");
        _drainSignCount.Should().Be(2);
        dest.Should().OnlyContain(b => b == 0);

        // Step 2 rvSign != CKR_OK -> zeroes dest
        ResetDest();
        _signRv = new(0x00000006u); // CKR_FUNCTION_FAILED
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).IsFailure.Should().BeTrue();
        dest.Should().OnlyContain(b => b == 0);

        // Step 2 sigLen > dest.Length -> zeroes dest
        ResetDest();
        _signRv = new(Pkcs11Constants.CKR_OK);
        _signLen = new(128);
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).Error.Code.Should().Be("Security.EncryptionFailed");
        dest.Should().OnlyContain(b => b == 0);

        // Exact MaxSignatureLengthBytes (2048) succeeds (kills >= 2048 on L137 and L179)
        var maxDest = new byte[2048];
        _querySignLen = new(2048);
        _signLen = new(2048);
        engine.Sign("hi"u8, new KeyIdentifier("k"), maxDest, out int maxWritten).IsSuccess.Should().BeTrue();
        maxWritten.Should().Be(2048);
        _querySignLen = new(32);
        _signLen = new(32);

        // FindObjects error description includes hex RV
        _findObjectsRv = new(0x00005555u);
        engine.Sign("hi"u8, new KeyIdentifier("k"), dest, out _).Error.Description.Should().Contain("0x5555");
        _findObjectsRv = new(Pkcs11Constants.CKR_OK);

        // Windows packed vs Unix naturally-aligned FindObjectsInit ABI verification
        _expectWindowsAbi = true;
        _abiCheckFailed = false;
        new Pkcs11DigitalSignatureEngine(lib, session, allowNumericHandleFallback: false, useWindowsPackedAbi: true)
            .Verify("hi"u8, new byte[32], new KeyIdentifier("k")).IsSuccess.Should().BeTrue();
        _abiCheckFailed.Should().BeFalse();

        _expectWindowsAbi = false;
        _abiCheckFailed = false;
        new Pkcs11DigitalSignatureEngine(lib, session, allowNumericHandleFallback: false, useWindowsPackedAbi: false)
            .Verify("hi"u8, new byte[32], new KeyIdentifier("k")).IsSuccess.Should().BeTrue();
        _abiCheckFailed.Should().BeFalse();
        _expectWindowsAbi = true;

        // Disposed session & disposed lib checks (outer BEFORE acquiring SyncLock!) using default(KeyIdentifier)
        using var sessForDispose = Pkcs11SessionManager.OpenSession(lib, 0u).Value;
        var engSess = new Pkcs11DigitalSignatureEngine(lib, sessForDispose);
        sessForDispose.Dispose();
        Assert.Throws<ObjectDisposedException>(() => engSess.Sign("hi"u8, default, new byte[64], out _));
        Assert.Throws<ObjectDisposedException>(() => engSess.Verify("hi"u8, new byte[64], default));
        AssertThrowsWithoutAcquiringLock(sessForDispose.SyncLock, () => engSess.Sign("hi"u8, default, new byte[64], out _));
        AssertThrowsWithoutAcquiringLock(sessForDispose.SyncLock, () => engSess.Verify("hi"u8, new byte[64], default));

        var libForDispose = CreateStubLib();
        var sess2 = Pkcs11SessionManager.OpenSession(libForDispose, 0u).Value;
        var engLib = new Pkcs11DigitalSignatureEngine(libForDispose, sess2);
        libForDispose.Dispose();
        Assert.Throws<ObjectDisposedException>(() => engLib.Sign("hi"u8, default, new byte[64], out _));
        Assert.Throws<ObjectDisposedException>(() => engLib.Verify("hi"u8, new byte[64], default));
        AssertThrowsWithoutAcquiringLock(sess2.SyncLock, () => engLib.Sign("hi"u8, default, new byte[64], out _));
        AssertThrowsWithoutAcquiringLock(sess2.SyncLock, () => engLib.Verify("hi"u8, new byte[64], default));

        // Lock-race checks for Sign (L102, L103) and Verify (L200, L201) with default(KeyIdentifier)
        using var rLib1 = CreateStubLib();
        using var rSess1 = Pkcs11SessionManager.OpenSession(rLib1, 0u).Value;
        var rEng1 = new Pkcs11DigitalSignatureEngine(rLib1, rSess1);
        RunAfterLockDisposal(rSess1.SyncLock, () => rSess1.Dispose(), () => rEng1.Sign("hi"u8, default, new byte[64], out _));

        using var rLib2 = CreateStubLib();
        var rSess2 = Pkcs11SessionManager.OpenSession(rLib2, 0u).Value;
        var rEng2 = new Pkcs11DigitalSignatureEngine(rLib2, rSess2);
        RunAfterLockDisposal(rSess2.SyncLock, () => rLib2.Dispose(), () => rEng2.Sign("hi"u8, default, new byte[64], out _));

        using var rLib3 = CreateStubLib();
        using var rSess3 = Pkcs11SessionManager.OpenSession(rLib3, 0u).Value;
        var rEng3 = new Pkcs11DigitalSignatureEngine(rLib3, rSess3);
        RunAfterLockDisposal(rSess3.SyncLock, () => rSess3.Dispose(), () => rEng3.Verify("hi"u8, new byte[64], default));

        using var rLib4 = CreateStubLib();
        var rSess4 = Pkcs11SessionManager.OpenSession(rLib4, 0u).Value;
        var rEng4 = new Pkcs11DigitalSignatureEngine(rLib4, rSess4);
        RunAfterLockDisposal(rSess4.SyncLock, () => rLib4.Dispose(), () => rEng4.Verify("hi"u8, new byte[64], default));
    }

    [Fact]
    public void Pkcs11SessionRsa_GuardsOffsetsMessagesAndBufferSize_KillMutants()
    {
        using var lib = CreateStubLib();
        using var session = Pkcs11SessionManager.OpenSession(lib, 0u).Value;
        var keyId = new KeyIdentifier("rsa-key");

        using var swRsa2048 = RSA.Create(2048);
        var validParams = swRsa2048.ExportParameters(false);
        using var swRsa1024 = RSA.Create(1024);
        var smallParams = swRsa1024.ExportParameters(false);

        Assert.Throws<ArgumentNullException>(() => { _ = new Pkcs11SessionRsa(null!, keyId, default); });
        Assert.Throws<ArgumentException>(() => { _ = new Pkcs11SessionRsa(session, keyId, default); })
            .Message.Should().Contain("Public Modulus and Exponent are required");
        Assert.Throws<ArgumentOutOfRangeException>(() => { _ = new Pkcs11SessionRsa(session, keyId, smallParams); })
            .Message.Should().Contain("at least 2048 bits");

        using var rsa = new Pkcs11SessionRsa(session, keyId, validParams);
        Assert.Throws<CryptographicException>(() => rsa.ExportParameters(true))
            .Message.Should().Contain("non-exportable");
        Assert.Throws<NotSupportedException>(() => rsa.ImportParameters(validParams))
            .Message.Should().Contain("Cannot import");

        // Offset / count boundary checks & exact exception message (kills all L110 and L112 mutants!)
        var negOff = Assert.Throws<ArgumentOutOfRangeException>(() => rsa.SignData(new byte[4], -1, 1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        negOff.Message.Should().Contain("Offset and count must refer to a valid range");

        var negCnt = Assert.Throws<ArgumentOutOfRangeException>(() => rsa.SignData(new byte[4], 0, -1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        negCnt.Message.Should().Contain("Offset and count must refer to a valid range");

        var oob = Assert.Throws<ArgumentOutOfRangeException>(() => rsa.SignData(new byte[3], 2, 2, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        oob.Message.Should().Contain("Offset and count must refer to a valid range");

        var badAlg = Assert.Throws<CryptographicException>(() => rsa.SignData(new byte[4], 0, 4, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1));
        badAlg.Message.Should().Contain("supports SHA256 + Pkcs1 only");

        // Verify SignData passes exact 256-byte buffer (KeySizeValue / 8) and accepts count == 0, offset == Length
        _querySignLen = new(256);
        _signLen = new(256);
        _expectedMaxSignBuffer = new(256);
        rsa.SignData(new byte[1], 1, 0, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Length.Should().Be(256);
        rsa.SignData(Array.Empty<byte>(), 0, 0, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Length.Should().Be(256);
        _signLen = new(240);
        rsa.SignData(new byte[1], 0, 1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Length.Should().Be(240);
        _expectedMaxSignBuffer = default;
    }

    private static void RunAfterLockDisposal(Lock syncLock, Action disposeAction, Action blockedCall)
    {
        using var entered = new ManualResetEventSlim(false);
        Exception? caught = null;
        Thread? worker = null;
        syncLock.Enter();
        try
        {
            worker = new Thread(() =>
            {
                entered.Set();
                try
                {
                    blockedCall();
                }
                catch (Exception ex)
                {
                    caught = ex;
                }
            })
            {
                IsBackground = true
            };
            worker.Start();
            entered.Wait(TimeSpan.FromSeconds(5)).Should().BeTrue();
            SpinWait.SpinUntil(
                () => (worker.ThreadState & ThreadState.WaitSleepJoin) != 0,
                TimeSpan.FromSeconds(5)).Should().BeTrue();
            disposeAction();
        }
        finally
        {
            syncLock.Exit();
        }

        worker!.Join(TimeSpan.FromSeconds(5)).Should().BeTrue();
        caught.Should().BeOfType<ObjectDisposedException>();
    }

    private static void AssertThrowsWithoutAcquiringLock(Lock syncLock, Action call)
    {
        using var started = new ManualResetEventSlim(false);
        using var callDone = new ManualResetEventSlim(false);
        Exception? thrown = null;
        syncLock.Enter();
        try
        {
            var thread = new Thread(() =>
            {
                started.Set();
                try
                {
                    call();
                }
                catch (Exception ex)
                {
                    thrown = ex;
                }
                finally
                {
                    callDone.Set();
                }
            })
            {
                IsBackground = true
            };
            thread.Start();
            started.Wait();
            callDone.Wait(TimeSpan.FromMilliseconds(500)).Should().BeTrue();
            thrown.Should().BeOfType<ObjectDisposedException>();
        }
        finally
        {
            syncLock.Exit();
            callDone.Wait(TimeSpan.FromSeconds(5));
        }
    }
}
