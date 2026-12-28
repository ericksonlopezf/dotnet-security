// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Tests;

using System;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using EricksonLopez.Security.Cryptography.Pkcs11.Signing;
using Xunit;

[Collection("Pkcs11Wave2Coverage")]
public sealed unsafe class Wave2CoverageCompletionTests
{
    private static CULong _step1QueryLength = new(4);
    private static CULong _step2Return = new(Pkcs11Constants.CKR_OK);
    private static CULong _step2Length = new(4);
    private static CULong _findObjectsInitReturn = new(Pkcs11Constants.CKR_OK);
    private static int _drainSignCallCount;
    private static int _logoutCalls;
    private static int _closeSessionCalls;

    public Wave2CoverageCompletionTests()
    {
        _step1QueryLength = new(4);
        _step2Return = new(Pkcs11Constants.CKR_OK);
        _step2Length = new(4);
        _findObjectsInitReturn = new(Pkcs11Constants.CKR_OK);
        _drainSignCallCount = 0;
        _logoutCalls = 0;
        _closeSessionCalls = 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubInit(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubFinalize(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubOpenSession(CULong slot, CULong flags, IntPtr p1, IntPtr p2, CULong* pSession)
    {
        if (pSession != null)
        {
            *pSession = new CULong(777);
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubCloseSession(CULong sess)
    {
        Interlocked.Increment(ref _closeSessionCalls);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubLogin(CULong sess, CULong user, byte* pPin, CULong pinLen) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubLogout(CULong sess)
    {
        Interlocked.Increment(ref _logoutCalls);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubSignInit(CULong sess, CK_MECHANISM* mech, CULong key) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong TwoStepControllableSign(CULong sess, byte* pData, CULong dataLen, byte* pSig, CULong* pSigLen)
    {
        if (pSig == null)
        {
            if (pSigLen != null)
            {
                *pSigLen = _step1QueryLength;
            }

            return new(Pkcs11Constants.CKR_OK);
        }

        Interlocked.Increment(ref _drainSignCallCount);

        if (_step2Return.Value != Pkcs11Constants.CKR_OK)
        {
            var currentReturn = _step2Return;
            // Allow any subsequent DrainActiveSignOperation call to complete cleanly
            _step2Return = new(Pkcs11Constants.CKR_OK);
            if (pSigLen != null)
            {
                *pSigLen = _step2Length;
            }

            return currentReturn;
        }

        if (pSigLen != null)
        {
            *pSigLen = _step2Length;
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubFindObjectsInit(CULong sess, CK_ATTRIBUTE* pTemplate, CULong ulCount) => _findObjectsInitReturn;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubFindObjects(CULong sess, CULong* phObject, CULong ulMaxObjectCount, CULong* pulObjectCount)
    {
        if (pulObjectCount != null)
        {
            *pulObjectCount = new CULong(1);
        }

        if (phObject != null && ulMaxObjectCount.Value > 0)
        {
            phObject[0] = new CULong(42);
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong StubFindObjectsFinal(CULong sess) => new(Pkcs11Constants.CKR_OK);

    private static Pkcs11NativeLibrary CreateCustomLib(
        delegate* unmanaged[Cdecl]<CULong, CULong, IntPtr, IntPtr, CULong*, CULong> openSession = default,
        bool nullOpenSession = false,
        bool nullLogin = false,
        bool nullLogout = false,
        bool nullCloseSession = false,
        bool nullFindInit = false,
        bool nullFind = false,
        bool nullFindFinal = false)
    {
        return new Pkcs11NativeLibrary(
            &StubInit,
            &StubFinalize,
            nullOpenSession ? null : (openSession != null ? openSession : &StubOpenSession),
            nullCloseSession ? null : &StubCloseSession,
            nullLogin ? null : &StubLogin,
            nullLogout ? null : &StubLogout,
            &StubSignInit,
            &TwoStepControllableSign,
            nullFindInit ? null : &StubFindObjectsInit,
            nullFind ? null : &StubFindObjects,
            nullFindFinal ? null : &StubFindObjectsFinal);
    }

    [Fact]
    public void SessionManager_MissingOpenSessionAndMissingLoginExports_ReturnFailure()
    {
        using var noOpenSessionLib = CreateCustomLib(nullOpenSession: true);
        var openRes = Pkcs11SessionManager.OpenSession(noOpenSessionLib, slotId: 0);
        openRes.IsFailure.Should().BeTrue();
        openRes.Error.Code.Should().Be("Security.EncryptionFailed");
        openRes.Error.Description.Should().Contain("does not export C_OpenSession");

        using var noLoginLib = CreateCustomLib(nullLogin: true);
        using var session = Pkcs11SessionManager.OpenSession(noLoginLib, slotId: 0).Value;
        var loginRes = session.Login("1234");
        loginRes.IsFailure.Should().BeTrue();
        loginRes.Error.Code.Should().Be("Security.EncryptionFailed");
        loginRes.Error.Description.Should().Contain("does not export C_Login");
    }

    [Fact]
    public void SessionManager_ConcurrentDisposeInsideSyncLock_ExecutesInnerDoubleCheckOnce()
    {
        using var lib = CreateCustomLib(nullLogout: true, nullCloseSession: true);
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 0).Value;
        session.Login("1234").IsSuccess.Should().BeTrue();

        using var threadStarted = new ManualResetEventSlim(false);
        Thread? backgroundThread = null;

        lock (session.SyncLock)
        {
            backgroundThread = new Thread(() =>
            {
                threadStarted.Set();
                session.Dispose();
            })
            {
                IsBackground = true
            };

            backgroundThread.Start();
            threadStarted.Wait(TimeSpan.FromSeconds(5)).Should().BeTrue();
            SpinWait.SpinUntil(
                () => (backgroundThread.ThreadState & ThreadState.WaitSleepJoin) != 0,
                TimeSpan.FromSeconds(5)).Should().BeTrue();

            // Re-entrant Dispose on the lock-owning thread flips _disposed = 1 before backgroundThread acquires SyncLock.
            session.Dispose();
        }

        backgroundThread.Join(TimeSpan.FromSeconds(5)).Should().BeTrue();
        _logoutCalls.Should().Be(0);
        _closeSessionCalls.Should().Be(0);
    }

    [Fact]
    public void DigitalSignatureEngine_TwoStepSignEdgeCases_And_MissingFindObjectsExports_AreCovered()
    {
        using var lib = CreateCustomLib();
        using var session = Pkcs11SessionManager.OpenSession(lib, slotId: 0).Value;
        var engine = new Pkcs11DigitalSignatureEngine(session);
        var keyId = new KeyIdentifier("signing-key");

        // 1. Step 1 reports 0 bytes with empty destination buffer -> hits empty destination guard + drain
        _step1QueryLength = new(0);
        _drainSignCallCount = 0;
        var emptyRes = engine.Sign("msg"u8, keyId, Span<byte>.Empty, out var written);
        emptyRes.IsFailure.Should().BeTrue();
        emptyRes.Error.Code.Should().Be("Security.BufferTooSmall");
        emptyRes.Error.Description.Should().Contain("cannot be empty");
        written.Should().Be(0);
        _drainSignCallCount.Should().Be(1);

        // 2. Step 1 succeeds (len=4), Step 2 returns CKR_BUFFER_TOO_SMALL with sigLen in (0, MaxSignatureLengthBytes] -> drains active op
        _step1QueryLength = new(4);
        _step2Return = new(Pkcs11Constants.CKR_BUFFER_TOO_SMALL);
        _step2Length = new(128);
        _drainSignCallCount = 0;
        var step2SmallDrain = engine.Sign("msg"u8, keyId, new byte[64], out _);
        step2SmallDrain.IsFailure.Should().BeTrue();
        step2SmallDrain.Error.Code.Should().Be("Security.BufferTooSmall");
        _drainSignCallCount.Should().Be(2); // Initial Step 2 attempt + DrainActiveSignOperation

        // 3. Step 2 returns CKR_BUFFER_TOO_SMALL with sigLen == 0 -> skips drain
        _step2Return = new(Pkcs11Constants.CKR_BUFFER_TOO_SMALL);
        _step2Length = new(0);
        _drainSignCallCount = 0;
        var step2SmallZero = engine.Sign("msg"u8, keyId, new byte[64], out _);
        step2SmallZero.IsFailure.Should().BeTrue();
        step2SmallZero.Error.Code.Should().Be("Security.BufferTooSmall");
        _drainSignCallCount.Should().Be(1);

        // 4. Step 2 returns CKR_BUFFER_TOO_SMALL with sigLen > MaxSignatureLengthBytes -> skips drain
        _step2Return = new(Pkcs11Constants.CKR_BUFFER_TOO_SMALL);
        _step2Length = new(Pkcs11DigitalSignatureEngine.MaxSignatureLengthBytes + 100);
        _drainSignCallCount = 0;
        var step2SmallHuge = engine.Sign("msg"u8, keyId, new byte[64], out _);
        step2SmallHuge.IsFailure.Should().BeTrue();
        step2SmallHuge.Error.Code.Should().Be("Security.BufferTooSmall");
        _drainSignCallCount.Should().Be(1);

        // 5. Step 2 fails with non-OK, non-BUFFER_TOO_SMALL error
        _step2Return = new(Pkcs11Constants.CKR_GENERAL_ERROR);
        _step2Length = new(4);
        var step2Err = engine.Sign("msg"u8, keyId, new byte[64], out _);
        step2Err.IsFailure.Should().BeTrue();
        step2Err.Error.Code.Should().Be("Security.EncryptionFailed");
        step2Err.Error.Description.Should().Contain("PKCS#11 Sign failed");

        // 6. Step 2 returns CKR_OK but mutates sigLen > destination.Length
        _step2Return = new(Pkcs11Constants.CKR_OK);
        _step2Length = new(100);
        var step2OverflowDest = engine.Sign("msg"u8, keyId, new byte[64], out _);
        step2OverflowDest.IsFailure.Should().BeTrue();
        step2OverflowDest.Error.Code.Should().Be("Security.EncryptionFailed");
        step2OverflowDest.Error.Description.Should().Contain("out-of-bounds signature length");

        // 7. Step 2 returns CKR_OK with destination larger than MaxSignatureLengthBytes and sigLen > MaxSignatureLengthBytes (<= destination.Length)
        _step2Return = new(Pkcs11Constants.CKR_OK);
        _step2Length = new(Pkcs11DigitalSignatureEngine.MaxSignatureLengthBytes + 1);
        var step2OverflowMax = engine.Sign("msg"u8, keyId, new byte[Pkcs11DigitalSignatureEngine.MaxSignatureLengthBytes + 16], out _);
        step2OverflowMax.IsFailure.Should().BeTrue();
        step2OverflowMax.Error.Code.Should().Be("Security.EncryptionFailed");

        // 8. FindObjectsInit returns error
        _step2Length = new(4);
        _findObjectsInitReturn = new(Pkcs11Constants.CKR_GENERAL_ERROR);
        var findInitFail = engine.Sign("msg"u8, keyId, new byte[64], out _);
        findInitFail.IsFailure.Should().BeTrue();
        findInitFail.Error.Description.Should().Contain("FindObjectsInit failed");
        _findObjectsInitReturn = new(Pkcs11Constants.CKR_OK);

        // 9. Missing C_FindObjectsInit / C_FindObjects / C_FindObjectsFinal exports
        using var noFindInitLib = CreateCustomLib(nullFindInit: true);
        using var s1 = Pkcs11SessionManager.OpenSession(noFindInitLib, slotId: 0).Value;
        new Pkcs11DigitalSignatureEngine(s1).Sign("msg"u8, keyId, new byte[64], out _)
            .Error.Description.Should().Contain("find objects functions not exported");

        using var noFindLib = CreateCustomLib(nullFind: true);
        using var s2 = Pkcs11SessionManager.OpenSession(noFindLib, slotId: 0).Value;
        new Pkcs11DigitalSignatureEngine(s2).Sign("msg"u8, keyId, new byte[64], out _)
            .Error.Description.Should().Contain("find objects functions not exported");

        using var noFindFinalLib = CreateCustomLib(nullFindFinal: true);
        using var s3 = Pkcs11SessionManager.OpenSession(noFindFinalLib, slotId: 0).Value;
        new Pkcs11DigitalSignatureEngine(s3).Sign("msg"u8, keyId, new byte[64], out _)
            .Error.Description.Should().Contain("find objects functions not exported");
    }

    [Fact]
    public void Pkcs11SessionRsa_SignData_OffsetCountBoundsAndExactOrShortWrittenLengths_AreCovered()
    {
        using var softwareRsa = RSA.Create(2048);
        var publicParams = softwareRsa.ExportParameters(includePrivateParameters: false);

        using var lib = CreateCustomLib();
        using var session = Pkcs11SessionManager.OpenSession(lib, slotId: 0).Value;
        using var hsmRsa = new Pkcs11SessionRsa(session, new KeyIdentifier("rsa-key"), publicParams);

        var data = new byte[] { 1, 2, 3, 4 };
        Assert.Throws<ArgumentOutOfRangeException>(() => hsmRsa.SignData(data, -1, 2, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ArgumentOutOfRangeException>(() => hsmRsa.SignData(data, 0, -1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ArgumentOutOfRangeException>(() => hsmRsa.SignData(data, 3, 2, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Short signature length (< 256 bytes) -> slices buffer[..written]
        _step1QueryLength = new(4);
        _step2Return = new(Pkcs11Constants.CKR_OK);
        _step2Length = new(4);
        var shortSig = hsmRsa.SignData(data, 0, data.Length, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        shortSig.Length.Should().Be(4);

        // Exact modulus length (256 bytes) -> returns buffer directly
        _step1QueryLength = new(256);
        _step2Length = new(256);
        var fullSig = hsmRsa.SignData(data, 0, data.Length, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        fullSig.Length.Should().Be(256);

        // Exercise zero-length pooled drain buffer safety in DrainActiveSignOperation
        var engine = new Pkcs11DigitalSignatureEngine(session);
        var drainMethod = typeof(Pkcs11DigitalSignatureEngine).GetMethod("DrainActiveSignOperation", BindingFlags.Instance | BindingFlags.NonPublic);
        drainMethod.Should().NotBeNull();
        drainMethod!.Invoke(engine, [session.SessionId, Pointer.Box(null, typeof(byte*)), new CULong(0), 0]);
    }
}
