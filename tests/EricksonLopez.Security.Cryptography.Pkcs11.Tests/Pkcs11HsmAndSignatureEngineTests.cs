// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Tests;

using System;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using EricksonLopez.Security.Cryptography.Pkcs11.Signing;
using Xunit;

[Collection("Pkcs11HsmTests")]
public sealed unsafe class Pkcs11HsmAndSignatureEngineTests
{
    private static CULong _openSessionReturn = new(Pkcs11Constants.CKR_OK);
    private static CULong _openSessionSessionId = new(999);
    private static CULong _loginReturn = new(Pkcs11Constants.CKR_OK);
    private static CULong _signInitReturn = new(Pkcs11Constants.CKR_OK);
    private static CULong _signReturn = new(Pkcs11Constants.CKR_OK);
    private static CULong _verifyInitReturn = new(Pkcs11Constants.CKR_OK);
    private static CULong _verifyReturn = new(Pkcs11Constants.CKR_OK);
    private static bool _logoutCalled;
    private static int _logoutCallCount;
    private static bool _closeSessionCalled;
    private static int _closeSessionCallCount;
    private static CULong _reportedSignatureLength = new(4);
    private static CULong _findObjectsReturn = new(Pkcs11Constants.CKR_OK);
    private static CULong _findObjectsFoundCount = new(1);
    private static CULong _findObjectsHandle = new(1);

    public Pkcs11HsmAndSignatureEngineTests()
    {
        ResetMockState();
    }

    private static void ResetMockState()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _openSessionSessionId = new(999);
        _loginReturn = new(Pkcs11Constants.CKR_OK);
        _signInitReturn = new(Pkcs11Constants.CKR_OK);
        _signReturn = new(Pkcs11Constants.CKR_OK);
        _verifyInitReturn = new(Pkcs11Constants.CKR_OK);
        _verifyReturn = new(Pkcs11Constants.CKR_OK);
        _logoutCalled = false;
        _logoutCallCount = 0;
        _closeSessionCalled = false;
        _closeSessionCallCount = 0;
        _reportedSignatureLength = new(4);
        _findObjectsReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsFoundCount = new(1);
        _findObjectsHandle = new(1);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockInitialize(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockFinalize(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockOpenSession(CULong slot, CULong flags, IntPtr p1, IntPtr p2, CULong* pSession)
    {
        if (flags.Value != (Pkcs11Constants.CKF_SERIAL_SESSION | Pkcs11Constants.CKF_RW_SESSION))
        {
            return new(0x00000007); // CKR_ARGUMENTS_BAD
        }

        if (pSession != null)
        {
            *pSession = _openSessionSessionId;
        }
        return _openSessionReturn;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockCloseSession(CULong sess)
    {
        _closeSessionCalled = true;
        _closeSessionCallCount++;
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockLogin(CULong sess, CULong user, byte* pPin, CULong pinLen)
    {
        return _loginReturn;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockLogout(CULong sess)
    {
        _logoutCalled = true;
        _logoutCallCount++;
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockSignInit(CULong sess, CK_MECHANISM* mech, CULong key)
    {
        if (mech == null || mech->mechanism.Value != Pkcs11Constants.CKM_SHA256_RSA_PKCS)
        {
            return new(0x00000070); // CKR_MECHANISM_INVALID
        }

        return _signInitReturn;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockSign(CULong sess, byte* pData, CULong dataLen, byte* pSig, CULong* pSigLen)
    {
        if (_signReturn.Value != Pkcs11Constants.CKR_OK)
        {
            if (_signReturn.Value == Pkcs11Constants.CKR_BUFFER_TOO_SMALL && pSigLen != null)
            {
                *pSigLen = _reportedSignatureLength;
            }

            return _signReturn;
        }

        if (pSig == null)
        {
            if (pSigLen != null)
            {
                *pSigLen = _reportedSignatureLength;
            }

            return new(Pkcs11Constants.CKR_OK);
        }

        if (pSigLen != null && pSigLen->Value >= 4)
        {
            pSig[0] = 0xDE;
            pSig[1] = 0xAD;
            pSig[2] = 0xBE;
            pSig[3] = 0xEF;
            *pSigLen = _reportedSignatureLength;
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockVerifyInit(CULong sess, CK_MECHANISM* mech, CULong key)
    {
        if (mech == null || mech->mechanism.Value != Pkcs11Constants.CKM_SHA256_RSA_PKCS)
        {
            return new(0x00000070); // CKR_MECHANISM_INVALID
        }

        return _verifyInitReturn;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockVerify(CULong sess, byte* pData, CULong dataLen, byte* pSig, CULong sigLen)
    {
        return _verifyReturn;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockFindObjectsInit(CULong sess, CK_ATTRIBUTE* pTemplate, CULong ulCount) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockFindObjects(CULong sess, CULong* phObject, CULong ulMaxObjectCount, CULong* pulObjectCount)
    {
        if (_findObjectsReturn.Value != Pkcs11Constants.CKR_OK)
        {
            return _findObjectsReturn;
        }

        if (pulObjectCount != null)
        {
            *pulObjectCount = _findObjectsFoundCount;
        }
        if (phObject != null && ulMaxObjectCount.Value > 0 && _findObjectsFoundCount.Value > 0)
        {
            phObject[0] = _findObjectsHandle;
        }
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockFindObjectsFinal(CULong sess) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static CULong MockFailingOpenSession(CULong slot, CULong flags, IntPtr p1, IntPtr p2, CULong* pSession) => new(Pkcs11Constants.CKR_SESSION_HANDLE_INVALID);

    internal static Pkcs11NativeLibrary CreateFailingSessionMockNativeLibrary()
    {
        return new Pkcs11NativeLibrary(
            &MockInitialize,
            &MockFinalize,
            &MockFailingOpenSession,
            &MockCloseSession,
            &MockLogin,
            &MockLogout,
            &MockSignInit,
            &MockSign,
            &MockFindObjectsInit,
            &MockFindObjects,
            &MockFindObjectsFinal,
            &MockVerifyInit,
            &MockVerify);
    }

    internal static Pkcs11NativeLibrary CreateMockNativeLibrary()
    {
        return new Pkcs11NativeLibrary(
            &MockInitialize,
            &MockFinalize,
            &MockOpenSession,
            &MockCloseSession,
            &MockLogin,
            &MockLogout,
            &MockSignInit,
            &MockSign,
            &MockFindObjectsInit,
            &MockFindObjects,
            &MockFindObjectsFinal,
            &MockVerifyInit,
            &MockVerify);
    }

    [Fact]
    public void StructPacking_WindowsX64_HasExpectedSizeAndOffsets()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            sizeof(CK_MECHANISM).Should().Be(16);
            ((int)Marshal.OffsetOf<CK_MECHANISM>(nameof(CK_MECHANISM.mechanism))).Should().Be(0);
            ((int)Marshal.OffsetOf<CK_MECHANISM>(nameof(CK_MECHANISM.pParameter))).Should().Be(4);
            ((int)Marshal.OffsetOf<CK_MECHANISM>(nameof(CK_MECHANISM.ulParameterLen))).Should().Be(12);

            sizeof(CK_ATTRIBUTE).Should().Be(16);
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE>(nameof(CK_ATTRIBUTE.type))).Should().Be(0);
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE>(nameof(CK_ATTRIBUTE.pValue))).Should().Be(4);
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE>(nameof(CK_ATTRIBUTE.ulValueLen))).Should().Be(12);
        }
    }

    [Fact]
    public void SessionManager_OpenSessionAndLoginAndDispose_Success()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _loginReturn = new(Pkcs11Constants.CKR_OK);
        _logoutCalled = false;
        _closeSessionCalled = false;

        var lib = CreateMockNativeLibrary();
        var sessionResult = Pkcs11SessionManager.OpenSession(lib, slotId: 1);

        sessionResult.IsSuccess.Should().BeTrue();
        var session = sessionResult.Value;
        session.SessionId.Value.Should().Be(999u);

        var loginResult = session.Login(new byte[] { 0x31, 0x32, 0x33, 0x34 });
        loginResult.IsSuccess.Should().BeTrue();

        session.Dispose();

        _logoutCalled.Should().BeTrue();
        _logoutCallCount.Should().Be(1);
        _closeSessionCalled.Should().BeTrue();
        _closeSessionCallCount.Should().Be(1);

        // Idempotent dispose: subsequent call must NOT call C_Logout OR C_CloseSession again
        session.Dispose();
        _logoutCallCount.Should().Be(1);
        _closeSessionCallCount.Should().Be(1);
        Assert.Throws<ObjectDisposedException>(() => _ = session.SessionId);
        Assert.Throws<ObjectDisposedException>(() => session.Login("1234"));
    }

    [Fact]
    public void SessionManager_OpenSessionFailed_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_SESSION_HANDLE_INVALID);
        var lib = CreateMockNativeLibrary();

        var sessionResult = Pkcs11SessionManager.OpenSession(lib, slotId: 1);
        sessionResult.IsFailure.Should().BeTrue();
        sessionResult.Error.Description.Should().Contain("Failed to open PKCS#11 session");
    }

    [Fact]
    public void SessionManager_LoginFailed_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _loginReturn = new(0x000000A0); // PIN_INCORRECT
        var lib = CreateMockNativeLibrary();

        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var loginResult = session.Login(new byte[] { 0x39 });

        loginResult.IsFailure.Should().BeTrue();
        loginResult.Error.Description.Should().Contain("HSM Login failed");
    }

    [Fact]
    public void DigitalSignatureEngine_Sign_ValidPayload_ReturnsSuccess()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _signInitReturn = new(Pkcs11Constants.CKR_OK);
        _signReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsFoundCount = new(1);
        _findObjectsHandle = new(1);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var payload = new byte[] { 1, 2, 3, 4, 5 };
        var sigDest = new byte[64];
        var keyId = new KeyIdentifier("hsm-key-01");

        var result = engine.Sign(payload, keyId, sigDest, out var bytesWritten);

        result.IsSuccess.Should().BeTrue();
        bytesWritten.Should().Be(4);
        sigDest[0].Should().Be(0xDE);
        sigDest[1].Should().Be(0xAD);
        sigDest[2].Should().Be(0xBE);
        sigDest[3].Should().Be(0xEF);
    }

    [Fact]
    public void DigitalSignatureEngine_Sign_KeyNotFoundWhenZeroObjectsFound_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsFoundCount = new(0);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var sigDest = new byte[64];
        var result = engine.Sign(new byte[] { 1, 2, 3 }, new KeyIdentifier("non-existent-label"), sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.KeyNotFound");
    }

    [Fact]
    public void DigitalSignatureEngine_Sign_AmbiguousKeyWhenMultipleObjectsFound_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsFoundCount = new(2);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var sigDest = new byte[64];
        var result = engine.Sign(new byte[] { 1, 2, 3 }, new KeyIdentifier("duplicate-label"), sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("multiple objects match label");
    }

    [Fact]
    public void DigitalSignatureEngine_SignInitFailed_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _signInitReturn = new(0x00000005); // CKR_GENERAL_ERROR
        _signReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsFoundCount = new(1);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var sigDest = new byte[64];
        var keyId = new KeyIdentifier("hsm-key-01");
        var result = engine.Sign(new byte[] { 1 }, keyId, sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("PKCS#11 SignInit failed");
    }

    [Fact]
    public void DigitalSignatureEngine_SignFailed_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _signInitReturn = new(Pkcs11Constants.CKR_OK);
        _signReturn = new(0x00000005); // CKR_GENERAL_ERROR
        _findObjectsFoundCount = new(1);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var sigDest = new byte[64];
        var keyId = new KeyIdentifier("hsm-key-01");
        var result = engine.Sign(new byte[] { 1 }, keyId, sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("PKCS#11 Sign failed");
    }

    [Fact]
    public void DigitalSignatureEngine_Verify_ValidSignature_ReturnsSuccess()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _verifyInitReturn = new(Pkcs11Constants.CKR_OK);
        _verifyReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsFoundCount = new(1);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var keyId = new KeyIdentifier("hsm-key-01");
        var result = engine.Verify(new byte[] { 1, 2, 3 }, new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, keyId);

        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void DigitalSignatureEngine_Verify_InvalidSignature_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _verifyInitReturn = new(Pkcs11Constants.CKR_OK);
        _verifyReturn = new(Pkcs11Constants.CKR_SIGNATURE_INVALID);
        _findObjectsFoundCount = new(1);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var keyId = new KeyIdentifier("hsm-key-01");
        var result = engine.Verify(new byte[] { 1, 2, 3 }, new byte[] { 0x00, 0x00 }, keyId);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.InvalidToken");
    }

    [Fact]
    public void DigitalSignatureEngine_Verify_ExecuteFailed_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _verifyInitReturn = new(Pkcs11Constants.CKR_OK);
        _verifyReturn = new(0x00000005); // CKR_GENERAL_ERROR
        _findObjectsFoundCount = new(1);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var keyId = new KeyIdentifier("hsm-key-01");
        var result = engine.Verify(new byte[] { 1 }, new byte[] { 2 }, keyId);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Be("Encryption operation failed: PKCS#11 Verify failed. RV: 0x5");
    }

    [Fact]
    public void DigitalSignatureEngine_Verify_InitFailed_ReturnsFailure()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _verifyInitReturn = new(0x00000005); // CKR_GENERAL_ERROR
        _verifyReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsFoundCount = new(1);

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var keyId = new KeyIdentifier("hsm-key-01");
        var result = engine.Verify(new byte[] { 1 }, new byte[] { 2 }, keyId);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("PKCS#11 VerifyInit failed");
    }

    [Fact]
    public void DigitalSignatureEngine_Verify_KeyNotFound_ReturnsFailure()
    {
        _findObjectsFoundCount = new(0);
        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var result = engine.Verify(new byte[] { 1 }, new byte[] { 2 }, new KeyIdentifier("missing"));

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.KeyNotFound");
    }

    [Fact]
    public void Pkcs11NativeLibrary_FunctionPointerGetters_ReturnNonNullPointers()
    {
        var lib = CreateMockNativeLibrary();
        ((IntPtr)lib.C_Initialize).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_Finalize).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_OpenSession).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_CloseSession).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_Login).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_Logout).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_SignInit).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_Sign).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_FindObjectsInit).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_FindObjects).Should().NotBe(IntPtr.Zero);
        ((IntPtr)lib.C_FindObjectsFinal).Should().NotBe(IntPtr.Zero);
    }

    [Fact]
    public void SessionManager_DisposeWithoutLogin_DoesNotCallLogout()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _logoutCalled = false;
        _closeSessionCalled = false;

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;

        session.Dispose();

        _logoutCalled.Should().BeFalse();
        _closeSessionCalled.Should().BeTrue();
    }

    [Fact]
    public void SessionManager_DisposeWhenSessionIdIsZero_DoesNotCallCloseSession()
    {
        _openSessionReturn = new(Pkcs11Constants.CKR_OK);
        _openSessionSessionId = new(0);
        _closeSessionCalled = false;

        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        session.SessionId.Value.Should().Be(0u);

        session.Dispose();

        _closeSessionCalled.Should().BeFalse();
    }

    [Fact]
    public void DigitalSignatureEngine_Sign_KeyNotFound_ReturnsFailure()
    {
        _findObjectsFoundCount = new(0);
        var lib = CreateMockNativeLibrary();
        var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);

        var sigDest = new byte[64];
        var result = engine.Sign(new byte[] { 1 }, new KeyIdentifier("missing"), sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.KeyNotFound");
        result.Error.Description.Should().Be("The cryptographic key with identifier 'missing' was not found.");

        var emptyResult = engine.Sign(new byte[] { 1 }, default, sigDest, out _);
        emptyResult.IsFailure.Should().BeTrue();
        emptyResult.Error.Code.Should().Be("Security.KeyNotFound");
    }

    internal static Pkcs11NativeLibrary CreatePartialMockNativeLibrary(
        delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> cSignInit,
        delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong> cSign,
        delegate* unmanaged[Cdecl]<CULong, CK_MECHANISM*, CULong, CULong> cVerifyInit,
        delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong, CULong> cVerify)
    {
        return new Pkcs11NativeLibrary(
            &MockInitialize,
            &MockFinalize,
            &MockOpenSession,
            &MockCloseSession,
            &MockLogin,
            &MockLogout,
            cSignInit,
            cSign,
            &MockFindObjectsInit,
            &MockFindObjects,
            &MockFindObjectsFinal,
            cVerifyInit,
            cVerify);
    }

    [Fact]
    public void DigitalSignatureEngine_Sign_NullFunctionPointers_ReturnsFailure()
    {
        _findObjectsFoundCount = new(1);
        var lib1 = CreatePartialMockNativeLibrary(null, &MockSign, &MockVerifyInit, &MockVerify);
        var session1 = Pkcs11SessionManager.OpenSession(lib1, slotId: 1).Value;
        var engine1 = new Pkcs11DigitalSignatureEngine(lib1, session1);
        var sigDest = new byte[64];
        var res1 = engine1.Sign(new byte[] { 1 }, new KeyIdentifier("k"), sigDest, out _);
        res1.IsFailure.Should().BeTrue();
        res1.Error.Description.Should().Contain("does not export C_SignInit or C_Sign");

        var lib2 = CreatePartialMockNativeLibrary(&MockSignInit, null, &MockVerifyInit, &MockVerify);
        var session2 = Pkcs11SessionManager.OpenSession(lib2, slotId: 1).Value;
        var engine2 = new Pkcs11DigitalSignatureEngine(lib2, session2);
        var res2 = engine2.Sign(new byte[] { 1 }, new KeyIdentifier("k"), sigDest, out _);
        res2.IsFailure.Should().BeTrue();
        res2.Error.Description.Should().Contain("does not export C_SignInit or C_Sign");
    }

    [Fact]
    public void DigitalSignatureEngine_Verify_NullFunctionPointers_ReturnsFailure()
    {
        _findObjectsFoundCount = new(1);
        var lib1 = CreatePartialMockNativeLibrary(&MockSignInit, &MockSign, null, &MockVerify);
        var session1 = Pkcs11SessionManager.OpenSession(lib1, slotId: 1).Value;
        var engine1 = new Pkcs11DigitalSignatureEngine(lib1, session1);
        var res1 = engine1.Verify(new byte[] { 1 }, new byte[] { 2 }, new KeyIdentifier("k"));
        res1.IsFailure.Should().BeTrue();
        res1.Error.Description.Should().Contain("does not export C_VerifyInit or C_Verify");

        var lib2 = CreatePartialMockNativeLibrary(&MockSignInit, &MockSign, &MockVerifyInit, null);
        var session2 = Pkcs11SessionManager.OpenSession(lib2, slotId: 1).Value;
        var engine2 = new Pkcs11DigitalSignatureEngine(lib2, session2);
        var res2 = engine2.Verify(new byte[] { 1 }, new byte[] { 2 }, new KeyIdentifier("k"));
        res2.IsFailure.Should().BeTrue();
        res2.Error.Description.Should().Contain("does not export C_VerifyInit or C_Verify");
    }

    [Fact]
    public void DigitalSignatureEngine_NumericKeyHandleResolution_DisabledByDefault_And_WorksWhenExplicitlyEnabled()
    {
        _findObjectsFoundCount = new(0);
        var lib = CreateMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;
        var sigDest = new byte[64];

        // 1. Default allowNumericHandleFallback == false MUST reject "42" when C_FindObjects returns 0
        var defaultEngine = new Pkcs11DigitalSignatureEngine(lib, session);
        var rejectedDefault = defaultEngine.Sign(new byte[] { 1 }, new KeyIdentifier("42"), sigDest, out _);
        rejectedDefault.IsFailure.Should().BeTrue();
        rejectedDefault.Error.Code.Should().Be("Security.KeyNotFound");

        // 2. Explicit allowNumericHandleFallback: true rejects "0" and resolves positive handle "42"
        var fallbackEngine = new Pkcs11DigitalSignatureEngine(session, allowNumericHandleFallback: true);
        var resZero = fallbackEngine.Sign(new byte[] { 1 }, new KeyIdentifier("0"), sigDest, out _);
        resZero.IsFailure.Should().BeTrue();
        resZero.Error.Code.Should().Be("Security.KeyNotFound");

        var resValid = fallbackEngine.Sign(new byte[] { 1 }, new KeyIdentifier("42"), sigDest, out _);
        resValid.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void SessionManager_CharAndStringPinLogin_And_TwoStepSignEdgeCases_AreHandledCleanly()
    {
        var lib = CreateMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(lib, slotId: 1).Value;

        Assert.Throws<ArgumentNullException>(() => session.Login((string)null!));
        session.Login("123456").IsSuccess.Should().BeTrue();
        session.Login("987654".AsSpan()).IsSuccess.Should().BeTrue();

        // Long PIN > 256 UTF-8 bytes (ArrayPool path) and > 1024 chars (PayloadTooLarge)
        session.Login(new string('7', 300).AsSpan()).IsSuccess.Should().BeTrue();
        session.Login(new string('7', 1025).AsSpan()).Error.Code.Should().Be("Security.PayloadTooLarge");

        // Already logged in status tolerated
        _loginReturn = new(Pkcs11Constants.CKR_USER_ALREADY_LOGGED_IN);
        session.Login("1234").IsSuccess.Should().BeTrue();
        _loginReturn = new(Pkcs11Constants.CKR_OK);

        // Two-step C_Sign buffer size checks
        var engine = new Pkcs11DigitalSignatureEngine(lib, session);
        _reportedSignatureLength = new(4);
        var tooSmall = engine.Sign("abc"u8, new KeyIdentifier("key1"), new byte[2], out _);
        tooSmall.IsFailure.Should().BeTrue();
        tooSmall.Error.Code.Should().Be("Security.BufferTooSmall");

        var emptyBuf = engine.Sign("abc"u8, new KeyIdentifier("key1"), Span<byte>.Empty, out _);
        emptyBuf.IsFailure.Should().BeTrue();
        emptyBuf.Error.Code.Should().Be("Security.BufferTooSmall");

        _reportedSignatureLength = new(4096);
        var tooHuge = engine.Sign("abc"u8, new KeyIdentifier("key1"), new byte[64], out _);
        tooHuge.IsFailure.Should().BeTrue();
        tooHuge.Error.Code.Should().Be("Security.PayloadTooLarge");

        _reportedSignatureLength = new(4);
        _signReturn = new(Pkcs11Constants.CKR_BUFFER_TOO_SMALL);
        var step2TooSmall = engine.Sign("abc"u8, new KeyIdentifier("key1"), new byte[64], out _);
        step2TooSmall.IsFailure.Should().BeTrue();

        // FindObjects error & Unix ABI dispatch path
        _signReturn = new(Pkcs11Constants.CKR_OK);
        _findObjectsReturn = new(Pkcs11Constants.CKR_GENERAL_ERROR);
        engine.Sign("abc"u8, new KeyIdentifier("key1"), new byte[64], out _).IsFailure.Should().BeTrue();

        _findObjectsReturn = new(Pkcs11Constants.CKR_OK);
        var unixEngine = new Pkcs11DigitalSignatureEngine(lib, session, allowNumericHandleFallback: false, useWindowsPackedAbi: false);
        unixEngine.Sign("abc"u8, new KeyIdentifier("key1"), new byte[64], out var unixWritten).IsSuccess.Should().BeTrue();
        unixWritten.Should().Be(4);
        unixEngine.Verify("abc"u8, new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, new KeyIdentifier("key1")).IsSuccess.Should().BeTrue();

        var winEngine = new Pkcs11DigitalSignatureEngine(lib, session, allowNumericHandleFallback: false, useWindowsPackedAbi: true);
        winEngine.Sign("abc"u8, new KeyIdentifier("key1"), new byte[64], out _).IsSuccess.Should().BeTrue();
        winEngine.Verify("abc"u8, new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, new KeyIdentifier("key1")).IsSuccess.Should().BeTrue();
    }
}
