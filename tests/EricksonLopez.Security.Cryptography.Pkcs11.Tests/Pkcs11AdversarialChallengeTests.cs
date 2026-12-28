// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Tests;

using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using EricksonLopez.Security.Cryptography.Pkcs11.Signing;
using Xunit;

[Collection("Pkcs11AdversarialTests")]
public sealed class Pkcs11AdversarialChallengeTests
{
    private static int _signInitCallCount;
    private static int _signCallCount;
    private static int _verifyInitCallCount;
    private static int _verifyCallCount;
    private static int _findObjectsInitCallCount;
    private static int _findObjectsCallCount;
    private static int _findObjectsFinalCallCount;
    private static CULong _lastCapturedSignKeyHandle;
    private static CULong _lastCapturedVerifyKeyHandle;
    private static CULong _simulatedFindObjectsCount;
    private static CULong _simulatedFoundHandle;
    private static CULong _simulatedFindObjectsInitResult;
    private static CULong _simulatedFindObjectsResult;

    private enum CryptokiSessionState
    {
        Idle = 0,
        Finding = 1,
        Signing = 2,
        Verifying = 3
    }

    private static int _activeConcurrentCallers;
    private static int _concurrencyViolationCount;
    private static int _stateViolationCount;
    private static CryptokiSessionState _sessionState = CryptokiSessionState.Idle;
    private static readonly object _stateLock = new();

    public Pkcs11AdversarialChallengeTests()
    {
        ResetTrackingState();
    }

    private static void ResetTrackingState()
    {
        _signInitCallCount = 0;
        _signCallCount = 0;
        _verifyInitCallCount = 0;
        _verifyCallCount = 0;
        _findObjectsInitCallCount = 0;
        _findObjectsCallCount = 0;
        _findObjectsFinalCallCount = 0;
        _lastCapturedSignKeyHandle = default;
        _lastCapturedVerifyKeyHandle = default;
        _simulatedFindObjectsCount = new CULong(0);
        _simulatedFoundHandle = default;
        _simulatedFindObjectsInitResult = new CULong(Pkcs11Constants.CKR_OK);
        _simulatedFindObjectsResult = new CULong(Pkcs11Constants.CKR_OK);

        _activeConcurrentCallers = 0;
        _concurrencyViolationCount = 0;
        _stateViolationCount = 0;
        _sessionState = CryptokiSessionState.Idle;
    }

    [Fact]
    public unsafe void StructPacking_WindowsX64_ExactAbiByteSizesAndFieldOffsets()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            // Requirement 1.1: CK_MECHANISM exact byte size and offsets
            sizeof(CK_MECHANISM).Should().Be(16, "Cryptoki v2.40 mandates 1-byte packing: sizeof(CK_MECHANISM) == 16 on Windows x64");
            ((int)Marshal.OffsetOf<CK_MECHANISM>("mechanism")).Should().Be(0, "mechanism (CULong) MUST be at offset 0");
            ((int)Marshal.OffsetOf<CK_MECHANISM>("pParameter")).Should().Be(4, "pParameter (IntPtr) MUST be packed immediately following mechanism at offset 4");
            ((int)Marshal.OffsetOf<CK_MECHANISM>("ulParameterLen")).Should().Be(12, "ulParameterLen (CULong) MUST follow 8-byte pointer at offset 12");

            // Requirement 1.2: CK_ATTRIBUTE exact byte size and offsets
            sizeof(CK_ATTRIBUTE).Should().Be(16, "Cryptoki v2.40 mandates 1-byte packing: sizeof(CK_ATTRIBUTE) == 16 on Windows x64");
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE>("type")).Should().Be(0, "type (CULong) MUST be at offset 0");
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE>("pValue")).Should().Be(4, "pValue (IntPtr) MUST be packed immediately following type at offset 4");
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE>("ulValueLen")).Should().Be(12, "ulValueLen (CULong) MUST follow 8-byte pointer at offset 12");

            // Requirement 1.3: CK_C_INITIALIZE_ARGS exact byte size and offsets
            sizeof(CK_C_INITIALIZE_ARGS).Should().Be(44, "sizeof(CK_C_INITIALIZE_ARGS) MUST be exactly 44 bytes under Pack = 1 on Windows x64");
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS>("CreateMutex")).Should().Be(0);
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS>("DestroyMutex")).Should().Be(8);
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS>("LockMutex")).Should().Be(16);
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS>("UnlockMutex")).Should().Be(24);
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS>("flags")).Should().Be(32);
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS>("pReserved")).Should().Be(36);
        }

        if (Environment.Is64BitProcess)
        {
            // Unix natural-alignment ABI structs (8-byte pointer alignment on all 64-bit platforms)
            sizeof(CK_MECHANISM_UNIX).Should().Be(24);
            ((int)Marshal.OffsetOf<CK_MECHANISM_UNIX>("mechanism")).Should().Be(0);
            ((int)Marshal.OffsetOf<CK_MECHANISM_UNIX>("pParameter")).Should().Be(8);
            ((int)Marshal.OffsetOf<CK_MECHANISM_UNIX>("ulParameterLen")).Should().Be(16);

            sizeof(CK_ATTRIBUTE_UNIX).Should().Be(24);
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE_UNIX>("type")).Should().Be(0);
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE_UNIX>("pValue")).Should().Be(8);
            ((int)Marshal.OffsetOf<CK_ATTRIBUTE_UNIX>("ulValueLen")).Should().Be(16);

            sizeof(CK_C_INITIALIZE_ARGS_UNIX).Should().Be(48);
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS_UNIX>("flags")).Should().Be(32);
            ((int)Marshal.OffsetOf<CK_C_INITIALIZE_ARGS_UNIX>("pReserved")).Should().Be(40);
        }
    }

    [Fact]
    public unsafe void StructPacking_WindowsX64_DirectPointerReadMatchesExpectedLayout()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            // Allocate 16 raw bytes and verify that direct struct pointer access reads the expected unaligned offsets
            byte[] rawMechBytes = new byte[16];
            fixed (byte* pRaw = rawMechBytes)
            {
                // Write mechanism = 0x12345678 (4 bytes at offset 0)
                *(uint*)(pRaw + 0) = 0x12345678;

                // Write pointer = 0x0102030405060708 (8 bytes at offset 4)
                *(ulong*)(pRaw + 4) = 0x0102030405060708UL;

                // Write ulParameterLen = 0x9ABCDEF0 (4 bytes at offset 12)
                *(uint*)(pRaw + 12) = 0x9ABCDEF0;

                CK_MECHANISM* pMech = (CK_MECHANISM*)pRaw;
                pMech->mechanism.Value.Should().Be(0x12345678u);
                ((ulong)(long)pMech->pParameter).Should().Be(0x0102030405060708UL);
                pMech->ulParameterLen.Value.Should().Be(0x9ABCDEF0u);
            }

            byte[] rawAttrBytes = new byte[16];
            fixed (byte* pRaw = rawAttrBytes)
            {
                // Write type = 0x11223344 (4 bytes at offset 0)
                *(uint*)(pRaw + 0) = 0x11223344;

                // Write pValue = 0xA1B2C3D4E5F60718 (8 bytes at offset 4)
                *(ulong*)(pRaw + 4) = 0xA1B2C3D4E5F60718UL;

                // Write ulValueLen = 0x55667788 (4 bytes at offset 12)
                *(uint*)(pRaw + 12) = 0x55667788;

                CK_ATTRIBUTE* pAttr = (CK_ATTRIBUTE*)pRaw;
                pAttr->type.Value.Should().Be(0x11223344u);
                ((ulong)(long)pAttr->pValue).Should().Be(0xA1B2C3D4E5F60718UL);
                pAttr->ulValueLen.Value.Should().Be(0x55667788u);
            }
        }
    }

    [Theory]
    [InlineData("non-existent-hsm-label")]
    [InlineData("jwt-signing-prod")]
    [InlineData("tenant-b-key")]
    [InlineData("root-ca-key")]
    [InlineData("missing")]
    [InlineData("0")]
    [InlineData("1")]
    [InlineData("42")]
    [InlineData("-1")]
    [InlineData("-999")]
    [InlineData("../../sys/seal")]
    [InlineData("key\0with\0nulls")]
    public void Sign_WithNonExistentKeyIds_FailsClosedWithKeyNotFound_AndNeverInvokesSignWithHandleOneOrFallback(string keyIdValue)
    {
        ResetTrackingState();
        _simulatedFindObjectsCount = new CULong(0); // HSM returns 0 objects

        var mockLib = CreateTrackingMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(mockLib, session);

        Span<byte> sigDest = stackalloc byte[64];
        var keyId = new KeyIdentifier(keyIdValue);

        var signResult = engine.Sign("data to sign"u8, keyId, sigDest, out int bytesWritten);

        // Security Invariant 1: Must fail closed
        signResult.IsFailure.Should().BeTrue($"Signature request for non-existent key '{keyIdValue}' must fail");
        signResult.Error.Code.Should().Be("Security.KeyNotFound");
        bytesWritten.Should().Be(0);

        // Security Invariant 2: Engine MUST NEVER invoke C_SignInit or C_Sign with handle 1 or ANY fallback handle!
        _signInitCallCount.Should().Be(0, "C_SignInit must NEVER be invoked for a non-existent key");
        _signCallCount.Should().Be(0, "C_Sign must NEVER be invoked for a non-existent key");
        _lastCapturedSignKeyHandle.Value.Should().Be(0u, "Engine must never pass handle 1 or fallback handle to unmanaged driver");
    }

    [Fact]
    public void Sign_WithDefaultKeyIdentifier_FailsClosedWithKeyNotFound_AndNeverInvokesSign()
    {
        ResetTrackingState();
        _simulatedFindObjectsCount = new CULong(0);

        var mockLib = CreateTrackingMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(mockLib, session);

        Span<byte> sigDest = stackalloc byte[64];
        var signResult = engine.Sign("payload"u8, default, sigDest, out int bytesWritten);

        signResult.IsFailure.Should().BeTrue();
        signResult.Error.Code.Should().Be("Security.KeyNotFound");
        bytesWritten.Should().Be(0);
        _signInitCallCount.Should().Be(0);
        _signCallCount.Should().Be(0);
        _lastCapturedSignKeyHandle.Value.Should().Be(0u);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\r\n")]
    public void KeyIdentifier_EmptyOrWhitespace_FailsClosedAtConstruction(string invalidValue)
    {
        var action = () => new KeyIdentifier(invalidValue);
        action.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Sign_WhenFindObjectsFindsZeroObjects_AlwaysCallsFindObjectsFinal()
    {
        ResetTrackingState();
        _simulatedFindObjectsCount = new CULong(0);

        var mockLib = CreateTrackingMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(mockLib, session);

        Span<byte> sigDest = stackalloc byte[64];
        var result = engine.Sign("payload"u8, new KeyIdentifier("label-not-found"), sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.KeyNotFound");

        // Verify Cryptoki lifecycle hygiene: C_FindObjectsFinal MUST be called to release HSM search state
        _findObjectsInitCallCount.Should().Be(1);
        _findObjectsCallCount.Should().Be(1);
        _findObjectsFinalCallCount.Should().Be(1, "C_FindObjectsFinal must be executed in finally block");
        _signInitCallCount.Should().Be(0);
    }

    [Fact]
    public void Sign_WhenFindObjectsReturnsAmbiguousMultipleObjects_FailsClosedAndNeverInvokesSign()
    {
        ResetTrackingState();
        _simulatedFindObjectsCount = new CULong(2); // Two objects match label!

        var mockLib = CreateTrackingMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(mockLib, session);

        Span<byte> sigDest = stackalloc byte[64];
        var result = engine.Sign("payload"u8, new KeyIdentifier("ambiguous-duplicate-label"), sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("multiple objects match label");
        _findObjectsFinalCallCount.Should().Be(1, "C_FindObjectsFinal must be executed on ambiguous lookup");
        _signInitCallCount.Should().Be(0);
        _signCallCount.Should().Be(0);
        _lastCapturedSignKeyHandle.Value.Should().Be(0u);
    }

    [Fact]
    public void Sign_WhenFindObjectsInitReturnsError_FailsClosedAndNeverInvokesSign()
    {
        ResetTrackingState();
        _simulatedFindObjectsInitResult = new CULong(Pkcs11Constants.CKR_GENERAL_ERROR);

        var mockLib = CreateTrackingMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(mockLib, session);

        Span<byte> sigDest = stackalloc byte[64];
        var result = engine.Sign("payload"u8, new KeyIdentifier("any-key"), sigDest, out _);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("PKCS#11 FindObjectsInit failed");
        _signInitCallCount.Should().Be(0);
        _signCallCount.Should().Be(0);
    }

    [Fact]
    public void Verify_WithNonExistentKeyIds_FailsClosedWithKeyNotFound_AndNeverInvokesVerify()
    {
        ResetTrackingState();
        _simulatedFindObjectsCount = new CULong(0);

        var mockLib = CreateTrackingMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(mockLib, session);

        var verifyResult = engine.Verify("data"u8, new byte[] { 1, 2, 3 }, new KeyIdentifier("unknown-pubkey"));

        verifyResult.IsFailure.Should().BeTrue();
        verifyResult.Error.Code.Should().Be("Security.KeyNotFound");
        _verifyInitCallCount.Should().Be(0);
        _verifyCallCount.Should().Be(0);
        _lastCapturedVerifyKeyHandle.Value.Should().Be(0u);
    }

    [Fact]
    public async Task ConcurrencyStress_MultipleThreadsSharingSameSessionManager_StrictlySerializedViaSyncLock()
    {
        ResetTrackingState();
        _simulatedFindObjectsCount = new CULong(1);
        _simulatedFoundHandle = new CULong(42);

        var mockLib = CreateConcurrentMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;
        var engine = new Pkcs11DigitalSignatureEngine(mockLib, session);

        const int threadCount = 20;
        const int iterationsPerThread = 50;
        var errors = new ConcurrentBag<string>();
        using var countdown = new CountdownEvent(threadCount);
        using var startTrigger = new ManualResetEventSlim(false);

        var tasks = new Task[threadCount];
        for (int i = 0; i < threadCount; i++)
        {
            int threadId = i;
            tasks[i] = Task.Factory.StartNew(() =>
            {
                countdown.Signal();
                startTrigger.Wait(); // Synchronize all dedicated threads without starving the ThreadPool

                byte[] sigDest = new byte[64];
                byte[] payload = [(byte)(threadId & 0xFF), 0xAA, 0xBB, 0xCC];
                var keyId = new KeyIdentifier($"shared-key-{threadId % 3}");

                for (int iter = 0; iter < iterationsPerThread; iter++)
                {
                    try
                    {
                        var result = engine.Sign(payload, keyId, sigDest, out int written);
                        if (result.IsFailure)
                        {
                            errors.Add($"Thread {threadId} Iter {iter} failed: {result.Error.Description}");
                        }
                        else if (written != 4 || sigDest[0] != 0xDE || sigDest[1] != 0xAD || sigDest[2] != 0xBE || sigDest[3] != 0xEF)
                        {
                            errors.Add($"Thread {threadId} Iter {iter} returned corrupt signature data");
                        }
                    }
                    catch (Exception ex)
                    {
                        errors.Add($"Thread {threadId} Iter {iter} threw: {ex}");
                    }
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        countdown.Wait(); // Wait for all threads to be ready
        startTrigger.Set(); // Release all threads concurrently
        await Task.WhenAll(tasks);

        // Assertions:
        errors.Should().BeEmpty("Zero signing operations should fail or throw under concurrent load");
        _concurrencyViolationCount.Should().Be(0, "Zero concurrency violations: lock (SyncLock) must strictly serialize Cryptoki calls");
        _stateViolationCount.Should().Be(0, "Zero state violations: PKCS#11 session state machine must never be corrupted");
    }

    [Fact]
    public void ConcurrencyStress_MultipleEnginesSharingSameSessionManager_StrictlySerializedViaSyncLock()
    {
        ResetTrackingState();
        _simulatedFindObjectsCount = new CULong(1);
        _simulatedFoundHandle = new CULong(100);

        var mockLib = CreateConcurrentMockNativeLibrary();
        using var session = Pkcs11SessionManager.OpenSession(mockLib, slotId: 1).Value;

        // Multiple distinct engine instances sharing the same session manager
        var engine1 = new Pkcs11DigitalSignatureEngine(mockLib, session);
        var engine2 = new Pkcs11DigitalSignatureEngine(mockLib, session);
        var engine3 = new Pkcs11DigitalSignatureEngine(mockLib, session);

        const int operationsPerEngine = 100;
        var errors = new ConcurrentBag<string>();

        Parallel.Invoke(
            () => RunEngineLoop(engine1, 1, operationsPerEngine, errors),
            () => RunEngineLoop(engine2, 2, operationsPerEngine, errors),
            () => RunEngineLoop(engine3, 3, operationsPerEngine, errors),
            () => RunVerifyLoop(engine1, 4, operationsPerEngine, errors),
            () => RunVerifyLoop(engine2, 5, operationsPerEngine, errors)
        );

        errors.Should().BeEmpty("All concurrent operations across distinct engines must succeed");
        _concurrencyViolationCount.Should().Be(0, "Session lock must serialize across distinct engine instances");
        _stateViolationCount.Should().Be(0, "Cryptoki session state must remain intact");
    }

    private static void RunEngineLoop(Pkcs11DigitalSignatureEngine engine, int id, int count, ConcurrentBag<string> errors)
    {
        byte[] sig = new byte[64];
        var key = new KeyIdentifier($"engine-key-{id}");
        for (int i = 0; i < count; i++)
        {
            var res = engine.Sign("concurrent-payload"u8, key, sig, out int written);
            if (res.IsFailure) errors.Add($"Engine {id} Sign failed: {res.Error.Description}");
            if (written != 4) errors.Add($"Engine {id} Sign unexpected written length: {written}");
        }
    }

    private static void RunVerifyLoop(Pkcs11DigitalSignatureEngine engine, int id, int count, ConcurrentBag<string> errors)
    {
        byte[] validSig = [0xDE, 0xAD, 0xBE, 0xEF];
        var key = new KeyIdentifier($"engine-key-{id}");
        for (int i = 0; i < count; i++)
        {
            var res = engine.Verify("concurrent-payload"u8, validSig, key);
            if (res.IsFailure) errors.Add($"Engine {id} Verify failed: {res.Error.Description}");
        }
    }

    private static unsafe Pkcs11NativeLibrary CreateTrackingMockNativeLibrary()
    {
        return new Pkcs11NativeLibrary(
            &MockTrackInitialize,
            &MockTrackFinalize,
            &MockTrackOpenSession,
            &MockTrackCloseSession,
            &MockTrackLogin,
            &MockTrackLogout,
            &MockTrackSignInit,
            &MockTrackSign,
            &MockTrackFindObjectsInit,
            &MockTrackFindObjects,
            &MockTrackFindObjectsFinal,
            &MockTrackVerifyInit,
            &MockTrackVerify);
    }

    private static unsafe Pkcs11NativeLibrary CreateConcurrentMockNativeLibrary()
    {
        return new Pkcs11NativeLibrary(
            &MockTrackInitialize,
            &MockTrackFinalize,
            &MockTrackOpenSession,
            &MockTrackCloseSession,
            &MockTrackLogin,
            &MockTrackLogout,
            &MockConcurrentSignInit,
            &MockConcurrentSign,
            &MockConcurrentFindObjectsInit,
            &MockConcurrentFindObjects,
            &MockConcurrentFindObjectsFinal,
            &MockConcurrentVerifyInit,
            &MockConcurrentVerify);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong MockTrackInitialize(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong MockTrackFinalize(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackOpenSession(CULong slot, CULong flags, IntPtr p1, IntPtr p2, CULong* pSession)
    {
        if (pSession != null) *pSession = new CULong(777);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong MockTrackCloseSession(CULong sess) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackLogin(CULong sess, CULong user, byte* pPin, CULong pinLen) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong MockTrackLogout(CULong sess) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackSignInit(CULong sess, CK_MECHANISM* mech, CULong key)
    {
        Interlocked.Increment(ref _signInitCallCount);
        _lastCapturedSignKeyHandle = key;
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackSign(CULong sess, byte* pData, CULong dataLen, byte* pSig, CULong* pSigLen)
    {
        Interlocked.Increment(ref _signCallCount);
        if (pSig == null)
        {
            if (pSigLen != null)
            {
                *pSigLen = new CULong(4);
            }

            return new(Pkcs11Constants.CKR_OK);
        }

        if (pSigLen != null && pSigLen->Value >= 4)
        {
            pSig[0] = 0xDE; pSig[1] = 0xAD; pSig[2] = 0xBE; pSig[3] = 0xEF;
            *pSigLen = new CULong(4);
        }
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackFindObjectsInit(CULong sess, CK_ATTRIBUTE* pTemplate, CULong ulCount)
    {
        Interlocked.Increment(ref _findObjectsInitCallCount);
        return _simulatedFindObjectsInitResult;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackFindObjects(CULong sess, CULong* phObject, CULong ulMaxObjectCount, CULong* pulObjectCount)
    {
        Interlocked.Increment(ref _findObjectsCallCount);
        if (_simulatedFindObjectsResult.Value != Pkcs11Constants.CKR_OK)
        {
            return _simulatedFindObjectsResult;
        }

        if (pulObjectCount != null)
        {
            *pulObjectCount = _simulatedFindObjectsCount;
        }

        if (phObject != null && ulMaxObjectCount.Value > 0 && _simulatedFindObjectsCount.Value > 0)
        {
            phObject[0] = _simulatedFoundHandle;
        }

        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong MockTrackFindObjectsFinal(CULong sess)
    {
        Interlocked.Increment(ref _findObjectsFinalCallCount);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackVerifyInit(CULong sess, CK_MECHANISM* mech, CULong key)
    {
        Interlocked.Increment(ref _verifyInitCallCount);
        _lastCapturedVerifyKeyHandle = key;
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockTrackVerify(CULong sess, byte* pData, CULong dataLen, byte* pSig, CULong sigLen)
    {
        Interlocked.Increment(ref _verifyCallCount);
        return new(Pkcs11Constants.CKR_OK);
    }

    private static void EnterSession(CryptokiSessionState expectedCurrentState, CryptokiSessionState newState)
    {
        int concurrent = Interlocked.Increment(ref _activeConcurrentCallers);
        if (concurrent > 1)
        {
            Interlocked.Increment(ref _concurrencyViolationCount);
        }

        lock (_stateLock)
        {
            if (_sessionState != expectedCurrentState)
            {
                Interlocked.Increment(ref _stateViolationCount);
            }
            _sessionState = newState;
        }

        // Spin to widen race window for un-synchronized callers
        Thread.SpinWait(100);
    }

    private static void ExitSession(CryptokiSessionState expectedCurrentState, CryptokiSessionState newState)
    {
        lock (_stateLock)
        {
            if (_sessionState != expectedCurrentState)
            {
                Interlocked.Increment(ref _stateViolationCount);
            }
            _sessionState = newState;
        }

        Interlocked.Decrement(ref _activeConcurrentCallers);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockConcurrentFindObjectsInit(CULong sess, CK_ATTRIBUTE* pTemplate, CULong ulCount)
    {
        EnterSession(CryptokiSessionState.Idle, CryptokiSessionState.Finding);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockConcurrentFindObjects(CULong sess, CULong* phObject, CULong ulMaxObjectCount, CULong* pulObjectCount)
    {
        int concurrent = Interlocked.Increment(ref _activeConcurrentCallers);
        if (concurrent > 2) // Since MockConcurrentFindObjectsInit already incremented, concurrent inside should be 2 if single thread
        {
            Interlocked.Increment(ref _concurrencyViolationCount);
        }

        lock (_stateLock)
        {
            if (_sessionState != CryptokiSessionState.Finding)
            {
                Interlocked.Increment(ref _stateViolationCount);
            }
        }

        if (pulObjectCount != null) *pulObjectCount = new CULong(1);
        if (phObject != null && ulMaxObjectCount.Value > 0) phObject[0] = new CULong(42);

        Interlocked.Decrement(ref _activeConcurrentCallers);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong MockConcurrentFindObjectsFinal(CULong sess)
    {
        ExitSession(CryptokiSessionState.Finding, CryptokiSessionState.Idle);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockConcurrentSignInit(CULong sess, CK_MECHANISM* mech, CULong key)
    {
        EnterSession(CryptokiSessionState.Idle, CryptokiSessionState.Signing);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockConcurrentSign(CULong sess, byte* pData, CULong dataLen, byte* pSig, CULong* pSigLen)
    {
        lock (_stateLock)
        {
            if (_sessionState != CryptokiSessionState.Signing)
            {
                Interlocked.Increment(ref _stateViolationCount);
            }
        }

        if (pSig == null)
        {
            // Per OASIS PKCS#11 v2.40 §5.2, a NULL_PTR length query returns CKR_OK while keeping the signing state active.
            if (pSigLen != null)
            {
                *pSigLen = new CULong(4);
            }

            return new(Pkcs11Constants.CKR_OK);
        }

        if (pSigLen != null && pSigLen->Value >= 4)
        {
            pSig[0] = 0xDE; pSig[1] = 0xAD; pSig[2] = 0xBE; pSig[3] = 0xEF;
            *pSigLen = new CULong(4);
        }

        ExitSession(CryptokiSessionState.Signing, CryptokiSessionState.Idle);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockConcurrentVerifyInit(CULong sess, CK_MECHANISM* mech, CULong key)
    {
        EnterSession(CryptokiSessionState.Idle, CryptokiSessionState.Verifying);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe CULong MockConcurrentVerify(CULong sess, byte* pData, CULong dataLen, byte* pSig, CULong sigLen)
    {
        lock (_stateLock)
        {
            if (_sessionState != CryptokiSessionState.Verifying)
            {
                Interlocked.Increment(ref _stateViolationCount);
            }
        }

        ExitSession(CryptokiSessionState.Verifying, CryptokiSessionState.Idle);
        return new(Pkcs11Constants.CKR_OK);
    }
}
