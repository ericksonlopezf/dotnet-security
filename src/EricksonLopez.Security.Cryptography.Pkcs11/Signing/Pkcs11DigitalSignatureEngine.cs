// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Signing;

using System;
using System.Buffers;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;

/// <summary>
/// Provides hardware-backed digital signature generation and verification operations using PKCS#11.
/// </summary>
public sealed unsafe class Pkcs11DigitalSignatureEngine : IDigitalSignatureEngine
{
    /// <summary>
    /// Maximum supported PKCS#11 signature output length in bytes (supports up to RSA-16384).
    /// </summary>
    public const int MaxSignatureLengthBytes = 2048;

    private readonly Pkcs11NativeLibrary _lib;
    private readonly Pkcs11SessionManager _sessionManager;
    private readonly bool _allowNumericHandleFallback;
    private readonly bool _useWindowsPackedAbi;

    /// <summary>
    /// Initializes a new instance of the <see cref="Pkcs11DigitalSignatureEngine"/> class with strict <c>CKA_LABEL</c> handle resolution.
    /// </summary>
    /// <param name="sessionManager">The active PKCS#11 session manager.</param>
    /// <exception cref="ArgumentNullException"><paramref name="sessionManager"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="sessionManager"/> has been disposed.</exception>
    public Pkcs11DigitalSignatureEngine(Pkcs11SessionManager sessionManager)
        : this(GetLibraryFromSession(sessionManager), sessionManager, allowNumericHandleFallback: false)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Pkcs11DigitalSignatureEngine"/> class with configurable numeric handle fallback.
    /// </summary>
    /// <param name="sessionManager">The active PKCS#11 session manager.</param>
    /// <param name="allowNumericHandleFallback">
    /// If <see langword="true"/>, falls back to parsing positive numeric <see cref="KeyIdentifier"/> values as raw <c>CK_OBJECT_HANDLE</c>s when label search finds zero objects.
    /// Defaults to <see langword="false"/> to prevent cross-handle privilege escalation.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="sessionManager"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="sessionManager"/> has been disposed.</exception>
    public Pkcs11DigitalSignatureEngine(Pkcs11SessionManager sessionManager, bool allowNumericHandleFallback)
        : this(GetLibraryFromSession(sessionManager), sessionManager, allowNumericHandleFallback)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Pkcs11DigitalSignatureEngine"/> class with the specified native library and session manager.
    /// </summary>
    /// <param name="lib">The unmanaged PKCS#11 library bindings provider.</param>
    /// <param name="sessionManager">The active PKCS#11 session manager.</param>
    /// <param name="allowNumericHandleFallback">
    /// If <see langword="true"/>, allows explicit fallback to numeric <c>CK_OBJECT_HANDLE</c> values when <c>C_FindObjects</c> returns zero matches.
    /// Defaults to <see langword="false"/>.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="lib"/> or <paramref name="sessionManager"/> is <see langword="null"/>.</exception>
    public Pkcs11DigitalSignatureEngine(
        Pkcs11NativeLibrary lib,
        Pkcs11SessionManager sessionManager,
        bool allowNumericHandleFallback = false)
        : this(lib, sessionManager, allowNumericHandleFallback, OperatingSystem.IsWindows())
    {
    }

    internal Pkcs11DigitalSignatureEngine(
        Pkcs11NativeLibrary lib,
        Pkcs11SessionManager sessionManager,
        bool allowNumericHandleFallback,
        bool useWindowsPackedAbi)
    {
        ArgumentNullException.ThrowIfNull(lib);
        ArgumentNullException.ThrowIfNull(sessionManager);

        _lib = lib;
        _sessionManager = sessionManager;
        _allowNumericHandleFallback = allowNumericHandleFallback;
        _useWindowsPackedAbi = useWindowsPackedAbi;
    }

    private static Pkcs11NativeLibrary GetLibraryFromSession(Pkcs11SessionManager sessionManager)
    {
        ArgumentNullException.ThrowIfNull(sessionManager);
        return sessionManager.Library;
    }

    /// <summary>
    /// Signs the provided payload inside the PKCS#11 hardware session using <c>CKM_SHA256_RSA_PKCS</c>.
    /// </summary>
    /// <param name="payload">The data to sign.</param>
    /// <param name="keyId">The <c>CKA_LABEL</c> identifier (or numeric object handle when fallback is enabled) of the private key.</param>
    /// <param name="signatureDestination">The destination span for the generated signature (must be at most <see cref="MaxSignatureLengthBytes"/> bytes).</param>
    /// <param name="bytesWritten">When this method succeeds, receives the number of signature bytes written to <paramref name="signatureDestination"/>.</param>
    /// <returns>A <see cref="Result"/> indicating success or a PKCS#11 cryptographic/buffer failure error.</returns>
    /// <remarks>
    /// Execution is serialized on <see cref="Pkcs11SessionManager.SyncLock"/> to preserve Cryptoki session safety.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The underlying <see cref="Pkcs11SessionManager"/> or <see cref="Pkcs11NativeLibrary"/> has been disposed.</exception>
    public Result Sign(ReadOnlySpan<byte> payload, KeyIdentifier keyId, Span<byte> signatureDestination, out int bytesWritten)
    {
        bytesWritten = 0;
        _sessionManager.ThrowIfDisposed();
        _lib.ThrowIfDisposed();

        lock (_sessionManager.SyncLock)
        {
            _sessionManager.ThrowIfDisposed();
            _lib.ThrowIfDisposed();

            var handleResult = ResolveKeyHandle(keyId, new CULong(Pkcs11Constants.CKO_PRIVATE_KEY));
            if (handleResult.IsFailure)
            {
                return Result.Failure(handleResult.Error);
            }

            var privateKeyHandle = handleResult.Value;

            if (_lib.C_SignInit == null || _lib.C_Sign == null)
            {
                return Result.Failure(SecurityError.EncryptionFailed("PKCS#11 library does not export C_SignInit or C_Sign."));
            }

            var sessionId = _sessionManager.SessionId;
            var rvInit = InvokeSignInitPlatformAbi(sessionId, privateKeyHandle);
            if (rvInit.Value != Pkcs11Constants.CKR_OK)
            {
                return Result.Failure(SecurityError.EncryptionFailed($"PKCS#11 SignInit failed. RV: 0x{rvInit.Value:X}"));
            }

            var payloadLen = new CULong((nuint)payload.Length);
            fixed (byte* pPayload = payload)
            {
                // Step 1 (OASIS PKCS#11 v2.40 §5.2): Two-step output length query with pSignature == null
                CULong queriedLen = default;
                var rvQuery = _lib.C_Sign(sessionId, pPayload, payloadLen, null, &queriedLen);
                if (rvQuery.Value != Pkcs11Constants.CKR_OK)
                {
                    CryptographicOperations.ZeroMemory(signatureDestination);
                    return Result.Failure(SecurityError.EncryptionFailed($"PKCS#11 Sign failed. RV: 0x{rvQuery.Value:X}"));
                }

                if (queriedLen.Value > MaxSignatureLengthBytes)
                {
                    CryptographicOperations.ZeroMemory(signatureDestination);
                    return Result.Failure(SecurityError.PayloadTooLarge($"PKCS#11 driver reported signature length ({queriedLen.Value} bytes) exceeding maximum limit ({MaxSignatureLengthBytes} bytes)."));
                }

                if (queriedLen.Value > (nuint)signatureDestination.Length)
                {
                    // Per OASIS PKCS#11 §5.11.2, querying length leaves the signing operation active; drain and scrub it so the session does not wedge with CKR_OPERATION_ACTIVE.
                    DrainActiveSignOperation(sessionId, pPayload, payloadLen, (int)queriedLen.Value);
                    CryptographicOperations.ZeroMemory(signatureDestination);
                    return Result.Failure(SecurityError.BufferTooSmall($"Signature destination buffer ({signatureDestination.Length} bytes) is smaller than required PKCS#11 signature length ({queriedLen.Value} bytes)."));
                }

                if (signatureDestination.IsEmpty)
                {
                    DrainActiveSignOperation(sessionId, pPayload, payloadLen, 256);
                    return Result.Failure(SecurityError.BufferTooSmall("Signature destination buffer cannot be empty."));
                }

                // Step 2: Produce actual signature bytes
                var sigLen = new CULong((nuint)signatureDestination.Length);
                fixed (byte* pSignature = signatureDestination)
                {
                    var rvSign = _lib.C_Sign(sessionId, pPayload, payloadLen, pSignature, &sigLen);
                    if (rvSign.Value == Pkcs11Constants.CKR_BUFFER_TOO_SMALL)
                    {
                        if (sigLen.Value > 0 && sigLen.Value <= MaxSignatureLengthBytes)
                        {
                            DrainActiveSignOperation(sessionId, pPayload, payloadLen, (int)sigLen.Value);
                        }

                        CryptographicOperations.ZeroMemory(signatureDestination);
                        return Result.Failure(SecurityError.BufferTooSmall($"Signature destination buffer ({signatureDestination.Length} bytes) is too small for PKCS#11 signature ({sigLen.Value} bytes)."));
                    }

                    if (rvSign.Value != Pkcs11Constants.CKR_OK)
                    {
                        CryptographicOperations.ZeroMemory(signatureDestination);
                        return Result.Failure(SecurityError.EncryptionFailed($"PKCS#11 Sign failed. RV: 0x{rvSign.Value:X}"));
                    }

                    if (sigLen.Value > (nuint)signatureDestination.Length || sigLen.Value > MaxSignatureLengthBytes)
                    {
                        CryptographicOperations.ZeroMemory(signatureDestination);
                        return Result.Failure(SecurityError.EncryptionFailed($"PKCS#11 driver returned out-of-bounds signature length ({sigLen.Value} bytes)."));
                    }

                    bytesWritten = (int)sigLen.Value;
                    return Result.Success();
                }
            }
        }
    }

    /// <summary>
    /// Verifies the digital signature of the provided payload inside the PKCS#11 hardware session using <c>CKM_SHA256_RSA_PKCS</c>.
    /// </summary>
    /// <param name="payload">The data that was signed.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="keyId">The <c>CKA_LABEL</c> identifier (or numeric object handle when fallback is enabled) of the public key.</param>
    /// <returns>A <see cref="Result"/> indicating whether the signature is valid.</returns>
    /// <remarks>
    /// Execution is serialized on <see cref="Pkcs11SessionManager.SyncLock"/> to preserve Cryptoki session safety.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The underlying <see cref="Pkcs11SessionManager"/> or <see cref="Pkcs11NativeLibrary"/> has been disposed.</exception>
    public Result Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature, KeyIdentifier keyId)
    {
        _sessionManager.ThrowIfDisposed();
        _lib.ThrowIfDisposed();

        lock (_sessionManager.SyncLock)
        {
            _sessionManager.ThrowIfDisposed();
            _lib.ThrowIfDisposed();

            var handleResult = ResolveKeyHandle(keyId, new CULong(Pkcs11Constants.CKO_PUBLIC_KEY));
            if (handleResult.IsFailure)
            {
                return Result.Failure(handleResult.Error);
            }

            var publicKeyHandle = handleResult.Value;

            if (_lib.C_VerifyInit == null || _lib.C_Verify == null)
            {
                return Result.Failure(SecurityError.EncryptionFailed("PKCS#11 library does not export C_VerifyInit or C_Verify."));
            }

            var sessionId = _sessionManager.SessionId;
            var rvInit = InvokeVerifyInitPlatformAbi(sessionId, publicKeyHandle);
            if (rvInit.Value != Pkcs11Constants.CKR_OK)
            {
                return Result.Failure(SecurityError.EncryptionFailed($"PKCS#11 VerifyInit failed. RV: 0x{rvInit.Value:X}"));
            }

            fixed (byte* pPayload = payload)
            fixed (byte* pSignature = signature)
            {
                var rvVerify = _lib.C_Verify(sessionId, pPayload, new CULong((nuint)payload.Length), pSignature, new CULong((nuint)signature.Length));
                if (rvVerify.Value == Pkcs11Constants.CKR_SIGNATURE_INVALID)
                {
                    return Result.Failure(SecurityError.InvalidToken("PKCS#11 signature verification failed: signature is invalid."));
                }

                if (rvVerify.Value != Pkcs11Constants.CKR_OK)
                {
                    return Result.Failure(SecurityError.EncryptionFailed($"PKCS#11 Verify failed. RV: 0x{rvVerify.Value:X}"));
                }
            }

            return Result.Success();
        }
    }

    private void DrainActiveSignOperation(CULong sessionId, byte* pPayload, CULong payloadLen, int drainBufferSize)
    {
        var rented = ArrayPool<byte>.Shared.Rent(drainBufferSize);
        try
        {
            var drainLen = new CULong((nuint)drainBufferSize);
            fixed (byte* pDrain = rented)
            {
                _ = _lib.C_Sign(sessionId, pPayload, payloadLen, pDrain, &drainLen);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rented);
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private CULong InvokeSignInitPlatformAbi(CULong sessionId, CULong privateKeyHandle)
    {
        if (_useWindowsPackedAbi)
        {
            var winMech = new CK_MECHANISM
            {
                mechanism = new CULong(Pkcs11Constants.CKM_SHA256_RSA_PKCS),
                pParameter = IntPtr.Zero,
                ulParameterLen = new CULong(0)
            };
            return _lib.C_SignInit(sessionId, &winMech, privateKeyHandle);
        }

        var unixMech = new CK_MECHANISM_UNIX
        {
            mechanism = new CULong(Pkcs11Constants.CKM_SHA256_RSA_PKCS),
            pParameter = IntPtr.Zero,
            ulParameterLen = new CULong(0)
        };
        return _lib.C_SignInit(sessionId, (CK_MECHANISM*)(&unixMech), privateKeyHandle);
    }

    private CULong InvokeVerifyInitPlatformAbi(CULong sessionId, CULong publicKeyHandle)
    {
        if (_useWindowsPackedAbi)
        {
            var winMech = new CK_MECHANISM
            {
                mechanism = new CULong(Pkcs11Constants.CKM_SHA256_RSA_PKCS),
                pParameter = IntPtr.Zero,
                ulParameterLen = new CULong(0)
            };
            return _lib.C_VerifyInit(sessionId, &winMech, publicKeyHandle);
        }

        var unixMech = new CK_MECHANISM_UNIX
        {
            mechanism = new CULong(Pkcs11Constants.CKM_SHA256_RSA_PKCS),
            pParameter = IntPtr.Zero,
            ulParameterLen = new CULong(0)
        };
        return _lib.C_VerifyInit(sessionId, (CK_MECHANISM*)(&unixMech), publicKeyHandle);
    }

    private CULong InvokeFindObjectsInitPlatformAbi(CULong sessionId, CULong* pTargetClass, byte* pLabel, int labelByteLength)
    {
        if (_useWindowsPackedAbi)
        {
            var winTemplate = stackalloc CK_ATTRIBUTE[2];
            winTemplate[0] = new CK_ATTRIBUTE
            {
                type = new CULong(Pkcs11Constants.CKA_CLASS),
                pValue = (IntPtr)pTargetClass,
                ulValueLen = new CULong((nuint)sizeof(CULong))
            };
            winTemplate[1] = new CK_ATTRIBUTE
            {
                type = new CULong(Pkcs11Constants.CKA_LABEL),
                pValue = (IntPtr)pLabel,
                ulValueLen = new CULong((nuint)labelByteLength)
            };
            return _lib.C_FindObjectsInit(sessionId, winTemplate, new CULong(2));
        }

        var unixTemplate = stackalloc CK_ATTRIBUTE_UNIX[2];
        unixTemplate[0] = new CK_ATTRIBUTE_UNIX
        {
            type = new CULong(Pkcs11Constants.CKA_CLASS),
            pValue = (IntPtr)pTargetClass,
            ulValueLen = new CULong((nuint)sizeof(CULong))
        };
        unixTemplate[1] = new CK_ATTRIBUTE_UNIX
        {
            type = new CULong(Pkcs11Constants.CKA_LABEL),
            pValue = (IntPtr)pLabel,
            ulValueLen = new CULong((nuint)labelByteLength)
        };
        return _lib.C_FindObjectsInit(sessionId, (CK_ATTRIBUTE*)unixTemplate, new CULong(2));
    }

    private Result<CULong> ResolveKeyHandle(KeyIdentifier keyId, CULong objectClass)
    {
        if (string.IsNullOrWhiteSpace(keyId.Value))
        {
            return Result<CULong>.Failure(SecurityError.KeyNotFound(keyId.ToString()));
        }

        if (_lib.C_FindObjectsInit == null || _lib.C_FindObjects == null || _lib.C_FindObjectsFinal == null)
        {
            return Result<CULong>.Failure(SecurityError.EncryptionFailed("PKCS#11 find objects functions not exported."));
        }

        var sessionId = _sessionManager.SessionId;
        var labelBytes = Encoding.UTF8.GetBytes(keyId.Value);
        try
        {
            fixed (byte* pLabel = labelBytes)
            {
                var targetClass = objectClass;
                var rvInit = InvokeFindObjectsInitPlatformAbi(sessionId, &targetClass, pLabel, labelBytes.Length);
                if (rvInit.Value != Pkcs11Constants.CKR_OK)
                {
                    return Result<CULong>.Failure(SecurityError.EncryptionFailed($"PKCS#11 FindObjectsInit failed. RV: 0x{rvInit.Value:X}"));
                }

                try
                {
                    var foundHandles = stackalloc CULong[2];
                    CULong foundCount = default;
                    var rvFind = _lib.C_FindObjects(sessionId, foundHandles, new CULong(2), &foundCount);
                    if (rvFind.Value != Pkcs11Constants.CKR_OK)
                    {
                        return Result<CULong>.Failure(SecurityError.EncryptionFailed($"PKCS#11 FindObjects failed. RV: 0x{rvFind.Value:X}"));
                    }

                    if (foundCount.Value == 0)
                    {
                        if (_allowNumericHandleFallback &&
                            nuint.TryParse(keyId.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var directNumeric) &&
                            directNumeric > 0)
                        {
                            return Result<CULong>.Success(new CULong(directNumeric));
                        }

                        return Result<CULong>.Failure(SecurityError.KeyNotFound(keyId.ToString()));
                    }

                    if (foundCount.Value > 1)
                    {
                        return Result<CULong>.Failure(SecurityError.EncryptionFailed($"Ambiguous key '{keyId.Value}': multiple objects match label."));
                    }

                    return Result<CULong>.Success(foundHandles[0]);
                }
                finally
                {
                    _lib.C_FindObjectsFinal(sessionId);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(labelBytes);
        }
    }
}
