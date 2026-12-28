// Copyright © Erickson Lopez. MIT License.

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;

namespace EricksonLopez.Security.Showcase.Support;

internal static unsafe class InProcessPkcs11Harness
{
    private static readonly RSA EphemeralRsa = RSA.Create(2048);

    public static RSAParameters ExportPublicParameters() => EphemeralRsa.ExportParameters(includePrivateParameters: false);

    public static Pkcs11NativeLibrary CreateNativeLibrary() => new(
        &C_Initialize,
        &C_Finalize,
        &C_OpenSession,
        &C_CloseSession,
        &C_Login,
        &C_Logout,
        &C_SignInit,
        &C_Sign,
        &C_FindObjectsInit,
        &C_FindObjects,
        &C_FindObjectsFinal,
        &C_VerifyInit,
        &C_Verify);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_Initialize(IntPtr pInitArgs) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_Finalize(IntPtr pReserved) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_OpenSession(CULong slotId, CULong flags, IntPtr application, IntPtr notify, CULong* phSession)
    {
        if (phSession != null)
        {
            *phSession = new CULong(101);
        }

        return new CULong(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_CloseSession(CULong hSession) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_Login(CULong hSession, CULong userType, byte* pPin, CULong ulPinLen) =>
        new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_Logout(CULong hSession) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_FindObjectsInit(CULong hSession, CK_ATTRIBUTE* pTemplate, CULong ulCount) =>
        new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_FindObjects(CULong hSession, CULong* phObject, CULong ulMaxObjectCount, CULong* pulObjectCount)
    {
        if (phObject != null && ulMaxObjectCount.Value >= 1)
        {
            phObject[0] = new CULong(42);
        }

        if (pulObjectCount != null)
        {
            *pulObjectCount = new CULong(1);
        }

        return new CULong(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_FindObjectsFinal(CULong hSession) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_SignInit(CULong hSession, CK_MECHANISM* pMechanism, CULong hKey) =>
        new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_Sign(CULong hSession, byte* pData, CULong ulDataLen, byte* pSignature, CULong* pulSignatureLen)
    {
        if (pulSignatureLen == null)
        {
            return new CULong(Pkcs11Constants.CKR_ARGUMENTS_BAD);
        }

        int sigSize = EphemeralRsa.KeySize / 8;
        if (pSignature == null)
        {
            *pulSignatureLen = new CULong((nuint)sigSize);
            return new CULong(Pkcs11Constants.CKR_OK);
        }

        if (pulSignatureLen->Value < (nuint)sigSize)
        {
            *pulSignatureLen = new CULong((nuint)sigSize);
            return new CULong(Pkcs11Constants.CKR_BUFFER_TOO_SMALL);
        }

        var dataSpan = new ReadOnlySpan<byte>(pData, (int)ulDataLen.Value);
        var sigSpan = new Span<byte>(pSignature, (int)pulSignatureLen->Value);
        if (!EphemeralRsa.TrySignData(dataSpan, sigSpan, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, out int written))
        {
            return new CULong(Pkcs11Constants.CKR_GENERAL_ERROR);
        }

        *pulSignatureLen = new CULong((nuint)written);
        return new CULong(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_VerifyInit(CULong hSession, CK_MECHANISM* pMechanism, CULong hKey) =>
        new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong C_Verify(CULong hSession, byte* pData, CULong ulDataLen, byte* pSignature, CULong ulSignatureLen)
    {
        var dataSpan = new ReadOnlySpan<byte>(pData, (int)ulDataLen.Value);
        var sigSpan = new ReadOnlySpan<byte>(pSignature, (int)ulSignatureLen.Value);
        bool ok = EphemeralRsa.VerifyData(dataSpan, sigSpan, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return new CULong(ok ? Pkcs11Constants.CKR_OK : Pkcs11Constants.CKR_SIGNATURE_INVALID);
    }
}
