// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Tests.Signing;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;
using EricksonLopez.Security.Cryptography.Pkcs11.Signing;
using Xunit;

[Collection("Pkcs11SessionRsaTests")]
public sealed unsafe class Pkcs11SessionRsaTests
{
    private static RSA? _backingRsa;
    private static CULong _signResultCode = new(Pkcs11Constants.CKR_OK);

    [Fact]
    public void Constructor_ValidatesArguments_AndRejectsWeakRsaModulusBelow2048Bits_SEC_090()
    {
        var lib = CreateRsaMockLibrary();
        using var session = Pkcs11SessionManager.OpenSession(lib, 1).Value;
        var keyId = new KeyIdentifier("hsm-rsa-key");

        using var rsa2048 = RSA.Create(2048);
        var pub2048 = rsa2048.ExportParameters(false);

        Assert.Throws<ArgumentNullException>(() => new Pkcs11SessionRsa(null!, keyId, pub2048));
        Assert.Throws<ArgumentException>(() => new Pkcs11SessionRsa(session, keyId, new RSAParameters { Modulus = null, Exponent = [1, 0, 1] }));
        Assert.Throws<ArgumentException>(() => new Pkcs11SessionRsa(session, keyId, new RSAParameters { Modulus = new byte[256], Exponent = null }));
        Assert.Throws<ArgumentException>(() => new Pkcs11SessionRsa(session, keyId, new RSAParameters { Modulus = new byte[256], Exponent = [] }));

        // 1024-bit RSA key MUST be rejected with ArgumentOutOfRangeException
        using var weakRsa1024 = RSA.Create(1024);
        var pub1024 = weakRsa1024.ExportParameters(false);
        Assert.Throws<ArgumentOutOfRangeException>(() => new Pkcs11SessionRsa(session, keyId, pub1024));
    }

    [Fact]
    public void SignData_VerifyData_VerifyHash_ExportParameters_And_UnsupportedOperations_WorkCorrectly()
    {
        using var softwareKey = RSA.Create(2048);
        _backingRsa = softwareKey;
        _signResultCode = new(Pkcs11Constants.CKR_OK);

        var lib = CreateRsaMockLibrary();
        using var session = Pkcs11SessionManager.OpenSession(lib, 1).Value;
        var pubParams = softwareKey.ExportParameters(includePrivateParameters: false);

        using var hsmRsa = new Pkcs11SessionRsa(session, new KeyIdentifier("jwt-rs256-key"), pubParams);
        hsmRsa.KeySize.Should().Be(2048);

        // ExportParameters(false) returns cloned public parameters; ExportParameters(true) throws CryptographicException
        var exportedPub = hsmRsa.ExportParameters(includePrivateParameters: false);
        exportedPub.Modulus.Should().BeEquivalentTo(pubParams.Modulus);
        exportedPub.Exponent.Should().BeEquivalentTo(pubParams.Exponent);
        exportedPub.D.Should().BeNull();
        Assert.Throws<CryptographicException>(() => hsmRsa.ExportParameters(includePrivateParameters: true));

        // ImportParameters, SignHash, Encrypt, Decrypt are prohibited on signing-only hardware RSA
        Assert.Throws<NotSupportedException>(() => hsmRsa.ImportParameters(pubParams));
        Assert.Throws<NotSupportedException>(() => hsmRsa.SignHash(new byte[32], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<NotSupportedException>(() => hsmRsa.Encrypt(new byte[16], RSAEncryptionPadding.OaepSHA256));
        Assert.Throws<NotSupportedException>(() => hsmRsa.Decrypt(new byte[256], RSAEncryptionPadding.OaepSHA256));

        // SignData rejects unsupported hash/padding and invalid buffer ranges
        var message = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEifQ"u8.ToArray();
        Assert.Throws<ArgumentNullException>(() => hsmRsa.SignData(null!, 0, 0, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ArgumentOutOfRangeException>(() => hsmRsa.SignData(message, -1, 5, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ArgumentOutOfRangeException>(() => hsmRsa.SignData(message, 0, message.Length + 1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<CryptographicException>(() => hsmRsa.SignData(message, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1));
        Assert.Throws<CryptographicException>(() => hsmRsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

        // Genuine RS256 SignData -> VerifyData & VerifyHash roundtrip
        var signature = hsmRsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        signature.Length.Should().Be(256);

        hsmRsa.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Should().BeTrue();
        var digest = SHA256.HashData(message);
        hsmRsa.VerifyHash(digest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Should().BeTrue();

        var tampered = (byte[])signature.Clone();
        tampered[0] ^= 0xFF;
        hsmRsa.VerifyData(message, tampered, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Should().BeFalse();

        // Underlying PKCS#11 C_Sign failure surfaces as CryptographicException
        _signResultCode = new(Pkcs11Constants.CKR_GENERAL_ERROR);
        Assert.Throws<CryptographicException>(() => hsmRsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void Dispose_MarksInstanceDisposed_AndThrowsObjectDisposedExceptionOnAllOperations()
    {
        using var softwareKey = RSA.Create(2048);
        var lib = CreateRsaMockLibrary();
        using var session = Pkcs11SessionManager.OpenSession(lib, 1).Value;

        var hsmRsa = new Pkcs11SessionRsa(session, new KeyIdentifier("k1"), softwareKey.ExportParameters(false));
        hsmRsa.Dispose();

        Assert.Throws<ObjectDisposedException>(() => hsmRsa.ExportParameters(false));
        Assert.Throws<ObjectDisposedException>(() => hsmRsa.SignData(new byte[10], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ObjectDisposedException>(() => hsmRsa.SignHash(new byte[32], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ObjectDisposedException>(() => hsmRsa.VerifyData(new byte[10], new byte[256], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ObjectDisposedException>(() => hsmRsa.VerifyHash(new byte[32], new byte[256], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Throws<ObjectDisposedException>(() => hsmRsa.Encrypt(new byte[10], RSAEncryptionPadding.OaepSHA256));
        Assert.Throws<ObjectDisposedException>(() => hsmRsa.Decrypt(new byte[256], RSAEncryptionPadding.OaepSHA256));
    }

    private static Pkcs11NativeLibrary CreateRsaMockLibrary() =>
        new(
            &RsaMockInit,
            &RsaMockInit,
            &RsaMockOpenSession,
            &RsaMockCloseSession,
            &RsaMockLogin,
            &RsaMockCloseSession,
            &RsaMockSignInit,
            &RsaMockSign,
            &RsaMockFindObjectsInit,
            &RsaMockFindObjects,
            &RsaMockCloseSession,
            &RsaMockSignInit,
            &RsaMockVerify);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockInit(IntPtr p) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockOpenSession(CULong slot, CULong flags, IntPtr p1, IntPtr p2, CULong* pSession)
    {
        if (pSession != null) *pSession = new(321);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockCloseSession(CULong s) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockLogin(CULong s, CULong u, byte* p, CULong l) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockSignInit(CULong s, CK_MECHANISM* m, CULong k) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockFindObjectsInit(CULong s, CK_ATTRIBUTE* t, CULong c) => new(Pkcs11Constants.CKR_OK);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockFindObjects(CULong s, CULong* ph, CULong max, CULong* count)
    {
        if (count != null) *count = new(1);
        if (ph != null && max.Value > 0) ph[0] = new(77);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockSign(CULong s, byte* pData, CULong dataLen, byte* pSig, CULong* pSigLen)
    {
        if (_signResultCode.Value != Pkcs11Constants.CKR_OK)
        {
            return _signResultCode;
        }

        var rsa = _backingRsa!;
        var keyBytes = rsa.KeySize / 8;
        if (pSig == null)
        {
            if (pSigLen != null) *pSigLen = new((nuint)keyBytes);
            return new(Pkcs11Constants.CKR_OK);
        }

        var payload = new ReadOnlySpan<byte>(pData, (int)dataLen.Value);
        var sig = rsa.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        sig.CopyTo(new Span<byte>(pSig, (int)pSigLen->Value));
        *pSigLen = new((nuint)sig.Length);
        return new(Pkcs11Constants.CKR_OK);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static CULong RsaMockVerify(CULong s, byte* pData, CULong dataLen, byte* pSig, CULong sigLen) => new(Pkcs11Constants.CKR_OK);
}
