// Copyright © Erickson Lopez. MIT License.
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Cryptography;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using EricksonLopez.Security.WebAuthn.Fido2.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Verifiers;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace EricksonLopez.Security.WebAuthn.Fido2.Tests;

public sealed class Wave2CoverageCompletionTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ICoseKeyParser_DefaultInterfaceMethod_And_Ed25519Verifier_LengthGuard()
    {
        var validCose = WebAuthnTestContext.EncodeValidEs256CoseKey();
        ICoseKeyParser okStub = new DelegateCoseKeyParser(bytes => new CoseKeyParser().Parse(bytes));
        var okRes = okStub.Parse(validCose, out var consumed);
        okRes.IsSuccess.Should().BeTrue();
        consumed.Should().Be(validCose.Length);

        ICoseKeyParser failStub = new DelegateCoseKeyParser(_ => Result<CosePublicKey>.Failure(SecurityError.InvalidKey("fail")));
        var failRes = failStub.Parse(validCose, out var zeroConsumed);
        failRes.IsFailure.Should().BeTrue();
        zeroConsumed.Should().Be(0);

        Ed25519Verifier.IsValidPublicKey(new byte[31]).Should().BeFalse();
    }

    [Fact]
    public void AuthenticatorDataParser_BoundaryAndExtensionErrorBranches()
    {
        var parser = new AuthenticatorDataParser(new CoseKeyParser());

        // > 8192 bytes
        parser.Parse(new byte[8193]).IsFailure.Should().BeTrue();

        // AT flag with credIdLength == 0 and credIdLength == 1024 (> 1023)
        var zeroCredBuf = new byte[55];
        zeroCredBuf[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData);
        parser.Parse(zeroCredBuf).IsFailure.Should().BeTrue();

        var hugeCredBuf = new byte[55];
        hugeCredBuf[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData);
        BinaryPrimitives.WriteUInt16BigEndian(hugeCredBuf.AsSpan(53, 2), 1024);
        parser.Parse(hugeCredBuf).IsFailure.Should().BeTrue();

        // Custom ICoseKeyParser returning invalid bytesConsumed (0 and overflow)
        var baseAuthData = WebAuthnTestContext.CreateAuthDataBuffer();
        var badConsumedZeroParser = new AuthenticatorDataParser(new FixedConsumedCoseKeyParser(0));
        badConsumedZeroParser.Parse(baseAuthData).IsFailure.Should().BeTrue();

        var badConsumedOverflowParser = new AuthenticatorDataParser(new FixedConsumedCoseKeyParser(99999));
        badConsumedOverflowParser.Parse(baseAuthData).IsFailure.Should().BeTrue();

        // ED flag with indefinite-length inner value (TrySkipDefiniteCborValue returns false)
        var edIndefinite = new byte[37 + 5];
        edIndefinite[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.ExtensionData);
        edIndefinite[37] = 0xA1; // map(1)
        edIndefinite[38] = 0x61; // text(1)
        edIndefinite[39] = (byte)'x';
        edIndefinite[40] = 0x5F; // indefinite byte string
        edIndefinite[41] = 0xFF; // break
        parser.Parse(edIndefinite).IsFailure.Should().BeTrue();

        // ED flag with truncated CBOR map triggering catch inside TryValidateExtensionCborMap
        var edTruncated = new byte[37 + 2];
        edTruncated[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.ExtensionData);
        edTruncated[37] = 0xA1; // map(1)
        edTruncated[38] = 0x65; // text(5) truncated
        parser.Parse(edTruncated).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void CoseKeyParser_AllValidationAndSkipCborBranches()
    {
        var parser = new CoseKeyParser();

        // 1. Payload > 4096 bytes
        parser.Parse(new byte[4097]).IsFailure.Should().BeTrue();

        // 2. Map with 33 entries (> 32)
        var writer33 = new CborWriter();
        writer33.WriteStartMap(33);
        for (int i = 0; i < 33; i++)
        {
            writer33.WriteInt32(10 + i);
            writer33.WriteInt32(i);
        }

        writer33.WriteEndMap();
        parser.Parse(writer33.Encode()).IsFailure.Should().BeTrue();

        // 3. Non-integer map key ("kty": 2)
        var textKeyW = new CborWriter();
        textKeyW.WriteStartMap(1);
        textKeyW.WriteTextString("kty");
        textKeyW.WriteInt32(2);
        textKeyW.WriteEndMap();
        parser.Parse(textKeyW.Encode()).IsFailure.Should().BeTrue();

        // 4. Duplicate integer label bypassing CborReader Strict byte-wise key check via non-minimal integer encoding (0x01 vs 0x18 0x01)
        byte[] dupLabelCbor = [0xA2, 0x01, 0x02, 0x18, 0x01, 0x02];
        parser.Parse(dupLabelCbor).IsFailure.Should().BeTrue();

        // 5. Invalid types for labels 1, 3, -1, -2, -3, and unknown label with indefinite value
        parser.Parse(EncodeSingleEntryMap(1, w => w.WriteTextString("bad"))).IsFailure.Should().BeTrue();
        parser.Parse(EncodeSingleEntryMap(3, w => w.WriteTextString("bad"))).IsFailure.Should().BeTrue();
        parser.Parse(EncodeSingleEntryMap(-1, w => w.WriteTextString("bad"))).IsFailure.Should().BeTrue();
        parser.Parse(EncodeSingleEntryMap(-2, w => w.WriteInt32(1))).IsFailure.Should().BeTrue();
        parser.Parse(EncodeSingleEntryMap(-3, w => w.WriteInt32(1))).IsFailure.Should().BeTrue();

        byte[] unknownIndef = [0xA1, 0x18, 0x63, 0x5F, 0xFF]; // { 99: (_ h'') }
        parser.Parse(unknownIndef).IsFailure.Should().BeTrue();

        // 6. allowTrailingBytes=true with consumed > 4096 bytes
        var hugeConsumedW = new CborWriter();
        hugeConsumedW.WriteStartMap(2);
        hugeConsumedW.WriteInt32(1);
        hugeConsumedW.WriteInt32(2);
        hugeConsumedW.WriteInt32(99);
        hugeConsumedW.WriteByteString(new byte[4100]);
        hugeConsumedW.WriteEndMap();
        parser.Parse(hugeConsumedW.Encode(), out _).IsFailure.Should().BeTrue();

        // 7. Undefined kty and alg values
        parser.Parse(EncodeKtyAlgMap(999, -7)).IsFailure.Should().BeTrue();
        parser.Parse(EncodeKtyAlgMap(2, 999)).IsFailure.Should().BeTrue();

        // 8. OKP error cases: has -3, missing -1, wrong x length, small-order identity point (y=1)
        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Okp)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.Ed25519)),
            (-2, w => w.WriteByteString(new byte[32])),
            (-3, w => w.WriteByteString(new byte[32])))).IsFailure.Should().BeTrue();

        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Okp)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA)),
            (-2, w => w.WriteByteString(new byte[32])))).IsFailure.Should().BeTrue();

        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Okp)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.Ed25519)),
            (-2, w => w.WriteByteString(new byte[16])))).IsFailure.Should().BeTrue();

        var identityPoint = new byte[32];
        identityPoint[0] = 1; // (0, 1) is order-1 torsion point
        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Okp)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.Ed25519)),
            (-2, w => w.WriteByteString(identityPoint)))).IsFailure.Should().BeTrue();

        // 9. EC2 error cases: missing -1, unsupported curve 999, wrong x/y lengths, off-curve point
        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-2, w => w.WriteByteString(new byte[32])),
            (-3, w => w.WriteByteString(new byte[32])))).IsFailure.Should().BeTrue();

        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteInt32(999)),
            (-2, w => w.WriteByteString(new byte[32])),
            (-3, w => w.WriteByteString(new byte[32])))).IsFailure.Should().BeTrue();

        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.P256)),
            (-2, w => w.WriteByteString(new byte[16])),
            (-3, w => w.WriteByteString(new byte[32])))).IsFailure.Should().BeTrue();

        var offCurveX = new byte[32];
        var offCurveY = new byte[32];
        offCurveX[31] = 1;
        offCurveY[31] = 2;
        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.P256)),
            (-2, w => w.WriteByteString(offCurveX)),
            (-3, w => w.WriteByteString(offCurveY)))).IsFailure.Should().BeTrue();

        // 10. RSA error cases: non-RSA alg, missing modulus, missing exponent, leading-zero modulus, 1024-bit modulus, even exponent
        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)))).IsFailure.Should().BeTrue();

        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-2, w => w.WriteByteString([0x01, 0x00, 0x01])))).IsFailure.Should().BeTrue();

        var validOddMod256 = new byte[256];
        validOddMod256[0] = 0x80;
        validOddMod256[^1] = 0x01;

        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteByteString(validOddMod256)))).IsFailure.Should().BeTrue();

        var leadingZeroMod = new byte[257];
        leadingZeroMod[1] = 0x80;
        leadingZeroMod[^1] = 0x01;
        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteByteString(leadingZeroMod)),
            (-2, w => w.WriteByteString([0x01, 0x00, 0x01])))).IsFailure.Should().BeTrue();

        var shortOddMod128 = new byte[128];
        shortOddMod128[0] = 0x80;
        shortOddMod128[^1] = 0x01;
        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteByteString(shortOddMod128)),
            (-2, w => w.WriteByteString([0x01, 0x00, 0x01])))).IsFailure.Should().BeTrue();

        parser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteByteString(validOddMod256)),
            (-2, w => w.WriteByteString([0x01, 0x00, 0x02])))).IsFailure.Should().BeTrue();

        // 11. TrySkipDefiniteCborValue exhaustive coverage
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(new byte[] { 0x01 }), maxDepth: -1).Should().BeFalse();

        var primitivesW = new CborWriter();
        primitivesW.WriteStartArray(8);
        primitivesW.WriteUInt64(1);
        primitivesW.WriteInt32(-5);
        primitivesW.WriteByteString([1, 2]);
        primitivesW.WriteTextString("hi");
        primitivesW.WriteBoolean(true);
        primitivesW.WriteNull();
        primitivesW.WriteSimpleValue(CborSimpleValue.Undefined);
        primitivesW.WriteTag(CborTag.UnixTimeSeconds);
        primitivesW.WriteDouble(1.5);
        primitivesW.WriteEndArray();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(primitivesW.Encode()), maxDepth: 4).Should().BeTrue();

        // Array: indefinite, >1024, and child depth overflow
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(new byte[] { 0x9F, 0xFF }), maxDepth: 4).Should().BeFalse();
        var bigArrW = new CborWriter();
        bigArrW.WriteStartArray(1025);
        for (int i = 0; i < 1025; i++)
        {
            bigArrW.WriteInt32(0);
        }

        bigArrW.WriteEndArray();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(bigArrW.Encode()), maxDepth: 4).Should().BeFalse();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(new byte[] { 0x81, 0x01 }), maxDepth: 0).Should().BeFalse();

        // Map: indefinite, >256, unique text & int keys (requireUniqueMapKeys true & false), duplicate text & int keys, boolean key, child depth overflow
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(new byte[] { 0xBF, 0xFF }), maxDepth: 4).Should().BeFalse();
        var bigMapW = new CborWriter();
        bigMapW.WriteStartMap(257);
        for (int i = 0; i < 257; i++)
        {
            bigMapW.WriteInt32(i);
            bigMapW.WriteInt32(0);
        }

        bigMapW.WriteEndMap();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(bigMapW.Encode()), maxDepth: 4).Should().BeFalse();

        var validNestedMapW = new CborWriter();
        validNestedMapW.WriteStartMap(2);
        validNestedMapW.WriteTextString("a");
        validNestedMapW.WriteInt32(1);
        validNestedMapW.WriteInt32(-1);
        validNestedMapW.WriteInt32(2);
        validNestedMapW.WriteEndMap();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(validNestedMapW.Encode()), maxDepth: 4, requireUniqueMapKeys: true).Should().BeTrue();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(validNestedMapW.Encode()), maxDepth: 4, requireUniqueMapKeys: false).Should().BeTrue();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(validNestedMapW.Encode()), maxDepth: 0, requireUniqueMapKeys: true).Should().BeFalse();

        byte[] dupTextMap = [0xA2, 0x61, (byte)'a', 0x01, 0x78, 0x01, (byte)'a', 0x02];
        byte[] dupIntMap = [0xA2, 0x01, 0x01, 0x18, 0x01, 0x02];
        byte[] boolKeyMap = [0xA1, 0xF5, 0x01];
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(dupTextMap), maxDepth: 4, requireUniqueMapKeys: true).Should().BeFalse();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(dupIntMap), maxDepth: 4, requireUniqueMapKeys: true).Should().BeFalse();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(boolKeyMap), maxDepth: 4, requireUniqueMapKeys: true).Should().BeFalse();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(new byte[] { 0x5F, 0xFF }), maxDepth: 4).Should().BeFalse();
    }

    [Fact]
    public void NoneAndPackedAndTrustValidator_CoverRemainingBranchesAndEd25519SelfAttestation()
    {
        var rawAuth = WebAuthnTestContext.CreateAuthDataBuffer();
        var authData = new AuthenticatorDataParser(new CoseKeyParser()).Parse(rawAuth).Value;
        var clientHash = SHA256.HashData("packed-client"u8);

        // 1. NoneAttestationVerifier when AllowNoneAttestation == false
        var strictNone = new NoneAttestationVerifier(Options.Create(new WebAuthnOptions { AllowNoneAttestation = false }));
        strictNone.Verify(new AttestationStatement("none", Array.Empty<byte>()), authData, clientHash).IsFailure.Should().BeTrue();

        // 2. AttestationTrustValidator with 3-cert chain (Root -> Intermediate -> Leaf)
        using var rootRsa = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=Packed Root CA", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var rootCert = rootReq.CreateSelfSigned(FixedNow.AddYears(-2), FixedNow.AddYears(10));

        using var interRsa = RSA.Create(2048);
        var interReq = new CertificateRequest("CN=Packed Intermediate CA", interRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var interCert = interReq.Create(rootCert, FixedNow.AddYears(-1), FixedNow.AddYears(5), [1, 2, 3, 4]);

        using var leafEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafReq = new CertificateRequest("CN=Packed Leaf", leafEc, HashAlgorithmName.SHA256);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var interGen = X509SignatureGenerator.CreateForRSA(interRsa, RSASignaturePadding.Pkcs1);
        using var leafCert = leafReq.Create(interCert.SubjectName, interGen, FixedNow.AddMonths(-6), FixedNow.AddYears(2), [5, 6, 7, 8]);

        var trustStore = new StaticTrustStore([rootCert]);
        var trustedPacked = new PackedAttestationVerifier(
            trustStore,
            Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false, AllowNoneAttestation = false, TimeProvider = new FakeTimeProvider(FixedNow) }));

        var signedData = Concat(authData.RawBytes, clientHash);
        var validEcSig = leafEc.SignData(signedData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var chainStmt = new AttestationStatement("packed", Array.Empty<byte>(), validEcSig, -7, [leafCert.RawData, interCert.RawData]);
        trustedPacked.Verify(chainStmt, authData, clientHash).IsSuccess.Should().BeTrue();

        // 3. PackedAttestationVerifier: unsupported alg, ECDSA cert with RS256 alg, RSA cert with ES256 alg, weak 1024-bit RSA cert
        var permissivePacked = new PackedAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        permissivePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1, 2], 99999), authData, clientHash).IsFailure.Should().BeTrue();
        permissivePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1, 2], -257, [leafCert.RawData]), authData, clientHash).IsFailure.Should().BeTrue();
        permissivePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1, 2], -7, [interCert.RawData.Length > 0 ? CreateLeafRsaCert(2048) : Array.Empty<byte>()]), authData, clientHash).IsFailure.Should().BeTrue();
        permissivePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1, 2], -257, [CreateLeafRsaCert(1024)]), authData, clientHash).IsFailure.Should().BeTrue();

        // 4. Packed self-attestation prohibited, algorithm mismatch, and FIDO AAGUID extension malformed / missing AttestedCredentialData
        trustedPacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1, 2], -7), authData, clientHash).IsFailure.Should().BeTrue();
        permissivePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1, 2], -35), authData, clientHash).IsFailure.Should().BeTrue();

        PackedAttestationVerifier.ValidateFidoAaguidExtension(new X509Extension("1.3.6.1.4.1.45724.1.1.4", [0x04, 0x02, 0x01, 0x02], false), Guid.NewGuid()).IsFailure.Should().BeTrue();
        var validAaguidExt = BuildFidoAaguidExtension(Guid.NewGuid(), critical: false);
        PackedAttestationVerifier.ValidateFidoAaguidExtension(validAaguidExt, expectedAaguid: null).IsFailure.Should().BeTrue();

        // 5. Packed self-attestation with Ed25519 (both valid and tampered signatures)
        var (edPub, edSign) = CreateEd25519Signer(seedByte: 0x42);
        var edCoseKey = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, Array.Empty<byte>(), CoseEllipticCurve.Ed25519, x: edPub);
        var edAuthData = new AuthenticatorData(
            authData.RpIdHash,
            authData.Flags,
            1,
            authData.RawBytes,
            new AttestedCredentialData(Guid.NewGuid(), [9, 9], edCoseKey, Array.Empty<byte>()));

        var validEdSig = edSign(signedData);
        permissivePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), validEdSig, -8), edAuthData, clientHash).IsSuccess.Should().BeTrue();

        var badEdSig = (byte[])validEdSig.Clone();
        badEdSig[0] ^= 0xFF;
        permissivePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), badEdSig, -8), edAuthData, clientHash).IsFailure.Should().BeTrue();
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    [InlineData("PS256")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    [InlineData("ES256")]
    [InlineData("ES384")]
    [InlineData("ES512")]
    public void AndroidSafetyNetAttestationVerifier_AllSupportedJwsAlgorithms_VerifySuccessfully(string jwsAlg)
    {
        var fakeTime = new FakeTimeProvider(FixedNow);
        var rawAuth = WebAuthnTestContext.CreateAuthDataBuffer();
        var authData = new AuthenticatorDataParser(new CoseKeyParser()).Parse(rawAuth).Value;
        var clientHash = SHA256.HashData("safetynet-client"u8);
        var nonce = Convert.ToBase64String(SHA256.HashData(Concat(authData.RawBytes, clientHash)));

        var hashAlg = jwsAlg[^3..] switch
        {
            "384" => HashAlgorithmName.SHA384,
            "512" => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };

        byte[] leafDer;
        Func<byte[], byte[]> signFunc;
        using var rsa = RSA.Create(2048);
        var ecCurve = jwsAlg == "ES384" ? ECCurve.NamedCurves.nistP384
            : jwsAlg == "ES512" ? ECCurve.NamedCurves.nistP521
            : ECCurve.NamedCurves.nistP256;
        using var ec = ECDsa.Create(ecCurve);

        if (jwsAlg.StartsWith("ES", StringComparison.Ordinal))
        {
            var req = new CertificateRequest("CN=attest.android.com", ec, hashAlg);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("attest.android.com");
            req.CertificateExtensions.Add(san.Build());
            using var cert = req.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
            leafDer = cert.RawData;
            signFunc = data => ec.SignData(data, hashAlg, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        else
        {
            var req = new CertificateRequest("CN=attest.android.com", rsa, hashAlg, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("attest.android.com");
            req.CertificateExtensions.Add(san.Build());
            using var cert = req.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
            leafDer = cert.RawData;
            var pad = jwsAlg.StartsWith("PS", StringComparison.Ordinal) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            signFunc = data => rsa.SignData(data, hashAlg, pad);
        }

        var headerB64 = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { alg = jwsAlg, x5c = new[] { Convert.ToBase64String(leafDer) } }));
        var payloadB64 = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            nonce,
            timestampMs = FixedNow.ToUnixTimeMilliseconds(),
            ctsProfileMatch = true,
            basicIntegrity = true,
        }));
        var sigB64 = Base64Url(signFunc(Encoding.UTF8.GetBytes($"{headerB64}.{payloadB64}")));
        var jwsBytes = Encoding.UTF8.GetBytes($"{headerB64}.{payloadB64}.{sigB64}");

        var verifier = new AndroidSafetyNetAttestationVerifier(
            options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }),
            timeProvider: fakeTime);
        verifier.Verify(new AttestationStatement("android-safetynet", jwsBytes), authData, clientHash).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void AndroidSafetyNetAttestationVerifier_PayloadAndHeaderValidationFailures()
    {
        var fakeTime = new FakeTimeProvider(FixedNow);
        var rawAuth = WebAuthnTestContext.CreateAuthDataBuffer();
        var authData = new AuthenticatorDataParser(new CoseKeyParser()).Parse(rawAuth).Value;
        var clientHash = SHA256.HashData("safetynet-err"u8);
        var nonce = Convert.ToBase64String(SHA256.HashData(Concat(authData.RawBytes, clientHash)));
        var verifier = new AndroidSafetyNetAttestationVerifier(
            options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }),
            timeProvider: fakeTime);

        AttestationStatement MakeJws(string h, string p, string s = "c2ln") =>
            new("android-safetynet", Encoding.UTF8.GetBytes($"{h}.{p}.{s}"));

        // Missing ctsProfileMatch, missing timestampMs, out-of-range timestampMs
        verifier.Verify(MakeJws("e30", Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { nonce }))), authData, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(MakeJws("e30", Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { nonce, ctsProfileMatch = true, basicIntegrity = true }))), authData, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(MakeJws("e30", Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { nonce, ctsProfileMatch = true, basicIntegrity = true, timestampMs = long.MaxValue }))), authData, clientHash).IsFailure.Should().BeTrue();

        // Valid payload with malformed header Base64Url, invalid header JSON, disallowed alg, missing x5c, corrupt x5c, empty x5c, CA leaf cert
        var validPayloadB64 = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            nonce,
            ctsProfileMatch = true,
            basicIntegrity = true,
            timestampMs = FixedNow.ToUnixTimeMilliseconds(),
        }));

        verifier.Verify(MakeJws("%%%bad%%%", validPayloadB64), authData, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(MakeJws(Base64Url("{not-json"u8), validPayloadB64), authData, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(MakeJws(Base64Url("{\"alg\":\"EdDSA\"}"u8), validPayloadB64), authData, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(MakeJws(Base64Url("{\"alg\":\"RS256\"}"u8), validPayloadB64), authData, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(MakeJws(Base64Url("{\"alg\":\"RS256\",\"x5c\":[\"%%%bad%%%\"]}"u8), validPayloadB64), authData, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(MakeJws(Base64Url("{\"alg\":\"RS256\",\"x5c\":[\"\"]}"u8), validPayloadB64), authData, clientHash).IsFailure.Should().BeTrue();

        using var caRsa = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=attest.android.com", caRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var caCert = caReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(10));
        var caHeader = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", x5c = new[] { Convert.ToBase64String(caCert.RawData) } }));
        verifier.Verify(MakeJws(caHeader, validPayloadB64), authData, clientHash).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void TpmAttestationVerifier_CertInfoPubAreaAndAikExtensionBranches()
    {
        var verifier = new TpmAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var (baseStmt, baseAuth, clientHash, baseCertInfo, basePubArea) = WebAuthnTestContext.BuildCompliantTpmFixture();

        // 1. Missing pubArea and missing AttestedCredentialData
        verifier.Verify(new AttestationStatement("tpm", baseCertInfo, baseStmt.Signature, baseStmt.Algorithm, baseStmt.X5c) { Version = "2.0", PubArea = null }, baseAuth, clientHash).IsFailure.Should().BeTrue();
        var noAttCredAuth = new AuthenticatorData(baseAuth.RpIdHash, AuthenticatorDataFlags.UserPresent, 1, baseAuth.RawBytes, attestedCredentialData: null);
        verifier.Verify(baseStmt, noAttCredAuth, clientHash).IsFailure.Should().BeTrue();

        // 2. certInfo truncations & clockSafe > 1:
        // baseCertInfo layout: header+extraData = 10 + 32 = 42 bytes, clockInfo+fw = 25 bytes (42..66), nameSize = 2 (67..68), name = 34 (69..102), qualNameSize = 2 (103..104)
        AttestationStatement WithCertInfo(byte[] ci) =>
            new("tpm", ci, baseStmt.Signature, baseStmt.Algorithm, baseStmt.X5c) { Version = "2.0", PubArea = basePubArea };

        verifier.Verify(WithCertInfo(baseCertInfo[..50]), baseAuth, clientHash).IsFailure.Should().BeTrue(); // < offset+25
        var badClockSafe = (byte[])baseCertInfo.Clone();
        badClockSafe[42 + 16] = 2;
        verifier.Verify(WithCertInfo(badClockSafe), baseAuth, clientHash).IsFailure.Should().BeTrue(); // clockSafe > 1
        verifier.Verify(WithCertInfo(baseCertInfo[..67]), baseAuth, clientHash).IsFailure.Should().BeTrue(); // missing nameSize
        verifier.Verify(WithCertInfo(baseCertInfo[..75]), baseAuth, clientHash).IsFailure.Should().BeTrue(); // truncated name
        verifier.Verify(WithCertInfo(baseCertInfo[..103]), baseAuth, clientHash).IsFailure.Should().BeTrue(); // missing qualifiedNameSize
        verifier.Verify(WithCertInfo(Concat(baseCertInfo, [0x00])), baseAuth, clientHash).IsFailure.Should().BeTrue(); // trailing byte

        // 3. pubArea general & RSA truncations/schemes:
        AttestationStatement WithPubArea(byte[] pa) =>
            new("tpm", baseCertInfo, baseStmt.Signature, baseStmt.Algorithm, baseStmt.X5c) { Version = "2.0", PubArea = pa };

        var badNameAlg = (byte[])basePubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badNameAlg.AsSpan(2, 2), 0x0004); // SHA-1 unsupported
        verifier.Verify(WithPubArea(badNameAlg), baseAuth, clientHash).IsFailure.Should().BeTrue();

        verifier.Verify(WithPubArea(basePubArea[..8]), baseAuth, clientHash).IsFailure.Should().BeTrue(); // truncated before authPolicySize
        var truncPolicy = new byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(truncPolicy.AsSpan(0, 2), 0x0001);
        BinaryPrimitives.WriteUInt16BigEndian(truncPolicy.AsSpan(2, 2), 0x000B);
        BinaryPrimitives.WriteUInt16BigEndian(truncPolicy.AsSpan(8, 2), 50);
        verifier.Verify(WithPubArea(truncPolicy), baseAuth, clientHash).IsFailure.Should().BeTrue();

        var badRsaSym = (byte[])basePubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badRsaSym.AsSpan(10, 2), 0x0006);
        verifier.Verify(WithPubArea(badRsaSym), baseAuth, clientHash).IsFailure.Should().BeTrue();
        verifier.Verify(WithPubArea(basePubArea[..12]), baseAuth, clientHash).IsFailure.Should().BeTrue(); // truncated before RSA scheme

        // RSA scheme = TPM_ALG_RSASSA (0x0014): truncated (14 bytes) and non-truncated (followed by hashAlg, truncated before keyBits)
        var rsaSchemeTrunc = (byte[])basePubArea[..14].Clone();
        BinaryPrimitives.WriteUInt16BigEndian(rsaSchemeTrunc.AsSpan(12, 2), 0x0014);
        verifier.Verify(WithPubArea(rsaSchemeTrunc), baseAuth, clientHash).IsFailure.Should().BeTrue();

        var rsaSchemeWithHashTrunc = new byte[18];
        basePubArea[..12].CopyTo(rsaSchemeWithHashTrunc, 0);
        BinaryPrimitives.WriteUInt16BigEndian(rsaSchemeWithHashTrunc.AsSpan(12, 2), 0x0014);
        BinaryPrimitives.WriteUInt16BigEndian(rsaSchemeWithHashTrunc.AsSpan(14, 2), 0x000B);
        verifier.Verify(WithPubArea(rsaSchemeWithHashTrunc), baseAuth, clientHash).IsFailure.Should().BeTrue(); // hits offset+=2 and then < offset+8!

        var badRsaScheme = (byte[])basePubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badRsaScheme.AsSpan(12, 2), 0x9999);
        verifier.Verify(WithPubArea(badRsaScheme), baseAuth, clientHash).IsFailure.Should().BeTrue();

        var badRsaKeyBits = (byte[])basePubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badRsaKeyBits.AsSpan(14, 2), 1024);
        verifier.Verify(WithPubArea(badRsaKeyBits), baseAuth, clientHash).IsFailure.Should().BeTrue();

        // RSA pubArea against ECC COSE key (PubAreaMismatch) + unknown keyTypeAlg (0x9999)
        var (eccStmt, eccAuth, eccClientHash, eccCertInfo, eccPubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(useEccCredential: true);
        AttestationStatement WithEccPubArea(byte[] pa) =>
            new("tpm", eccCertInfo, eccStmt.Signature, eccStmt.Algorithm, eccStmt.X5c) { Version = "2.0", PubArea = pa };

        verifier.Verify(WithEccPubArea(basePubArea), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        var unknownKeyType = (byte[])basePubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(unknownKeyType.AsSpan(0, 2), 0x9999);
        verifier.Verify(WithPubArea(unknownKeyType), baseAuth, clientHash).IsFailure.Should().BeTrue();

        // 4. ECC pubArea branches: SHA-384 & SHA-512 nameAlg, symmetric!=NULL, truncations, TPM_ALG_ECDSA scheme, P-384/P-521/unknown curve, kdf!=NULL
        var sha384Ecc = (byte[])eccPubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(sha384Ecc.AsSpan(2, 2), 0x000C); // SHA-384 nameAlg (fails later at CertifyName)
        verifier.Verify(WithEccPubArea(sha384Ecc), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        var sha512Ecc = (byte[])eccPubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(sha512Ecc.AsSpan(2, 2), 0x000D); // SHA-512 nameAlg
        verifier.Verify(WithEccPubArea(sha512Ecc), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        var badEccSym = (byte[])eccPubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badEccSym.AsSpan(10, 2), 0x0006);
        verifier.Verify(WithEccPubArea(badEccSym), eccAuth, eccClientHash).IsFailure.Should().BeTrue();
        verifier.Verify(WithEccPubArea(eccPubArea[..12]), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        var eccSchemeTrunc = (byte[])eccPubArea[..14].Clone();
        BinaryPrimitives.WriteUInt16BigEndian(eccSchemeTrunc.AsSpan(12, 2), 0x0018);
        verifier.Verify(WithEccPubArea(eccSchemeTrunc), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        var eccSchemeWithHashTrunc = new byte[18];
        eccPubArea[..12].CopyTo(eccSchemeWithHashTrunc, 0);
        BinaryPrimitives.WriteUInt16BigEndian(eccSchemeWithHashTrunc.AsSpan(12, 2), 0x0018);
        BinaryPrimitives.WriteUInt16BigEndian(eccSchemeWithHashTrunc.AsSpan(14, 2), 0x000B);
        verifier.Verify(WithEccPubArea(eccSchemeWithHashTrunc), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        var badEccScheme = (byte[])eccPubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badEccScheme.AsSpan(12, 2), 0x9999);
        verifier.Verify(WithEccPubArea(badEccScheme), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        foreach (ushort curveId in new ushort[] { 0x0004, 0x0005, 0x9999 })
        {
            var curveTest = (byte[])eccPubArea.Clone();
            BinaryPrimitives.WriteUInt16BigEndian(curveTest.AsSpan(14, 2), curveId);
            verifier.Verify(WithEccPubArea(curveTest), eccAuth, eccClientHash).IsFailure.Should().BeTrue();
        }

        var badEccKdf = (byte[])eccPubArea.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(badEccKdf.AsSpan(16, 2), 0x0022);
        verifier.Verify(WithEccPubArea(badEccKdf), eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        verifier.Verify(WithEccPubArea(eccPubArea[..18]), eccAuth, eccClientHash).IsFailure.Should().BeTrue(); // truncated before X size
        verifier.Verify(WithEccPubArea(eccPubArea[..30]), eccAuth, eccClientHash).IsFailure.Should().BeTrue(); // truncated in X
        verifier.Verify(WithEccPubArea(Concat(eccPubArea, [0x00])), eccAuth, eccClientHash).IsFailure.Should().BeTrue(); // trailing byte after Y

        // 5. AIK certificate extension policy branches: wrong EKU, missing both SAN and EKU, and critical FIDO AAGUID extension
        using var aikRsa = RSA.Create(2048);
        var wrongEkuReq = new CertificateRequest("", aikRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        wrongEkuReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        wrongEkuReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var wrongEkuCert = wrongEkuReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
        verifier.Verify(new AttestationStatement("tpm", baseCertInfo, baseStmt.Signature, baseStmt.Algorithm, [wrongEkuCert.RawData]) { Version = "2.0", PubArea = basePubArea }, baseAuth, clientHash).IsFailure.Should().BeTrue();

        var noSanNoEkuReq = new CertificateRequest("", aikRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        noSanNoEkuReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var noSanNoEkuCert = noSanNoEkuReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
        verifier.Verify(new AttestationStatement("tpm", baseCertInfo, baseStmt.Signature, baseStmt.Algorithm, [noSanNoEkuCert.RawData]) { Version = "2.0", PubArea = basePubArea }, baseAuth, clientHash).IsFailure.Should().BeTrue();

        var critAaguidReq = new CertificateRequest("", aikRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        critAaguidReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        critAaguidReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("2.23.133.8.3") }, false));
        critAaguidReq.CertificateExtensions.Add(BuildFidoAaguidExtension(baseAuth.AttestedCredentialData!.Aaguid, critical: true));
        using var critAaguidCert = critAaguidReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
        verifier.Verify(new AttestationStatement("tpm", baseCertInfo, baseStmt.Signature, baseStmt.Algorithm, [critAaguidCert.RawData]) { Version = "2.0", PubArea = basePubArea }, baseAuth, clientHash).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task WebAuthnCeremonyService_ClientDataAttestationObjectCeremonyGuardsAndEd25519Assertion()
    {
        // 1. Short ChallengeLengthBytes throws on CreateRegistrationOptions & CreateAuthenticationOptions
        var (shortChalSvc, _) = WebAuthnTestContext.CreateService(o => o.ChallengeLengthBytes = 8);
        var user = new PublicKeyCredentialUserEntity([1, 2, 3], "alice", "Alice");
        Assert.Throws<InvalidOperationException>(() => shortChalSvc.CreateRegistrationOptions(user));
        Assert.Throws<InvalidOperationException>(() => shortChalSvc.CreateAuthenticationOptions());

        var (service, _) = WebAuthnTestContext.CreateService();
        var challenge = RandomNumberGenerator.GetBytes(32);

        // 2. VerifyRegistrationAsync & VerifyAuthenticationAsync boundary guards
        (await service.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id1", [1], [1], [1]), new byte[8], [1])).IsFailure.Should().BeTrue();

        var dummyKey = new CoseKeyParser().Parse(WebAuthnTestContext.EncodeValidEs256CoseKey()).Value;
        (await service.VerifyAuthenticationAsync(new AuthenticatorAssertionRawResponse("id1", [1], Array.Empty<byte>(), new byte[37], [1]), challenge, dummyKey, 0)).IsFailure.Should().BeTrue();
        (await service.VerifyAuthenticationAsync(new AuthenticatorAssertionRawResponse("id1", [1], [1], new byte[8193], [1]), challenge, dummyKey, 0)).IsFailure.Should().BeTrue();

        // 3. SupportedAlgorithms check and custom IAuthenticatorDataParser backup-flag / AT-on-assertion defense-in-depth guards
        var (noEs256Svc, _) = WebAuthnTestContext.CreateService(o =>
        {
            o.SupportedAlgorithms.Clear();
            o.SupportedAlgorithms.Add(CoseAlgorithmIdentifier.RS256);
        });
        var validClientJson = BuildClientDataJson("webauthn.create", challenge, "https://localhost:5001");
        var validNoneAttObj = BuildNoneAttestationObject(WebAuthnTestContext.CreateAuthDataBuffer());
        (await noEs256Svc.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id1", [1], validClientJson, validNoneAttObj), challenge, [1])).IsFailure.Should().BeTrue();

        var rpHash = SHA256.HashData("localhost"u8);
        var invalidBackupAuthData = new AuthenticatorData(
            rpHash,
            AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.BackupState,
            1,
            new byte[37],
            new AttestedCredentialData(Guid.NewGuid(), [1], dummyKey, Array.Empty<byte>()));
        var stubRegSvc = new WebAuthnCeremonyService(
            Options.Create(new WebAuthnOptions { RpId = "localhost", AllowedOrigins = { "https://localhost:5001" } }),
            new StaticAuthDataParser(invalidBackupAuthData),
            [new NoneAttestationVerifier()]);
        (await stubRegSvc.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id1", [1], validClientJson, validNoneAttObj), challenge, [1])).IsFailure.Should().BeTrue();

        var getClientJson = BuildClientDataJson("webauthn.get", challenge, "https://localhost:5001");
        (await stubRegSvc.VerifyAuthenticationAsync(new AuthenticatorAssertionRawResponse("id1", [1], getClientJson, new byte[37], [1]), challenge, dummyKey, 0)).IsFailure.Should().BeTrue();

        var invalidBackupNoAt = new AuthenticatorData(rpHash, AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.BackupState, 1, new byte[37]);
        var stubAuthSvc = new WebAuthnCeremonyService(
            Options.Create(new WebAuthnOptions { RpId = "localhost", AllowedOrigins = { "https://localhost:5001" } }),
            new StaticAuthDataParser(invalidBackupNoAt),
            []);
        (await stubAuthSvc.VerifyAuthenticationAsync(new AuthenticatorAssertionRawResponse("id1", [1], getClientJson, new byte[37], [1]), challenge, dummyKey, 0)).IsFailure.Should().BeTrue();

        // 4. ParseAndValidateClientData exhaustive JSON branches
        service.ParseAndValidateClientData(Array.Empty<byte>(), "webauthn.create", challenge).IsFailure.Should().BeTrue();
        service.ParseAndValidateClientData("[1,2]"u8.ToArray(), "webauthn.create", challenge).IsFailure.Should().BeTrue();

        var chB64 = Base64Url(challenge);
        foreach (var badJson in new[]
        {
            "{\"type\":123}",
            "{\"type\":\"webauthn.create\",\"challenge\":123}",
            "{\"type\":\"webauthn.create\",\"challenge\":\"" + chB64 + "\",\"origin\":123}",
            "{\"type\":\"webauthn.create\",\"challenge\":\"" + chB64 + "\",\"origin\":\"https://localhost:5001\",\"crossOrigin\":\"bad\"}",
            "{\"type\":\"webauthn.create\",\"challenge\":\"" + chB64 + "\",\"origin\":\"https://localhost:5001\",\"extra\":{\"a\":1,\"a\":2}}",
            "{\"type\":\"webauthn.create\",\"challenge\":\"" + chB64 + "\",\"origin\":\"https://localhost:5001\",\"deep\":[[[[[[[[[[[[[[1]]]]]]]]]]]]]]}",
        })
        {
            service.ParseAndValidateClientData(Encoding.UTF8.GetBytes(badJson), "webauthn.create", challenge).IsFailure.Should().BeTrue();
        }

        var okWithNullCrossAndNested = "{\"type\":\"webauthn.create\",\"challenge\":\"" + chB64 + "\",\"origin\":\"https://localhost:5001\",\"crossOrigin\":null,\"ext\":{\"k\":[1,true,{\"m\":\"v\"}]}}";
        service.ParseAndValidateClientData(Encoding.UTF8.GetBytes(okWithNullCrossAndNested), "webauthn.create", challenge).IsSuccess.Should().BeTrue();

        // 5. ParseAttestationObject exhaustive CBOR type/duplicate/skip branches
        service.ParseAttestationObject(Array.Empty<byte>()).IsFailure.Should().BeTrue();

        // Non-text top key, duplicate top key (0x63 "fmt" vs 0x78 0x03 "fmt"), bad fmt, bad authData, bad attStmt, indefinite attStmt, unknown top key indefinite
        service.ParseAttestationObject([0xA1, 0x01, 0x64, (byte)'n', (byte)'o', (byte)'n', (byte)'e']).IsFailure.Should().BeTrue();
        service.ParseAttestationObject([0xA2, 0x63, (byte)'f', (byte)'m', (byte)'t', 0x61, (byte)'a', 0x78, 0x03, (byte)'f', (byte)'m', (byte)'t', 0x61, (byte)'b']).IsFailure.Should().BeTrue();
        service.ParseAttestationObject(EncodeTopMap(("fmt", w => w.WriteInt32(1)))).IsFailure.Should().BeTrue();
        service.ParseAttestationObject(EncodeTopMap(("authData", w => w.WriteTextString("bad")))).IsFailure.Should().BeTrue();
        service.ParseAttestationObject(EncodeTopMap(("attStmt", w => w.WriteInt32(1)))).IsFailure.Should().BeTrue();
        service.ParseAttestationObject([0xA1, 0x67, (byte)'a', (byte)'t', (byte)'t', (byte)'S', (byte)'t', (byte)'m', (byte)'t', 0xBF, 0xFF]).IsFailure.Should().BeTrue();
        service.ParseAttestationObject([0xA1, 0x65, (byte)'e', (byte)'x', (byte)'t', (byte)'r', (byte)'a', 0x5F, 0xFF]).IsFailure.Should().BeTrue();

        // attStmt inner errors: non-text key, duplicate key (0x63 "ver" vs 0x78 0x03 "ver"), bad sig/alg/x5c/response/certInfo/pubArea/ver, indefinite extra
        service.ParseAttestationObject([0xA1, 0x67, (byte)'a', (byte)'t', (byte)'t', (byte)'S', (byte)'t', (byte)'m', (byte)'t', 0xA1, 0x01, 0x02]).IsFailure.Should().BeTrue();
        service.ParseAttestationObject([0xA1, 0x67, (byte)'a', (byte)'t', (byte)'t', (byte)'S', (byte)'t', (byte)'m', (byte)'t', 0xA2, 0x63, (byte)'v', (byte)'e', (byte)'r', 0x61, (byte)'2', 0x78, 0x03, (byte)'v', (byte)'e', (byte)'r', 0x61, (byte)'2']).IsFailure.Should().BeTrue();

        foreach (var badStmt in new (string Key, Action<CborWriter> WriteVal)[]
        {
            ("sig", w => w.WriteTextString("bad")),
            ("alg", w => w.WriteTextString("bad")),
            ("x5c", w => w.WriteInt32(1)),
            ("x5c", w =>
            {
                w.WriteStartArray(17);
                for (int i = 0; i < 17; i++)
                {
                    w.WriteByteString([1]);
                }

                w.WriteEndArray();
            }),
            ("x5c", w =>
            {
                w.WriteStartArray(1);
                w.WriteTextString("bad");
                w.WriteEndArray();
            }),
            ("response", w => w.WriteInt32(1)),
            ("certInfo", w => w.WriteInt32(1)),
            ("pubArea", w => w.WriteInt32(1)),
            ("ver", w => w.WriteInt32(1)),
        })
        {
            var cbor = EncodeTopMap(("attStmt", w =>
            {
                w.WriteStartMap(1);
                w.WriteTextString(badStmt.Key);
                badStmt.WriteVal(w);
                w.WriteEndMap();
            }
            ));
            service.ParseAttestationObject(cbor).IsFailure.Should().BeTrue();
        }

        // attStmt indefinite unknown field
        service.ParseAttestationObject([0xA1, 0x67, (byte)'a', (byte)'t', (byte)'t', (byte)'S', (byte)'t', (byte)'m', (byte)'t', 0xA1, 0x63, (byte)'e', (byte)'x', (byte)'t', 0x5F, 0xFF]).IsFailure.Should().BeTrue();

        // Valid ParseAttestationObject with text "response", valid "pubArea", valid "ver", and extra top/attStmt fields
        var richAttCbor = EncodeTopMap(
            ("fmt", w => w.WriteTextString("tpm")),
            ("authData", w => w.WriteByteString(WebAuthnTestContext.CreateAuthDataBuffer())),
            ("topExtra", w => w.WriteInt32(42)),
            ("attStmt", w =>
            {
                w.WriteStartMap(4);
                w.WriteTextString("response");
                w.WriteTextString("header.payload.sig");
                w.WriteTextString("pubArea");
                w.WriteByteString([1, 2, 3, 4]);
                w.WriteTextString("ver");
                w.WriteTextString("2.0");
                w.WriteTextString("stmtExtra");
                w.WriteInt32(7);
                w.WriteEndMap();
            }
        ));
        var parsedRich = service.ParseAttestationObject(richAttCbor);
        parsedRich.IsSuccess.Should().BeTrue();
        parsedRich.Value.Statement.Version.Should().Be("2.0");
        parsedRich.Value.Statement.PubArea.Should().Equal([1, 2, 3, 4]);

        // 6. VerifyAssertionSignature with Ed25519 (valid, invalid signature, and malformed OKP key)
        var (edPub, edSign) = CreateEd25519Signer(seedByte: 0x77);
        var edKey = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, Array.Empty<byte>(), CoseEllipticCurve.Ed25519, x: edPub);
        var assertionMsg = "webauthn-ed25519-assertion"u8.ToArray();
        var edSig = edSign(assertionMsg);

        WebAuthnCeremonyService.VerifyAssertionSignature(edKey, assertionMsg, edSig).IsSuccess.Should().BeTrue();

        var tamperedEdSig = (byte[])edSig.Clone();
        tamperedEdSig[10] ^= 0xFF;
        WebAuthnCeremonyService.VerifyAssertionSignature(edKey, assertionMsg, tamperedEdSig).IsFailure.Should().BeTrue();

        var malformedOkpKey = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, Array.Empty<byte>(), CoseEllipticCurve.Ed25519, x: new byte[16]);
        WebAuthnCeremonyService.VerifyAssertionSignature(malformedOkpKey, assertionMsg, edSig).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task WebAuthn_RemainingBranchCompletionCases()
    {
        // 1. DefaultAttestationTrustStore null guards and null AttestationRootCertificates
        Assert.Throws<ArgumentNullException>(() => new DefaultAttestationTrustStore(null!));
        var nullRootsStore = new DefaultAttestationTrustStore(Options.Create(new WebAuthnOptions { AttestationRootCertificates = null! }));
        nullRootsStore.GetTrustAnchors("packed", null).Should().BeEmpty();

        var rawAuth = WebAuthnTestContext.CreateAuthDataBuffer();
        var authData = new AuthenticatorDataParser(new CoseKeyParser()).Parse(rawAuth).Value;
        var clientHash = SHA256.HashData("branch-completion"u8);

        // 2. NoneAttestationVerifier remaining attStmt fields (Algorithm, Version, PubArea)
        var noneVerifier = new NoneAttestationVerifier();
        noneVerifier.Verify(new AttestationStatement("none", Array.Empty<byte>(), algorithm: -7), authData, clientHash).IsFailure.Should().BeTrue();
        noneVerifier.Verify(new AttestationStatement("none", Array.Empty<byte>()) { Version = "2.0" }, authData, clientHash).IsFailure.Should().BeTrue();
        noneVerifier.Verify(new AttestationStatement("none", Array.Empty<byte>()) { PubArea = [1] }, authData, clientHash).IsFailure.Should().BeTrue();

        // 3. PackedAttestationVerifier: null options/trustStore, int32 overflow algs, matching AAGUID extension, DER tag/len mismatches
        var barePacked = new PackedAttestationVerifier();
        barePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1], long.MaxValue), authData, clientHash).IsFailure.Should().BeTrue();
        barePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1], long.MinValue), authData, clientHash).IsFailure.Should().BeTrue();

        using var leafEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var packedLeafReq = new CertificateRequest("CN=Packed AAGUID Leaf", leafEc, HashAlgorithmName.SHA256);
        packedLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        packedLeafReq.CertificateExtensions.Add(BuildFidoAaguidExtension(authData.AttestedCredentialData!.Aaguid, critical: false));
        using var packedLeafCert = packedLeafReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
        barePacked.Verify(new AttestationStatement("packed", Array.Empty<byte>(), [1, 2], -7, [packedLeafCert.RawData]), authData, clientHash).IsFailure.Should().BeTrue();

        var badDerTag = new byte[18];
        badDerTag[0] = 0x05;
        badDerTag[1] = 0x10;
        PackedAttestationVerifier.ValidateFidoAaguidExtension(new X509Extension("1.3.6.1.4.1.45724.1.1.4", badDerTag, false), Guid.NewGuid()).IsFailure.Should().BeTrue();

        var badDerLen = new byte[18];
        badDerLen[0] = 0x04;
        badDerLen[1] = 0x11;
        PackedAttestationVerifier.ValidateFidoAaguidExtension(new X509Extension("1.3.6.1.4.1.45724.1.1.4", badDerLen, false), Guid.NewGuid()).IsFailure.Should().BeTrue();

        // 4. FidoU2FAttestationVerifier: null options/trustStore, non-null trustStore, and null Curve on EC2 key
        var u2fKey = authData.AttestedCredentialData.PublicKey;
        var u2fAuthZeroAaguid = new AuthenticatorData(
            authData.RpIdHash,
            authData.Flags,
            1,
            authData.RawBytes,
            new AttestedCredentialData(Guid.Empty, [1, 2], u2fKey, Array.Empty<byte>()));
        var bareU2f = new FidoU2FAttestationVerifier();
        bareU2f.Verify(new AttestationStatement("fido-u2f", Array.Empty<byte>(), [1, 2], x5c: [packedLeafCert.RawData]), u2fAuthZeroAaguid, clientHash).IsFailure.Should().BeTrue();

        var storeU2f = new FidoU2FAttestationVerifier(trustStore: new StaticTrustStore([]));
        storeU2f.Verify(new AttestationStatement("fido-u2f", Array.Empty<byte>(), [1, 2], x5c: [packedLeafCert.RawData]), u2fAuthZeroAaguid, clientHash).IsFailure.Should().BeTrue();

        var nullCurveAuth = new AuthenticatorData(
            authData.RpIdHash,
            authData.Flags,
            1,
            authData.RawBytes,
            new AttestedCredentialData(Guid.Empty, [1, 2], new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, Array.Empty<byte>(), curve: null, x: new byte[32], y: new byte[32]), Array.Empty<byte>()));
        bareU2f.Verify(new AttestationStatement("fido-u2f", Array.Empty<byte>(), [1, 2], x5c: [packedLeafCert.RawData]), nullCurveAuth, clientHash).IsFailure.Should().BeTrue();

        // 5. AndroidSafetyNetAttestationVerifier: null options/timeProvider/trustStore, options.TimeProvider + SafetyNetMaxAge + trustStore, and non-boolean/non-string claim types
        var nonce = Convert.ToBase64String(SHA256.HashData(Concat(authData.RawBytes, clientHash)));
        var bareSafetyNet = new AndroidSafetyNetAttestationVerifier();
        var sysNowPayload = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            nonce,
            ctsProfileMatch = true,
            basicIntegrity = true,
            timestampMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        }));
        var leafHeader = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { alg = "ES256", x5c = new[] { Convert.ToBase64String(packedLeafCert.RawData) } }));
        bareSafetyNet.Verify(new AttestationStatement("android-safetynet", Encoding.UTF8.GetBytes($"{leafHeader}.{sysNowPayload}.c2ln")), authData, clientHash).IsFailure.Should().BeTrue();

        var optClockSafetyNet = new AndroidSafetyNetAttestationVerifier(
            trustStore: new StaticTrustStore([]),
            options: Options.Create(new WebAuthnOptions
            {
                SafetyNetMaxAge = TimeSpan.FromMinutes(10),
                TimeProvider = new FakeTimeProvider(FixedNow),
                AllowUntrustedAttestation = false,
            }),
            timeProvider: null);
        var fixedPayload = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            nonce,
            ctsProfileMatch = true,
            basicIntegrity = true,
            timestampMs = FixedNow.ToUnixTimeMilliseconds(),
        }));
        optClockSafetyNet.Verify(new AttestationStatement("android-safetynet", Encoding.UTF8.GetBytes($"{leafHeader}.{fixedPayload}.c2ln")), authData, clientHash).IsFailure.Should().BeTrue();

        foreach (var badPayloadObj in new object[]
        {
            new { nonce = 123 },
            new { nonce, ctsProfileMatch = "not-bool" },
            new { nonce, ctsProfileMatch = true, basicIntegrity = "not-bool" },
        })
        {
            var p = Base64Url(JsonSerializer.SerializeToUtf8Bytes(badPayloadObj));
            bareSafetyNet.Verify(new AttestationStatement("android-safetynet", Encoding.UTF8.GetBytes($"e30.{p}.c2ln")), authData, clientHash).IsFailure.Should().BeTrue();
        }

        // 6. TpmAttestationVerifier: null options/trustStore, trustStore non-null, null Version, non-zero RSA exponent & mismatch branches, ECC coordinate mismatch branches, valid matching AAGUID on AIK
        var (tpmStmt, tpmAuth, tpmClientHash, tpmCertInfo, tpmPubArea) = WebAuthnTestContext.BuildCompliantTpmFixture();
        new TpmAttestationVerifier().Verify(tpmStmt, tpmAuth, tpmClientHash).IsFailure.Should().BeTrue();
        new TpmAttestationVerifier(trustStore: new StaticTrustStore([])).Verify(tpmStmt, tpmAuth, tpmClientHash).IsFailure.Should().BeTrue();

        var tpmPermissive = new TpmAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        tpmPermissive.Verify(new AttestationStatement("tpm", tpmCertInfo, tpmStmt.Signature, tpmStmt.Algorithm, tpmStmt.X5c) { Version = null, PubArea = tpmPubArea }, tpmAuth, tpmClientHash).IsFailure.Should().BeTrue();

        // Explicit RSA exponent (0x01020304 -> firstNonZero == 0, exponent mismatch) & tampered modulus & null modulus/exponent
        var explicitExpPubArea = (byte[])tpmPubArea.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(explicitExpPubArea.AsSpan(16, 4), 0x01020304u);
        tpmPermissive.Verify(new AttestationStatement("tpm", tpmCertInfo, tpmStmt.Signature, tpmStmt.Algorithm, tpmStmt.X5c) { Version = "2.0", PubArea = explicitExpPubArea }, tpmAuth, tpmClientHash).IsFailure.Should().BeTrue();

        var tamperedModPubArea = (byte[])tpmPubArea.Clone();
        tamperedModPubArea[30] ^= 0xFF;
        tpmPermissive.Verify(new AttestationStatement("tpm", tpmCertInfo, tpmStmt.Signature, tpmStmt.Algorithm, tpmStmt.X5c) { Version = "2.0", PubArea = tamperedModPubArea }, tpmAuth, tpmClientHash).IsFailure.Should().BeTrue();

        foreach (var badRsaCose in new[]
        {
            new CosePublicKey(CoseKeyType.Rsa, CoseAlgorithmIdentifier.RS256, Array.Empty<byte>(), modulus: null, exponent: [1, 0, 1]),
            new CosePublicKey(CoseKeyType.Rsa, CoseAlgorithmIdentifier.RS256, Array.Empty<byte>(), modulus: tpmAuth.AttestedCredentialData!.PublicKey.Modulus, exponent: null),
        })
        {
            var badAuth = new AuthenticatorData(tpmAuth.RpIdHash, tpmAuth.Flags, 1, tpmAuth.RawBytes, new AttestedCredentialData(tpmAuth.AttestedCredentialData.Aaguid, [1], badRsaCose, Array.Empty<byte>()));
            tpmPermissive.Verify(tpmStmt, badAuth, tpmClientHash).IsFailure.Should().BeTrue();
        }

        // ECC coordinate mismatches & null X/Y
        var (eccStmt, eccAuth, eccClientHash, eccCertInfo, eccPubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(useEccCredential: true);
        var tamperedXPubArea = (byte[])eccPubArea.Clone();
        tamperedXPubArea[22] ^= 0xFF;
        tpmPermissive.Verify(new AttestationStatement("tpm", eccCertInfo, eccStmt.Signature, eccStmt.Algorithm, eccStmt.X5c) { Version = "2.0", PubArea = tamperedXPubArea }, eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        var tamperedYPubArea = (byte[])eccPubArea.Clone();
        tamperedYPubArea[^2] ^= 0xFF;
        tpmPermissive.Verify(new AttestationStatement("tpm", eccCertInfo, eccStmt.Signature, eccStmt.Algorithm, eccStmt.X5c) { Version = "2.0", PubArea = tamperedYPubArea }, eccAuth, eccClientHash).IsFailure.Should().BeTrue();

        foreach (var badEccCose in new[]
        {
            new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, Array.Empty<byte>(), CoseEllipticCurve.P256, x: null, y: new byte[32]),
            new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, Array.Empty<byte>(), CoseEllipticCurve.P256, x: new byte[32], y: null),
        })
        {
            var badAuth = new AuthenticatorData(eccAuth.RpIdHash, eccAuth.Flags, 1, eccAuth.RawBytes, new AttestedCredentialData(eccAuth.AttestedCredentialData!.Aaguid, [1], badEccCose, Array.Empty<byte>()));
            tpmPermissive.Verify(eccStmt, badAuth, eccClientHash).IsFailure.Should().BeTrue();
        }

        // Valid matching non-critical FIDO AAGUID extension on TPM AIK cert
        using var aikRsa = RSA.Create(2048);
        var okAaguidReq = new CertificateRequest("", aikRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        okAaguidReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        okAaguidReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("2.23.133.8.3") }, false));
        okAaguidReq.CertificateExtensions.Add(BuildFidoAaguidExtension(tpmAuth.AttestedCredentialData!.Aaguid, critical: false));
        using var okAaguidCert = okAaguidReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
        var okAaguidSig = aikRsa.SignData(tpmCertInfo, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        tpmPermissive.Verify(new AttestationStatement("tpm", tpmCertInfo, okAaguidSig, -257, [okAaguidCert.RawData]) { Version = "2.0", PubArea = tpmPubArea }, tpmAuth, tpmClientHash).IsSuccess.Should().BeTrue();

        // 7. CoseKeyParser overflow/null/byte-string parameter branches and valid RSA COSE key
        var coseParser = new CoseKeyParser();
        coseParser.Parse(EncodeKtyAlgMap(long.MaxValue, -7)).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeKtyAlgMap(long.MinValue, -7)).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeKtyAlgMap(2, long.MaxValue)).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeKtyAlgMap(2, long.MinValue)).IsFailure.Should().BeTrue();

        // OKP with byte-string -1 and missing -2
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Okp)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA)),
            (-1, w => w.WriteByteString([1, 2])))).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Okp)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.Ed25519)))).IsFailure.Should().BeTrue();

        // EC2 with byte-string -1, overflow -1, missing -3, wrong -3 length
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteByteString([1, 2])))).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteInt64(long.MaxValue)))).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteInt64(long.MinValue)))).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.P256)),
            (-2, w => w.WriteByteString(new byte[32])))).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Ec2)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.ES256)),
            (-1, w => w.WriteInt32((int)CoseEllipticCurve.P256)),
            (-2, w => w.WriteByteString(new byte[32])),
            (-3, w => w.WriteByteString(new byte[16])))).IsFailure.Should().BeTrue();

        // RSA with integer -1, empty modulus, oversized exponent, and valid RSA-2048 COSE key
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteInt32(1)))).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteByteString(Array.Empty<byte>())))).IsFailure.Should().BeTrue();

        var rsaPubParams = aikRsa.ExportParameters(false);
        var oversizedExp = new byte[260];
        oversizedExp[0] = 1;
        oversizedExp[^1] = 1;
        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteByteString(rsaPubParams.Modulus!)),
            (-2, w => w.WriteByteString(oversizedExp)))).IsFailure.Should().BeTrue();

        coseParser.Parse(EncodeCustomMap(
            (1, w => w.WriteInt32((int)CoseKeyType.Rsa)),
            (3, w => w.WriteInt32((int)CoseAlgorithmIdentifier.RS256)),
            (-1, w => w.WriteByteString(rsaPubParams.Modulus!)),
            (-2, w => w.WriteByteString(rsaPubParams.Exponent!)))).IsSuccess.Should().BeTrue();

        // 8. WebAuthnCeremonyService: oversized payload bounds and VerifyAssertionSignature RSA hash/padding combinations
        var (service, _) = WebAuthnTestContext.CreateService();
        var ch = RandomNumberGenerator.GetBytes(32);
        (await service.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id", [1], new byte[16385], [1]), ch, [1])).IsFailure.Should().BeTrue();
        (await service.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id", [1], [1], new byte[65537]), ch, [1])).IsFailure.Should().BeTrue();
        (await service.VerifyAuthenticationAsync(new AuthenticatorAssertionRawResponse("id", [1], [1], new byte[37], new byte[2049]), ch, u2fKey, 0)).IsFailure.Should().BeTrue();

        service.ParseAndValidateClientData(null!, "webauthn.create", ch).IsFailure.Should().BeTrue();
        service.ParseAndValidateClientData(new byte[16385], "webauthn.create", ch).IsFailure.Should().BeTrue();
        service.ParseAttestationObject(null!).IsFailure.Should().BeTrue();
        service.ParseAttestationObject(new byte[65537]).IsFailure.Should().BeTrue();

        var msg = "rsa-assertion-algs"u8.ToArray();
        foreach (var (alg, hash, pad) in new[]
        {
            (CoseAlgorithmIdentifier.RS384, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
            (CoseAlgorithmIdentifier.PS384, HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
            (CoseAlgorithmIdentifier.RS512, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
            (CoseAlgorithmIdentifier.PS512, HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
            (CoseAlgorithmIdentifier.PS256, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
        })
        {
            var rsaKey = new CosePublicKey(CoseKeyType.Rsa, alg, Array.Empty<byte>(), modulus: rsaPubParams.Modulus, exponent: rsaPubParams.Exponent);
            var sig = aikRsa.SignData(msg, hash, pad);
            WebAuthnCeremonyService.VerifyAssertionSignature(rsaKey, msg, sig).IsSuccess.Should().BeTrue();
        }
    }

    private static (byte[] PublicKey, Func<byte[], byte[]> Sign) CreateEd25519Signer(byte seedByte)
    {
        BigInteger p = (BigInteger.One << 255) - 19;
        BigInteger l = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
        BigInteger Mod(BigInteger a, BigInteger m) { var r = a % m; return r < 0 ? r + m : r; }
        BigInteger Inv(BigInteger a) => BigInteger.ModPow(Mod(a, p), p - 2, p);
        BigInteger d = Mod(-121665 * Inv(121666), p);
        BigInteger sqrtM1 = BigInteger.ModPow(2, (p - 1) / 4, p);

        BigInteger yB = Mod(4 * Inv(5), p);
        BigInteger x2 = Mod(Mod(yB * yB - 1, p) * Inv(Mod(d * yB * yB + 1, p)), p);
        BigInteger xB = BigInteger.ModPow(x2, (p + 3) / 8, p);
        if (Mod(xB * xB - x2, p) != 0)
        {
            xB = Mod(xB * sqrtM1, p);
        }

        if (!xB.IsEven)
        {
            xB = p - xB;
        }

        (BigInteger X, BigInteger Y) Add((BigInteger X, BigInteger Y) p1, (BigInteger X, BigInteger Y) p2)
        {
            var dxy = Mod(d * p1.X * p2.X * p1.Y * p2.Y, p);
            var x3 = Mod(Mod(p1.X * p2.Y + p1.Y * p2.X, p) * Inv(Mod(1 + dxy, p)), p);
            var y3 = Mod(Mod(p1.Y * p2.Y + p1.X * p2.X, p) * Inv(Mod(1 - dxy, p)), p);
            return (x3, y3);
        }

        (BigInteger X, BigInteger Y) Mul((BigInteger X, BigInteger Y) pt, BigInteger s)
        {
            var res = (BigInteger.Zero, BigInteger.One);
            var cur = pt;
            while (s > 0)
            {
                if (!s.IsEven)
                {
                    res = Add(res, cur);
                }

                cur = Add(cur, cur);
                s >>= 1;
            }

            return res;
        }

        byte[] EncodePoint((BigInteger X, BigInteger Y) pt)
        {
            var raw = pt.Y.ToByteArray(isUnsigned: true, isBigEndian: false);
            var buf = new byte[32];
            Buffer.BlockCopy(raw, 0, buf, 0, raw.Length);
            if (!pt.X.IsEven)
            {
                buf[31] |= 0x80;
            }

            return buf;
        }

        BigInteger DecodeLe(ReadOnlySpan<byte> bytes) => new(bytes, isUnsigned: true, isBigEndian: false);

        var seed = new byte[32];
        Array.Fill(seed, seedByte);
        var h = SHA512.HashData(seed);
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;
        var a = DecodeLe(h.AsSpan(0, 32));
        var pubKey = EncodePoint(Mul((xB, yB), a));

        byte[] Sign(byte[] msg)
        {
            var rInput = Concat(h.AsSpan(32, 32).ToArray(), msg);
            var r = Mod(DecodeLe(SHA512.HashData(rInput)), l);
            var rBytes = EncodePoint(Mul((xB, yB), r));

            var kInput = Concat(Concat(rBytes, pubKey), msg);
            var k = Mod(DecodeLe(SHA512.HashData(kInput)), l);
            var s = Mod(r + (k * a), l);

            var sig = new byte[64];
            Buffer.BlockCopy(rBytes, 0, sig, 0, 32);
            var sRaw = s.ToByteArray(isUnsigned: true, isBigEndian: false);
            Buffer.BlockCopy(sRaw, 0, sig, 32, sRaw.Length);
            return sig;
        }

        return (pubKey, Sign);
    }

    private static byte[] EncodeSingleEntryMap(int label, Action<CborWriter> writeVal) =>
        EncodeCustomMap((label, writeVal));

    private static byte[] EncodeKtyAlgMap(long kty, long alg) =>
        EncodeCustomMap((1, w => w.WriteInt64(kty)), (3, w => w.WriteInt64(alg)));

    private static byte[] EncodeCustomMap(params (int Label, Action<CborWriter> WriteVal)[] entries)
    {
        var w = new CborWriter();
        w.WriteStartMap(entries.Length);
        foreach (var (label, writeVal) in entries)
        {
            w.WriteInt32(label);
            writeVal(w);
        }

        w.WriteEndMap();
        return w.Encode();
    }

    private static byte[] EncodeTopMap(params (string Key, Action<CborWriter> WriteVal)[] entries)
    {
        var w = new CborWriter();
        w.WriteStartMap(entries.Length);
        foreach (var (key, writeVal) in entries)
        {
            w.WriteTextString(key);
            writeVal(w);
        }

        w.WriteEndMap();
        return w.Encode();
    }

    private static byte[] BuildClientDataJson(string type, byte[] challenge, string origin) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            type,
            challenge = Base64Url(challenge),
            origin,
        });

    private static byte[] BuildNoneAttestationObject(byte[] authDataBytes) =>
        EncodeTopMap(
            ("fmt", w => w.WriteTextString("none")),
            ("authData", w => w.WriteByteString(authDataBytes)),
            ("attStmt", w =>
            {
                w.WriteStartMap(0);
                w.WriteEndMap();
            }
    ));

    private static byte[] CreateLeafRsaCert(int keyBits)
    {
        using var rsa = RSA.Create(keyBits);
        var req = new CertificateRequest("CN=Test Leaf RSA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var cert = req.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(30));
        return cert.RawData;
    }

    private static X509Extension BuildFidoAaguidExtension(Guid aaguid, bool critical)
    {
        var der = new byte[18];
        der[0] = 0x04;
        der[1] = 0x10;
        aaguid.TryWriteBytes(der.AsSpan(2, 16), bigEndian: true, out _);
        return new X509Extension("1.3.6.1.4.1.45724.1.1.4", der, critical);
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var res = new byte[a.Length + b.Length];
        Buffer.BlockCopy(a, 0, res, 0, a.Length);
        Buffer.BlockCopy(b, 0, res, a.Length, b.Length);
        return res;
    }

    private static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private delegate Result<CosePublicKey> CoseParseFunc(ReadOnlySpan<byte> cborBytes);

    private sealed class DelegateCoseKeyParser(CoseParseFunc parseFunc) : ICoseKeyParser
    {
        public Result<CosePublicKey> Parse(ReadOnlySpan<byte> cborBytes) => parseFunc(cborBytes);
    }

    private sealed class FixedConsumedCoseKeyParser(int fixedConsumed) : ICoseKeyParser
    {
        public Result<CosePublicKey> Parse(ReadOnlySpan<byte> cborBytes) =>
            new CoseKeyParser().Parse(cborBytes);

        public Result<CosePublicKey> Parse(ReadOnlySpan<byte> cborBytes, out int bytesConsumed)
        {
            var res = new CoseKeyParser().Parse(cborBytes, out _);
            bytesConsumed = fixedConsumed;
            return res;
        }
    }

    private sealed class StaticTrustStore(IReadOnlyList<X509Certificate2> anchors) : IAttestationTrustStore
    {
        public IReadOnlyList<X509Certificate2> GetTrustAnchors(string format, Guid? aaguid) => anchors;
    }

    private sealed class StaticAuthDataParser(AuthenticatorData data) : IAuthenticatorDataParser
    {
        public Result<AuthenticatorData> Parse(ReadOnlySpan<byte> authDataBytes) =>
            Result<AuthenticatorData>.Success(data);
    }
}
