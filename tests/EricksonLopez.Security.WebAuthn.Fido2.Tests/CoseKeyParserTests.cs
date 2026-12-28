// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Tests;

using System;
using System.Formats.Cbor;
using System.Security.Cryptography;
using AwesomeAssertions;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using Xunit;

public sealed class CoseKeyParserTests
{
    private readonly CoseKeyParser _parser = new();

    [Theory]
    [InlineData(CoseEllipticCurve.P256, CoseAlgorithmIdentifier.ES256)]
    [InlineData(CoseEllipticCurve.P384, CoseAlgorithmIdentifier.ES384)]
    [InlineData(CoseEllipticCurve.P521, CoseAlgorithmIdentifier.ES512)]
    public void Parse_ValidEc2Curves_ReturnsSuccess(CoseEllipticCurve curve, CoseAlgorithmIdentifier alg)
    {
        var namedCurve = curve switch
        {
            CoseEllipticCurve.P256 => ECCurve.NamedCurves.nistP256,
            CoseEllipticCurve.P384 => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP521,
        };
        using var ecdsa = ECDsa.Create(namedCurve);
        var ecParams = ecdsa.ExportParameters(false);

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1);
        writer.WriteInt32((int)CoseKeyType.Ec2);
        writer.WriteInt32(3);
        writer.WriteInt32((int)alg);
        writer.WriteInt32(-1);
        writer.WriteInt32((int)curve);
        writer.WriteInt32(-2);
        writer.WriteByteString(ecParams.Q.X!);
        writer.WriteInt32(-3);
        writer.WriteByteString(ecParams.Q.Y!);
        writer.WriteEndMap();

        var cbor = writer.Encode();
        var result = _parser.Parse(cbor);

        result.IsSuccess.Should().BeTrue();
        result.Value.KeyType.Should().Be(CoseKeyType.Ec2);
        result.Value.Algorithm.Should().Be(alg);
        result.Value.Curve.Should().Be(curve);
        result.Value.X.Should().Equal(ecParams.Q.X);
        result.Value.Y.Should().Equal(ecParams.Q.Y);
    }

    [Theory]
    [InlineData(CoseAlgorithmIdentifier.RS256)]
    [InlineData(CoseAlgorithmIdentifier.RS384)]
    [InlineData(CoseAlgorithmIdentifier.RS512)]
    [InlineData(CoseAlgorithmIdentifier.PS256)]
    [InlineData(CoseAlgorithmIdentifier.PS384)]
    [InlineData(CoseAlgorithmIdentifier.PS512)]
    public void Parse_ValidRsaKeys_ReturnsSuccess(CoseAlgorithmIdentifier alg)
    {
        using var rsa = RSA.Create(2048);
        var rsaParams = rsa.ExportParameters(false);

        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(5);
        writer.WriteInt32(1);
        writer.WriteInt32((int)CoseKeyType.Rsa);
        writer.WriteInt32(3);
        writer.WriteInt32((int)alg);
        writer.WriteInt32(-1);
        writer.WriteByteString(rsaParams.Modulus!);
        writer.WriteInt32(-2);
        writer.WriteByteString(rsaParams.Exponent!);
        writer.WriteInt32(999);
        writer.WriteTextString("custom_field");
        writer.WriteEndMap();

        var cbor = writer.Encode();
        var result = _parser.Parse(cbor);

        result.IsSuccess.Should().BeTrue();
        result.Value.KeyType.Should().Be(CoseKeyType.Rsa);
        result.Value.Algorithm.Should().Be(alg);
        result.Value.Modulus.Should().Equal(rsaParams.Modulus);
        result.Value.Exponent.Should().Equal(rsaParams.Exponent);
    }

    [Fact]
    public void Parse_ValidOkpKey_ReturnsSuccess()
    {
        // RFC 8032 §7.1 Test Vector 1 canonical prime-order Ed25519 public key
        var ed25519PubKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(4);
        writer.WriteInt32(1);
        writer.WriteInt32((int)CoseKeyType.Okp);
        writer.WriteInt32(3);
        writer.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA);
        writer.WriteInt32(-1);
        writer.WriteInt32((int)CoseEllipticCurve.Ed25519);
        writer.WriteInt32(-2);
        writer.WriteByteString(ed25519PubKey);
        writer.WriteEndMap();

        var cbor = writer.Encode();
        var result = _parser.Parse(cbor);

        result.IsSuccess.Should().BeTrue();
        result.Value.KeyType.Should().Be(CoseKeyType.Okp);
        result.Value.Algorithm.Should().Be(CoseAlgorithmIdentifier.EdDSA);
        result.Value.Curve.Should().Be(CoseEllipticCurve.Ed25519);
        result.Value.X.Should().Equal(ed25519PubKey);
        result.Value.Y.Should().BeNull();
    }

    [Fact]
    public void Parse_OffCurveZeroEcPoint_FailsClosed_SEC072()
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1); writer.WriteInt32((int)CoseKeyType.Ec2);
        writer.WriteInt32(3); writer.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        writer.WriteInt32(-1); writer.WriteInt32((int)CoseEllipticCurve.P256);
        writer.WriteInt32(-2); writer.WriteByteString(new byte[32]); // X = 0
        writer.WriteInt32(-3); writer.WriteByteString(new byte[32]); // Y = 0
        writer.WriteEndMap();

        var result = _parser.Parse(writer.Encode());
        result.IsFailure.Should().BeTrue();
    }

    [Theory]
    [InlineData(-4)] // EC2 / OKP private key parameter 'd' / RSA 'p'
    [InlineData(-5)] // RSA 'q'
    [InlineData(-6)] // RSA 'dP'
    [InlineData(-7)] // RSA 'dQ'
    [InlineData(-8)] // RSA 'qInv'
    public void Parse_CoseKeyWithPrivateKeyParameter_FailsClosed_SEC072(int privateLabel)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecParams = ecdsa.ExportParameters(true);

        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(6);
        writer.WriteInt32(1); writer.WriteInt32((int)CoseKeyType.Ec2);
        writer.WriteInt32(3); writer.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        writer.WriteInt32(-1); writer.WriteInt32((int)CoseEllipticCurve.P256);
        writer.WriteInt32(-2); writer.WriteByteString(ecParams.Q.X!);
        writer.WriteInt32(-3); writer.WriteByteString(ecParams.Q.Y!);
        writer.WriteInt32(privateLabel); writer.WriteByteString(ecParams.D!);
        writer.WriteEndMap();

        var result = _parser.Parse(writer.Encode());
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("private key");

        // Also test RSA private parameter -3 ('d')
        using var rsa = RSA.Create(2048);
        var rsaParams = rsa.ExportParameters(true);
        var rsaWriter = new CborWriter(CborConformanceMode.Lax);
        rsaWriter.WriteStartMap(5);
        rsaWriter.WriteInt32(1); rsaWriter.WriteInt32((int)CoseKeyType.Rsa);
        rsaWriter.WriteInt32(3); rsaWriter.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaWriter.WriteInt32(-1); rsaWriter.WriteByteString(rsaParams.Modulus!);
        rsaWriter.WriteInt32(-2); rsaWriter.WriteByteString(rsaParams.Exponent!);
        rsaWriter.WriteInt32(-3); rsaWriter.WriteByteString(rsaParams.D!);
        rsaWriter.WriteEndMap();

        var rsaRes = _parser.Parse(rsaWriter.Encode());
        rsaRes.IsFailure.Should().BeTrue();
        rsaRes.Error.Description.Should().Contain("private");
    }

    [Fact]
    public void Parse_KtyAlgCrvBijectionMismatches_AndWeakRsaParameters_FailClosed_SEC072()
    {
        using var ecP256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p256 = ecP256.ExportParameters(false);

        // 1. EC2 P-256 paired with ES384 -> rejected
        var wMismatch = new CborWriter(CborConformanceMode.Lax);
        wMismatch.WriteStartMap(5);
        wMismatch.WriteInt32(1); wMismatch.WriteInt32((int)CoseKeyType.Ec2);
        wMismatch.WriteInt32(3); wMismatch.WriteInt32((int)CoseAlgorithmIdentifier.ES384);
        wMismatch.WriteInt32(-1); wMismatch.WriteInt32((int)CoseEllipticCurve.P256);
        wMismatch.WriteInt32(-2); wMismatch.WriteByteString(p256.Q.X!);
        wMismatch.WriteInt32(-3); wMismatch.WriteByteString(p256.Q.Y!);
        wMismatch.WriteEndMap();
        _parser.Parse(wMismatch.Encode()).IsFailure.Should().BeTrue();

        // 2. OKP paired with ES256 -> rejected
        var edKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        var wOkpMis = new CborWriter(CborConformanceMode.Lax);
        wOkpMis.WriteStartMap(4);
        wOkpMis.WriteInt32(1); wOkpMis.WriteInt32((int)CoseKeyType.Okp);
        wOkpMis.WriteInt32(3); wOkpMis.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        wOkpMis.WriteInt32(-1); wOkpMis.WriteInt32((int)CoseEllipticCurve.Ed25519);
        wOkpMis.WriteInt32(-2); wOkpMis.WriteByteString(edKey);
        wOkpMis.WriteEndMap();
        _parser.Parse(wOkpMis.Encode()).IsFailure.Should().BeTrue();

        // 3. RSA with even modulus or leading zero padding or small exponent (e=3) -> rejected
        using var rsa = RSA.Create(2048);
        var rsaParams = rsa.ExportParameters(false);
        var evenModulus = (byte[])rsaParams.Modulus!.Clone();
        evenModulus[^1] &= 0xFE; // Make modulus even

        var wEvenMod = new CborWriter(CborConformanceMode.Lax);
        wEvenMod.WriteStartMap(4);
        wEvenMod.WriteInt32(1); wEvenMod.WriteInt32((int)CoseKeyType.Rsa);
        wEvenMod.WriteInt32(3); wEvenMod.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        wEvenMod.WriteInt32(-1); wEvenMod.WriteByteString(evenModulus);
        wEvenMod.WriteInt32(-2); wEvenMod.WriteByteString([0x01, 0x00, 0x01]);
        wEvenMod.WriteEndMap();
        _parser.Parse(wEvenMod.Encode()).IsFailure.Should().BeTrue();

        var wSmallExp = new CborWriter(CborConformanceMode.Lax);
        wSmallExp.WriteStartMap(4);
        wSmallExp.WriteInt32(1); wSmallExp.WriteInt32((int)CoseKeyType.Rsa);
        wSmallExp.WriteInt32(3); wSmallExp.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        wSmallExp.WriteInt32(-1); wSmallExp.WriteByteString(rsaParams.Modulus!);
        wSmallExp.WriteInt32(-2); wSmallExp.WriteByteString([0x03]); // e = 3 < 65537
        wSmallExp.WriteEndMap();
        _parser.Parse(wSmallExp.Encode()).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void Parse_DuplicateCborMapLabels_AndTrailingBytes_FailClosed_SEC072()
    {
        var validCose = WebAuthnTestContext.EncodeValidEs256CoseKey();

        // Trailing garbage byte -> rejected by single-arg Parse
        var withTrailing = new byte[validCose.Length + 1];
        validCose.CopyTo(withTrailing, 0);
        withTrailing[^1] = 0xAA;
        _parser.Parse(withTrailing).IsFailure.Should().BeTrue();

        // Bounded Parse(span, out bytesConsumed) returns exact consumed slice for AuthenticatorDataParser
        var sliceRes = _parser.Parse(withTrailing, out int consumed);
        sliceRes.IsSuccess.Should().BeTrue();
        consumed.Should().Be(validCose.Length);

        // Duplicate label 3 ('alg' specified twice)
        var dupWriter = new CborWriter(CborConformanceMode.Lax);
        dupWriter.WriteStartMap(3);
        dupWriter.WriteInt32(1); dupWriter.WriteInt32((int)CoseKeyType.Ec2);
        dupWriter.WriteInt32(3); dupWriter.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        dupWriter.WriteInt32(3); dupWriter.WriteInt32((int)CoseAlgorithmIdentifier.ES384);
        dupWriter.WriteEndMap();
        _parser.Parse(dupWriter.Encode()).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void Parse_MissingKty_ReturnsFailure()
    {
        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(1);
        writer.WriteInt32(3);
        writer.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        writer.WriteEndMap();

        var result = _parser.Parse(writer.Encode());

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("missing required 'kty'");
    }

    [Fact]
    public void Parse_MissingAlg_ReturnsFailure()
    {
        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(1);
        writer.WriteInt32(1);
        writer.WriteInt32((int)CoseKeyType.Ec2);
        writer.WriteEndMap();

        var result = _parser.Parse(writer.Encode());

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("missing required 'alg'");
    }

    [Fact]
    public void Parse_EmptyBytes_ReturnsFailure()
    {
        var result = _parser.Parse(ReadOnlySpan<byte>.Empty);
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("empty");
    }

    [Fact]
    public void Parse_MalformedCbor_ReturnsFailure()
    {
        var result = _parser.Parse(new byte[] { 0xFF, 0xFF, 0xFF });
        result.IsFailure.Should().BeTrue();
    }

    [Fact]
    public void Parse_InvalidCborEncoding_ReturnsFailure()
    {
        var result = _parser.Parse(new byte[] { 0xA1, 0x01 });
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("Invalid CBOR encoding in COSE key");
    }

    [Fact]
    public void Parse_MapWithDeclaredLengthMismatch_ReturnsFailure()
    {
        var bytes = new byte[] { 0xA3, 0x01, 0x02, 0x03, 0x26 };
        var result = _parser.Parse(bytes);
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("Invalid CBOR encoding in COSE key");
    }

    [Fact]
    public void Parse_IndefiniteLengthMap_FailsClosed_SEC072()
    {
        // 0xBF = start indefinite map -> strictly prohibited in CTAP2 canonical CBOR
        var bytes = new byte[] { 0xBF, 0x01, 0x02, 0x03, 0x26, 0xFF };
        var result = _parser.Parse(bytes);
        result.IsFailure.Should().BeTrue();
    }
}
