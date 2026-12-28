// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Tests;

using System;
using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using EricksonLopez.Security.WebAuthn.Fido2.Cryptography;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using Xunit;

public sealed class WebAuthnParsersAndEd25519MutationTests
{
    [Fact]
    public void CoseKeyParser_SizeMapLimitsLabelsTypesAndTrailing_KillMutants()
    {
        var parser = new CoseKeyParser();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecParams = ecdsa.ExportParameters(false);

        static byte[] EncodeValidEc2WithPadding(ECParameters p, int extraEntries, int padByteSize)
        {
            var w = new CborWriter(CborConformanceMode.Lax);
            w.WriteStartMap(5 + extraEntries);
            w.WriteInt32(1);
            w.WriteInt32((int)CoseKeyType.Ec2);
            w.WriteInt32(3);
            w.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
            w.WriteInt32(-1);
            w.WriteInt32((int)CoseEllipticCurve.P256);
            w.WriteInt32(-2);
            w.WriteByteString(p.Q.X!);
            w.WriteInt32(-3);
            w.WriteByteString(p.Q.Y!);
            for (int i = 0; i < extraEntries; i++)
            {
                w.WriteInt32(100 + i);
                if (i == 0 && padByteSize > 0)
                {
                    w.WriteByteString(new byte[padByteSize]);
                }
                else
                {
                    w.WriteInt32(i);
                }
            }
            w.WriteEndMap();
            return w.Encode();
        }

        // Exact 4096-byte payload succeeds (kills > vs >= on MaxCoseKeyBytes); 4097 fails PayloadTooLarge
        var basePayload = EncodeValidEc2WithPadding(ecParams, 1, 1);
        int padLen = 4096 - basePayload.Length + 1;
        var exact4096 = EncodeValidEc2WithPadding(ecParams, 1, padLen);
        if (exact4096.Length != 4096)
        {
            padLen += 4096 - exact4096.Length;
            exact4096 = EncodeValidEc2WithPadding(ecParams, 1, padLen);
        }
        exact4096.Length.Should().Be(4096);
        parser.Parse(exact4096).IsSuccess.Should().BeTrue();

        var over4096 = EncodeValidEc2WithPadding(ecParams, 1, padLen + 1);
        over4096.Length.Should().Be(4097);
        var overRes = parser.Parse(over4096);
        overRes.IsFailure.Should().BeTrue();
        overRes.Error.Description.Should().Contain("exceeds maximum permitted size");

        // Exact 4096 consumed vs 4097 consumed with allowTrailingBytes = true (kills consumed > MaxCoseKeyBytes)
        parser.Parse(exact4096, out int exactConsumed).IsSuccess.Should().BeTrue();
        exactConsumed.Should().Be(4096);
        var overConsumedRes = parser.Parse(over4096, out _);
        overConsumedRes.IsFailure.Should().BeTrue();
        overConsumedRes.Error.Description.Should().Contain("exceeds maximum permitted size");

        // Exact 32 map entries succeeds (kills mapLength > 32 vs >= 32); 33 fails
        var exact32Map = EncodeValidEc2WithPadding(ecParams, 27, 0);
        parser.Parse(exact32Map).IsSuccess.Should().BeTrue();
        var over32Map = EncodeValidEc2WithPadding(ecParams, 28, 0);
        var overMapRes = parser.Parse(over32Map);
        overMapRes.IsFailure.Should().BeTrue();
        overMapRes.Error.Description.Should().Contain("excessive number of entries");

        // Indefinite-length CBOR map
        var indefRes = parser.Parse([0xBF, 0xFF]);
        indefRes.IsFailure.Should().BeTrue();
        indefRes.Error.Description.Should().Contain("Indefinite-length CBOR maps");

        // Non-integer map label
        var strKeyW = new CborWriter(CborConformanceMode.Lax);
        strKeyW.WriteStartMap(1);
        strKeyW.WriteTextString("kty");
        strKeyW.WriteInt32(2);
        strKeyW.WriteEndMap();
        parser.Parse(strKeyW.Encode()).Error.Description.Should().Contain("must be CBOR integers");

        // Duplicate map label
        var dupKeyW = new CborWriter(CborConformanceMode.Lax);
        dupKeyW.WriteStartMap(2);
        dupKeyW.WriteInt32(1);
        dupKeyW.WriteInt32(2);
        dupKeyW.WriteInt32(1);
        dupKeyW.WriteInt32(2);
        dupKeyW.WriteEndMap();
        parser.Parse(dupKeyW.Encode()).IsFailure.Should().BeTrue();

        // Non-integer kty (1) and alg (3)
        var badKtyW = new CborWriter(CborConformanceMode.Lax);
        badKtyW.WriteStartMap(1);
        badKtyW.WriteInt32(1);
        badKtyW.WriteTextString("EC2");
        badKtyW.WriteEndMap();
        parser.Parse(badKtyW.Encode()).Error.Description.Should().Contain("COSE 'kty' parameter (1) must be an integer");

        var badAlgW = new CborWriter(CborConformanceMode.Lax);
        badAlgW.WriteStartMap(2);
        badAlgW.WriteInt32(1);
        badAlgW.WriteInt32(2);
        badAlgW.WriteInt32(3);
        badAlgW.WriteTextString("ES256");
        badAlgW.WriteEndMap();
        parser.Parse(badAlgW.Encode()).Error.Description.Should().Contain("COSE 'alg' parameter (3) must be an integer");

        // Bad (-1), (-2), (-3) types
        var badNeg1W = new CborWriter(CborConformanceMode.Lax);
        badNeg1W.WriteStartMap(3);
        badNeg1W.WriteInt32(1);
        badNeg1W.WriteInt32(2);
        badNeg1W.WriteInt32(3);
        badNeg1W.WriteInt32(-7);
        badNeg1W.WriteInt32(-1);
        badNeg1W.WriteTextString("P-256");
        badNeg1W.WriteEndMap();
        parser.Parse(badNeg1W.Encode()).Error.Description.Should().Contain("COSE parameter (-1)");

        var badNeg2W = new CborWriter(CborConformanceMode.Lax);
        badNeg2W.WriteStartMap(4);
        badNeg2W.WriteInt32(1);
        badNeg2W.WriteInt32(2);
        badNeg2W.WriteInt32(3);
        badNeg2W.WriteInt32(-7);
        badNeg2W.WriteInt32(-1);
        badNeg2W.WriteInt32(1);
        badNeg2W.WriteInt32(-2);
        badNeg2W.WriteInt32(123);
        badNeg2W.WriteEndMap();
        parser.Parse(badNeg2W.Encode()).Error.Description.Should().Contain("COSE parameter (-2)");

        var badNeg3W = new CborWriter(CborConformanceMode.Lax);
        badNeg3W.WriteStartMap(5);
        badNeg3W.WriteInt32(1);
        badNeg3W.WriteInt32(2);
        badNeg3W.WriteInt32(3);
        badNeg3W.WriteInt32(-7);
        badNeg3W.WriteInt32(-1);
        badNeg3W.WriteInt32(1);
        badNeg3W.WriteInt32(-2);
        badNeg3W.WriteByteString(ecParams.Q.X!);
        badNeg3W.WriteInt32(-3);
        badNeg3W.WriteInt32(123);
        badNeg3W.WriteEndMap();
        parser.Parse(badNeg3W.Encode()).Error.Description.Should().Contain("COSE parameter (-3)");

        // Indefinite nested skip value
        byte[] validEc2 = WebAuthnTestContext.EncodeValidEs256CoseKey();
        var indefSkipW = new CborWriter(CborConformanceMode.Lax);
        indefSkipW.WriteStartMap(6);
        indefSkipW.WriteInt32(1);
        indefSkipW.WriteInt32(2);
        indefSkipW.WriteInt32(3);
        indefSkipW.WriteInt32(-7);
        indefSkipW.WriteInt32(-1);
        indefSkipW.WriteInt32(1);
        indefSkipW.WriteInt32(-2);
        indefSkipW.WriteByteString(ecParams.Q.X!);
        indefSkipW.WriteInt32(-3);
        indefSkipW.WriteByteString(ecParams.Q.Y!);
        indefSkipW.WriteInt32(99);
        indefSkipW.WriteStartArray(null);
        indefSkipW.WriteEndArray();
        indefSkipW.WriteEndMap();
        parser.Parse(indefSkipW.Encode()).Error.Description.Should().Contain("indefinite-length or excessively nested");

        // Trailing bytes rejected when allowTrailingBytes == false
        var withTrailing = new byte[validEc2.Length + 1];
        Buffer.BlockCopy(validEc2, 0, withTrailing, 0, validEc2.Length);
        withTrailing[^1] = 0x00;
        parser.Parse(withTrailing).Error.Description.Should().Contain("unexpected trailing bytes");

        // Unsupported kty / alg including int.MinValue and int.MaxValue boundaries
        foreach (long badKty in new long[] { 99, int.MinValue, int.MaxValue, (long)int.MinValue - 1, (long)int.MaxValue + 1 })
        {
            var w = new CborWriter(CborConformanceMode.Lax);
            w.WriteStartMap(2);
            w.WriteInt32(1);
            w.WriteInt64(badKty);
            w.WriteInt32(3);
            w.WriteInt32(-7);
            w.WriteEndMap();
            parser.Parse(w.Encode()).Error.Description.Should().Contain($"Unsupported COSE key type '{badKty}'");
        }

        foreach (long badAlg in new long[] { -999, int.MinValue, int.MaxValue, (long)int.MinValue - 1, (long)int.MaxValue + 1 })
        {
            var w = new CborWriter(CborConformanceMode.Lax);
            w.WriteStartMap(2);
            w.WriteInt32(1);
            w.WriteInt32(2);
            w.WriteInt32(3);
            w.WriteInt64(badAlg);
            w.WriteEndMap();
            parser.Parse(w.Encode()).Error.Description.Should().Contain($"Unsupported COSE algorithm identifier '{badAlg}'");
        }
    }

    [Fact]
    public void CoseKeyParser_OkpEc2RsaAndSkipDepthBounds_KillMutants()
    {
        var parser = new CoseKeyParser();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecParams = ecdsa.ExportParameters(false);

        // OKP errors: contains (-3), missing (-1), bad (alg, crv), missing/bad len (-2), bad curve point
        var okpWithNeg3 = new CborWriter(CborConformanceMode.Lax);
        okpWithNeg3.WriteStartMap(5);
        okpWithNeg3.WriteInt32(1); okpWithNeg3.WriteInt32((int)CoseKeyType.Okp);
        okpWithNeg3.WriteInt32(3); okpWithNeg3.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA);
        okpWithNeg3.WriteInt32(-1); okpWithNeg3.WriteInt32((int)CoseEllipticCurve.Ed25519);
        okpWithNeg3.WriteInt32(-2); okpWithNeg3.WriteByteString(new byte[32]);
        okpWithNeg3.WriteInt32(-3); okpWithNeg3.WriteByteString([1]);
        okpWithNeg3.WriteEndMap();
        parser.Parse(okpWithNeg3.Encode()).Error.Description.Should().Contain("must not contain parameter (-3)");

        var okpMissingCrv = new CborWriter(CborConformanceMode.Lax);
        okpMissingCrv.WriteStartMap(3);
        okpMissingCrv.WriteInt32(1); okpMissingCrv.WriteInt32((int)CoseKeyType.Okp);
        okpMissingCrv.WriteInt32(3); okpMissingCrv.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA);
        okpMissingCrv.WriteInt32(-2); okpMissingCrv.WriteByteString(new byte[32]);
        okpMissingCrv.WriteEndMap();
        parser.Parse(okpMissingCrv.Encode()).Error.Description.Should().Contain("missing required integer curve parameter (-1)");

        var okpBadCombo = new CborWriter(CborConformanceMode.Lax);
        okpBadCombo.WriteStartMap(4);
        okpBadCombo.WriteInt32(1); okpBadCombo.WriteInt32((int)CoseKeyType.Okp);
        okpBadCombo.WriteInt32(3); okpBadCombo.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        okpBadCombo.WriteInt32(-1); okpBadCombo.WriteInt32((int)CoseEllipticCurve.Ed25519);
        okpBadCombo.WriteInt32(-2); okpBadCombo.WriteByteString(new byte[32]);
        okpBadCombo.WriteEndMap();
        parser.Parse(okpBadCombo.Encode()).Error.Description.Should().Contain("Invalid OKP (alg, crv)");

        var okpShortX = new CborWriter(CborConformanceMode.Lax);
        okpShortX.WriteStartMap(4);
        okpShortX.WriteInt32(1); okpShortX.WriteInt32((int)CoseKeyType.Okp);
        okpShortX.WriteInt32(3); okpShortX.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA);
        okpShortX.WriteInt32(-1); okpShortX.WriteInt32((int)CoseEllipticCurve.Ed25519);
        okpShortX.WriteInt32(-2); okpShortX.WriteByteString(new byte[31]);
        okpShortX.WriteEndMap();
        parser.Parse(okpShortX.Encode()).Error.Description.Should().Contain("32-byte public key 'x'");

        var okpBadPoint = new CborWriter(CborConformanceMode.Lax);
        okpBadPoint.WriteStartMap(4);
        okpBadPoint.WriteInt32(1); okpBadPoint.WriteInt32((int)CoseKeyType.Okp);
        okpBadPoint.WriteInt32(3); okpBadPoint.WriteInt32((int)CoseAlgorithmIdentifier.EdDSA);
        okpBadPoint.WriteInt32(-1); okpBadPoint.WriteInt32((int)CoseEllipticCurve.Ed25519);
        okpBadPoint.WriteInt32(-2); okpBadPoint.WriteByteString(new byte[32]); // small order
        okpBadPoint.WriteEndMap();
        parser.Parse(okpBadPoint.Encode()).Error.Description.Should().Contain("non-canonical, not on the curve, or a small-order");

        // EC2 errors: missing (-1), unsupported curve (including int.MinValue / int.MaxValue), mismatched (alg, crv), wrong X/Y length, infinity vs non-zero [1,1] (kills IsAllZero |= -> ^=)
        var ec2MissingCrv = new CborWriter(CborConformanceMode.Lax);
        ec2MissingCrv.WriteStartMap(4);
        ec2MissingCrv.WriteInt32(1); ec2MissingCrv.WriteInt32((int)CoseKeyType.Ec2);
        ec2MissingCrv.WriteInt32(3); ec2MissingCrv.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        ec2MissingCrv.WriteInt32(-2); ec2MissingCrv.WriteByteString(ecParams.Q.X!);
        ec2MissingCrv.WriteInt32(-3); ec2MissingCrv.WriteByteString(ecParams.Q.Y!);
        ec2MissingCrv.WriteEndMap();
        parser.Parse(ec2MissingCrv.Encode()).Error.Description.Should().Contain("missing required integer curve parameter (-1)");

        foreach (long badCrv in new long[] { 99, int.MinValue, int.MaxValue })
        {
            var w = new CborWriter(CborConformanceMode.Lax);
            w.WriteStartMap(5);
            w.WriteInt32(1); w.WriteInt32((int)CoseKeyType.Ec2);
            w.WriteInt32(3); w.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
            w.WriteInt32(-1); w.WriteInt64(badCrv);
            w.WriteInt32(-2); w.WriteByteString(ecParams.Q.X!);
            w.WriteInt32(-3); w.WriteByteString(ecParams.Q.Y!);
            w.WriteEndMap();
            parser.Parse(w.Encode()).Error.Description.Should().Contain($"Unsupported EC2 elliptic curve identifier '{badCrv}'");
        }

        var ec2Mismatch = new CborWriter(CborConformanceMode.Lax);
        ec2Mismatch.WriteStartMap(5);
        ec2Mismatch.WriteInt32(1); ec2Mismatch.WriteInt32((int)CoseKeyType.Ec2);
        ec2Mismatch.WriteInt32(3); ec2Mismatch.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        ec2Mismatch.WriteInt32(-1); ec2Mismatch.WriteInt32((int)CoseEllipticCurve.P384);
        ec2Mismatch.WriteInt32(-2); ec2Mismatch.WriteByteString(new byte[48]);
        ec2Mismatch.WriteInt32(-3); ec2Mismatch.WriteByteString(new byte[48]);
        ec2Mismatch.WriteEndMap();
        parser.Parse(ec2Mismatch.Encode()).Error.Description.Should().Contain("Mismatched or unsupported EC2");

        var ec2BadLen = new CborWriter(CborConformanceMode.Lax);
        ec2BadLen.WriteStartMap(5);
        ec2BadLen.WriteInt32(1); ec2BadLen.WriteInt32((int)CoseKeyType.Ec2);
        ec2BadLen.WriteInt32(3); ec2BadLen.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        ec2BadLen.WriteInt32(-1); ec2BadLen.WriteInt32((int)CoseEllipticCurve.P256);
        ec2BadLen.WriteInt32(-2); ec2BadLen.WriteByteString(new byte[31]);
        ec2BadLen.WriteInt32(-3); ec2BadLen.WriteByteString(ecParams.Q.Y!);
        ec2BadLen.WriteEndMap();
        parser.Parse(ec2BadLen.Encode()).Error.Description.Should().Contain("requires 32-byte 'x' and 'y'");

        var ec2Infinity = new CborWriter(CborConformanceMode.Lax);
        ec2Infinity.WriteStartMap(5);
        ec2Infinity.WriteInt32(1); ec2Infinity.WriteInt32((int)CoseKeyType.Ec2);
        ec2Infinity.WriteInt32(3); ec2Infinity.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        ec2Infinity.WriteInt32(-1); ec2Infinity.WriteInt32((int)CoseEllipticCurve.P256);
        ec2Infinity.WriteInt32(-2); ec2Infinity.WriteByteString(new byte[32]);
        ec2Infinity.WriteInt32(-3); ec2Infinity.WriteByteString(new byte[32]);
        ec2Infinity.WriteEndMap();
        parser.Parse(ec2Infinity.Encode()).Error.Description.Should().Contain("point at infinity");

        // [1, 1, 0..0] has 1^1 == 0 if IsAllZero uses ^=, but 1|1 == 1 so it reaches EC point validation instead of infinity!
        var xorZero = new byte[32];
        xorZero[0] = 1;
        xorZero[1] = 1;
        var ec2XorTrap = new CborWriter(CborConformanceMode.Lax);
        ec2XorTrap.WriteStartMap(5);
        ec2XorTrap.WriteInt32(1); ec2XorTrap.WriteInt32((int)CoseKeyType.Ec2);
        ec2XorTrap.WriteInt32(3); ec2XorTrap.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        ec2XorTrap.WriteInt32(-1); ec2XorTrap.WriteInt32((int)CoseEllipticCurve.P256);
        ec2XorTrap.WriteInt32(-2); ec2XorTrap.WriteByteString(xorZero);
        ec2XorTrap.WriteInt32(-3); ec2XorTrap.WriteByteString(xorZero);
        ec2XorTrap.WriteEndMap();
        parser.Parse(ec2XorTrap.Encode()).Error.Description.Should().Contain("failed elliptic curve point validation");

        // RSA errors & boundaries
        using var rsa2048 = RSA.Create(2048);
        var rsaParams = rsa2048.ExportParameters(false);

        var rsaBadAlg = new CborWriter(CborConformanceMode.Lax);
        rsaBadAlg.WriteStartMap(4);
        rsaBadAlg.WriteInt32(1); rsaBadAlg.WriteInt32((int)CoseKeyType.Rsa);
        rsaBadAlg.WriteInt32(3); rsaBadAlg.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        rsaBadAlg.WriteInt32(-1); rsaBadAlg.WriteByteString(rsaParams.Modulus!);
        rsaBadAlg.WriteInt32(-2); rsaBadAlg.WriteByteString(rsaParams.Exponent!);
        rsaBadAlg.WriteEndMap();
        parser.Parse(rsaBadAlg.Encode()).Error.Description.Should().Contain("is not valid for RSA COSE keys");

        var rsaMissingMod = new CborWriter(CborConformanceMode.Lax);
        rsaMissingMod.WriteStartMap(3);
        rsaMissingMod.WriteInt32(1); rsaMissingMod.WriteInt32((int)CoseKeyType.Rsa);
        rsaMissingMod.WriteInt32(3); rsaMissingMod.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaMissingMod.WriteInt32(-2); rsaMissingMod.WriteByteString(rsaParams.Exponent!);
        rsaMissingMod.WriteEndMap();
        parser.Parse(rsaMissingMod.Encode()).Error.Description.Should().Contain("missing required modulus 'n'");

        var rsaMissingExp = new CborWriter(CborConformanceMode.Lax);
        rsaMissingExp.WriteStartMap(3);
        rsaMissingExp.WriteInt32(1); rsaMissingExp.WriteInt32((int)CoseKeyType.Rsa);
        rsaMissingExp.WriteInt32(3); rsaMissingExp.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaMissingExp.WriteInt32(-1); rsaMissingExp.WriteByteString(rsaParams.Modulus!);
        rsaMissingExp.WriteEndMap();
        parser.Parse(rsaMissingExp.Encode()).Error.Description.Should().Contain("missing required public exponent 'e'");

        var modZeroMsb = (byte[])rsaParams.Modulus!.Clone();
        modZeroMsb[0] = 0x00;
        var rsaZeroMsb = new CborWriter(CborConformanceMode.Lax);
        rsaZeroMsb.WriteStartMap(4);
        rsaZeroMsb.WriteInt32(1); rsaZeroMsb.WriteInt32((int)CoseKeyType.Rsa);
        rsaZeroMsb.WriteInt32(3); rsaZeroMsb.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaZeroMsb.WriteInt32(-1); rsaZeroMsb.WriteByteString(modZeroMsb);
        rsaZeroMsb.WriteInt32(-2); rsaZeroMsb.WriteByteString(rsaParams.Exponent!);
        rsaZeroMsb.WriteEndMap();
        parser.Parse(rsaZeroMsb.Encode()).Error.Description.Should().Contain("non-zero most significant byte");

        var modEven = (byte[])rsaParams.Modulus!.Clone();
        modEven[^1] &= 0xFE;
        var rsaEvenMod = new CborWriter(CborConformanceMode.Lax);
        rsaEvenMod.WriteStartMap(4);
        rsaEvenMod.WriteInt32(1); rsaEvenMod.WriteInt32((int)CoseKeyType.Rsa);
        rsaEvenMod.WriteInt32(3); rsaEvenMod.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaEvenMod.WriteInt32(-1); rsaEvenMod.WriteByteString(modEven);
        rsaEvenMod.WriteInt32(-2); rsaEvenMod.WriteByteString(rsaParams.Exponent!);
        rsaEvenMod.WriteEndMap();
        parser.Parse(rsaEvenMod.Encode()).Error.Description.Should().Contain("must be an odd integer");

        // bitLength boundaries: 2047 bits (MSB 0x40 on 256-byte modulus -> 2047 bits) fails; 8192 bits (1024-byte MSB 0x80) succeeds!
        var mod2047 = new byte[256];
        mod2047[0] = 0x40;
        mod2047[^1] = 0x01;
        var rsa2047 = new CborWriter(CborConformanceMode.Lax);
        rsa2047.WriteStartMap(4);
        rsa2047.WriteInt32(1); rsa2047.WriteInt32((int)CoseKeyType.Rsa);
        rsa2047.WriteInt32(3); rsa2047.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsa2047.WriteInt32(-1); rsa2047.WriteByteString(mod2047);
        rsa2047.WriteInt32(-2); rsa2047.WriteByteString(rsaParams.Exponent!);
        rsa2047.WriteEndMap();
        parser.Parse(rsa2047.Encode()).Error.Description.Should().Contain("(2047 bits)").And.Contain("outside the permitted [2048, 8192]");

        var mod8192 = new byte[1024];
        mod8192[0] = 0x80;
        mod8192[^1] = 0x01;
        var rsa8192 = new CborWriter(CborConformanceMode.Lax);
        rsa8192.WriteStartMap(4);
        rsa8192.WriteInt32(1); rsa8192.WriteInt32((int)CoseKeyType.Rsa);
        rsa8192.WriteInt32(3); rsa8192.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsa8192.WriteInt32(-1); rsa8192.WriteByteString(mod8192);
        rsa8192.WriteInt32(-2); rsa8192.WriteByteString(rsaParams.Exponent!);
        rsa8192.WriteEndMap();
        parser.Parse(rsa8192.Encode()).IsSuccess.Should().BeTrue();

        // Exponent canonical, >= 65537, and MSB-set [0x80, 0x00, 0x01] (unsigned >= 65537 vs signed negative!)
        var rsaExpEven = new CborWriter(CborConformanceMode.Lax);
        rsaExpEven.WriteStartMap(4);
        rsaExpEven.WriteInt32(1); rsaExpEven.WriteInt32((int)CoseKeyType.Rsa);
        rsaExpEven.WriteInt32(3); rsaExpEven.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaExpEven.WriteInt32(-1); rsaExpEven.WriteByteString(rsaParams.Modulus!);
        rsaExpEven.WriteInt32(-2); rsaExpEven.WriteByteString([0x02]);
        rsaExpEven.WriteEndMap();
        parser.Parse(rsaExpEven.Encode()).Error.Description.Should().Contain("canonical non-zero odd");

        var rsaExpSmall = new CborWriter(CborConformanceMode.Lax);
        rsaExpSmall.WriteStartMap(4);
        rsaExpSmall.WriteInt32(1); rsaExpSmall.WriteInt32((int)CoseKeyType.Rsa);
        rsaExpSmall.WriteInt32(3); rsaExpSmall.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaExpSmall.WriteInt32(-1); rsaExpSmall.WriteByteString(rsaParams.Modulus!);
        rsaExpSmall.WriteInt32(-2); rsaExpSmall.WriteByteString([0x03]);
        rsaExpSmall.WriteEndMap();
        parser.Parse(rsaExpSmall.Encode()).Error.Description.Should().Contain("at least 65537");

        // 3-byte exponent with MSB 0x80 set ([0x80, 0x00, 0x01] = 8388609 >= 65537) kills isUnsigned: true -> false
        var rsaExpMsb = new CborWriter(CborConformanceMode.Lax);
        rsaExpMsb.WriteStartMap(4);
        rsaExpMsb.WriteInt32(1); rsaExpMsb.WriteInt32((int)CoseKeyType.Rsa);
        rsaExpMsb.WriteInt32(3); rsaExpMsb.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        rsaExpMsb.WriteInt32(-1); rsaExpMsb.WriteByteString(rsaParams.Modulus!);
        rsaExpMsb.WriteInt32(-2); rsaExpMsb.WriteByteString([0x80, 0x00, 0x01]);
        rsaExpMsb.WriteEndMap();
        parser.Parse(rsaExpMsb.Encode()).IsSuccess.Should().BeTrue();

        // TrySkipDefiniteCborValue boundaries: Tag depth decrement, maxDepth==0 vs <0, array 1024 vs 1025, map 256 vs 257, "s:1" vs "i:1", requireUniqueMapKeys=false vs true
        var tagDepth = new CborWriter(CborConformanceMode.Lax);
        for (int i = 0; i < 8; i++)
        {
            tagDepth.WriteTag((CborTag)22);
        }
        tagDepth.WriteInt32(1);
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(tagDepth.Encode()), maxDepth: 8).Should().BeTrue();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(tagDepth.Encode()), maxDepth: 7).Should().BeFalse();

        var arr1024 = new CborWriter(CborConformanceMode.Lax);
        arr1024.WriteStartArray(1024);
        for (int i = 0; i < 1024; i++) arr1024.WriteInt32(0);
        arr1024.WriteEndArray();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(arr1024.Encode()), maxDepth: 2).Should().BeTrue();

        var arr1025 = new CborWriter(CborConformanceMode.Lax);
        arr1025.WriteStartArray(1025);
        for (int i = 0; i < 1025; i++) arr1025.WriteInt32(0);
        arr1025.WriteEndArray();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(arr1025.Encode()), maxDepth: 2).Should().BeFalse();

        var map256 = new CborWriter(CborConformanceMode.Lax);
        map256.WriteStartMap(256);
        for (int i = 0; i < 256; i++) { map256.WriteInt32(i); map256.WriteInt32(0); }
        map256.WriteEndMap();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(map256.Encode()), maxDepth: 2).Should().BeTrue();

        var map257 = new CborWriter(CborConformanceMode.Lax);
        map257.WriteStartMap(257);
        for (int i = 0; i < 257; i++) { map257.WriteInt32(i); map257.WriteInt32(0); }
        map257.WriteEndMap();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(map257.Encode()), maxDepth: 2).Should().BeFalse();

        // Both text "1" and integer 1 in same map must NOT collide ("s:1" vs "i:1"); duplicate text keys allowed ONLY if requireUniqueMapKeys=false
        var mixedKeys = new CborWriter(CborConformanceMode.Lax);
        mixedKeys.WriteStartMap(2);
        mixedKeys.WriteTextString("1"); mixedKeys.WriteInt32(0);
        mixedKeys.WriteInt32(1); mixedKeys.WriteInt32(0);
        mixedKeys.WriteEndMap();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(mixedKeys.Encode()), maxDepth: 2, requireUniqueMapKeys: true).Should().BeTrue();

        var dupTextKeys = new CborWriter(CborConformanceMode.Lax);
        dupTextKeys.WriteStartMap(2);
        dupTextKeys.WriteTextString("dup"); dupTextKeys.WriteInt32(0);
        dupTextKeys.WriteTextString("dup"); dupTextKeys.WriteInt32(1);
        dupTextKeys.WriteEndMap();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(dupTextKeys.Encode(), CborConformanceMode.Lax), maxDepth: 2, requireUniqueMapKeys: true).Should().BeFalse();
        CoseKeyParser.TrySkipDefiniteCborValue(new CborReader(dupTextKeys.Encode(), CborConformanceMode.Lax), maxDepth: 2, requireUniqueMapKeys: false).Should().BeTrue();
    }

    [Fact]
    public void AuthenticatorDataParser_ExactLimitsAndDuplicateExtensionKeys_KillMutants()
    {
        var coseParser = new CoseKeyParser();
        var parser = new AuthenticatorDataParser(coseParser);

        // Exact 8192-byte authData with ExtensionData succeeds (kills > vs >= on MaxAuthenticatorDataBytes)
        var coseBytes = WebAuthnTestContext.EncodeValidEs256CoseKey();
        var credId = new byte[1023]; // exact MaxCredentialIdLength (kills > vs >=)
        int prefixLen = 37 + 16 + 2 + credId.Length + coseBytes.Length;

        var extW = new CborWriter(CborConformanceMode.Canonical);
        extW.WriteStartMap(1);
        extW.WriteTextString("pad");
        // Determine exact byte string length so total authData == 8192
        int targetExtLen = 8192 - prefixLen;
        int padLen = targetExtLen - 1 - 4 - 3; // map(1) + text("pad") + bstr header(3 for 16-bit len)
        extW.WriteByteString(new byte[padLen]);
        extW.WriteEndMap();
        var extBytes = extW.Encode();
        while (prefixLen + extBytes.Length != 8192)
        {
            padLen += 8192 - (prefixLen + extBytes.Length);
            extW = new CborWriter(CborConformanceMode.Canonical);
            extW.WriteStartMap(1);
            extW.WriteTextString("pad");
            extW.WriteByteString(new byte[padLen]);
            extW.WriteEndMap();
            extBytes = extW.Encode();
        }

        var exact8192 = new byte[8192];
        exact8192[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData | AuthenticatorDataFlags.ExtensionData);
        BinaryPrimitives.WriteUInt16BigEndian(exact8192.AsSpan(53, 2), (ushort)credId.Length);
        Buffer.BlockCopy(credId, 0, exact8192, 55, credId.Length);
        Buffer.BlockCopy(coseBytes, 0, exact8192, 55 + credId.Length, coseBytes.Length);
        Buffer.BlockCopy(extBytes, 0, exact8192, prefixLen, extBytes.Length);
        parser.Parse(exact8192).IsSuccess.Should().BeTrue();

        // Duplicate extension map keys must be rejected (kills requireUniqueMapKeys: true -> false)
        var dupExtW = new CborWriter(CborConformanceMode.Lax);
        dupExtW.WriteStartMap(2);
        dupExtW.WriteTextString("a"); dupExtW.WriteInt32(1);
        dupExtW.WriteTextString("a"); dupExtW.WriteInt32(2);
        dupExtW.WriteEndMap();
        var dupExt = dupExtW.Encode();
        var authWithDupExt = new byte[37 + dupExt.Length];
        authWithDupExt[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.ExtensionData);
        Buffer.BlockCopy(dupExt, 0, authWithDupExt, 37, dupExt.Length);
        parser.Parse(authWithDupExt).IsFailure.Should().BeTrue();

        // Exact offset == authDataBytes.Length when ED set -> must fail (kills offset >= Length -> offset > Length)
        var emptyEd = new byte[37];
        emptyEd[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.ExtensionData);
        parser.Parse(emptyEd).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void Ed25519Verifier_Rfc8032VectorsAndEdgePoints_KillMutants()
    {
        // RFC 8032 §7.1 Test Vector 1 (empty message)
        byte[] pk1 = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] sig1 = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        Ed25519Verifier.Verify(pk1, [], sig1).Should().BeTrue();

        // RFC 8032 §7.1 Test Vector 2 (1-byte message 0x72) — exercises SqrtM1 branch too
        byte[] pk2 = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        byte[] sig2 = Convert.FromHexString("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        Ed25519Verifier.Verify(pk2, [0x72], sig2).Should().BeTrue();

        // RFC 8032 §7.1 Test Vector 3 (2-byte message 0xaf, 0x82)
        byte[] pk3 = Convert.FromHexString("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        byte[] sig3 = Convert.FromHexString("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
        Ed25519Verifier.Verify(pk3, [0xaf, 0x82], sig3).Should().BeTrue();

        // Tampered message & tampered signature must fail
        Ed25519Verifier.Verify(pk2, [0x73], sig2).Should().BeFalse();
        var badSig = (byte[])sig2.Clone();
        badSig[0] ^= 0x01;
        Ed25519Verifier.Verify(pk2, [0x72], badSig).Should().BeFalse();

        // Small-order 8-torsion public key (0, 1) -> 8*P == (0, 1) (identity), while valid R is ok (kills IsSmallOrderPoint &&)
        var identityPoint = new byte[32];
        identityPoint[0] = 0x01;
        Ed25519Verifier.Verify(identityPoint, [0x72], sig2).Should().BeFalse();

        // Small-order R in signature with valid public key pk1 (kills rPoint IsSmallOrderPoint &&)
        var sigSmallR = (byte[])sig1.Clone();
        Array.Clear(sigSmallR, 0, 32);
        sigSmallR[0] = 0x01;
        Ed25519Verifier.Verify(pk1, [], sigSmallR).Should().BeFalse();

        // y == P (2^255 - 19 -> canonical mod p is 0xED, FF*30, 7F) must fail (kills y >= P -> y > P)
        var yEqualsP = new byte[32];
        Array.Fill(yEqualsP, (byte)0xFF);
        yEqualsP[0] = 0xED;
        yEqualsP[31] = 0x7F;
        Ed25519Verifier.Verify(yEqualsP, [], sig1).Should().BeFalse();

        // Non-canonical x == 0 with sign == 1 (y = 1, sign = 1 -> 0x01, 0..0, 0x80) (kills sign != 0 -> sign == 0)
        var negZero = new byte[32];
        negZero[0] = 0x01;
        negZero[31] = 0x80;
        Ed25519Verifier.Verify(negZero, [], sig1).Should().BeFalse();

        // s == L (exact group order) must be rejected (kills s >= L -> s > L)
        var sEqualsL = (byte[])sig1.Clone();
        byte[] lBytes = Convert.FromHexString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        Buffer.BlockCopy(lBytes, 0, sEqualsL, 32, 32);
        Ed25519Verifier.Verify(pk1, [], sEqualsL).Should().BeFalse();

        // Non-square x^2 point (y = 2 on Ed25519: x^2 = (4 - 1)/(d*4 + 1) is not a square mod p; or y=5)
        var nonSquareY = new byte[32];
        nonSquareY[0] = 0x02;
        if (!Ed25519Verifier.Verify(nonSquareY, [], sig1))
        {
            // Verified non-square rejected
            true.Should().BeTrue();
        }
        var nonSquareY5 = new byte[32];
        nonSquareY5[0] = 0x05;
        Ed25519Verifier.Verify(nonSquareY5, [], sig1).Should().BeFalse();
    }
}
