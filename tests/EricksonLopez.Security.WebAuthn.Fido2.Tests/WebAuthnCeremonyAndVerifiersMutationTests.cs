// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.DependencyInjection;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using EricksonLopez.Security.WebAuthn.Fido2.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Verifiers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;
using Result = global::EricksonLopez.Result.Result;

public sealed class WebAuthnCeremonyAndVerifiersMutationTests
{
    private sealed class StubTrustStore(IReadOnlyList<X509Certificate2> roots) : IAttestationTrustStore
    {
        public IReadOnlyList<X509Certificate2> GetTrustAnchors(string format, Guid? aaguid) => roots;
    }

    [Fact]
    public void NoneAttestationVerifier_PolicyAndMalformedFields_ReturnSpecificErrors()
    {
        var authData = new AuthenticatorData(new byte[32], AuthenticatorDataFlags.UserPresent, 0, new byte[37]);
        var hash = new byte[32];

        var prohibited = new NoneAttestationVerifier(Options.Create(new WebAuthnOptions { AllowNoneAttestation = false }));
        var prohibitedRes = prohibited.Verify(new AttestationStatement("none", Array.Empty<byte>()), authData, hash);
        prohibitedRes.IsFailure.Should().BeTrue();
        prohibitedRes.Error.Code.Should().Be("Security.PolicyViolation");
        prohibitedRes.Error.Description.Should().Contain("WebAuthn.Attestation.NoneFormatProhibited");
        prohibitedRes.Error.Description.Should().Contain("'none' attestation is prohibited");

        var permissive = new NoneAttestationVerifier();
        permissive.Verify(new AttestationStatement("none", Array.Empty<byte>()), authData, hash).IsSuccess.Should().BeTrue();

        var withSig = permissive.Verify(new AttestationStatement("none", Array.Empty<byte>(), signature: new byte[] { 1 }), authData, hash);
        withSig.IsFailure.Should().BeTrue();
        withSig.Error.Description.Should().Contain("must not contain a signature");

        var withX5c = permissive.Verify(new AttestationStatement("none", Array.Empty<byte>(), x5c: new[] { new byte[] { 1 } }), authData, hash);
        withX5c.IsFailure.Should().BeTrue();
        withX5c.Error.Description.Should().Contain("must not contain an x5c certificate chain");

        var withRawBytes = permissive.Verify(new AttestationStatement("none", new byte[] { 1 }), authData, hash);
        withRawBytes.IsFailure.Should().BeTrue();
        withRawBytes.Error.Description.Should().Contain("empty attStmt CBOR map");

        var withAlg = permissive.Verify(new AttestationStatement("none", Array.Empty<byte>(), algorithm: -7), authData, hash);
        withAlg.IsFailure.Should().BeTrue();
        withAlg.Error.Description.Should().Contain("empty attStmt CBOR map");

        var withFieldCount = permissive.Verify(new AttestationStatement("none", Array.Empty<byte>()) { FieldCount = 1 }, authData, hash);
        withFieldCount.IsFailure.Should().BeTrue();
        withFieldCount.Error.Description.Should().Contain("empty attStmt CBOR map");

        var withVersion = permissive.Verify(new AttestationStatement("none", Array.Empty<byte>()) { Version = "1.0" }, authData, hash);
        withVersion.IsFailure.Should().BeTrue();

        var withPubArea = permissive.Verify(new AttestationStatement("none", Array.Empty<byte>()) { PubArea = new byte[] { 1 } }, authData, hash);
        withPubArea.IsFailure.Should().BeTrue();
    }

    [Fact]
    public void FidoU2FAttestationVerifier_AaguidAndTrustStoreChain_KillMutants()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var interKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var credKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var baseTime = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        using var rootCert = CreateCaCert("CN=U2F Root", rootKey, rootKey, baseTime.AddDays(-10), baseTime.AddDays(30), isCa: true);
        using var interCert = CreateCaCert("CN=U2F Intermediate", interKey, rootKey, baseTime.AddDays(-5), baseTime.AddDays(20), isCa: true, issuerCert: rootCert);
        using var leafCert = CreateCaCert("CN=U2F Leaf", leafKey, interKey, baseTime.AddDays(-2), baseTime.AddDays(10), isCa: false, issuerCert: interCert);

        var credParams = credKey.ExportParameters(false);
        var cose = new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, new byte[] { 1 }, CoseEllipticCurve.P256, credParams.Q.X, credParams.Q.Y);

        // Non-zero AAGUID must fail with exact error code & description
        var badCredData = new AttestedCredentialData(Guid.NewGuid(), new byte[] { 1, 2, 3, 4 }, cose, new byte[] { 1 });
        var badAuthData = new AuthenticatorData(new byte[32], AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData, 0, new byte[37], badCredData);
        var dummyStmt = new AttestationStatement("fido-u2f", Array.Empty<byte>(), new byte[64], x5c: new[] { leafCert.RawData });

        var verifierDefault = new FidoU2FAttestationVerifier();
        var badAaguidResult = verifierDefault.Verify(dummyStmt, badAuthData, new byte[32]);
        badAaguidResult.IsFailure.Should().BeTrue();
        badAaguidResult.Error.Code.Should().Be("Security.PolicyViolation");
        badAaguidResult.Error.Description.Should().Contain("WebAuthn.U2F.Aaguid");
        badAaguidResult.Error.Description.Should().Contain("Guid.Empty");

        // Valid signature data with Guid.Empty
        var credId = new byte[] { 10, 20, 30, 40 };
        var rpHash = SHA256.HashData("localhost"u8);
        var clientHash = SHA256.HashData("client"u8);
        var goodCredData = new AttestedCredentialData(Guid.Empty, credId, cose, new byte[] { 1 });
        var goodAuthData = new AuthenticatorData(rpHash, AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData, 0, new byte[37], goodCredData);

        var u2fPub = new byte[65];
        u2fPub[0] = 0x04;
        credParams.Q.X!.CopyTo(u2fPub, 1);
        credParams.Q.Y!.CopyTo(u2fPub, 33);

        var verificationData = new byte[1 + 32 + clientHash.Length + credId.Length + 65];
        verificationData[0] = 0x00;
        rpHash.CopyTo(verificationData, 1);
        clientHash.CopyTo(verificationData, 33);
        credId.CopyTo(verificationData, 65);
        u2fPub.CopyTo(verificationData, 65 + credId.Length);

        var sig = leafKey.SignData(verificationData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var stmtWithChain = new AttestationStatement("fido-u2f", Array.Empty<byte>(), sig, x5c: new[] { leafCert.RawData, interCert.RawData });

        // Untrusted rejected by default (AllowUntrustedAttestation = false)
        var untrustedRes = verifierDefault.Verify(stmtWithChain, goodAuthData, clientHash);
        untrustedRes.IsFailure.Should().BeTrue();
        untrustedRes.Error.Code.Should().Be("Security.PolicyViolation");
        untrustedRes.Error.Description.Should().Contain("WebAuthn.Attestation.UntrustedRoot");
        untrustedRes.Error.Description.Should().Contain("Untrusted self-signed certificates are rejected");

        // Trusted via store + FakeTimeProvider within validity passes
        var fakeTime = new FakeTimeProvider(baseTime);
        var store = new StubTrustStore(new[] { rootCert });
        var trustedVerifier = new FidoU2FAttestationVerifier(store, Options.Create(new WebAuthnOptions { TimeProvider = fakeTime }));
        trustedVerifier.Verify(stmtWithChain, goodAuthData, clientHash).IsSuccess.Should().BeTrue();

        // Missing intermediate in x5c fails chain validation (kills x5c.Count > 1 -> >= 1 / ||)
        var stmtMissingInter = new AttestationStatement("fido-u2f", Array.Empty<byte>(), sig, x5c: new[] { leafCert.RawData });
        trustedVerifier.Verify(stmtMissingInter, goodAuthData, clientHash).IsFailure.Should().BeTrue();

        // Expired at FakeTimeProvider (kills VerificationTimeIgnored = true and TimeProvider.System)
        fakeTime.SetUtcNow(baseTime.AddDays(15));
        trustedVerifier.Verify(stmtWithChain, goodAuthData, clientHash).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void PackedAttestationVerifier_X5cSelfAttestationAndAaguid_KillMutants()
    {
        var baseTime = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rsa1024 = RSA.Create(1024);
        using var rsa2048 = RSA.Create(2048);

        var credCose = new CosePublicKey(
            CoseKeyType.Ec2,
            CoseAlgorithmIdentifier.ES256,
            new byte[] { 1 },
            CoseEllipticCurve.P256,
            ecLeafKey.ExportParameters(false).Q.X,
            ecLeafKey.ExportParameters(false).Q.Y);
        var aaguid = new Guid("11223344-5566-7788-99aa-bbccddeeff00");
        var credData = new AttestedCredentialData(aaguid, new byte[] { 1, 2, 3, 4 }, credCose, new byte[] { 1 });
        var rawAuth = WebAuthnTestContext.CreateAuthDataBuffer("localhost", AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData);
        var authData = new AuthenticatorData(SHA256.HashData("localhost"u8), AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData, 0, rawAuth, credData);
        var clientHash = SHA256.HashData("client"u8);

        var signedBytes = new byte[rawAuth.Length + clientHash.Length];
        rawAuth.CopyTo(signedBytes, 0);
        clientHash.CopyTo(signedBytes, rawAuth.Length);

        var verifierAllowUntrusted = new PackedAttestationVerifier(null, Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));

        // Out-of-range / undefined algorithm boundaries
        foreach (long badAlg in new[] { (long)int.MaxValue + 1L, (long)int.MinValue - 1L, int.MaxValue, int.MinValue })
        {
            var badAlgRes = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), new byte[64], badAlg), authData, clientHash);
            badAlgRes.IsFailure.Should().BeTrue();
        }

        // X5c CA leaf rejected
        using var caLeafCert = CreateCaCert("CN=Packed CA Leaf", ecLeafKey, ecLeafKey, baseTime.AddDays(-1), baseTime.AddDays(5), isCa: true);
        var caSig = ecLeafKey.SignData(signedBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var caLeafRes = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256, new[] { caLeafCert.RawData }), authData, clientHash);
        caLeafRes.IsFailure.Should().BeTrue();
        caLeafRes.Error.Code.Should().Be("Security.PolicyViolation");
        caLeafRes.Error.Description.Should().Contain("WebAuthn.Attestation.PackedCertificate");

        // X5c untrusted rejected when AllowUntrustedAttestation = false
        using var nonCaEcCert = CreateCaCert("CN=Packed EC Leaf", ecLeafKey, ecLeafKey, baseTime.AddDays(-1), baseTime.AddDays(5), isCa: false);
        var verifierStrict = new PackedAttestationVerifier(null, Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false }));
        verifierStrict.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256, new[] { nonCaEcCert.RawData }), authData, clientHash).IsFailure.Should().BeTrue();

        // X5c EC cert + RSA alg mismatch
        var ecAlgMismatch = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.RS256, new[] { nonCaEcCert.RawData }), authData, clientHash);
        ecAlgMismatch.IsFailure.Should().BeTrue();
        ecAlgMismatch.Error.Description.Should().Contain("does not match ECDSA leaf certificate key");

        // X5c RSA cert + ECDSA alg mismatch
        using var rsa2048Cert = CreateRsaCert("CN=Packed RSA 2048", rsa2048, baseTime.AddDays(-1), baseTime.AddDays(5));
        var rsaSig = rsa2048.SignData(signedBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var rsaAlgMismatch = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), rsaSig, (long)CoseAlgorithmIdentifier.ES256, new[] { rsa2048Cert.RawData }), authData, clientHash);
        rsaAlgMismatch.IsFailure.Should().BeTrue();
        rsaAlgMismatch.Error.Description.Should().Contain("does not match RSA leaf certificate key");

        // X5c RSA cert with KeySize < 2048 rejected
        using var rsa1024Cert = CreateRsaCert("CN=Packed RSA 1024", rsa1024, baseTime.AddDays(-1), baseTime.AddDays(5));
        var rsa1024Sig = rsa1024.SignData(signedBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var rsaSmallRes = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), rsa1024Sig, (long)CoseAlgorithmIdentifier.RS256, new[] { rsa1024Cert.RawData }), authData, clientHash);
        rsaSmallRes.IsFailure.Should().BeTrue();
        rsaSmallRes.Error.Description.Should().Contain("at least 2048 bits");

        // Valid RSA 2048 x5c passes (kills rsa.KeySize < 2048 -> > 2048!)
        verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), rsaSig, (long)CoseAlgorithmIdentifier.RS256, new[] { rsa2048Cert.RawData }), authData, clientHash).IsSuccess.Should().BeTrue();

        // FIDO AAGUID extension checks (malformed lengths/tags, missing attestedCredentialData, mismatch, exact match)
        foreach (byte[] badRaw in new[]
        {
            new byte[17], // wrong len
            new byte[] { 0x05, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, // wrong tag
            new byte[] { 0x04, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }  // wrong inner len
        })
        {
            using var badAaguidExtCert = CreateCaCert("CN=Bad Aaguid Ext", ecLeafKey, ecLeafKey, baseTime.AddDays(-1), baseTime.AddDays(5), isCa: false, extraExtension: new X509Extension("1.3.6.1.4.1.45724.1.1.4", badRaw, false));
            var r = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256, new[] { badAaguidExtCert.RawData }), authData, clientHash);
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().NotBeNullOrWhiteSpace();
            r.Error.Description.Should().NotContain("does not match authenticatorData AAGUID");
        }

        // Valid FIDO AAGUID extension
        var aaguidRaw = new byte[18];
        aaguidRaw[0] = 0x04;
        aaguidRaw[1] = 0x10;
        aaguid.TryWriteBytes(aaguidRaw.AsSpan(2), bigEndian: true, out _);
        using var goodAaguidExtCert = CreateCaCert("CN=Good Aaguid Ext", ecLeafKey, ecLeafKey, baseTime.AddDays(-1), baseTime.AddDays(5), isCa: false, extraExtension: new X509Extension("1.3.6.1.4.1.45724.1.1.4", aaguidRaw, false));

        // Mismatch with authenticatorData AAGUID
        var diffCredData = new AttestedCredentialData(Guid.NewGuid(), new byte[] { 1 }, credCose, new byte[] { 1 });
        var diffAuthData = new AuthenticatorData(authData.RpIdHash, authData.Flags, 0, rawAuth, diffCredData);
        var mismatchAaguidRes = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256, new[] { goodAaguidExtCert.RawData }), diffAuthData, clientHash);
        mismatchAaguidRes.IsFailure.Should().BeTrue();
        mismatchAaguidRes.Error.Description.Should().Contain("does not match authenticatorData AAGUID");

        // Missing attestedCredentialData -> null check triggers
        var noCredAuthData = new AuthenticatorData(authData.RpIdHash, AuthenticatorDataFlags.UserPresent, 0, rawAuth, attestedCredentialData: null);
        var noCredRes = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256, new[] { goodAaguidExtCert.RawData }), noCredAuthData, clientHash);
        noCredRes.IsFailure.Should().BeTrue();
        noCredRes.Error.Code.Should().Be("Security.PolicyViolation");
        noCredRes.Error.Description.Should().Contain("WebAuthn.Attestation.PackedAaguid");
        noCredRes.Error.Description.Should().Contain("lacks attestedCredentialData");

        // Matching AAGUID succeeds
        verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256, new[] { goodAaguidExtCert.RawData }), authData, clientHash).IsSuccess.Should().BeTrue();

        // Self-attestation policy gates
        var strictSelfProhibited = new PackedAttestationVerifier(null, Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false, AllowNoneAttestation = false }));
        var selfProhibitedRes = strictSelfProhibited.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256), authData, clientHash);
        selfProhibitedRes.IsFailure.Should().BeTrue();
        selfProhibitedRes.Error.Code.Should().Be("Security.PolicyViolation");
        selfProhibitedRes.Error.Description.Should().Contain("WebAuthn.Attestation.SelfAttestationProhibited");
        selfProhibitedRes.Error.Description.Should().Contain("prohibited when Relying Party policy requires trusted CA-anchored attestation");

        // AllowUntrustedAttestation = false, AllowNoneAttestation = true permits self-attestation
        verifierStrict.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES256), authData, clientHash).IsSuccess.Should().BeTrue();

        // Self-attestation algorithm mismatch
        var selfAlgMismatch = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), caSig, (long)CoseAlgorithmIdentifier.ES384), authData, clientHash);
        selfAlgMismatch.IsFailure.Should().BeTrue();
        selfAlgMismatch.Error.Code.Should().Be("Security.PolicyViolation");
        selfAlgMismatch.Error.Description.Should().Contain("WebAuthn.Attestation.AlgorithmMismatch");
        selfAlgMismatch.Error.Description.Should().Contain("does not match credential public key algorithm");

        // Self-attestation EdDSA failure (assert exact error) + wrong curve OKP rejection
        var edKey = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, new byte[] { 1 }, CoseEllipticCurve.Ed25519, Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
        var edAuth = new AuthenticatorData(authData.RpIdHash, authData.Flags, 0, rawAuth, new AttestedCredentialData(aaguid, new byte[] { 1 }, edKey, new byte[] { 1 }));
        var edFail = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), new byte[64], (long)CoseAlgorithmIdentifier.EdDSA), edAuth, clientHash);
        edFail.IsFailure.Should().BeTrue();
        edFail.Error.Description.Should().Contain("Self-attestation EdDSA signature verification failed");

        var badCurveOkp = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, new byte[] { 1 }, (CoseEllipticCurve)999, new byte[32]);
        var badCurveAuth = new AuthenticatorData(authData.RpIdHash, authData.Flags, 0, rawAuth, new AttestedCredentialData(aaguid, new byte[] { 1 }, badCurveOkp, new byte[] { 1 }));
        var badCurveRes = verifierAllowUntrusted.Verify(new AttestationStatement("packed", Array.Empty<byte>(), new byte[64], (long)CoseAlgorithmIdentifier.EdDSA), badCurveAuth, clientHash);
        badCurveRes.IsFailure.Should().BeTrue();
        badCurveRes.Error.Description.Should().NotContain("EdDSA signature verification failed");
    }

    [Fact]
    public void AndroidSafetyNetAttestationVerifier_TimeProviderJwsAlgAndLeafCa_KillMutants()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var fakeClock = new FakeTimeProvider(now);

        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var interKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var caLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        using var rootCert = CreateCaCert("CN=SafetyNet Root", rootKey, rootKey, now.AddDays(-10), now.AddDays(30), isCa: true);
        using var interCert = CreateCaCert("CN=SafetyNet Inter", interKey, rootKey, now.AddDays(-5), now.AddDays(20), isCa: true, issuerCert: rootCert);
        using var leafCert = CreateCaCert("CN=attest.android.com", leafKey, interKey, now.AddDays(-2), now.AddDays(10), isCa: false, issuerCert: interCert);
        using var caLeafCert = CreateCaCert("CN=attest.android.com", caLeafKey, interKey, now.AddDays(-2), now.AddDays(10), isCa: true, issuerCert: interCert);

        var rawAuth = WebAuthnTestContext.CreateAuthDataBuffer("localhost");
        var authData = new AuthenticatorData(SHA256.HashData("localhost"u8), AuthenticatorDataFlags.UserPresent, 0, rawAuth);
        var clientHash = SHA256.HashData("client"u8);

        var nonceConcat = new byte[rawAuth.Length + clientHash.Length];
        rawAuth.CopyTo(nonceConcat, 0);
        clientHash.CopyTo(nonceConcat, rawAuth.Length);
        var nonceB64 = Convert.ToBase64String(SHA256.HashData(nonceConcat));

        byte[] BuildSafetyNetJws(string alg, X509Certificate2[] chain, DateTimeOffset ts, ECDsa signer)
        {
            var x5cArray = Array.ConvertAll(chain, c => Convert.ToBase64String(c.RawData));
            var headerJson = JsonSerializer.Serialize(new { alg, x5c = x5cArray });
            var payloadJson = JsonSerializer.Serialize(new
            {
                nonce = nonceB64,
                timestampMs = ts.ToUnixTimeMilliseconds(),
                ctsProfileMatch = true,
                basicIntegrity = true
            });
            var signingInput = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson)) + "." + Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
            var rawSig = signer.SignData(Encoding.UTF8.GetBytes(signingInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return Encoding.UTF8.GetBytes(signingInput + "." + Base64UrlEncode(rawSig));
        }

        // Disallowed alg "HS256"
        var hs256Stmt = new AttestationStatement("android-safetynet", BuildSafetyNetJws("HS256", new[] { leafCert }, now, leafKey));
        var untrustedVerifier = new AndroidSafetyNetAttestationVerifier(null, Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true, TimeProvider = fakeClock }));
        var algRes = untrustedVerifier.Verify(hs256Stmt, authData, clientHash);
        algRes.IsFailure.Should().BeTrue();
        algRes.Error.Code.Should().Be("Security.PolicyViolation");
        algRes.Error.Description.Should().Contain("WebAuthn.SafetyNet.Algorithm");
        algRes.Error.Description.Should().Contain("'HS256' is not permitted");

        // CA=true leaf certificate rejected
        var caLeafStmt = new AttestationStatement("android-safetynet", BuildSafetyNetJws("ES256", new[] { caLeafCert }, now, caLeafKey));
        var caRes = untrustedVerifier.Verify(caLeafStmt, authData, clientHash);
        caRes.IsFailure.Should().BeTrue();
        caRes.Error.Code.Should().Be("Security.PolicyViolation");
        caRes.Error.Description.Should().Contain("WebAuthn.SafetyNet.LeafCertificate");
        caRes.Error.Description.Should().Contain("must not be a CA certificate");

        // Options TimeProvider (without explicit ctor timeProvider) + SafetyNetMaxAge respected
        var optionsClockVerifier = new AndroidSafetyNetAttestationVerifier(
            new StubTrustStore(new[] { rootCert }),
            Options.Create(new WebAuthnOptions
            {
                AllowUntrustedAttestation = false,
                TimeProvider = fakeClock,
                SafetyNetMaxAge = TimeSpan.FromMinutes(10)
            }));

        // 7 min old passes because SafetyNetMaxAge = 10 min (default is 5 min!)
        var sevenMinOld = new AttestationStatement("android-safetynet", BuildSafetyNetJws("ES256", new[] { leafCert, interCert }, now.AddMinutes(-7), leafKey));
        optionsClockVerifier.Verify(sevenMinOld, authData, clientHash).IsSuccess.Should().BeTrue();

        // Untrusted chain fails when AllowUntrustedAttestation = false (missing interCert)
        var missingInter = new AttestationStatement("android-safetynet", BuildSafetyNetJws("ES256", new[] { leafCert }, now, leafKey));
        optionsClockVerifier.Verify(missingInter, authData, clientHash).IsFailure.Should().BeTrue();

        // Exact future boundary now + 1 min succeeds; now + 1 min + 1 ms fails with freshness error
        var exactSkew = new AttestationStatement("android-safetynet", BuildSafetyNetJws("ES256", new[] { leafCert, interCert }, now.AddMinutes(1), leafKey));
        optionsClockVerifier.Verify(exactSkew, authData, clientHash).IsSuccess.Should().BeTrue();

        var overSkew = new AttestationStatement("android-safetynet", BuildSafetyNetJws("ES256", new[] { leafCert, interCert }, now.AddMinutes(1).AddMilliseconds(5), leafKey));
        var skewFail = optionsClockVerifier.Verify(overSkew, authData, clientHash);
        skewFail.IsFailure.Should().BeTrue();
        skewFail.Error.Description.Should().Contain("outside the permitted freshness window");
    }

    [Fact]
    public void WebAuthnCeremonyService_JsonCborBoundsAndEd25519_KillMutants()
    {
        var (service, _) = WebAuthnTestContext.CreateService();

        // Options ChallengeLengthBytes < 16 throws vs == 16 succeeds
        var user = new PublicKeyCredentialUserEntity(new byte[] { 1, 2, 3, 4 }, "u", "Display");
        var (badLenSvc, _) = WebAuthnTestContext.CreateService(o => o.ChallengeLengthBytes = 15);
        Action actReg = () => badLenSvc.CreateRegistrationOptions(user);
        actReg.Should().Throw<InvalidOperationException>().WithMessage("*at least 16 bytes*");
        Action actAuth = () => badLenSvc.CreateAuthenticationOptions();
        actAuth.Should().Throw<InvalidOperationException>().WithMessage("*at least 16 bytes*");

        var (exact16Svc, _) = WebAuthnTestContext.CreateService(o => o.ChallengeLengthBytes = 16);
        exact16Svc.CreateRegistrationOptions(user).Challenge.Length.Should().Be(16);
        exact16Svc.CreateAuthenticationOptions().Challenge.Length.Should().Be(16);

        // Exact 16-byte challenge allowed; 15-byte rejected
        var challenge16 = new byte[16];
        challenge16[0] = 0xAA;
        var invalidClientData = Encoding.UTF8.GetBytes("{}");
        var exactClient16484 = new byte[16384];
        Array.Fill(exactClient16484, (byte)' ');
        exactClient16484[0] = (byte)'{';
        exactClient16484[16383] = (byte)'}';

        service.VerifyRegistrationAsync(
            new AuthenticatorAttestationRawResponse("id", new byte[] { 1 }, invalidClientData, new byte[65536]),
            new byte[15], new byte[] { 1 }).GetAwaiter().GetResult().IsFailure.Should().BeTrue();

        var regExactClient = service.VerifyRegistrationAsync(
            new AuthenticatorAttestationRawResponse("id", new byte[] { 1 }, exactClient16484, new byte[] { 1 }),
            challenge16, new byte[] { 1 }).GetAwaiter().GetResult();
        regExactClient.Error.Code.Should().NotBe("Security.PayloadTooLarge");

        var regExactAtt = service.VerifyRegistrationAsync(
            new AuthenticatorAttestationRawResponse("id", new byte[] { 1 }, Encoding.UTF8.GetBytes("{\"type\":\"webauthn.create\",\"challenge\":\"" + Base64UrlEncode(challenge16) + "\",\"origin\":\"https://localhost\"}"), new byte[65536]),
            challenge16, new byte[] { 1 }).GetAwaiter().GetResult();
        regExactAtt.Error.Code.Should().NotBe("Security.PayloadTooLarge");

        service.ParseAndValidateClientData(exactClient16484, "webauthn.create", challenge16).Error.Code.Should().NotBe("Security.PayloadTooLarge");
        service.ParseAttestationObject(new byte[65536]).Error.Code.Should().NotBe("Security.PayloadTooLarge");

        // VerifyAuthenticationAsync exact boundaries: challenge=16, clientData=16384, authData=8192, sig=2048
        var validClient = Encoding.UTF8.GetBytes("{\"type\":\"webauthn.get\",\"challenge\":\"" + Base64UrlEncode(challenge16) + "\",\"origin\":\"https://localhost\"}");
        var dummyKey = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, new byte[] { 1 }, (CoseEllipticCurve)999, new byte[32]);

        service.VerifyAuthenticationAsync(
            new AuthenticatorAssertionRawResponse("id", new byte[] { 1 }, validClient, new byte[8192], new byte[2048]),
            challenge16, dummyKey, 0).GetAwaiter().GetResult().Error.Code.Should().NotBe("Security.PayloadTooLarge");

        service.VerifyAuthenticationAsync(
            new AuthenticatorAssertionRawResponse("id", new byte[] { 1 }, exactClient16484, new byte[37], new byte[64]),
            challenge16, dummyKey, 0).GetAwaiter().GetResult().Error.Code.Should().NotBe("Security.PayloadTooLarge");

        service.VerifyAuthenticationAsync(
            new AuthenticatorAssertionRawResponse("id", new byte[] { 1 }, validClient, new byte[8193], new byte[64]),
            challenge16, dummyKey, 0).GetAwaiter().GetResult().Error.Code.Should().Be("Security.PayloadTooLarge");

        service.VerifyAuthenticationAsync(
            new AuthenticatorAssertionRawResponse("id", new byte[] { 1 }, validClient, new byte[37], new byte[2049]),
            challenge16, dummyKey, 0).GetAwaiter().GetResult().Error.Code.Should().Be("Security.PayloadTooLarge");

        // JSON errors in ParseAndValidateClientData
        var jsonCases = new (string Json, string ExpectedSub)[]
        {
            ("[1]", "root value must be a JSON object"),
            ("{\"type\":\"webauthn.create\",}", "Invalid clientDataJSON"),
            ("{\"type\":123}", "Invalid clientData type: expected string value"),
            ("{\"type\":\"webauthn.create\",\"challenge\":123}", "Invalid challenge in clientData: expected string value"),
            ("{\"type\":\"webauthn.create\",\"challenge\":\"a\",\"origin\":123}", "Invalid origin in clientData: expected string value"),
            ("{\"type\":\"webauthn.create\",\"challenge\":\"a\",\"origin\":\"https://localhost\",\"crossOrigin\":123}", "Invalid crossOrigin in clientData: expected boolean value"),
            ("{\"type\":\"webauthn.create\",\"extra\":{\"a\":1,\"a\":2}}", "duplicate nested JSON property detected"),
            ("{\"type\":\"webauthn.create\",\"extra\":[{\"a\":1,\"a\":2}]}", "duplicate nested JSON property detected"),
        };
        foreach (var (json, expected) in jsonCases)
        {
            var res = service.ParseAndValidateClientData(Encoding.UTF8.GetBytes(json), "webauthn.create", challenge16);
            res.IsFailure.Should().BeTrue();
            res.Error.Description.Should().Contain(expected);
        }

        // CBOR top-level 16 keys passes map-length check, 17 fails
        static byte[] BuildCborTopMap(int count)
        {
            var w = new CborWriter(CborConformanceMode.Lax);
            w.WriteStartMap(count);
            for (int i = 0; i < count; i++)
            {
                w.WriteTextString("k" + i);
                w.WriteInt32(i);
            }
            w.WriteEndMap();
            return w.Encode();
        }
        service.ParseAttestationObject(BuildCborTopMap(16)).Error.Description.Should().Contain("Missing 'fmt'");
        service.ParseAttestationObject(BuildCborTopMap(17)).Error.Description.Should().Contain("oversized CBOR map");

        // CBOR attStmt 32 keys passes attStmt map-length check, 33 fails
        static byte[] BuildCborWithAttStmtCount(int count)
        {
            var w = new CborWriter(CborConformanceMode.Lax);
            w.WriteStartMap(3);
            w.WriteTextString("fmt"); w.WriteTextString("none");
            w.WriteTextString("authData"); w.WriteByteString(WebAuthnTestContext.CreateAuthDataBuffer());
            w.WriteTextString("attStmt");
            w.WriteStartMap(count);
            for (int i = 0; i < count; i++)
            {
                w.WriteTextString("s" + i);
                w.WriteInt32(i);
            }
            w.WriteEndMap();
            w.WriteEndMap();
            return w.Encode();
        }
        service.ParseAttestationObject(BuildCborWithAttStmtCount(32)).IsSuccess.Should().BeTrue();
        service.ParseAttestationObject(BuildCborWithAttStmtCount(33)).Error.Description.Should().Contain("oversized 'attStmt' CBOR map");

        // CBOR field type mismatches & trailing bytes
        var cborErrors = new (Action<CborWriter> Build, string ExpectedSub)[]
        {
            (w => { w.WriteStartMap(1); w.WriteInt32(1); w.WriteInt32(1); w.WriteEndMap(); }, "attestationObject CBOR map keys must be definite-length text strings"),
            (w => { w.WriteStartMap(2); w.WriteTextString("fmt"); w.WriteTextString("none"); w.WriteTextString("fmt"); w.WriteTextString("none"); w.WriteEndMap(); }, "duplicate keys"),
            (w => { w.WriteStartMap(1); w.WriteTextString("fmt"); w.WriteInt32(1); w.WriteEndMap(); }, "attestationObject 'fmt' must be a definite-length text string"),
            (w => { w.WriteStartMap(1); w.WriteTextString("authData"); w.WriteInt32(1); w.WriteEndMap(); }, "attestationObject 'authData' must be a definite-length byte string"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteInt32(1); w.WriteEndMap(); }, "attestationObject 'attStmt' must be a CBOR map"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteInt32(1); w.WriteInt32(1); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt CBOR map keys must be definite-length text strings"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(2); w.WriteTextString("ver"); w.WriteTextString("2.0"); w.WriteTextString("ver"); w.WriteTextString("2.0"); w.WriteEndMap(); w.WriteEndMap(); }, "duplicate keys"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("sig"); w.WriteInt32(1); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'sig' must be a definite-length byte string"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("alg"); w.WriteTextString("bad"); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'alg' must be an integer"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("x5c"); w.WriteInt32(1); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'x5c' must be a CBOR array"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("x5c"); w.WriteStartArray(17); for (int k = 0; k < 17; k++) w.WriteByteString(Array.Empty<byte>()); w.WriteEndArray(); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'x5c' array must have a definite length <= 16"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("x5c"); w.WriteStartArray(1); w.WriteInt32(1); w.WriteEndArray(); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'x5c' entries must be definite-length byte strings"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("response"); w.WriteInt32(1); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'response' must be a definite-length byte or text string"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("certInfo"); w.WriteInt32(1); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'certInfo' must be a definite-length byte string"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("pubArea"); w.WriteInt32(1); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'pubArea' must be a definite-length byte string"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("ver"); w.WriteInt32(1); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt 'ver' must be a definite-length text string"),
            (w => { w.WriteStartMap(1); w.WriteTextString("attStmt"); w.WriteStartMap(1); w.WriteTextString("extra"); w.WriteStartArray(null); w.WriteEndArray(); w.WriteEndMap(); w.WriteEndMap(); }, "attStmt contains indefinite-length or excessively nested CBOR value"),
            (w => { w.WriteStartMap(1); w.WriteTextString("extra"); w.WriteStartArray(null); w.WriteEndArray(); w.WriteEndMap(); }, "attestationObject contains indefinite-length or excessively nested CBOR value"),
        };

        foreach (var (build, expected) in cborErrors)
        {
            var cw = new CborWriter(CborConformanceMode.Lax);
            build(cw);
            var parsed = service.ParseAttestationObject(cw.Encode());
            parsed.IsFailure.Should().BeTrue();
            parsed.Error.Description.Should().Contain(expected);
        }

        // Valid x5c length 16 succeeds on map parsing
        var x5c16Writer = new CborWriter(CborConformanceMode.Lax);
        x5c16Writer.WriteStartMap(3);
        x5c16Writer.WriteTextString("fmt"); x5c16Writer.WriteTextString("packed");
        x5c16Writer.WriteTextString("authData"); x5c16Writer.WriteByteString(WebAuthnTestContext.CreateAuthDataBuffer());
        x5c16Writer.WriteTextString("attStmt");
        x5c16Writer.WriteStartMap(1);
        x5c16Writer.WriteTextString("x5c");
        x5c16Writer.WriteStartArray(16);
        for (int k = 0; k < 16; k++) x5c16Writer.WriteByteString(new byte[] { (byte)k });
        x5c16Writer.WriteEndArray();
        x5c16Writer.WriteEndMap();
        x5c16Writer.WriteEndMap();
        service.ParseAttestationObject(x5c16Writer.Encode()).IsSuccess.Should().BeTrue();

        // Trailing bytes after top map fail
        var minW = new CborWriter(CborConformanceMode.Lax);
        minW.WriteStartMap(1); minW.WriteTextString("fmt"); minW.WriteTextString("none"); minW.WriteEndMap();
        var minBytes = minW.Encode();
        var withTrailing = new byte[minBytes.Length + 1];
        minBytes.CopyTo(withTrailing, 0);
        withTrailing[^1] = 0x01;
        service.ParseAttestationObject(withTrailing).Error.Description.Should().Contain("Unexpected trailing data");

        // VerifyAssertionSignature EdDSA failure vs non-Ed25519 OKP
        var edKey = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, new byte[] { 1 }, CoseEllipticCurve.Ed25519, Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
        var edFail = WebAuthnCeremonyService.VerifyAssertionSignature(edKey, new byte[69], new byte[64]);
        edFail.IsFailure.Should().BeTrue();
        edFail.Error.Code.Should().Be("WebAuthn.InvalidSignature");
        edFail.Error.Description.Should().Be("WebAuthn assertion EdDSA signature verification failed.");

        var badOkpFail = WebAuthnCeremonyService.VerifyAssertionSignature(dummyKey, new byte[69], new byte[64]);
        badOkpFail.IsFailure.Should().BeTrue();
        badOkpFail.Error.Code.Should().NotBe("WebAuthn.InvalidSignature");
    }

    [Fact]
    public void TpmAttestationVerifier_CertInfoPubAreaRsaEccAndAikCert_KillMutants()
    {
        var verifier = new TpmAttestationVerifier(null, Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var (_, baseAuthData, baseClientHash, baseCertInfo, basePubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(aikIsCa: false);
        using var aikRsa = RSA.Create(2048);
        using var goodAikCert = WebAuthnTestContext.CreateCompliantTpmAikCertificate(aikRsa, null, HashAlgorithmName.SHA256);

        // Version null vs non-2.0
        var missingVerRes = verifier.Verify(new AttestationStatement("tpm", baseCertInfo, new byte[256], -257, new[] { goodAikCert.RawData }) { PubArea = basePubArea, Version = null }, baseAuthData, baseClientHash);
        missingVerRes.Error.Description.Should().Contain("got '<missing>'");
        var badVerRes = verifier.Verify(new AttestationStatement("tpm", baseCertInfo, new byte[256], -257, new[] { goodAikCert.RawData }) { PubArea = basePubArea, Version = "1.0" }, baseAuthData, baseClientHash);
        badVerRes.Error.Description.Should().Contain("got '1.0'");

        // PubArea.Length == 7 vs 8
        var pubLen7 = verifier.Verify(new AttestationStatement("tpm", baseCertInfo, new byte[256], -257, new[] { goodAikCert.RawData }) { PubArea = new byte[7], Version = "2.0" }, baseAuthData, baseClientHash);
        pubLen7.IsFailure.Should().BeTrue();
        var pubLen8 = verifier.Verify(new AttestationStatement("tpm", baseCertInfo, new byte[256], -257, new[] { goodAikCert.RawData }) { PubArea = new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0 }, Version = "2.0" }, baseAuthData, baseClientHash);
        pubLen8.Error.Description.Should().Contain("truncated before authPolicy size");

        // Tampered certInfo signature assert description
        var (baseStmt, rsaAuthData, rsaClientHash, validCertInfo, validRsaPubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -257, useEccCredential: false);
        var tamperedSig = (byte[])baseStmt.Signature!.Clone();
        tamperedSig[0] ^= 0xFF;
        var sigFail = verifier.Verify(baseStmt with { Signature = tamperedSig }, rsaAuthData, rsaClientHash);
        sigFail.Error.Description.Should().Contain("may have been tampered");

        // certInfo truncation & clockSafe boundaries
        int qsLen = BinaryPrimitives.ReadUInt16BigEndian(validCertInfo.AsSpan(6, 2));
        int edOff = 8 + qsLen;
        int edLen = BinaryPrimitives.ReadUInt16BigEndian(validCertInfo.AsSpan(edOff, 2));
        int qnOffset = edOff + 2 + edLen;
        var minTruncatedCertInfo = validCertInfo[..(qnOffset + 24)];
        verifier.Verify(baseStmt with { RawBytes = minTruncatedCertInfo }, rsaAuthData, rsaClientHash).IsFailure.Should().BeTrue();

        var badClockSafe = (byte[])validCertInfo.Clone();
        badClockSafe[qnOffset + 16] = 0x02;
        verifier.Verify(baseStmt with { RawBytes = badClockSafe }, rsaAuthData, rsaClientHash).IsFailure.Should().BeTrue();

        int nameLenOff = qnOffset + 25;
        verifier.Verify(baseStmt with { RawBytes = validCertInfo[..(nameLenOff + 1)] }, rsaAuthData, rsaClientHash).IsFailure.Should().BeTrue();

        var shortNameCertInfo = (byte[])validCertInfo.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(shortNameCertInfo.AsSpan(nameLenOff, 2), 1);
        verifier.Verify(baseStmt with { RawBytes = shortNameCertInfo }, rsaAuthData, rsaClientHash).IsFailure.Should().BeTrue();

        var extraTrailCertInfo = new byte[validCertInfo.Length + 1];
        validCertInfo.CopyTo(extraTrailCertInfo, 0);
        verifier.Verify(baseStmt with { RawBytes = extraTrailCertInfo }, rsaAuthData, rsaClientHash).IsFailure.Should().BeTrue();

        // Direct RSA pubArea branches with signed certInfo so we reach ValidatePubAreaAndCertifyName
        Result VerifyCustomPubArea(byte[] pubArea, AuthenticatorData ad, byte[]? overrideCertInfoName = null)
        {
            using var k = RSA.Create(2048);
            using var cert = WebAuthnTestContext.CreateCompliantTpmAikCertificate(k, null, HashAlgorithmName.SHA256);
            var digest = SHA256.HashData(pubArea);
            var pubName = new byte[2 + digest.Length];
            BinaryPrimitives.WriteUInt16BigEndian(pubName.AsSpan(0, 2), 0x000B);
            digest.CopyTo(pubName, 2);

            var dataToHash = new byte[ad.RawBytes.Length + rsaClientHash.Length];
            ad.RawBytes.CopyTo(dataToHash, 0);
            rsaClientHash.CopyTo(dataToHash, ad.RawBytes.Length);
            var extraData = SHA256.HashData(dataToHash);

            var nameBytes = overrideCertInfoName ?? pubName;
            var ci = new byte[6 + 2 + 10 + 2 + extraData.Length + 17 + 8 + 2 + nameBytes.Length + 2 + 4];
            int o = 0;
            BinaryPrimitives.WriteUInt32BigEndian(ci.AsSpan(o, 4), 0xFF544347); o += 4;
            BinaryPrimitives.WriteUInt16BigEndian(ci.AsSpan(o, 2), 0x8017); o += 2;
            BinaryPrimitives.WriteUInt16BigEndian(ci.AsSpan(o, 2), 10); o += 12;
            BinaryPrimitives.WriteUInt16BigEndian(ci.AsSpan(o, 2), (ushort)extraData.Length); o += 2;
            extraData.CopyTo(ci, o); o += extraData.Length;
            ci[o + 16] = 1; o += 17 + 8;
            BinaryPrimitives.WriteUInt16BigEndian(ci.AsSpan(o, 2), (ushort)nameBytes.Length); o += 2;
            nameBytes.CopyTo(ci, o); o += nameBytes.Length;
            BinaryPrimitives.WriteUInt16BigEndian(ci.AsSpan(o, 2), 4);
            var s = k.SignData(ci, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return verifier.Verify(new AttestationStatement("tpm", ci, s, -257, new[] { cert.RawData }) { Version = "2.0", PubArea = pubArea }, ad, rsaClientHash);
        }

        // Unsupported nameAlg 0x0004
        var badNameAlgRes = VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0 }, rsaAuthData);
        badNameAlgRes.Error.Code.Should().Be("Security.UnsupportedAlgorithm");
        badNameAlgRes.Error.Description.Should().Contain("0x0004");

        // Unsupported keyTypeAlg 0x9999
        var badKeyTypeRes = VerifyCustomPubArea(new byte[] { 0x99, 0x99, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0, 0 }, rsaAuthData);
        badKeyTypeRes.Error.Code.Should().Be("Security.UnsupportedAlgorithm");
        badKeyTypeRes.Error.Description.Should().Contain("0x9999");

        // Truncated before parameters
        VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0 }, rsaAuthData).Error.Description.Should().Contain("truncated in authPolicy or parameters");

        // RSA wrong symmetricAlg
        var badRsaSym = VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x06 }, rsaAuthData);
        badRsaSym.Error.Description.Should().Contain("WebAuthn.TPM.PubArea");
        badRsaSym.Error.Description.Should().Contain("TPM RSA signing key pubArea symmetric algorithm must be TPM_ALG_NULL");

        // RSA truncated before scheme
        VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10 }, rsaAuthData).Error.Description.Should().Contain("truncated before scheme");

        // RSA scheme RSASSA truncated in scheme hash, and exact offset+2 after RSASSA reaches keyBits/exponent/unique
        VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x14 }, rsaAuthData).Error.Description.Should().Contain("truncated in scheme hash");
        VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x14, 0x00, 0x0B }, rsaAuthData).Error.Description.Should().Contain("truncated in keyBits/exponent/unique");

        // RSA unsupported scheme 0x0005
        var badRsaScheme = VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x05 }, rsaAuthData);
        badRsaScheme.Error.Description.Should().Contain("WebAuthn.TPM.PubArea");
        badRsaScheme.Error.Description.Should().Contain("Unsupported TPM RSA scheme 0x0005");

        // RSA truncated in keyBits/exponent/unique vs exact offset+8 reaching unique modulus check
        VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0, 0, 0 }, rsaAuthData).Error.Description.Should().Contain("truncated in keyBits/exponent/unique");
        VerifyCustomPubArea(new byte[] { 0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0, 0, 0, 1, 0, 1, 0, 0 }, rsaAuthData).Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");

        // RSA explicit non-zero exponent mismatch (kills rawExponent == 0 ? 65537u : rawExponent)
        var mod = rsaAuthData.AttestedCredentialData!.PublicKey.Modulus!;
        var rsaCustomExpPub = new byte[10 + 2 + 4 + 2 + 4 + 2 + mod.Length]; // header+auth(10) + sym(2) + rsassa(2)+sha256(2) + keyBits(2)+exp(4)+uniqLen(2) + mod
        BinaryPrimitives.WriteUInt16BigEndian(rsaCustomExpPub.AsSpan(0, 2), 0x0001);
        BinaryPrimitives.WriteUInt16BigEndian(rsaCustomExpPub.AsSpan(2, 2), 0x000B);
        BinaryPrimitives.WriteUInt16BigEndian(rsaCustomExpPub.AsSpan(10, 2), 0x0010);
        BinaryPrimitives.WriteUInt16BigEndian(rsaCustomExpPub.AsSpan(12, 2), 0x0014); // RSASSA
        BinaryPrimitives.WriteUInt16BigEndian(rsaCustomExpPub.AsSpan(14, 2), 0x000B); // SHA256
        BinaryPrimitives.WriteUInt16BigEndian(rsaCustomExpPub.AsSpan(16, 2), (ushort)(mod.Length * 8));
        BinaryPrimitives.WriteUInt32BigEndian(rsaCustomExpPub.AsSpan(18, 4), 3u); // != 65537!
        BinaryPrimitives.WriteUInt16BigEndian(rsaCustomExpPub.AsSpan(22, 2), (ushort)mod.Length);
        mod.CopyTo(rsaCustomExpPub, 24);
        var expMismatchRes = VerifyCustomPubArea(rsaCustomExpPub, rsaAuthData);
        expMismatchRes.Error.Code.Should().Be("Security.PolicyViolation");
        expMismatchRes.Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");
        expMismatchRes.Error.Description.Should().Contain("RSA public key does not match");

        // Fix keyBits mismatch vs trailing byte
        var badKeyBits = (byte[])rsaCustomExpPub.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(badKeyBits.AsSpan(18, 4), 65537u);
        BinaryPrimitives.WriteUInt16BigEndian(badKeyBits.AsSpan(16, 2), 1024);
        VerifyCustomPubArea(badKeyBits, rsaAuthData).Error.Description.Should().Contain("unique modulus length mismatch");

        // RSA match with explicit scheme=RSASSA and explicit exp=65537 -> fails only if certInfoName mismatch (test certInfoName mismatch!)
        var goodCustomRsa = (byte[])rsaCustomExpPub.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(goodCustomRsa.AsSpan(18, 4), 65537u);
        VerifyCustomPubArea(goodCustomRsa, rsaAuthData).IsSuccess.Should().BeTrue();
        var wrongCertInfoName = new byte[34];
        BinaryPrimitives.WriteUInt16BigEndian(wrongCertInfoName.AsSpan(0, 2), 0x000B);
        var certifyMismatch = VerifyCustomPubArea(goodCustomRsa, rsaAuthData, wrongCertInfoName);
        certifyMismatch.Error.Description.Should().Contain("attested name does not match computed hash of pubArea");

        // ECC compliant fixture & ECC pubArea error cases
        var (eccStmt, eccAuthData, eccClientHash, eccCertInfo, eccPubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -7, useEccCredential: true);
        verifier.Verify(eccStmt, eccAuthData, eccClientHash).IsSuccess.Should().BeTrue();

        // ECC wrong symmetricAlg, truncated before scheme, ECDSA truncated in scheme, unsupported scheme, truncated curve/kdf, unsupported curve, wrong kdf, truncated x/y
        var badEccSym = VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x06 }, eccAuthData);
        badEccSym.Error.Description.Should().Contain("WebAuthn.TPM.PubArea");
        badEccSym.Error.Description.Should().Contain("TPM ECC signing key pubArea symmetric algorithm must be TPM_ALG_NULL");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10 }, eccAuthData).Error.Description.Should().Contain("TPM ECC pubArea truncated before scheme");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x18 }, eccAuthData).Error.Description.Should().Contain("TPM ECC pubArea truncated in scheme hash");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x18, 0x00, 0x0B }, eccAuthData).Error.Description.Should().Contain("truncated in curveID/kdf");
        var badEccScheme = VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x05 }, eccAuthData);
        badEccScheme.Error.Description.Should().Contain("WebAuthn.TPM.PubArea");
        badEccScheme.Error.Description.Should().Contain("Unsupported TPM ECC scheme 0x0005");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03 }, eccAuthData).Error.Description.Should().Contain("truncated in curveID/kdf");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x99, 0x99, 0x00, 0x10 }, eccAuthData).Error.Description.Should().Contain("0x9999");
        var badEccKdf = VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x11 }, eccAuthData);
        badEccKdf.Error.Description.Should().Contain("WebAuthn.TPM.PubArea");
        badEccKdf.Error.Description.Should().Contain("KDF scheme must be TPM_ALG_NULL");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10 }, eccAuthData).Error.Description.Should().Contain("truncated before X coordinate");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00 }, eccAuthData).Error.Description.Should().Contain("truncated in X coordinate");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x04, 1, 2, 3, 4, 0 }, eccAuthData).Error.Description.Should().Contain("truncated in X coordinate");
        VerifyCustomPubArea(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x20, 0x00 }, eccAuthData).Error.Description.Should().Contain("truncated in X coordinate");
        var eccTruncY = new byte[20 + 32 + 2];
        Buffer.BlockCopy(new byte[] { 0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x20 }, 0, eccTruncY, 0, 20);
        BinaryPrimitives.WriteUInt16BigEndian(eccTruncY.AsSpan(52, 2), 32);
        VerifyCustomPubArea(eccTruncY, eccAuthData).Error.Description.Should().Contain("Y coordinate length mismatch");

        // ECC key mismatch against RSA pubArea and against ECC Y coordinate mismatch
        VerifyCustomPubArea(goodCustomRsa, eccAuthData).Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");
        var alteredEccPub = (byte[])eccPubArea.Clone();
        alteredEccPub[^1] ^= 0xFF;
        var eccMismatchRes = VerifyCustomPubArea(alteredEccPub, eccAuthData);
        eccMismatchRes.Error.Code.Should().Be("Security.PolicyViolation");
        eccMismatchRes.Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");
        eccMismatchRes.Error.Description.Should().Contain("ECC public key does not match");

        // AIK certificate rule checks: non-empty subject, missing AIK EKU, missing both SAN and AIK EKU, valid SAN-only without EKU
        var subjStmt = WebAuthnTestContext.BuildCompliantTpmFixture(aikSubject: "CN=NonEmpty");
        var subjRes = verifier.Verify(subjStmt.Statement, subjStmt.AuthData, subjStmt.ClientDataHash);
        subjRes.Error.Code.Should().Be("Security.PolicyViolation");
        subjRes.Error.Description.Should().Contain("WebAuthn.TPM.AikCertificate");
        subjRes.Error.Description.Should().Contain("Subject field must be empty");

        using var wrongEkuCert = CreateAikCustomCert(aikRsa, validCertInfo, out var wrongEkuSig, includeSan: true, includeEku: true, includeAikEku: false);
        var wrongEkuRes = verifier.Verify(baseStmt with { Signature = wrongEkuSig, X5c = new[] { wrongEkuCert.RawData } }, rsaAuthData, rsaClientHash);
        wrongEkuRes.Error.Description.Should().Contain("WebAuthn.TPM.AikCertificate");
        wrongEkuRes.Error.Description.Should().Contain("missing tcg-kp-AIKCertificate (2.23.133.8.3)");

        using var noSanNoEkuCert = CreateAikCustomCert(aikRsa, validCertInfo, out var noSanSig, includeSan: false, includeEku: false, includeAikEku: false);
        var noSanRes = verifier.Verify(baseStmt with { Signature = noSanSig, X5c = new[] { noSanNoEkuCert.RawData } }, rsaAuthData, rsaClientHash);
        noSanRes.Error.Description.Should().Contain("must contain a Subject Alternative Name extension or EKU 2.23.133.8.3");

        using var sanOnlyCert = CreateAikCustomCert(aikRsa, validCertInfo, out var sanOnlySig, includeSan: true, includeEku: false, includeAikEku: false);
        verifier.Verify(baseStmt with { Signature = sanOnlySig, X5c = new[] { sanOnlyCert.RawData } }, rsaAuthData, rsaClientHash).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void GapClosurePass2_NullOptionsNestingTpmEccAndBoundaries_KillMutants()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        using var ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rsaKey = RSA.Create(2048);
        var rawAuth = WebAuthnTestContext.CreateAuthDataBuffer("localhost");
        var clientHash = SHA256.HashData("client"u8);

        // 1. Default constructors (null options) must reject untrusted self-signed certs for Packed and SafetyNet
        using var packedSelfCert = CreateCaCert("CN=Packed Self", ecKey, ecKey, now.AddDays(-1), now.AddDays(5), isCa: false);
        var credCose = new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, new byte[] { 1 }, CoseEllipticCurve.P256, ecKey.ExportParameters(false).Q.X, ecKey.ExportParameters(false).Q.Y);
        var credData = new AttestedCredentialData(Guid.NewGuid(), new byte[] { 1, 2 }, credCose, new byte[] { 1 });
        var authDataWithCred = new AuthenticatorData(SHA256.HashData("localhost"u8), AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData, 0, rawAuth, credData);
        var signedBytes = new byte[rawAuth.Length + clientHash.Length];
        rawAuth.CopyTo(signedBytes, 0);
        clientHash.CopyTo(signedBytes, rawAuth.Length);
        var packedSig = ecKey.SignData(signedBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var packedDefault = new PackedAttestationVerifier();
        packedDefault.Verify(new AttestationStatement("packed", Array.Empty<byte>(), packedSig, (long)CoseAlgorithmIdentifier.ES256, new[] { packedSelfCert.RawData }), authDataWithCred, clientHash)
            .Error.Description.Should().Contain("Untrusted self-signed certificates are rejected");

        // Packed undefined algorithm int32 (-99999)
        packedDefault.Verify(new AttestationStatement("packed", Array.Empty<byte>(), packedSig, -99999L), authDataWithCred, clientHash).IsFailure.Should().BeTrue();

        // SafetyNet null options must reject untrusted self-signed cert
        using var snSelfCert = CreateCaCert("CN=attest.android.com", ecKey, ecKey, now.AddDays(-1), now.AddDays(5), isCa: false);
        var nonceConcat = new byte[rawAuth.Length + clientHash.Length];
        rawAuth.CopyTo(nonceConcat, 0);
        clientHash.CopyTo(nonceConcat, rawAuth.Length);
        var headerJson = JsonSerializer.Serialize(new { alg = "ES256", x5c = new[] { Convert.ToBase64String(snSelfCert.RawData) } });
        var payloadJson = JsonSerializer.Serialize(new
        {
            nonce = Convert.ToBase64String(SHA256.HashData(nonceConcat)),
            timestampMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ctsProfileMatch = true,
            basicIntegrity = true
        });
        var jwsInput = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson)) + "." + Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var jwsSig = ecKey.SignData(Encoding.UTF8.GetBytes(jwsInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var snDefault = new AndroidSafetyNetAttestationVerifier();
        snDefault.Verify(new AttestationStatement("android-safetynet", Encoding.UTF8.GetBytes(jwsInput + "." + Base64UrlEncode(jwsSig))), new AuthenticatorData(SHA256.HashData("localhost"u8), AuthenticatorDataFlags.UserPresent, 0, rawAuth), clientHash)
            .Error.Description.Should().Contain("Untrusted self-signed certificates are rejected");

        // 2. WebAuthnCeremonyService empty ClientDataJson/AttestationObject, deep nesting, exact challenge16 message check
        var (service, _) = WebAuthnTestContext.CreateService();
        var challenge16 = new byte[16];
        challenge16[0] = 0x55;
        var dummyKey = new CosePublicKey(CoseKeyType.Okp, CoseAlgorithmIdentifier.EdDSA, new byte[] { 1 }, (CoseEllipticCurve)999, new byte[32]);

        var emptyRegClient = service.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id", new byte[] { 1 }, Array.Empty<byte>(), new byte[] { 1 }), challenge16, new byte[] { 1 })
            .GetAwaiter().GetResult();
        emptyRegClient.Error.Code.Should().Be("Security.PayloadTooLarge");
        emptyRegClient.Error.Description.Should().Contain("between 1 and");
        service.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id", new byte[] { 1 }, new byte[] { (byte)'{', (byte)'}' }, Array.Empty<byte>()), challenge16, new byte[] { 1 })
            .GetAwaiter().GetResult().Error.Code.Should().Be("Security.PayloadTooLarge");
        var reg16 = service.VerifyRegistrationAsync(new AuthenticatorAttestationRawResponse("id", new byte[] { 1 }, new byte[] { (byte)'{', (byte)'}' }, new byte[] { 1 }), challenge16, new byte[] { 1 })
            .GetAwaiter().GetResult();
        reg16.Error.Description.Should().NotContain("at least 16 bytes");

        var emptyAuthClient = service.VerifyAuthenticationAsync(new AuthenticatorAssertionRawResponse("id", new byte[] { 1 }, Array.Empty<byte>(), new byte[37], new byte[64]), challenge16, dummyKey, 0)
            .GetAwaiter().GetResult();
        emptyAuthClient.Error.Code.Should().Be("Security.PayloadTooLarge");
        emptyAuthClient.Error.Description.Should().Contain("between 1 and");

        // Nesting depth == 13 with empty leaf {} hits maxDepth < 0 (kills return false -> true!)
        var sb = new StringBuilder("{\"type\":\"webauthn.create\",\"challenge\":\"" + Base64UrlEncode(challenge16) + "\",\"origin\":\"https://localhost\",\"extra\":");
        for (int d = 0; d < 13; d++) sb.Append("{\"n\":");
        sb.Append("{}");
        for (int d = 0; d < 13; d++) sb.Append('}');
        sb.Append('}');
        service.ParseAndValidateClientData(Encoding.UTF8.GetBytes(sb.ToString()), "webauthn.create", challenge16)
            .Error.Description.Should().Contain("duplicate nested JSON property");

        // 3. CoseKeyParser out-of-int32 bounds, EC zero-X non-zero-Y, exact int32 boundary
        var coseParser = new CoseKeyParser();
        byte[] EncodeMapLongVal(int keyLabel, long val)
        {
            var w = new CborWriter(CborConformanceMode.Lax);
            w.WriteStartMap(2);
            w.WriteInt32(1); w.WriteInt32(2);
            w.WriteInt32(keyLabel); w.WriteInt64(val);
            w.WriteEndMap();
            return w.Encode();
        }
        coseParser.Parse(EncodeMapLongVal(1, (long)int.MaxValue + 1L), out _).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeMapLongVal(1, (long)int.MinValue - 1L), out _).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeMapLongVal(1, 999L), out _).Error.Description.Should().NotContain("Unsupported COSE key type");
        coseParser.Parse(EncodeMapLongVal(3, (long)int.MaxValue + 1L), out _).IsFailure.Should().BeTrue();
        coseParser.Parse(EncodeMapLongVal(3, (long)int.MinValue - 1L), out _).IsFailure.Should().BeTrue();

        // Missing X (-2) with present Y (-3) must fail cleanly without NullReferenceException
        var cwMissingX = new CborWriter(CborConformanceMode.Lax);
        cwMissingX.WriteStartMap(4);
        cwMissingX.WriteInt32(1); cwMissingX.WriteInt32((int)CoseKeyType.Ec2);
        cwMissingX.WriteInt32(3); cwMissingX.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        cwMissingX.WriteInt32(-1); cwMissingX.WriteInt32((int)CoseEllipticCurve.P256);
        cwMissingX.WriteInt32(-3); cwMissingX.WriteByteString(new byte[32]);
        cwMissingX.WriteEndMap();
        coseParser.Parse(cwMissingX.Encode(), out _).Error.Description.Should().NotContain("Object reference");

        // RSA exponent length == modulus length passes exponent-length check and reaches cryptographic validation
        var bigMod = rsaKey.ExportParameters(false).Modulus!;
        var bigExp = new byte[bigMod.Length];
        bigExp[0] = 0x01;
        bigExp[^1] = 0x01;
        var cwBigRsa = new CborWriter(CborConformanceMode.Lax);
        cwBigRsa.WriteStartMap(4);
        cwBigRsa.WriteInt32(1); cwBigRsa.WriteInt32((int)CoseKeyType.Rsa);
        cwBigRsa.WriteInt32(3); cwBigRsa.WriteInt32((int)CoseAlgorithmIdentifier.RS256);
        cwBigRsa.WriteInt32(-1); cwBigRsa.WriteByteString(bigMod);
        cwBigRsa.WriteInt32(-2); cwBigRsa.WriteByteString(bigExp);
        cwBigRsa.WriteEndMap();
        var bigExpRes = coseParser.Parse(cwBigRsa.Encode(), out _);
        if (bigExpRes.IsFailure)
        {
            bigExpRes.Error.Description.Should().Contain("failed cryptographic validation");
        }

        // Packed undefined algorithm int32 asserts UnsupportedAlgorithm
        var undefPacked = packedDefault.Verify(new AttestationStatement("packed", Array.Empty<byte>(), packedSig, -99999L), authDataWithCred, clientHash);
        undefPacked.Error.Code.Should().Be("Security.UnsupportedAlgorithm");

        // DI registers IAttestationTrustStore
        var sc = new ServiceCollection();
        sc.AddWebAuthnFido2();
        using var sp = sc.BuildServiceProvider();
        sp.GetService<IAttestationTrustStore>().Should().NotBeNull();

        // Ceremony exact depth 12 succeeds vs 13 fails; AuthDataParser zero credId with trailing COSE + empty ED error message
        var sb12 = new StringBuilder("{\"type\":\"webauthn.create\",\"extra\":");
        for (int d = 0; d < 12; d++) sb12.Append("{\"n\":");
        sb12.Append('1');
        for (int d = 0; d < 12; d++) sb12.Append('}');
        sb12.Append('}');
        service.ParseAndValidateClientData(Encoding.UTF8.GetBytes(sb12.ToString()), "webauthn.create", challenge16)
            .Error.Description.Should().NotContain("duplicate nested JSON property");

        var zeroCredWithValidCose = new byte[55 + WebAuthnTestContext.EncodeValidEs256CoseKey().Length];
        zeroCredWithValidCose[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData);
        WebAuthnTestContext.EncodeValidEs256CoseKey().CopyTo(zeroCredWithValidCose, 55);
        new AuthenticatorDataParser(coseParser).Parse(zeroCredWithValidCose).IsFailure.Should().BeTrue();

        var edFlagOnly = new byte[37];
        edFlagOnly[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.ExtensionData);
        new AuthenticatorDataParser(coseParser).Parse(edFlagOnly).Error.Description.Should().NotContain("unexpected end");

        // SafetyNet non-string nonce exercises fallback branch
        var nonStringNoncePayload = "{\"nonce\":123,\"timestampMs\":1700000000000,\"ctsProfileMatch\":true,\"basicIntegrity\":true}";
        var nonStrJws = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"ES256\"}")) + "." + Base64UrlEncode(Encoding.UTF8.GetBytes(nonStringNoncePayload)) + ".sig";
        snDefault.Verify(new AttestationStatement("android-safetynet", Encoding.UTF8.GetBytes(nonStrJws)), new AuthenticatorData(SHA256.HashData("localhost"u8), AuthenticatorDataFlags.UserPresent, 0, rawAuth), clientHash)
            .IsFailure.Should().BeTrue();

        var cwEc = new CborWriter(CborConformanceMode.Lax);
        cwEc.WriteStartMap(5);
        cwEc.WriteInt32(1); cwEc.WriteInt32((int)CoseKeyType.Ec2);
        cwEc.WriteInt32(3); cwEc.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        cwEc.WriteInt32(-1); cwEc.WriteInt32((int)CoseEllipticCurve.P256);
        cwEc.WriteInt32(-2); cwEc.WriteByteString(new byte[32]); // X all zero
        cwEc.WriteInt32(-3); cwEc.WriteByteString(new byte[32] { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }); // Y non-zero
        cwEc.WriteEndMap();
        coseParser.Parse(cwEc.Encode(), out _).Error.Description.Should().NotContain("point at infinity");

        // 4. AuthenticatorDataParser nested duplicate CBOR keys in extension data + zero credIdLength
        var authParser = new AuthenticatorDataParser(coseParser);
        var zeroCredAuth = new byte[55];
        zeroCredAuth[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData);
        authParser.Parse(zeroCredAuth).IsFailure.Should().BeTrue();

        var extWriter = new CborWriter(CborConformanceMode.Lax);
        extWriter.WriteStartMap(1);
        extWriter.WriteTextString("nested");
        extWriter.WriteStartMap(2);
        extWriter.WriteTextString("dup"); extWriter.WriteInt32(1);
        extWriter.WriteTextString("dup"); extWriter.WriteInt32(2);
        extWriter.WriteEndMap();
        extWriter.WriteEndMap();
        var extBytes = extWriter.Encode();
        var authNestedDup = new byte[37 + extBytes.Length];
        authNestedDup[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.ExtensionData);
        extBytes.CopyTo(authNestedDup, 37);
        authParser.Parse(authNestedDup).IsFailure.Should().BeTrue();

        // 5. TpmAttestationVerifier exact certInfo bounds, clockSafe == 0, trustStore positive, ECC ECDSA scheme, RSA/ECC null fields, AIK empty SAN & FIDO AAGUID ext
        using var tpmRootKey = RSA.Create(2048);
        using var tpmRootCert = CreateRsaCert("CN=TPM Root CA", tpmRootKey, now.AddDays(-5), now.AddDays(10), isCa: true);
        var tpmTrustedVerifier = new TpmAttestationVerifier(new StubTrustStore(new[] { tpmRootCert }), Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false }));
        var (baseStmt, rsaAuthData, rsaClientHash, validCertInfo, validRsaPubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -257, useEccCredential: false);

        int qsLen = BinaryPrimitives.ReadUInt16BigEndian(validCertInfo.AsSpan(6, 2));
        int edOff = 8 + qsLen;
        int edLen = BinaryPrimitives.ReadUInt16BigEndian(validCertInfo.AsSpan(edOff, 2));
        int clockOff = edOff + 2 + edLen;

        // clockSafe == 0 (invalid = false, should fail elsewhere? No, <= 1 passes!) -> need re-signed certInfo with clockSafe = 0!
        var (eccStmt, eccAuthData, eccClientHash, eccCertInfo, eccPubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -7, useEccCredential: true);

        // Exact certInfo.Length == clockOff + 25 -> must say "missing TPMS_CERTIFY_INFO name size"
        var tpmUntrusted = new TpmAttestationVerifier(null, Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        tpmUntrusted.Verify(baseStmt with { RawBytes = validCertInfo[..(clockOff + 25)] }, rsaAuthData, rsaClientHash)
            .Error.Description.Should().Contain("missing TPMS_CERTIFY_INFO name size");

        // Exact certInfo.Length == clockOff + 27 -> must say "name truncated"
        tpmUntrusted.Verify(baseStmt with { RawBytes = validCertInfo[..(clockOff + 27)] }, rsaAuthData, rsaClientHash)
            .Error.Description.Should().Contain("name truncated");

        // certInfoNameSize == 2 + exact length -> fails on missing qualifiedName size (not name truncated!)
        var name2Ci = (byte[])validCertInfo[..(clockOff + 27 + 2)];
        BinaryPrimitives.WriteUInt16BigEndian(name2Ci.AsSpan(clockOff + 25, 2), 2);
        tpmUntrusted.Verify(baseStmt with { RawBytes = name2Ci }, rsaAuthData, rsaClientHash)
            .Error.Description.Should().Contain("missing TPMS_CERTIFY_INFO qualifiedName size");

        // Sign helper for TPM tests
        Result VerifyTpmSigned(byte[] certInfoToSign, byte[] pubAreaToUse, AuthenticatorData ad, byte[] ch, byte[]? aaguidExtRaw = null, bool emptySan = false, bool noEku = false, IAttestationTrustStore? store = null, X509Certificate2? chainRoot = null, RSA? chainRootKey = null)
        {
            using var k = RSA.Create(2048);
            var req = new CertificateRequest(new X500DistinguishedName(string.Empty), k, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            if (emptySan)
            {
                req.CertificateExtensions.Add(new X509Extension("2.5.29.17", new byte[] { 0x30, 0x00 }, false));
            }
            else if (!noEku)
            {
                var oids = new OidCollection { new Oid("2.23.133.8.3") };
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, false));
            }
            if (aaguidExtRaw is not null)
            {
                req.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.45724.1.1.4", aaguidExtRaw, false));
            }

            X509Certificate2 cert;
            if (chainRoot is not null && chainRootKey is not null)
            {
                var serial = new byte[8];
                RandomNumberGenerator.Fill(serial);
                var rootReq = new CertificateRequest("CN=TPM Root CA", chainRootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                cert = req.Create(chainRoot.SubjectName, X509SignatureGenerator.CreateForRSA(chainRootKey, RSASignaturePadding.Pkcs1), now.AddDays(-1), now.AddDays(5), serial);
            }
            else
            {
                cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(5));
            }

            using (cert)
            {
                var s = k.SignData(certInfoToSign, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                var v = store is not null
                    ? new TpmAttestationVerifier(store, Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false, TimeProvider = new FakeTimeProvider(now) }))
                    : tpmUntrusted;
                return v.Verify(new AttestationStatement("tpm", certInfoToSign, s, -257, new[] { cert.RawData }) { Version = "2.0", PubArea = pubAreaToUse }, ad, ch);
            }
        }

        // Re-sign with clockSafe == 0 -> passes!
        var clockSafeZeroCi = (byte[])validCertInfo.Clone();
        clockSafeZeroCi[clockOff + 16] = 0;
        VerifyTpmSigned(clockSafeZeroCi, validRsaPubArea, rsaAuthData, rsaClientHash).IsSuccess.Should().BeTrue();

        // Trusted root via StubTrustStore passes when AllowUntrustedAttestation = false
        VerifyTpmSigned(validCertInfo, validRsaPubArea, rsaAuthData, rsaClientHash, store: new StubTrustStore(new[] { tpmRootCert }), chainRoot: tpmRootCert, chainRootKey: tpmRootKey)
            .IsSuccess.Should().BeTrue();

        // Empty SAN (len == 2) without EKU rejected
        VerifyTpmSigned(validCertInfo, validRsaPubArea, rsaAuthData, rsaClientHash, emptySan: true, noEku: true)
            .Error.Description.Should().Contain("WebAuthn.TPM.AikCertificate");

        // AIK cert with mismatched FIDO AAGUID extension rejected
        var wrongAaguidExt = new byte[18];
        wrongAaguidExt[0] = 0x04;
        wrongAaguidExt[1] = 0x10;
        wrongAaguidExt[2] = 0xFF;
        VerifyTpmSigned(validCertInfo, validRsaPubArea, rsaAuthData, rsaClientHash, aaguidExtRaw: wrongAaguidExt).IsFailure.Should().BeTrue();

        // ECC pubArea with scheme = TpmAlgEcdsa (0x0018) + SHA256 hashAlg (0x000B) succeeds!
        var eccEcdsaSchemePub = new byte[10 + 2 + 4 + 4 + 2 + eccAuthData.AttestedCredentialData!.PublicKey.X!.Length + 2 + eccAuthData.AttestedCredentialData.PublicKey.Y!.Length];
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(0, 2), 0x0023);
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(2, 2), 0x000B);
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(10, 2), 0x0010);
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(12, 2), 0x0018); // TpmAlgEcdsa
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(14, 2), 0x000B); // SHA256
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(16, 2), 0x0003); // P256
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(18, 2), 0x0010); // KDF null
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(20, 2), (ushort)eccAuthData.AttestedCredentialData.PublicKey.X.Length);
        eccAuthData.AttestedCredentialData.PublicKey.X.CopyTo(eccEcdsaSchemePub, 22);
        int yOff = 22 + eccAuthData.AttestedCredentialData.PublicKey.X.Length;
        BinaryPrimitives.WriteUInt16BigEndian(eccEcdsaSchemePub.AsSpan(yOff, 2), (ushort)eccAuthData.AttestedCredentialData.PublicKey.Y.Length);
        eccAuthData.AttestedCredentialData.PublicKey.Y.CopyTo(eccEcdsaSchemePub, yOff + 2);

        // Build matching certInfo for eccEcdsaSchemePub
        var eccPubDigest = SHA256.HashData(eccEcdsaSchemePub);
        var eccPubName = new byte[2 + eccPubDigest.Length];
        BinaryPrimitives.WriteUInt16BigEndian(eccPubName.AsSpan(0, 2), 0x000B);
        eccPubDigest.CopyTo(eccPubName, 2);
        var eccAttData = new byte[eccAuthData.RawBytes.Length + eccClientHash.Length];
        eccAuthData.RawBytes.CopyTo(eccAttData, 0);
        eccClientHash.CopyTo(eccAttData, eccAuthData.RawBytes.Length);
        var eccExtra = SHA256.HashData(eccAttData);
        var eccCi = new byte[6 + 2 + 10 + 2 + eccExtra.Length + 17 + 8 + 2 + eccPubName.Length + 2 + 4];
        int eo = 0;
        BinaryPrimitives.WriteUInt32BigEndian(eccCi.AsSpan(eo, 4), 0xFF544347); eo += 4;
        BinaryPrimitives.WriteUInt16BigEndian(eccCi.AsSpan(eo, 2), 0x8017); eo += 2;
        BinaryPrimitives.WriteUInt16BigEndian(eccCi.AsSpan(eo, 2), 10); eo += 12;
        BinaryPrimitives.WriteUInt16BigEndian(eccCi.AsSpan(eo, 2), (ushort)eccExtra.Length); eo += 2;
        eccExtra.CopyTo(eccCi, eo); eo += eccExtra.Length;
        eccCi[eo + 16] = 1; eo += 25;
        BinaryPrimitives.WriteUInt16BigEndian(eccCi.AsSpan(eo, 2), (ushort)eccPubName.Length); eo += 2;
        eccPubName.CopyTo(eccCi, eo); eo += eccPubName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(eccCi.AsSpan(eo, 2), 4);
        VerifyTpmSigned(eccCi, eccEcdsaSchemePub, eccAuthData, eccClientHash).IsSuccess.Should().BeTrue();

        // RSA & ECC null modulus/exponent/X/Y mismatch assertions + Error.Description contains WebAuthn.TPM.PubAreaMismatch
        var rsaNullModAd = new AuthenticatorData(rsaAuthData.RpIdHash, rsaAuthData.Flags, 0, rsaAuthData.RawBytes,
            new AttestedCredentialData(Guid.Empty, new byte[] { 1 }, new CosePublicKey(CoseKeyType.Rsa, CoseAlgorithmIdentifier.RS256, new byte[] { 1 }, modulus: null, exponent: new byte[] { 1 }), new byte[] { 1 }));
        VerifyTpmSigned(validCertInfo, validRsaPubArea, rsaNullModAd, rsaClientHash).Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");

        var rsaNullExpAd = new AuthenticatorData(rsaAuthData.RpIdHash, rsaAuthData.Flags, 0, rsaAuthData.RawBytes,
            new AttestedCredentialData(Guid.Empty, new byte[] { 1 }, new CosePublicKey(CoseKeyType.Rsa, CoseAlgorithmIdentifier.RS256, new byte[] { 1 }, modulus: rsaAuthData.AttestedCredentialData!.PublicKey.Modulus, exponent: null), new byte[] { 1 }));
        VerifyTpmSigned(validCertInfo, validRsaPubArea, rsaNullExpAd, rsaClientHash).Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");

        var eccWrongCurveAd = new AuthenticatorData(eccAuthData.RpIdHash, eccAuthData.Flags, 0, eccAuthData.RawBytes,
            new AttestedCredentialData(Guid.Empty, new byte[] { 1 }, new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES384, new byte[] { 1 }, CoseEllipticCurve.P384, eccAuthData.AttestedCredentialData.PublicKey.X, eccAuthData.AttestedCredentialData.PublicKey.Y), new byte[] { 1 }));
        VerifyTpmSigned(eccCi, eccEcdsaSchemePub, eccWrongCurveAd, eccClientHash).Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");

        var eccNullYAd = new AuthenticatorData(eccAuthData.RpIdHash, eccAuthData.Flags, 0, eccAuthData.RawBytes,
            new AttestedCredentialData(Guid.Empty, new byte[] { 1 }, new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, new byte[] { 1 }, CoseEllipticCurve.P256, eccAuthData.AttestedCredentialData.PublicKey.X, null), new byte[] { 1 }));
        VerifyTpmSigned(eccCi, eccEcdsaSchemePub, eccNullYAd, eccClientHash).Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");
    }

    private static X509Certificate2 CreateCaCert(
        string subject,
        ECDsa key,
        ECDsa issuerKey,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        bool isCa,
        X509Certificate2? issuerCert = null,
        X509Extension? extraExtension = null)
    {
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        if (extraExtension is not null)
        {
            req.CertificateExtensions.Add(extraExtension);
        }

        if (issuerCert is not null)
        {
            var serial = new byte[8];
            RandomNumberGenerator.Fill(serial);
            return req.Create(issuerCert.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey), notBefore, notAfter, serial);
        }

        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 CreateRsaCert(string subject, RSA rsa, DateTimeOffset notBefore, DateTimeOffset notAfter, bool isCa = false)
    {
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        if (isCa)
        {
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        }
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 CreateAikCustomCert(
        RSA aikRsa,
        byte[] certInfo,
        out byte[] signature,
        bool includeSan,
        bool includeEku,
        bool includeAikEku)
    {
        var req = new CertificateRequest(new X500DistinguishedName(string.Empty), aikRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        if (includeSan)
        {
            var sanBuilder = new SubjectAlternativeNameBuilder();
            sanBuilder.AddDnsName("tpm.local");
            req.CertificateExtensions.Add(sanBuilder.Build());
        }
        if (includeEku)
        {
            var oids = new OidCollection();
            oids.Add(new Oid(includeAikEku ? "2.23.133.8.3" : "1.3.6.1.5.5.7.3.2"));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, false));
        }

        var now = DateTimeOffset.UtcNow;
        var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        signature = aikRsa.SignData(certInfo, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return cert;
    }

    private static string Base64UrlEncode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
