// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.WebAuthn.Fido2.Cryptography;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using EricksonLopez.Security.WebAuthn.Fido2.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Verifiers;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class WebAuthnAdversarialChallengeTests
{
    private static string Base64Url(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // ═══════════════════════════════════════════════════════════════════════════
    // Task 2: WebAuthn Attestation Trust Store & TPM Single-Hash Conformance
    // ═══════════════════════════════════════════════════════════════════════════

    [Fact]
    public void PackedAttestation_UntrustedSelfSignedCert_WhenAllowUntrustedFalse_FailsClosed()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var certReq = new CertificateRequest("CN=Packed SelfSigned", ecdsa, HashAlgorithmName.SHA256);
        certReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        var authDataBytes = new byte[37];
        var clientDataHash = new byte[32];
        var signedData = new byte[authDataBytes.Length + clientDataHash.Length];
        authDataBytes.CopyTo(signedData.AsSpan(0));
        clientDataHash.CopyTo(signedData.AsSpan(authDataBytes.Length));
        var sig = ecdsa.SignData(signedData, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        var statement = new AttestationStatement("packed", signedData, sig, (long)CoseAlgorithmIdentifier.ES256, [cert.RawData]);
        var authData = new AuthenticatorData(new byte[32], AuthenticatorDataFlags.UserPresent, 0, authDataBytes);

        // AllowUntrustedAttestation = false (Default zero-trust)
        var verifierStrict = new PackedAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false }));
        var resultStrict = verifierStrict.Verify(statement, authData, clientDataHash);

        resultStrict.IsFailure.Should().BeTrue();
        resultStrict.Error.Code.Should().Be("Security.PolicyViolation");
        resultStrict.Error.Description.Should().Contain("WebAuthn.Attestation.UntrustedRoot");

        // AllowUntrustedAttestation = true -> succeeds
        var verifierPermissive = new PackedAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var resultPermissive = verifierPermissive.Verify(statement, authData, clientDataHash);
        resultPermissive.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void PackedAttestation_LeafWithCaTrue_FailsClosedEvenIfUntrustedAllowed()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var certReq = new CertificateRequest("CN=Packed CA Rogue", ecdsa, HashAlgorithmName.SHA256);
        certReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, true)); // CA = TRUE!
        using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        var authDataBytes = new byte[37];
        var clientDataHash = new byte[32];
        var signedData = new byte[authDataBytes.Length + clientDataHash.Length];
        var sig = ecdsa.SignData(signedData, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        var statement = new AttestationStatement("packed", signedData, sig, (long)CoseAlgorithmIdentifier.ES256, [cert.RawData]);
        var authData = new AuthenticatorData(new byte[32], AuthenticatorDataFlags.UserPresent, 0, authDataBytes);

        var verifier = new PackedAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var result = verifier.Verify(statement, authData, clientDataHash);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("must not be a CA certificate");
    }

    [Fact]
    public void FidoU2FAttestation_UntrustedSelfSignedCert_WhenAllowUntrustedFalse_FailsClosed()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var certReq = new CertificateRequest("CN=U2F SelfSigned", ecdsa, HashAlgorithmName.SHA256);
        certReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        using var userKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var userParams = userKey.ExportParameters(false);
        var rpIdHash = new byte[32];
        var clientDataHash = new byte[32];
        var credId = new byte[16];
        var pubX = userParams.Q.X!;
        var pubY = userParams.Q.Y!;

        var credData = new AttestedCredentialData(Guid.Empty, credId, new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, [], CoseEllipticCurve.P256, pubX, pubY), Array.Empty<byte>());
        var authData = new AuthenticatorData(rpIdHash, AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData, 0, new byte[37], credData);

        var u2fPublicKey = new byte[65];
        u2fPublicKey[0] = 0x04;
        pubX.CopyTo(u2fPublicKey, 1);
        pubY.CopyTo(u2fPublicKey, 33);

        var verificationData = new byte[1 + 32 + 32 + credId.Length + 65];
        verificationData[0] = 0x00;
        rpIdHash.CopyTo(verificationData, 1);
        clientDataHash.CopyTo(verificationData, 33);
        credId.CopyTo(verificationData, 65);
        u2fPublicKey.CopyTo(verificationData, 65 + credId.Length);

        var sig = ecdsa.SignData(verificationData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var statement = new AttestationStatement("fido-u2f", verificationData, sig, (long)CoseAlgorithmIdentifier.ES256, [cert.RawData]);

        // Strict: AllowUntrustedAttestation = false
        var verifierStrict = new FidoU2FAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false }));
        var resultStrict = verifierStrict.Verify(statement, authData, clientDataHash);

        resultStrict.IsFailure.Should().BeTrue();
        resultStrict.Error.Code.Should().Be("Security.PolicyViolation");
        resultStrict.Error.Description.Should().Contain("WebAuthn.Attestation.UntrustedRoot");

        // Permissive: AllowUntrustedAttestation = true
        var verifierPermissive = new FidoU2FAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var resultPermissive = verifierPermissive.Verify(statement, authData, clientDataHash);
        resultPermissive.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void AndroidSafetyNet_UntrustedSelfSignedCert_WhenAllowUntrustedFalse_FailsClosed()
    {
        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=attest.android.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        certReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var selfSignedCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

        var rawAuthData = new byte[37];
        var clientDataHash = new byte[32];
        var authData = new AuthenticatorData(new byte[32], AuthenticatorDataFlags.UserPresent, 0, rawAuthData);

        byte[] concat = [.. rawAuthData, .. clientDataHash];
        string expectedNonceB64 = Convert.ToBase64String(SHA256.HashData(concat));

        string headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(selfSignedCert.RawData) }
        });
        string payloadJson = JsonSerializer.Serialize(new
        {
            nonce = expectedNonceB64,
            timestampMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ctsProfileMatch = true,
            basicIntegrity = true
        });

        string signingInput = $"{Base64Url(Encoding.UTF8.GetBytes(headerJson))}.{Base64Url(Encoding.UTF8.GetBytes(payloadJson))}";
        byte[] jwtSig = rsa.SignData(Encoding.UTF8.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        string safetyNetJwt = $"{signingInput}.{Base64Url(jwtSig)}";

        var statement = new AttestationStatement("android-safetynet", Encoding.UTF8.GetBytes(safetyNetJwt));

        // Strict: AllowUntrustedAttestation = false
        var verifierStrict = new AndroidSafetyNetAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false }));
        var resultStrict = verifierStrict.Verify(statement, authData, clientDataHash);

        resultStrict.IsFailure.Should().BeTrue();
        resultStrict.Error.Code.Should().Be("Security.PolicyViolation");
        resultStrict.Error.Description.Should().Contain("WebAuthn.Attestation.UntrustedRoot");

        // Permissive: AllowUntrustedAttestation = true
        var verifierPermissive = new AndroidSafetyNetAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var resultPermissive = verifierPermissive.Verify(statement, authData, clientDataHash);
        resultPermissive.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void TpmAttestation_UntrustedSelfSignedCert_WhenAllowUntrustedFalse_FailsClosed()
    {
        var (statement, authData, clientDataHash, _, _) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -257);

        // Strict: AllowUntrustedAttestation = false
        var verifierStrict = new TpmAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = false }));
        var resultStrict = verifierStrict.Verify(statement, authData, clientDataHash);

        resultStrict.IsFailure.Should().BeTrue();
        resultStrict.Error.Code.Should().Be("Security.PolicyViolation");
        resultStrict.Error.Description.Should().Contain("WebAuthn.Attestation.UntrustedRoot");

        // Permissive: AllowUntrustedAttestation = true
        var verifierPermissive = new TpmAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var resultPermissive = verifierPermissive.Verify(statement, authData, clientDataHash);
        resultPermissive.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void TpmAttestation_StandardW3cSingleHash_Succeeds_WhileLegacyDoubleHash_FailsClosed()
    {
        var verifier = new TpmAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));

        // 1. Standard W3C Single-Hash: extraData = SHA256(authData.RawBytes || clientDataHash)
        var (w3cStmt, authData, clientDataHash, _, _) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -257);
        var w3cResult = verifier.Verify(w3cStmt, authData, clientDataHash);
        w3cResult.IsSuccess.Should().BeTrue();

        // 2. Legacy Buggy Double-Hash: extraData = SHA256(SHA256(authData.RawBytes) || clientDataHash)
        var legacyAttToBeSigned = new byte[32 + 32];
        var (legacyStmt, legacyAuthData, legacyClientDataHash, _, _) = WebAuthnTestContext.BuildCompliantTpmFixture(
            coseAlg: -257,
            overrideExtraData: SHA256.HashData(legacyAttToBeSigned));

        var legacyResult = verifier.Verify(legacyStmt, legacyAuthData, legacyClientDataHash);
        legacyResult.IsFailure.Should().BeTrue();
        legacyResult.Error.Code.Should().Be("Security.PolicyViolation");
        legacyResult.Error.Description.Should().Contain("WebAuthn.TPM.ExtraData");
    }

    [Fact]
    public void TpmAttestation_TamperedExtraDataAndSignature_FailsClosed()
    {
        var verifier = new TpmAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var (validStmt, authData, clientDataHash, certInfo, pubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -257);

        // 1. Bit flip in extraData
        var tamperedCertInfo = (byte[])certInfo.Clone();
        tamperedCertInfo[10] ^= 0xAA;
        var stmtTamperedExtra = new AttestationStatement("tpm", tamperedCertInfo, validStmt.Signature, -257, validStmt.X5c)
        {
            Version = "2.0",
            PubArea = pubArea,
        };
        var resultExtra = verifier.Verify(stmtTamperedExtra, authData, clientDataHash);
        resultExtra.IsFailure.Should().BeTrue();
        resultExtra.Error.Code.Should().Be("Security.PolicyViolation");
        resultExtra.Error.Description.Should().Contain("WebAuthn.TPM.ExtraData");

        // 2. Bit flip in signature over certInfo
        var tamperedSig = (byte[])validStmt.Signature!.Clone();
        tamperedSig[0] ^= 0xFF;
        var stmtTamperedSig = new AttestationStatement("tpm", certInfo, tamperedSig, -257, validStmt.X5c)
        {
            Version = "2.0",
            PubArea = pubArea,
        };
        var resultSig = verifier.Verify(stmtTamperedSig, authData, clientDataHash);
        resultSig.IsFailure.Should().BeTrue();
        resultSig.Error.Code.Should().Be("Security.PolicyViolation");
        resultSig.Error.Description.Should().Contain("WebAuthn.TPM.Signature");
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Task 3: WebAuthn Ceremony Validation (crossOrigin, UV, backup flags)
    // ═══════════════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Registration_CrossOriginTrue_WhenAllowCrossOriginFalse_FailsClosed()
    {
        var (service, _) = WebAuthnTestContext.CreateService(opts =>
        {
            opts.AllowCrossOrigin = false;
        });

        var challenge = new byte[32];
        var clientDataJson = JsonSerializer.Serialize(new
        {
            type = "webauthn.create",
            challenge = Base64Url(challenge),
            origin = "https://localhost:5001",
            crossOrigin = true // Attempted cross-origin request
        });

        var rawResponse = new AuthenticatorAttestationRawResponse(
            "cred-id",
            [1],
            Encoding.UTF8.GetBytes(clientDataJson),
            CreateValidAttestationCbor("localhost", AuthenticatorDataFlags.UserPresent));

        var result = await service.VerifyRegistrationAsync(rawResponse, challenge, [1, 2, 3]);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebAuthn.CrossOrigin");
    }

    [Fact]
    public async Task Registration_CrossOriginTrue_WhenAllowCrossOriginTrue_Succeeds()
    {
        var (service, _) = WebAuthnTestContext.CreateService(opts =>
        {
            opts.AllowCrossOrigin = true;
        });

        var challenge = new byte[32];
        var clientDataJson = JsonSerializer.Serialize(new
        {
            type = "webauthn.create",
            challenge = Base64Url(challenge),
            origin = "https://localhost:5001",
            crossOrigin = true
        });

        var rawResponse = new AuthenticatorAttestationRawResponse(
            "cred-id",
            [1],
            Encoding.UTF8.GetBytes(clientDataJson),
            CreateValidAttestationCbor("localhost", AuthenticatorDataFlags.UserPresent));

        var result = await service.VerifyRegistrationAsync(rawResponse, challenge, [1, 2, 3]);
        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Authentication_CrossOriginTrue_WhenAllowCrossOriginFalse_FailsClosed()
    {
        var (service, _) = WebAuthnTestContext.CreateService(opts =>
        {
            opts.AllowCrossOrigin = false;
        });

        var challenge = new byte[32];
        var clientDataJson = JsonSerializer.Serialize(new
        {
            type = "webauthn.get",
            challenge = Base64Url(challenge),
            origin = "https://localhost:5001",
            crossOrigin = true
        });

        var authDataBytes = new byte[37];
        var rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes("localhost"));
        rpIdHash.CopyTo(authDataBytes, 0);
        authDataBytes[32] = (byte)AuthenticatorDataFlags.UserPresent;

        var key = new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, []);
        var rawResponse = new AuthenticatorAssertionRawResponse(
            "cred-id",
            [1],
            Encoding.UTF8.GetBytes(clientDataJson),
            authDataBytes,
            new byte[64]);

        var result = await service.VerifyAuthenticationAsync(rawResponse, challenge, key, 0);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("WebAuthn.CrossOrigin");
    }

    [Fact]
    public async Task Registration_UserVerificationRequired_EnforcesUvFlag()
    {
        var (service, _) = WebAuthnTestContext.CreateService(opts =>
        {
            opts.DefaultUserVerification = UserVerificationRequirement.Required;
        });

        var challenge = new byte[32];
        var clientDataJson = JsonSerializer.Serialize(new
        {
            type = "webauthn.create",
            challenge = Base64Url(challenge),
            origin = "https://localhost:5001"
        });

        // 1. UV = false (flags has UP, but missing UV bit 0x04)
        var cborWithoutUv = CreateValidAttestationCbor("localhost", AuthenticatorDataFlags.UserPresent);
        var respWithoutUv = new AuthenticatorAttestationRawResponse("id", [1], Encoding.UTF8.GetBytes(clientDataJson), cborWithoutUv);
        var resultWithoutUv = await service.VerifyRegistrationAsync(respWithoutUv, challenge, [1]);

        resultWithoutUv.IsFailure.Should().BeTrue();
        resultWithoutUv.Error.Description.Should().Contain("User Verification (UV) was required");

        // 2. UV = true (flags has UP | UV)
        var cborWithUv = CreateValidAttestationCbor("localhost", AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.UserVerified);
        var respWithUv = new AuthenticatorAttestationRawResponse("id", [1], Encoding.UTF8.GetBytes(clientDataJson), cborWithUv);
        var resultWithUv = await service.VerifyRegistrationAsync(respWithUv, challenge, [1]);

        resultWithUv.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Registration_BackupFlags_RejectsInvalidState_NotBeAndBs()
    {
        var (service, _) = WebAuthnTestContext.CreateService();
        var challenge = new byte[32];
        var clientDataJson = JsonSerializer.Serialize(new
        {
            type = "webauthn.create",
            challenge = Base64Url(challenge),
            origin = "https://localhost:5001"
        });

        // Invalid: BE = 0, BS = 1 (W3C WebAuthn L3 §6.3.3 violation)
        var invalidFlags = AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.BackupState; // BS is set, BE is NOT set
        var cborInvalid = CreateValidAttestationCbor("localhost", invalidFlags);
        var respInvalid = new AuthenticatorAttestationRawResponse("id", [1], Encoding.UTF8.GetBytes(clientDataJson), cborInvalid);
        var resultInvalid = await service.VerifyRegistrationAsync(respInvalid, challenge, [1]);

        resultInvalid.IsFailure.Should().BeTrue();
        resultInvalid.Error.Description.Should().Contain("BackupState is set but BackupEligibility is not set");

        // Valid: BE = 1, BS = 1
        var validFlags1 = AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.BackupEligibility | AuthenticatorDataFlags.BackupState;
        var cborValid1 = CreateValidAttestationCbor("localhost", validFlags1);
        var respValid1 = new AuthenticatorAttestationRawResponse("id", [1], Encoding.UTF8.GetBytes(clientDataJson), cborValid1);
        (await service.VerifyRegistrationAsync(respValid1, challenge, [1])).IsSuccess.Should().BeTrue();

        // Valid: BE = 1, BS = 0
        var validFlags2 = AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.BackupEligibility;
        var cborValid2 = CreateValidAttestationCbor("localhost", validFlags2);
        var respValid2 = new AuthenticatorAttestationRawResponse("id", [1], Encoding.UTF8.GetBytes(clientDataJson), cborValid2);
        (await service.VerifyRegistrationAsync(respValid2, challenge, [1])).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Authentication_BackupFlags_RejectsInvalidState_NotBeAndBs()
    {
        var (service, _) = WebAuthnTestContext.CreateService();
        var challenge = new byte[32];
        var clientDataJson = JsonSerializer.Serialize(new
        {
            type = "webauthn.get",
            challenge = Base64Url(challenge),
            origin = "https://localhost:5001"
        });

        var authDataBytes = new byte[37];
        var rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes("localhost"));
        rpIdHash.CopyTo(authDataBytes, 0);

        // Invalid: BE = 0, BS = 1
        authDataBytes[32] = (byte)(AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.BackupState);

        var key = new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, []);
        var rawResp = new AuthenticatorAssertionRawResponse("id", [1], Encoding.UTF8.GetBytes(clientDataJson), authDataBytes, new byte[64]);

        var result = await service.VerifyAuthenticationAsync(rawResp, challenge, key, 0);
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("BackupState is set but BackupEligibility is not set");
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Task 4: Pure Managed RFC 8032 Ed25519 Verifier
    // ═══════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Ed25519Verifier_Rfc8032_TestVector1_EmptyMessage_Succeeds()
    {
        // RFC 8032 §7.1 Test 1
        var pubKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        var message = Array.Empty<byte>();
        var sig = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

        var valid = Ed25519Verifier.Verify(pubKey, message, sig);
        valid.Should().BeTrue();
    }

    [Fact]
    public void Ed25519Verifier_Rfc8032_TestVector2_OneByteMessage_Succeeds()
    {
        // RFC 8032 §7.1 Test 2
        var pubKey = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        var message = Convert.FromHexString("72");
        var sig = Convert.FromHexString("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

        var valid = Ed25519Verifier.Verify(pubKey, message, sig);
        valid.Should().BeTrue();
    }

    [Fact]
    public void Ed25519Verifier_Rfc8032_TestVector3_TwoByteMessage_Succeeds()
    {
        // RFC 8032 §7.1 Test 3
        var pubKey = Convert.FromHexString("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        var message = Convert.FromHexString("af82");
        var sig = Convert.FromHexString("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

        var valid = Ed25519Verifier.Verify(pubKey, message, sig);
        valid.Should().BeTrue();
    }

    [Fact]
    public void Ed25519Verifier_MismatchedPublicKeyAndSignature_FailsVerification()
    {
        // Mismatched public key with Test 3 signature
        var mismatchedKey = Convert.FromHexString("fc51cd8e6218814344c207f2dc0f19680970d775053f4e83bbe9565add0750ed");
        var message = Convert.FromHexString("af82");
        var sig = Convert.FromHexString("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

        var valid = Ed25519Verifier.Verify(mismatchedKey, message, sig);
        valid.Should().BeFalse();
    }

    [Fact]
    public void Ed25519Verifier_InvalidLengths_FailImmediately()
    {
        var validKey = new byte[32];
        var validSig = new byte[64];
        var msg = new byte[10];

        // Key length != 32
        Ed25519Verifier.Verify(new byte[31], msg, validSig).Should().BeFalse();
        Ed25519Verifier.Verify(new byte[33], msg, validSig).Should().BeFalse();
        Ed25519Verifier.Verify(Array.Empty<byte>(), msg, validSig).Should().BeFalse();

        // Signature length != 64
        Ed25519Verifier.Verify(validKey, msg, new byte[63]).Should().BeFalse();
        Ed25519Verifier.Verify(validKey, msg, new byte[65]).Should().BeFalse();
        Ed25519Verifier.Verify(validKey, msg, Array.Empty<byte>()).Should().BeFalse();
    }

    [Fact]
    public void Ed25519Verifier_FlippedBits_FailVerification()
    {
        var pubKey = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        var message = Convert.FromHexString("72");
        var sig = Convert.FromHexString("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

        // Flipped bit in message
        var tamperedMsg = new byte[] { 0x73 };
        Ed25519Verifier.Verify(pubKey, tamperedMsg, sig).Should().BeFalse();

        // Flipped bit in signature R (first 32 bytes)
        var tamperedSigR = (byte[])sig.Clone();
        tamperedSigR[0] ^= 0x01;
        Ed25519Verifier.Verify(pubKey, message, tamperedSigR).Should().BeFalse();

        // Flipped bit in signature S (last 32 bytes)
        var tamperedSigS = (byte[])sig.Clone();
        tamperedSigS[32] ^= 0x01;
        Ed25519Verifier.Verify(pubKey, message, tamperedSigS).Should().BeFalse();

        // Flipped bit in public key
        var tamperedKey = (byte[])pubKey.Clone();
        tamperedKey[0] ^= 0x01;
        Ed25519Verifier.Verify(tamperedKey, message, sig).Should().BeFalse();
    }

    [Fact]
    public void Ed25519Verifier_NonCanonicalScalar_S_GreaterThanOrEqualToL_FailsClosed()
    {
        var pubKey = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        var message = Convert.FromHexString("72");

        // L in little-endian byte order:
        // L = 2^252 + 27742317777372353535851937790883648493
        byte[] lBytes = Convert.FromHexString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");

        // 1. S = L
        var sigWithL = new byte[64];
        lBytes.CopyTo(sigWithL.AsSpan(32));
        Ed25519Verifier.Verify(pubKey, message, sigWithL).Should().BeFalse();

        // 2. S = L + 1
        var lPlusOne = (byte[])lBytes.Clone();
        lPlusOne[0]++;
        var sigWithLPlusOne = new byte[64];
        lPlusOne.CopyTo(sigWithLPlusOne.AsSpan(32));
        Ed25519Verifier.Verify(pubKey, message, sigWithLPlusOne).Should().BeFalse();

        // 3. S = 2^256 - 1 (all 0xFF)
        var sigWithMaxS = new byte[64];
        sigWithMaxS.AsSpan(32).Fill(0xFF);
        Ed25519Verifier.Verify(pubKey, message, sigWithMaxS).Should().BeFalse();
    }

    [Fact]
    public void Ed25519Verifier_NonCanonicalPoint_Y_GreaterThanOrEqualToP_FailsClosed()
    {
        var message = new byte[] { 1, 2, 3 };
        var sig = new byte[64];

        // p in little-endian byte order: 2^255 - 19
        // ed ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 7f
        byte[] pBytes = Convert.FromHexString("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");

        // y = p
        Ed25519Verifier.Verify(pBytes, message, sig).Should().BeFalse();

        // y = p + 1
        var pPlusOne = (byte[])pBytes.Clone();
        pPlusOne[0]++;
        Ed25519Verifier.Verify(pPlusOne, message, sig).Should().BeFalse();

        // y = 2^255 - 1 (sign bit 0, all other bits 1)
        byte[] maxP = Convert.FromHexString("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        Ed25519Verifier.Verify(maxP, message, sig).Should().BeFalse();
    }

    [Fact]
    public void Ed25519Verifier_RandomizedFuzzHarness_NeverThrowsExceptions()
    {
        var rng = new Random(42);
        for (int i = 0; i < 100; i++)
        {
            var key = new byte[32];
            var msg = new byte[rng.Next(0, 128)];
            var sig = new byte[64];

            rng.NextBytes(key);
            rng.NextBytes(msg);
            rng.NextBytes(sig);

            // Must return false without any unhandled exception or hang
            var valid = Ed25519Verifier.Verify(key, msg, sig);
            valid.Should().BeFalse();
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // Task 5: Wycheproof Ed25519 Small-Order Torsion, TPM pubArea Substitution,
    //         Packed AAGUID Extension, SafetyNet Freshness & Duplicate JSON Keys
    // ═══════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // Order 1: Identity (0, 1)
    [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // Order 2: (0, -1) = p - 1
    [InlineData("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")] // Order 4
    [InlineData("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")] // Order 4
    [InlineData("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")] // Order 8
    [InlineData("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")] // Order 8
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000")] // Order 4: y = 0, sign = 0
    [InlineData("0000000000000000000000000000000000000000000000000000000000000080")] // Non-canonical y = 0, sign = 1
    public void Ed25519Verifier_WycheproofSmallOrder8TorsionPoints_RejectedAsPublicKeyAndAsSignatureR_SEC073(string torsionPointHex)
    {
        var torsionPoint = Convert.FromHexString(torsionPointHex);
        var arbitraryMessage = "universal-forgery-attempt"u8.ToArray();

        // 1. IsValidPublicKey must reject every 8-torsion point
        Ed25519Verifier.IsValidPublicKey(torsionPoint).Should().BeFalse();

        // 2. Classic Wycheproof universal forgery: A in E[8], R in E[8], S = 0.
        // Under vulnerable cofactor-multiplied verification without torsion checks, [8][0]B == [8]R + [8][k]A => (0,1) == (0,1) + (0,1)!
        var forgedSig = new byte[64];
        torsionPoint.CopyTo(forgedSig.AsSpan(0, 32)); // R = torsion point, S = 0
        Ed25519Verifier.Verify(torsionPoint, arbitraryMessage, forgedSig).Should().BeFalse();

        // 3. Valid RFC 8032 Test Vector 1 public key with small-order R and S = 0 -> rejected
        var validPubKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        Ed25519Verifier.Verify(validPubKey, arbitraryMessage, forgedSig).Should().BeFalse();
    }

    [Theory]
    [InlineData("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")] // y = p with sign bit = 1
    [InlineData("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")] // y = p + 1 with sign bit = 1
    [InlineData("0100000000000000000000000000000000000000000000000000000000000080")] // (0, 1) with negative zero x sign bit = 1
    public void Ed25519Verifier_WycheproofNonCanonicalYWithSignBit_Rejected_SEC073(string nonCanonicalHex)
    {
        var nonCanonicalPoint = Convert.FromHexString(nonCanonicalHex);
        var validPubKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        var validSig = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

        Ed25519Verifier.IsValidPublicKey(nonCanonicalPoint).Should().BeFalse();
        Ed25519Verifier.Verify(nonCanonicalPoint, Array.Empty<byte>(), validSig).Should().BeFalse();

        var sigWithBadR = (byte[])validSig.Clone();
        nonCanonicalPoint.CopyTo(sigWithBadR.AsSpan(0, 32));
        Ed25519Verifier.Verify(validPubKey, Array.Empty<byte>(), sigWithBadR).Should().BeFalse();
    }

    [Fact]
    public void TpmAttestation_MismatchedPubAreaKeySubstitution_MissingVer_AndNonEmptyAikSubject_FailClosed_SEC075()
    {
        var verifier = new TpmAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var (validStmt, validAuthData, clientDataHash, certInfo, pubArea) = WebAuthnTestContext.BuildCompliantTpmFixture(coseAlg: -7, useEccCredential: true);

        // 1. Key substitution attack: TPM certifies genuine hardware key in pubArea/certInfo,
        //    but attacker substitutes their own software key in authenticatorData.AttestedCredentialData.PublicKey!
        using var attackerEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var attackerParams = attackerEc.ExportParameters(false);
        var attackerCoseKey = new CosePublicKey(
            CoseKeyType.Ec2,
            CoseAlgorithmIdentifier.ES256,
            Array.Empty<byte>(),
            CoseEllipticCurve.P256,
            x: attackerParams.Q.X,
            y: attackerParams.Q.Y);
        var substitutedCredData = new AttestedCredentialData(
            validAuthData.AttestedCredentialData!.Aaguid,
            validAuthData.AttestedCredentialData.CredentialId,
            attackerCoseKey,
            Array.Empty<byte>());
        var substitutedAuthData = new AuthenticatorData(
            validAuthData.RpIdHash,
            AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData,
            validAuthData.SignCount,
            validAuthData.RawBytes,
            substitutedCredData);

        var subResult = verifier.Verify(validStmt, substitutedAuthData, clientDataHash);
        subResult.IsFailure.Should().BeTrue();
        subResult.Error.Description.Should().Contain("WebAuthn.TPM.PubAreaMismatch");

        // 2. Missing or wrong TPM version ("1.2") -> rejected
        var wrongVerStmt = new AttestationStatement("tpm", certInfo, validStmt.Signature, -7, validStmt.X5c)
        {
            Version = "1.2",
            PubArea = pubArea,
        };
        var verResult = verifier.Verify(wrongVerStmt, validAuthData, clientDataHash);
        verResult.IsFailure.Should().BeTrue();
        verResult.Error.Description.Should().Contain("WebAuthn.TPM.Version");

        // 3. Tampered TPMS_CERTIFY_INFO.name -> rejected
        var tamperedNameCertInfo = (byte[])certInfo.Clone();
        tamperedNameCertInfo[^4] ^= 0xFF;
        var badNameStmt = new AttestationStatement("tpm", tamperedNameCertInfo, validStmt.Signature, -7, validStmt.X5c)
        {
            Version = "2.0",
            PubArea = pubArea,
        };
        var nameResult = verifier.Verify(badNameStmt, validAuthData, clientDataHash);
        nameResult.IsFailure.Should().BeTrue();
        nameResult.Error.Description.Should().Contain("WebAuthn.TPM.CertifyName");

        // 4. Non-empty AIK Subject ("CN=NonEmptyAik") -> rejected per WebAuthn §8.3.1
        var (badSubjectStmt, badSubjAuth, badSubjHash, _, _) = WebAuthnTestContext.BuildCompliantTpmFixture(
            coseAlg: -257,
            aikSubject: "CN=NonEmptyAik");
        var subjResult = verifier.Verify(badSubjectStmt, badSubjAuth, badSubjHash);
        subjResult.IsFailure.Should().BeTrue();
        subjResult.Error.Description.Should().Contain("Subject field must be empty");
    }

    [Fact]
    public void PackedAttestation_FidoAaguidExtension_ValidatesMatchAndRejectsMismatchOrCritical_SEC074()
    {
        var verifier = new PackedAttestationVerifier(options: Options.Create(new WebAuthnOptions { AllowUntrustedAttestation = true }));
        var actualAaguid = Guid.Parse("f8a011f3-8c0a-4d15-8006-17111f9edc7d");
        var wrongAaguid = Guid.Parse("11111111-2222-3333-4444-555555555555");

        using var credEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var credParams = credEc.ExportParameters(false);
        var coseKey = new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, [], CoseEllipticCurve.P256, credParams.Q.X, credParams.Q.Y);
        var credData = new AttestedCredentialData(actualAaguid, [1, 2, 3, 4], coseKey, []);
        var rawAuth = new byte[37];
        var authData = new AuthenticatorData(new byte[32], AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData, 0, rawAuth, credData);
        var clientDataHash = new byte[32];
        var signedPayload = new byte[69];

        static byte[] EncodeAaguidOctetString(Guid g)
        {
            var der = new byte[18];
            der[0] = 0x04;
            der[1] = 0x10;
            g.ToByteArray(bigEndian: true).CopyTo(der.AsSpan(2));
            return der;
        }

        // 1. Matching non-critical id-fido-gen-ce-aaguid -> succeeds
        using var attEc1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var reqMatch = new CertificateRequest("CN=PackedLeaf", attEc1, HashAlgorithmName.SHA256);
        reqMatch.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        reqMatch.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.45724.1.1.4", EncodeAaguidOctetString(actualAaguid), critical: false));
        using var certMatch = reqMatch.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
        var sigMatch = attEc1.SignData(signedPayload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        verifier.Verify(new AttestationStatement("packed", [], sigMatch, -7, [certMatch.RawData]), authData, clientDataHash).IsSuccess.Should().BeTrue();

        // 2. Mismatched AAGUID in certificate extension -> rejected
        var reqMismatch = new CertificateRequest("CN=PackedLeafMismatch", attEc1, HashAlgorithmName.SHA256);
        reqMismatch.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        reqMismatch.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.45724.1.1.4", EncodeAaguidOctetString(wrongAaguid), critical: false));
        using var certMismatch = reqMismatch.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
        var resMismatch = verifier.Verify(new AttestationStatement("packed", [], sigMatch, -7, [certMismatch.RawData]), authData, clientDataHash);
        resMismatch.IsFailure.Should().BeTrue();
        resMismatch.Error.Description.Should().Contain("WebAuthn.Attestation.PackedAaguid");

        // 3. Critical id-fido-gen-ce-aaguid extension -> rejected per WebAuthn §8.2.1
        var reqCritical = new CertificateRequest("CN=PackedLeafCritical", attEc1, HashAlgorithmName.SHA256);
        reqCritical.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        reqCritical.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.45724.1.1.4", EncodeAaguidOctetString(actualAaguid), critical: true));
        using var certCritical = reqCritical.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
        var resCritical = verifier.Verify(new AttestationStatement("packed", [], sigMatch, -7, [certCritical.RawData]), authData, clientDataHash);
        resCritical.IsFailure.Should().BeTrue();
        resCritical.Error.Description.Should().Contain("must not be marked critical");
    }

    [Fact]
    public async Task CeremonyService_DuplicateJsonKeys_AndOversizedPayloads_FailClosed_SEC069()
    {
        var (service, _) = WebAuthnTestContext.CreateService();
        var challenge = RandomNumberGenerator.GetBytes(32);
        var challengeB64 = Base64Url(challenge);

        // 1. Duplicate JSON property 'origin' attempting first-wins / last-wins parser confusion
        var duplicateOriginJson = Encoding.UTF8.GetBytes(
            $"{{\"type\":\"webauthn.create\",\"challenge\":\"{challengeB64}\",\"origin\":\"https://evil.attacker.com\",\"origin\":\"https://localhost:5001\"}}");
        var dupResp = new AuthenticatorAttestationRawResponse("id", [1], duplicateOriginJson, CreateValidAttestationCbor("localhost", AuthenticatorDataFlags.UserPresent));
        var dupRes = await service.VerifyRegistrationAsync(dupResp, challenge, [1, 2, 3]);
        dupRes.IsFailure.Should().BeTrue();
        dupRes.Error.Description.Should().Contain("duplicate JSON property");

        // 2. Oversized clientDataJSON (> 16 KiB) -> rejected pre-parse
        var hugeClientJson = new byte[16 * 1024 + 1];
        var hugeClientResp = new AuthenticatorAttestationRawResponse("id", [1], hugeClientJson, [1]);
        var hugeClientRes = await service.VerifyRegistrationAsync(hugeClientResp, challenge, [1]);
        hugeClientRes.IsFailure.Should().BeTrue();
        hugeClientRes.Error.Code.Should().Be("Security.PayloadTooLarge");

        // 3. Oversized attestationObject (> 64 KiB) -> rejected pre-parse
        var validClientJson = Encoding.UTF8.GetBytes(
            $"{{\"type\":\"webauthn.create\",\"challenge\":\"{challengeB64}\",\"origin\":\"https://localhost:5001\"}}");
        var hugeAttObjResp = new AuthenticatorAttestationRawResponse("id", [1], validClientJson, new byte[64 * 1024 + 1]);
        var hugeAttRes = await service.VerifyRegistrationAsync(hugeAttObjResp, challenge, [1]);
        hugeAttRes.IsFailure.Should().BeTrue();
        hugeAttRes.Error.Code.Should().Be("Security.PayloadTooLarge");

        // 4. Oversized assertion signature (> 2 KiB) & undersized challenge (< 16 bytes) -> rejected pre-parse
        var key = new CosePublicKey(CoseKeyType.Ec2, CoseAlgorithmIdentifier.ES256, []);
        var hugeSigResp = new AuthenticatorAssertionRawResponse("id", [1], validClientJson, new byte[37], new byte[2049]);
        (await service.VerifyAuthenticationAsync(hugeSigResp, challenge, key, 0)).Error.Code.Should().Be("Security.PayloadTooLarge");
        (await service.VerifyAuthenticationAsync(new AuthenticatorAssertionRawResponse("id", [1], validClientJson, new byte[37], new byte[64]), new byte[8], key, 0)).Error.Code.Should().Be("Security.InvalidNonce");
    }

    [Fact]
    public void SafetyNetAttestation_ExpiredOrFutureTimestampMs_ViaTimeProvider_FailsClosed_SEC068()
    {
        var fixedNow = new DateTimeOffset(2026, 9, 15, 12, 0, 0, TimeSpan.Zero);
        var fakeClock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(fixedNow);

        using var rootRsa = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=Google SafetyNet Test Root", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var rootCert = rootReq.CreateSelfSigned(fixedNow.AddYears(-2), fixedNow.AddYears(5));

        using var leafRsa = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=attest.android.com", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("attest.android.com");
        leafReq.CertificateExtensions.Add(san.Build());
        using var leafCert = leafReq.Create(rootCert, fixedNow.AddMonths(-6), fixedNow.AddYears(1), [1, 2, 3, 4]);

        var opts = new WebAuthnOptions
        {
            AllowUntrustedAttestation = false,
            TimeProvider = fakeClock,
            SafetyNetMaxAge = TimeSpan.FromMinutes(5),
        };
        opts.AttestationRootCertificates.Add(rootCert);
        var trustStore = new DefaultAttestationTrustStore(Options.Create(opts));
        var verifier = new AndroidSafetyNetAttestationVerifier(trustStore, Options.Create(opts), fakeClock);

        var rawAuth = new byte[37];
        var clientDataHash = new byte[32];
        var authData = new AuthenticatorData(new byte[32], AuthenticatorDataFlags.UserPresent, 0, rawAuth);
        string expectedNonceB64 = Convert.ToBase64String(SHA256.HashData([.. rawAuth, .. clientDataHash]));
        string headerJson = JsonSerializer.Serialize(new { alg = "RS256", x5c = new[] { Convert.ToBase64String(leafCert.RawData) } });

        AttestationStatement BuildSafetyNetStmt(DateTimeOffset ts)
        {
            string payloadJson = JsonSerializer.Serialize(new
            {
                nonce = expectedNonceB64,
                timestampMs = ts.ToUnixTimeMilliseconds(),
                ctsProfileMatch = true,
                basicIntegrity = true,
            });
            string input = $"{Base64Url(Encoding.UTF8.GetBytes(headerJson))}.{Base64Url(Encoding.UTF8.GetBytes(payloadJson))}";
            byte[] sig = leafRsa.SignData(Encoding.UTF8.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return new AttestationStatement("android-safetynet", Encoding.UTF8.GetBytes($"{input}.{Base64Url(sig)}"));
        }

        // Fresh (1 minute old) anchored to pinned root -> succeeds
        verifier.Verify(BuildSafetyNetStmt(fixedNow.AddMinutes(-1)), authData, clientDataHash).IsSuccess.Should().BeTrue();

        // Stale (10 minutes old > 5 min SafetyNetMaxAge) -> fails closed
        var staleRes = verifier.Verify(BuildSafetyNetStmt(fixedNow.AddMinutes(-10)), authData, clientDataHash);
        staleRes.IsFailure.Should().BeTrue();
        staleRes.Error.Description.Should().Contain("WebAuthn.SafetyNet.Timestamp");

        // Future (> 1 minute clock skew) -> fails closed
        var futureRes = verifier.Verify(BuildSafetyNetStmt(fixedNow.AddMinutes(5)), authData, clientDataHash);
        futureRes.IsFailure.Should().BeTrue();
        futureRes.Error.Description.Should().Contain("WebAuthn.SafetyNet.Timestamp");
    }

    private static byte[] CreateValidAttestationCbor(string rpId, AuthenticatorDataFlags flags)
    {
        var authDataBuffer = WebAuthnTestContext.CreateAuthDataBuffer(rpId, flags);

        var attWriter = new CborWriter(CborConformanceMode.Canonical);
        attWriter.WriteStartMap(3);
        attWriter.WriteTextString("fmt"); attWriter.WriteTextString("none");
        attWriter.WriteTextString("attStmt"); attWriter.WriteStartMap(0); attWriter.WriteEndMap();
        attWriter.WriteTextString("authData"); attWriter.WriteByteString(authDataBuffer);
        attWriter.WriteEndMap();

        return attWriter.Encode();
    }
}
