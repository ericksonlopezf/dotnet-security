// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using EricksonLopez.Security.WebAuthn.Fido2.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Verifiers;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

internal static class WebAuthnTestContext
{
    public static (WebAuthnCeremonyService Service, WebAuthnOptions Options) CreateService(
        Action<WebAuthnOptions>? configure = null,
        Microsoft.Extensions.Logging.ILogger<WebAuthnCeremonyService>? logger = null)
    {
        var options = new WebAuthnOptions
        {
            RpId = "localhost",
            RpName = "Test RP",
            AllowedOrigins = { "https://localhost:5001" },
            ChallengeLengthBytes = 32,
            CeremonyTimeoutMilliseconds = 60000,
            DefaultResidentKey = ResidentKeyRequirement.Preferred,
            DefaultUserVerification = UserVerificationRequirement.Preferred,
            AllowUntrustedAttestation = true,
        };
        configure?.Invoke(options);

        var optsObj = Options.Create(options);
        var coseParser = new CoseKeyParser();
        var authDataParser = new AuthenticatorDataParser(coseParser);
        var verifiers = new IAttestationVerifier[]
        {
            new NoneAttestationVerifier(),
            new PackedAttestationVerifier(options: optsObj),
            new FidoU2FAttestationVerifier(options: optsObj),
            new AndroidSafetyNetAttestationVerifier(options: optsObj),
            new TpmAttestationVerifier(options: optsObj),
        };

        var service = new WebAuthnCeremonyService(
            optsObj,
            authDataParser,
            verifiers,
            logger ?? NullLogger<WebAuthnCeremonyService>.Instance);

        return (service, options);
    }

    public static byte[] EncodeValidEs256CoseKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecParams = ecdsa.ExportParameters(false);

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1);
        writer.WriteInt32((int)CoseKeyType.Ec2);
        writer.WriteInt32(3);
        writer.WriteInt32((int)CoseAlgorithmIdentifier.ES256);
        writer.WriteInt32(-1);
        writer.WriteInt32((int)CoseEllipticCurve.P256);
        writer.WriteInt32(-2);
        writer.WriteByteString(ecParams.Q.X!);
        writer.WriteInt32(-3);
        writer.WriteByteString(ecParams.Q.Y!);
        writer.WriteEndMap();
        return writer.Encode();
    }

    public static byte[] CreateAuthDataBuffer(
        string rpId = "localhost",
        AuthenticatorDataFlags flags = AuthenticatorDataFlags.UserPresent)
    {
        var coseBytes = EncodeValidEs256CoseKey();
        var credId = new byte[] { 0x01 };
        var authDataBuffer = new byte[37 + 16 + 2 + credId.Length + coseBytes.Length];

        var rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(rpId));
        Buffer.BlockCopy(rpIdHash, 0, authDataBuffer, 0, 32);
        authDataBuffer[32] = (byte)(flags | AuthenticatorDataFlags.AttestedCredentialData);

        var aaguid = Guid.NewGuid();
        Buffer.BlockCopy(aaguid.ToByteArray(bigEndian: true), 0, authDataBuffer, 37, 16);
        BinaryPrimitives.WriteUInt16BigEndian(authDataBuffer.AsSpan(53, 2), (ushort)credId.Length);
        Buffer.BlockCopy(credId, 0, authDataBuffer, 55, credId.Length);
        Buffer.BlockCopy(coseBytes, 0, authDataBuffer, 55 + credId.Length, coseBytes.Length);
        return authDataBuffer;
    }

    public static X509Certificate2 CreateCompliantTpmAikCertificate(
        RSA? rsaKey,
        ECDsa? ecdsaKey,
        HashAlgorithmName hashAlg,
        bool isCa = false,
        string subjectName = "")
    {
        CertificateRequest req = rsaKey is not null
            ? new CertificateRequest(subjectName, rsaKey, hashAlg, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subjectName, ecdsaKey!, hashAlg);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

        var ekuOids = new OidCollection { new("2.23.133.8.3") };
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuOids, false));

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("tpm.manufacturer.test");
        req.CertificateExtensions.Add(san.Build());

        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(2));
    }

    public static (AttestationStatement Statement, AuthenticatorData AuthData, byte[] ClientDataHash, byte[] CertInfo, byte[] PubArea)
        BuildCompliantTpmFixture(
            long coseAlg = -257,
            bool useEccCredential = false,
            bool aikIsCa = false,
            string aikSubject = "",
            byte[]? overrideExtraData = null)
    {
        var hashAlg = coseAlg switch
        {
            -35 or -38 or -258 => HashAlgorithmName.SHA384,
            -36 or -39 or -259 => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };

        CosePublicKey coseKey;
        byte[] pubArea;

        if (!useEccCredential)
        {
            using var credRsa = RSA.Create(2048);
            var rsaParams = credRsa.ExportParameters(false);
            coseKey = new CosePublicKey(
                CoseKeyType.Rsa,
                CoseAlgorithmIdentifier.RS256,
                Array.Empty<byte>(),
                modulus: rsaParams.Modulus,
                exponent: rsaParams.Exponent);

            // TPMT_PUBLIC for TPM_ALG_RSA (0x0001), nameAlg = TPM_ALG_SHA256 (0x000B)
            // objectAttributes (4B), authPolicy size=0 (2B), symmetric=TPM_ALG_NULL (0x0010), scheme=TPM_ALG_NULL (0x0010),
            // keyBits=2048 (2B), exponent=0 (default 65537, 4B), uniqueSize=256 (2B), modulus (256B)
            pubArea = new byte[2 + 2 + 4 + 2 + 2 + 2 + 2 + 4 + 2 + rsaParams.Modulus!.Length];
            int p = 0;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0001); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x000B); p += 2;
            BinaryPrimitives.WriteUInt32BigEndian(pubArea.AsSpan(p, 4), 0x00040072); p += 4;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0010); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0010); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 2048); p += 2;
            BinaryPrimitives.WriteUInt32BigEndian(pubArea.AsSpan(p, 4), 0); p += 4;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), (ushort)rsaParams.Modulus.Length); p += 2;
            rsaParams.Modulus.CopyTo(pubArea.AsSpan(p));
        }
        else
        {
            using var credEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var ecParams = credEc.ExportParameters(false);
            coseKey = new CosePublicKey(
                CoseKeyType.Ec2,
                CoseAlgorithmIdentifier.ES256,
                Array.Empty<byte>(),
                CoseEllipticCurve.P256,
                x: ecParams.Q.X,
                y: ecParams.Q.Y);

            // TPMT_PUBLIC for TPM_ALG_ECC (0x0023), nameAlg = TPM_ALG_SHA256 (0x000B), curveID = TPM_ECC_NIST_P256 (0x0003), kdf = TPM_ALG_NULL (0x0010)
            pubArea = new byte[2 + 2 + 4 + 2 + 2 + 2 + 2 + 2 + 2 + 32 + 2 + 32];
            int p = 0;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0023); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x000B); p += 2;
            BinaryPrimitives.WriteUInt32BigEndian(pubArea.AsSpan(p, 4), 0x00040072); p += 4;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0010); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0010); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0003); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 0x0010); p += 2;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 32); p += 2;
            ecParams.Q.X!.CopyTo(pubArea.AsSpan(p, 32)); p += 32;
            BinaryPrimitives.WriteUInt16BigEndian(pubArea.AsSpan(p, 2), 32); p += 2;
            ecParams.Q.Y!.CopyTo(pubArea.AsSpan(p, 32));
        }

        var aaguid = Guid.NewGuid();
        var credData = new AttestedCredentialData(aaguid, [1, 2, 3, 4], coseKey, Array.Empty<byte>());
        var rawAuthBytes = new byte[37];
        RandomNumberGenerator.Fill(rawAuthBytes);
        var authData = new AuthenticatorData(
            rawAuthBytes[..32],
            AuthenticatorDataFlags.UserPresent | AuthenticatorDataFlags.AttestedCredentialData,
            1,
            rawAuthBytes,
            credData);

        var clientDataHash = SHA256.HashData("tpm-client-data"u8);

        var attToBeSigned = new byte[rawAuthBytes.Length + clientDataHash.Length];
        rawAuthBytes.CopyTo(attToBeSigned, 0);
        clientDataHash.CopyTo(attToBeSigned, rawAuthBytes.Length);

        byte[] extraData = overrideExtraData ?? (hashAlg == HashAlgorithmName.SHA384
            ? SHA384.HashData(attToBeSigned)
            : hashAlg == HashAlgorithmName.SHA512
                ? SHA512.HashData(attToBeSigned)
                : SHA256.HashData(attToBeSigned));

        // pubAreaName = 0x000B || SHA256(pubArea) (34 bytes)
        var pubAreaHash = SHA256.HashData(pubArea);
        var pubAreaName = new byte[2 + pubAreaHash.Length];
        BinaryPrimitives.WriteUInt16BigEndian(pubAreaName.AsSpan(0, 2), 0x000B);
        pubAreaHash.CopyTo(pubAreaName.AsSpan(2));

        // TPMS_ATTEST:
        // magic (4) + type (2) + qualifiedSignerSize (2) + extraDataSize (2) + extraData
        // + clockInfo (17) + firmwareVersion (8) + nameSize (2) + pubAreaName (34) + qualifiedNameSize (2)
        var certInfo = new byte[4 + 2 + 2 + 2 + extraData.Length + 17 + 8 + 2 + pubAreaName.Length + 2];
        int o = 0;
        BinaryPrimitives.WriteUInt32BigEndian(certInfo.AsSpan(o, 4), 0xFF544347); o += 4;
        BinaryPrimitives.WriteUInt16BigEndian(certInfo.AsSpan(o, 2), 0x8017); o += 2;
        BinaryPrimitives.WriteUInt16BigEndian(certInfo.AsSpan(o, 2), 0); o += 2;
        BinaryPrimitives.WriteUInt16BigEndian(certInfo.AsSpan(o, 2), (ushort)extraData.Length); o += 2;
        extraData.CopyTo(certInfo.AsSpan(o)); o += extraData.Length;
        certInfo[o + 16] = 1; // clockInfo.safe = TPM_YES (1)
        o += 17;
        BinaryPrimitives.WriteUInt64BigEndian(certInfo.AsSpan(o, 8), 0x0001000200030004UL); o += 8;
        BinaryPrimitives.WriteUInt16BigEndian(certInfo.AsSpan(o, 2), (ushort)pubAreaName.Length); o += 2;
        pubAreaName.CopyTo(certInfo.AsSpan(o)); o += pubAreaName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(certInfo.AsSpan(o, 2), 0);

        bool isEcdsaAlg = coseAlg is -7 or -35 or -36;
        byte[] sig;
        byte[] aikDer;

        if (isEcdsaAlg)
        {
            var curve = coseAlg == -35 ? ECCurve.NamedCurves.nistP384
                : coseAlg == -36 ? ECCurve.NamedCurves.nistP521
                : ECCurve.NamedCurves.nistP256;
            using var aikEc = ECDsa.Create(curve);
            using var aikCert = CreateCompliantTpmAikCertificate(null, aikEc, hashAlg, aikIsCa, aikSubject);
            aikDer = aikCert.RawData;
            sig = aikEc.SignData(certInfo, hashAlg, DSASignatureFormat.Rfc3279DerSequence);
        }
        else
        {
            using var aikRsa = RSA.Create(2048);
            using var aikCert = CreateCompliantTpmAikCertificate(aikRsa, null, hashAlg, aikIsCa, aikSubject);
            aikDer = aikCert.RawData;
            var padding = coseAlg is -37 or -38 or -39 ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            sig = aikRsa.SignData(certInfo, hashAlg, padding);
        }

        var statement = new AttestationStatement(
            "tpm",
            certInfo,
            signature: sig,
            algorithm: coseAlg,
            x5c: new List<byte[]> { aikDer })
        {
            Version = "2.0",
            PubArea = pubArea,
        };

        return (statement, authData, clientDataHash, certInfo, pubArea);
    }
}
