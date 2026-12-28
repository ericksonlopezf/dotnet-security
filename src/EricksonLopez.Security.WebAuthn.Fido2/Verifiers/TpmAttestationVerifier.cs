// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Verifiers;

using System;
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Verifies the "tpm" WebAuthn attestation statement format per W3C WebAuthn Level 2/3 §8.3
/// and TCG TPM 2.0 Library Part 2 (<c>TPMS_ATTEST</c> and <c>TPMT_PUBLIC</c>).
/// </summary>
public sealed class TpmAttestationVerifier : IAttestationVerifier
{
    private const ushort TpmStAttestCertify = 0x8017;
    private const uint TpmGeneratedValue = 0xFF544347;

    private const ushort TpmAlgRsa = 0x0001;
    private const ushort TpmAlgSha256 = 0x000B;
    private const ushort TpmAlgSha384 = 0x000C;
    private const ushort TpmAlgSha512 = 0x000D;
    private const ushort TpmAlgNull = 0x0010;
    private const ushort TpmAlgRsassa = 0x0014;
    private const ushort TpmAlgRsapss = 0x0016;
    private const ushort TpmAlgEcdsa = 0x0018;
    private const ushort TpmAlgEcc = 0x0023;

    private const ushort TpmEccNistP256 = 0x0003;
    private const ushort TpmEccNistP384 = 0x0004;
    private const ushort TpmEccNistP521 = 0x0005;

    private const string TcgKpAikCertificateOid = "2.23.133.8.3";
    private const string SubjectAlternativeNameOid = "2.5.29.17";
    private const string FidoAaguidExtensionOid = "1.3.6.1.4.1.45724.1.1.4";

    /// <summary>
    /// Gets the attestation statement format identifier ("tpm").
    /// </summary>
    public string Format => "tpm";

    private readonly IAttestationTrustStore? _trustStore;
    private readonly WebAuthnOptions? _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="TpmAttestationVerifier"/> class.
    /// </summary>
    /// <param name="trustStore">The optional attestation trust store.</param>
    /// <param name="options">The optional WebAuthn options.</param>
    public TpmAttestationVerifier(IAttestationTrustStore? trustStore = null, Microsoft.Extensions.Options.IOptions<WebAuthnOptions>? options = null)
    {
        _trustStore = trustStore;
        _options = options?.Value;
    }

    /// <inheritdoc />
    public Result Verify(AttestationStatement statement, AuthenticatorData authData, byte[] clientDataHash)
    {
        if (statement.Signature is null || statement.Signature.Length == 0)
        {
            return Result.Failure(SecurityError.InvalidToken(
                "TPM attestation statement missing 'sig' field."));
        }

        if (!statement.Algorithm.HasValue)
        {
            return Result.Failure(SecurityError.InvalidToken(
                "TPM attestation statement missing 'alg' field."));
        }

        if (!TryResolveCoseSignatureAlgorithm(statement.Algorithm.Value, out var hashAlgorithm, out var isRsaAlg, out var rsaPadding))
        {
            return Result.Failure(SecurityError.UnsupportedAlgorithm(
                statement.Algorithm.Value.ToString(CultureInfo.InvariantCulture),
                $"TPM attestation algorithm '{statement.Algorithm.Value}' is unsupported or prohibited."));
        }

        if (statement.X5c is null || statement.X5c.Count == 0)
        {
            return Result.Failure(SecurityError.InvalidToken(
                "TPM attestation statement missing 'x5c' AIK certificate chain."));
        }

        if (statement.RawBytes.Length < 6)
        {
            return Result.Failure(SecurityError.InvalidToken(
                "TPM attestation statement is missing or too short (certInfo required)."));
        }

        var certInfo = statement.RawBytes;

        // 1. Verify TPMS_ATTEST magic value (0xFF544347) and type (TPM_ST_ATTEST_CERTIFY = 0x8017)
        var magic = BinaryPrimitives.ReadUInt32BigEndian(certInfo.AsSpan(0, 4));
        if (magic != TpmGeneratedValue)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"TPM certInfo magic value mismatch: expected 0x{TpmGeneratedValue:X8}, got 0x{magic:X8}."));
        }

        var type = BinaryPrimitives.ReadUInt16BigEndian(certInfo.AsSpan(4, 2));
        if (type != TpmStAttestCertify)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"TPM certInfo type mismatch: expected TPM_ST_ATTEST_CERTIFY (0x{TpmStAttestCertify:X4}), got 0x{type:X4}."));
        }

        var offset = 6;

        // 2. Skip qualifiedSigner (TPM2B_NAME)
        if (certInfo.Length < offset + 2)
        {
            return Result.Failure(SecurityError.InvalidToken("TPM certInfo too short: missing qualifiedSigner size."));
        }

        var qualifiedSignerSize = BinaryPrimitives.ReadUInt16BigEndian(certInfo.AsSpan(offset, 2));
        offset += 2 + qualifiedSignerSize;

        // 3. Read extraData (TPM2B_DATA) and verify Hash(attToBeSignedAlg, authData || clientDataHash)
        if (certInfo.Length < offset + 2)
        {
            return Result.Failure(SecurityError.InvalidToken("TPM certInfo too short: missing extraData size."));
        }

        var extraDataSize = BinaryPrimitives.ReadUInt16BigEndian(certInfo.AsSpan(offset, 2));
        offset += 2;

        if (certInfo.Length < offset + extraDataSize)
        {
            return Result.Failure(SecurityError.InvalidToken("TPM certInfo too short: extraData truncated."));
        }

        var extraData = certInfo.AsSpan(offset, extraDataSize);
        offset += extraDataSize;

        var attToBeSigned = new byte[authData.RawBytes.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData.RawBytes, 0, attToBeSigned, 0, authData.RawBytes.Length);
        Buffer.BlockCopy(clientDataHash, 0, attToBeSigned, authData.RawBytes.Length, clientDataHash.Length);
        var expectedExtraData = HashBytes(hashAlgorithm, attToBeSigned);

        if (!CryptographicOperations.FixedTimeEquals(extraData, expectedExtraData))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.TPM.ExtraData",
                "TPM certInfo extraData does not match the expected hash of attToBeSigned. The attestation may have been tampered."));
        }

        // 4. Load AIK leaf certificate from x5c[0]
        X509Certificate2 aikCert;
        try
        {
            aikCert = X509CertificateLoader.LoadCertificate(statement.X5c[0]);
        }
        catch (Exception ex)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"TPM attestation: failed to parse AIK certificate from x5c[0]: {ex.Message}"));
        }

        using (aikCert)
        {
            // 5. Require TPM version "2.0"
            if (!string.Equals(statement.Version, "2.0", StringComparison.Ordinal))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.Version",
                    $"TPM attestation statement requires 'ver' equal to '2.0', got '{statement.Version ?? "<missing>"}'."));
            }

            // 6. Require pubArea and AttestedCredentialData
            if (statement.PubArea is null || statement.PubArea.Length < 8)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "TPM attestation statement is missing required 'pubArea' (TPMT_PUBLIC) structure."));
            }

            if (authData.AttestedCredentialData is null)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "TPM attestation requires attestedCredentialData in authenticatorData."));
            }

            // 7. Parse remainder of TPMS_ATTEST: clockInfo (17B) + firmwareVersion (8B) + TPMS_CERTIFY_INFO (name + qualifiedName)
            if (certInfo.Length < offset + 25)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "TPM certInfo too short: missing clockInfo (17 bytes) or firmwareVersion (8 bytes)."));
            }

            byte clockSafe = certInfo[offset + 16];
            if (clockSafe > 1)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "TPM certInfo clockInfo contains invalid TPMI_YES_NO 'safe' byte."));
            }

            offset += 25;

            if (certInfo.Length < offset + 2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM certInfo too short: missing TPMS_CERTIFY_INFO name size."));
            }

            var certInfoNameSize = BinaryPrimitives.ReadUInt16BigEndian(certInfo.AsSpan(offset, 2));
            offset += 2;

            if (certInfoNameSize < 2 || certInfo.Length < offset + certInfoNameSize)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM certInfo too short: TPMS_CERTIFY_INFO name truncated."));
            }

            var certInfoName = certInfo.AsSpan(offset, certInfoNameSize);
            offset += certInfoNameSize;

            if (certInfo.Length < offset + 2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM certInfo too short: missing TPMS_CERTIFY_INFO qualifiedName size."));
            }

            var qualifiedNameSize = BinaryPrimitives.ReadUInt16BigEndian(certInfo.AsSpan(offset, 2));
            offset += 2;

            if (certInfo.Length != offset + qualifiedNameSize)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM certInfo length mismatch: truncated qualifiedName or unexpected trailing bytes."));
            }

            // 8. Parse TPMT_PUBLIC (pubArea), bind unique public key to credential's CosePublicKey, and verify pubAreaName == certInfoName
            var pubAreaResult = ValidatePubAreaAndCertifyName(
                statement.PubArea,
                authData.AttestedCredentialData.PublicKey,
                certInfoName);
            if (pubAreaResult.IsFailure)
            {
                return pubAreaResult;
            }

            // 9. Validate AIK certificate requirements BEFORE signature/chain checks:
            //    - X.509 v3
            //    - BasicConstraints CA == false
            //    - Empty Subject
            //    - SAN extension (TPM manufacturer/model/version) or EKU 2.23.133.8.3 (tcg-kp-AIKCertificate)
            //    - Optional id-fido-gen-ce-aaguid match (not critical)
            var aikPolicyResult = ValidateAikCertificateExtensions(aikCert, authData.AttestedCredentialData.Aaguid);
            if (aikPolicyResult.IsFailure)
            {
                return aikPolicyResult;
            }

            // 10. Verify the AIK certificate signature over certInfo according to COSE alg
            var signatureIsValid = false;
            if (isRsaAlg)
            {
                using var rsa = aikCert.GetRSAPublicKey();
                if (rsa is not null && rsa.KeySize >= 2048)
                {
                    signatureIsValid = rsa.VerifyData(
                        certInfo,
                        statement.Signature,
                        hashAlgorithm,
                        rsaPadding!);
                }
            }
            else
            {
                using var ecdsa = aikCert.GetECDsaPublicKey();
                if (ecdsa is not null)
                {
                    signatureIsValid = ecdsa.VerifyData(
                        certInfo,
                        statement.Signature,
                        hashAlgorithm,
                        DSASignatureFormat.Rfc3279DerSequence);
                }
            }

            if (!signatureIsValid)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.Signature",
                    "TPM AIK certificate signature verification failed. The certInfo may have been tampered."));
            }

            // 11. Validate Certificate Chain Trust against Root Anchors
            var trustAnchors = _trustStore?.GetTrustAnchors(Format, authData.AttestedCredentialData.Aaguid) ?? Array.Empty<X509Certificate2>();
            var allowUntrusted = _options?.AllowUntrustedAttestation ?? false;
            var trustResult = AttestationTrustValidator.ValidateTrustChain(
                aikCert,
                statement.X5c,
                trustAnchors,
                allowUntrusted,
                _options?.TimeProvider);
            if (trustResult.IsFailure)
            {
                return trustResult;
            }

            return Result.Success();
        }
    }

    private static Result ValidatePubAreaAndCertifyName(
        byte[] pubArea,
        CosePublicKey coseKey,
        ReadOnlySpan<byte> certInfoName)
    {
        var keyTypeAlg = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(0, 2));
        var nameAlg = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(2, 2));

        HashAlgorithmName nameHashAlg;
        switch (nameAlg)
        {
            case TpmAlgSha256:
                nameHashAlg = HashAlgorithmName.SHA256;
                break;
            case TpmAlgSha384:
                nameHashAlg = HashAlgorithmName.SHA384;
                break;
            case TpmAlgSha512:
                nameHashAlg = HashAlgorithmName.SHA512;
                break;
            default:
                return Result.Failure(SecurityError.UnsupportedAlgorithm(
                    $"0x{nameAlg:X4}",
                    $"Unsupported or weak TPM pubArea nameAlg 0x{nameAlg:X4}."));
        }

        // Skip objectAttributes (4 bytes at [4..7]) and authPolicy (TPM2B_DIGEST)
        int offset = 8;
        if (pubArea.Length < offset + 2)
        {
            return Result.Failure(SecurityError.InvalidToken("TPM pubArea truncated before authPolicy size."));
        }

        var authPolicySize = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
        offset += 2 + authPolicySize;
        if (pubArea.Length < offset + 2)
        {
            return Result.Failure(SecurityError.InvalidToken("TPM pubArea truncated in authPolicy or parameters."));
        }

        if (keyTypeAlg == TpmAlgRsa)
        {
            // TPMS_RSA_PARMS:
            //   symmetric (TPMT_SYM_DEF_OBJECT): must be TPM_ALG_NULL (0x0010) for WebAuthn signing keys
            var symmetricAlg = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;
            if (symmetricAlg != TpmAlgNull)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.PubArea",
                    "TPM RSA signing key pubArea symmetric algorithm must be TPM_ALG_NULL."));
            }

            if (pubArea.Length < offset + 2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM RSA pubArea truncated before scheme."));
            }

            var schemeAlg = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;
            if (schemeAlg is TpmAlgRsassa or TpmAlgRsapss)
            {
                if (pubArea.Length < offset + 2)
                {
                    return Result.Failure(SecurityError.InvalidToken("TPM RSA pubArea truncated in scheme hash."));
                }

                offset += 2; // hashAlg inside TPMT_RSA_SCHEME
            }
            else if (schemeAlg != TpmAlgNull)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.PubArea",
                    $"Unsupported TPM RSA scheme 0x{schemeAlg:X4}."));
            }

            if (pubArea.Length < offset + 8) // keyBits (2) + exponent (4) + uniqueSize (2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM RSA pubArea truncated in keyBits/exponent/unique."));
            }

            var keyBits = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;

            var rawExponent = BinaryPrimitives.ReadUInt32BigEndian(pubArea.AsSpan(offset, 4));
            offset += 4;
            uint effectiveExponent = rawExponent == 0 ? 65537u : rawExponent;
            var expectedExponentBytes = EncodeTrimmedBigEndianUInt32(effectiveExponent);

            var uniqueSize = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;

            if (pubArea.Length != offset + uniqueSize || uniqueSize * 8 != keyBits)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM RSA pubArea unique modulus length mismatch or trailing bytes."));
            }

            var pubAreaModulus = pubArea.AsSpan(offset, uniqueSize);
            if (coseKey.KeyType != CoseKeyType.Rsa ||
                coseKey.Modulus is null ||
                coseKey.Exponent is null ||
                !CryptographicOperations.FixedTimeEquals(pubAreaModulus, coseKey.Modulus) ||
                !CryptographicOperations.FixedTimeEquals(expectedExponentBytes, coseKey.Exponent))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.PubAreaMismatch",
                    "TPM pubArea RSA public key does not match attestedCredentialData COSE public key."));
            }
        }
        else if (keyTypeAlg == TpmAlgEcc)
        {
            // TPMS_ECC_PARMS:
            //   symmetric (TPMT_SYM_DEF_OBJECT): must be TPM_ALG_NULL (0x0010)
            var symmetricAlg = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;
            if (symmetricAlg != TpmAlgNull)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.PubArea",
                    "TPM ECC signing key pubArea symmetric algorithm must be TPM_ALG_NULL."));
            }

            if (pubArea.Length < offset + 2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM ECC pubArea truncated before scheme."));
            }

            var schemeAlg = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;
            if (schemeAlg == TpmAlgEcdsa)
            {
                if (pubArea.Length < offset + 2)
                {
                    return Result.Failure(SecurityError.InvalidToken("TPM ECC pubArea truncated in scheme hash."));
                }

                offset += 2; // hashAlg inside TPMT_ECC_SCHEME
            }
            else if (schemeAlg != TpmAlgNull)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.PubArea",
                    $"Unsupported TPM ECC scheme 0x{schemeAlg:X4}."));
            }

            if (pubArea.Length < offset + 4) // curveID (2) + kdf (2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM ECC pubArea truncated in curveID/kdf."));
            }

            var curveId = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;

            CoseEllipticCurve expectedCurve;
            switch (curveId)
            {
                case TpmEccNistP256:
                    expectedCurve = CoseEllipticCurve.P256;
                    break;
                case TpmEccNistP384:
                    expectedCurve = CoseEllipticCurve.P384;
                    break;
                case TpmEccNistP521:
                    expectedCurve = CoseEllipticCurve.P521;
                    break;
                default:
                    return Result.Failure(SecurityError.UnsupportedAlgorithm(
                        $"0x{curveId:X4}",
                        $"Unsupported TPM ECC curve identifier 0x{curveId:X4}."));
            }

            var kdfAlg = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;
            if (kdfAlg != TpmAlgNull)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.PubArea",
                    "TPM ECC signing key pubArea KDF scheme must be TPM_ALG_NULL."));
            }

            // unique: TPMS_ECC_POINT (TPM2B_ECC_PARAMETER x, TPM2B_ECC_PARAMETER y)
            if (pubArea.Length < offset + 2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM ECC pubArea truncated before X coordinate."));
            }

            var xSize = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;
            if (pubArea.Length < offset + xSize + 2)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM ECC pubArea truncated in X coordinate or before Y coordinate."));
            }

            var pubAreaX = pubArea.AsSpan(offset, xSize);
            offset += xSize;

            var ySize = BinaryPrimitives.ReadUInt16BigEndian(pubArea.AsSpan(offset, 2));
            offset += 2;
            if (pubArea.Length != offset + ySize)
            {
                return Result.Failure(SecurityError.InvalidToken("TPM ECC pubArea Y coordinate length mismatch or trailing bytes."));
            }

            var pubAreaY = pubArea.AsSpan(offset, ySize);

            if (coseKey.KeyType != CoseKeyType.Ec2 ||
                coseKey.Curve != expectedCurve ||
                coseKey.X is null ||
                coseKey.Y is null ||
                !CryptographicOperations.FixedTimeEquals(pubAreaX, coseKey.X) ||
                !CryptographicOperations.FixedTimeEquals(pubAreaY, coseKey.Y))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.PubAreaMismatch",
                    "TPM pubArea ECC public key does not match attestedCredentialData COSE public key."));
            }
        }
        else
        {
            return Result.Failure(SecurityError.UnsupportedAlgorithm(
                $"0x{keyTypeAlg:X4}",
                $"Unsupported TPM pubArea key type 0x{keyTypeAlg:X4}."));
        }

        // Compute pubAreaName = nameAlg (2B BE) || Hash(nameAlg, pubArea) and compare in constant time with certInfoName
        var pubAreaDigest = HashBytes(nameHashAlg, pubArea);
        Span<byte> expectedPubAreaName = stackalloc byte[2 + pubAreaDigest.Length];
        BinaryPrimitives.WriteUInt16BigEndian(expectedPubAreaName[..2], nameAlg);
        pubAreaDigest.CopyTo(expectedPubAreaName[2..]);

        if (!CryptographicOperations.FixedTimeEquals(certInfoName, expectedPubAreaName))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.TPM.CertifyName",
                "TPM TPMS_CERTIFY_INFO attested name does not match computed hash of pubArea."));
        }

        return Result.Success();
    }

    private static Result ValidateAikCertificateExtensions(X509Certificate2 aikCert, Guid expectedAaguid)
    {
        bool hasSan = false;
        bool hasEku = false;
        bool hasAikEku = false;

        foreach (var extension in aikCert.Extensions)
        {
            if (extension is X509BasicConstraintsExtension basicConstraints && basicConstraints.CertificateAuthority)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.TPM.AikCertificate",
                    "TPM AIK certificate must not be a CA certificate (basicConstraints CA:FALSE required)."));
            }

            if (string.Equals(extension.Oid?.Value, SubjectAlternativeNameOid, StringComparison.Ordinal) &&
                extension.RawData is { Length: > 2 })
            {
                hasSan = true;
            }

            if (extension is X509EnhancedKeyUsageExtension ekuExt)
            {
                hasEku = true;
                foreach (var oid in ekuExt.EnhancedKeyUsages)
                {
                    if (string.Equals(oid.Value, TcgKpAikCertificateOid, StringComparison.Ordinal))
                    {
                        hasAikEku = true;
                    }
                }
            }

            if (string.Equals(extension.Oid?.Value, FidoAaguidExtensionOid, StringComparison.Ordinal))
            {
                var aaguidResult = PackedAttestationVerifier.ValidateFidoAaguidExtension(extension, expectedAaguid);
                if (aaguidResult.IsFailure)
                {
                    return aaguidResult;
                }
            }
        }

        if (aikCert.Version != 3)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.TPM.AikCertificate",
                $"TPM AIK certificate must be X.509 version 3 (got v{aikCert.Version})."));
        }

        if (!string.IsNullOrEmpty(aikCert.Subject))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.TPM.AikCertificate",
                "TPM AIK certificate Subject field must be empty per W3C WebAuthn §8.3.1."));
        }

        if (hasEku && !hasAikEku)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.TPM.AikCertificate",
                "TPM AIK certificate Extended Key Usage extension is missing tcg-kp-AIKCertificate (2.23.133.8.3)."));
        }

        if (!hasSan && !hasAikEku)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.TPM.AikCertificate",
                "TPM AIK certificate must contain a Subject Alternative Name extension or EKU 2.23.133.8.3."));
        }

        return Result.Success();
    }

    private static byte[] EncodeTrimmedBigEndianUInt32(uint value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buf, value);
        int firstNonZero = 0;
        while (firstNonZero < 3 && buf[firstNonZero] == 0)
        {
            firstNonZero++;
        }

        return buf[firstNonZero..].ToArray();
    }

    private static byte[] HashBytes(HashAlgorithmName alg, ReadOnlySpan<byte> data)
    {
        if (alg == HashAlgorithmName.SHA384)
        {
            return SHA384.HashData(data);
        }

        if (alg == HashAlgorithmName.SHA512)
        {
            return SHA512.HashData(data);
        }

        return SHA256.HashData(data);
    }

    private static bool TryResolveCoseSignatureAlgorithm(
        long coseAlg,
        out HashAlgorithmName hashAlg,
        out bool isRsa,
        out RSASignaturePadding? padding)
    {
        switch (coseAlg)
        {
            case -257: // RS256
                hashAlg = HashAlgorithmName.SHA256;
                isRsa = true;
                padding = RSASignaturePadding.Pkcs1;
                return true;
            case -258: // RS384
                hashAlg = HashAlgorithmName.SHA384;
                isRsa = true;
                padding = RSASignaturePadding.Pkcs1;
                return true;
            case -259: // RS512
                hashAlg = HashAlgorithmName.SHA512;
                isRsa = true;
                padding = RSASignaturePadding.Pkcs1;
                return true;
            case -37: // PS256
                hashAlg = HashAlgorithmName.SHA256;
                isRsa = true;
                padding = RSASignaturePadding.Pss;
                return true;
            case -38: // PS384
                hashAlg = HashAlgorithmName.SHA384;
                isRsa = true;
                padding = RSASignaturePadding.Pss;
                return true;
            case -39: // PS512
                hashAlg = HashAlgorithmName.SHA512;
                isRsa = true;
                padding = RSASignaturePadding.Pss;
                return true;
            case -7: // ES256
                hashAlg = HashAlgorithmName.SHA256;
                isRsa = false;
                padding = null;
                return true;
            case -35: // ES384
                hashAlg = HashAlgorithmName.SHA384;
                isRsa = false;
                padding = null;
                return true;
            case -36: // ES512
                hashAlg = HashAlgorithmName.SHA512;
                isRsa = false;
                padding = null;
                return true;
            default:
                // Explicitly rejects -65535 (RS1 / SHA-1) and all unknown algorithm IDs
                hashAlg = default;
                isRsa = false;
                padding = null;
                return false;
        }
    }
}
