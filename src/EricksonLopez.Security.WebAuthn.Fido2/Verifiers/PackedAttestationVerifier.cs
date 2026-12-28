// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Verifiers;

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Verifies the "packed" WebAuthn attestation statement format (supporting both self-attestation and X.509 attestation chains).
/// </summary>
public sealed class PackedAttestationVerifier : IAttestationVerifier
{
    private const string FidoAaguidExtensionOid = "1.3.6.1.4.1.45724.1.1.4";

    /// <summary>
    /// Gets the attestation statement format identifier ("packed").
    /// </summary>
    public string Format => "packed";

    private readonly IAttestationTrustStore? _trustStore;
    private readonly WebAuthnOptions? _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="PackedAttestationVerifier"/> class.
    /// </summary>
    /// <param name="trustStore">The optional attestation trust store.</param>
    /// <param name="options">The optional WebAuthn options.</param>
    public PackedAttestationVerifier(IAttestationTrustStore? trustStore = null, Microsoft.Extensions.Options.IOptions<WebAuthnOptions>? options = null)
    {
        _trustStore = trustStore;
        _options = options?.Value;
    }

    /// <inheritdoc />
    public Result Verify(AttestationStatement statement, AuthenticatorData authData, byte[] clientDataHash)
    {
        if (statement.Signature is null || statement.Signature.Length == 0)
        {
            return Result.Failure(SecurityError.InvalidToken("Packed attestation statement missing signature ('sig')."));
        }

        if (!statement.Algorithm.HasValue)
        {
            return Result.Failure(SecurityError.InvalidToken("Packed attestation statement missing algorithm identifier ('alg')."));
        }

        if (statement.Algorithm.Value is < int.MinValue or > int.MaxValue ||
            !Enum.IsDefined(typeof(CoseAlgorithmIdentifier), (int)statement.Algorithm.Value))
        {
            return Result.Failure(SecurityError.UnsupportedAlgorithm(
                statement.Algorithm.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
                $"Unsupported COSE algorithm '{statement.Algorithm.Value}' in packed attestation statement."));
        }

        var alg = (CoseAlgorithmIdentifier)(int)statement.Algorithm.Value;

        // Verification data: authData.RawBytes || clientDataHash
        var signedData = new byte[authData.RawBytes.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData.RawBytes, 0, signedData, 0, authData.RawBytes.Length);
        Buffer.BlockCopy(clientDataHash, 0, signedData, authData.RawBytes.Length, clientDataHash.Length);

        // Case 1: X.509 Certificate Chain Attestation (x5c present)
        if (statement.X5c is { Count: > 0 })
        {
            try
            {
                using var cert = X509CertificateLoader.LoadCertificate(statement.X5c[0]);
                // W3C WebAuthn §8.2.1: Packed attestation certificate MUST be X.509 v3
                if (cert.Version != 3)
                {
                    return Result.Failure(SecurityError.SecurityPolicyViolation(
                        "WebAuthn.Attestation.PackedCertificate",
                        $"Packed attestation leaf certificate must be X.509 version 3 (got v{cert.Version})."));
                }

                // Validate CA:FALSE on leaf and id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4) if present
                foreach (var extension in cert.Extensions)
                {
                    if (extension is X509BasicConstraintsExtension basicConstraints && basicConstraints.CertificateAuthority)
                    {
                        return Result.Failure(SecurityError.SecurityPolicyViolation(
                            "WebAuthn.Attestation.PackedCertificate",
                            "Packed attestation leaf certificate must not be a CA certificate (basicConstraints CA:FALSE required)."));
                    }

                    if (string.Equals(extension.Oid?.Value, FidoAaguidExtensionOid, StringComparison.Ordinal))
                    {
                        var aaguidResult = ValidateFidoAaguidExtension(extension, authData.AttestedCredentialData?.Aaguid);
                        if (aaguidResult.IsFailure)
                        {
                            return aaguidResult;
                        }
                    }
                }

                // Validate chain trust
                var trustAnchors = _trustStore?.GetTrustAnchors(Format, authData.AttestedCredentialData?.Aaguid) ?? Array.Empty<X509Certificate2>();
                var allowUntrusted = _options?.AllowUntrustedAttestation ?? false;
                var trustResult = AttestationTrustValidator.ValidateTrustChain(
                    cert,
                    statement.X5c,
                    trustAnchors,
                    allowUntrusted,
                    _options?.TimeProvider);
                if (trustResult.IsFailure)
                {
                    return trustResult;
                }

                if (cert.GetECDsaPublicKey() is { } ecdsa)
                {
                    using (ecdsa)
                    {
                        if (!IsEcdsaAlgorithm(alg))
                        {
                            return Result.Failure(SecurityError.InvalidKey($"Packed attestation algorithm '{alg}' does not match ECDSA leaf certificate key."));
                        }

                        var hashAlg = GetHashAlgorithmName(alg);
                        var valid = ecdsa.VerifyData(signedData, statement.Signature, hashAlg, DSASignatureFormat.Rfc3279DerSequence) ||
                                    ecdsa.VerifyData(signedData, statement.Signature, hashAlg);

                        return valid
                            ? Result.Success()
                            : Result.Failure(SecurityError.DecryptionFailed("Packed X.509 ECDSA attestation signature verification failed."));
                    }
                }

                if (cert.GetRSAPublicKey() is { } rsa)
                {
                    using (rsa)
                    {
                        if (!IsRsaAlgorithm(alg))
                        {
                            return Result.Failure(SecurityError.InvalidKey($"Packed attestation algorithm '{alg}' does not match RSA leaf certificate key."));
                        }

                        if (rsa.KeySize < 2048)
                        {
                            return Result.Failure(SecurityError.InvalidKey("Packed attestation RSA certificate key size must be at least 2048 bits."));
                        }

                        var hashAlg = GetHashAlgorithmName(alg);
                        var padding = IsRsaPssAlgorithm(alg) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
                        var valid = rsa.VerifyData(signedData, statement.Signature, hashAlg, padding);

                        return valid
                            ? Result.Success()
                            : Result.Failure(SecurityError.DecryptionFailed("Packed X.509 RSA attestation signature verification failed."));
                    }
                }

                return Result.Failure(SecurityError.InvalidKey("Unsupported public key algorithm in attestation certificate."));
            }
            catch (Exception ex)
            {
                return Result.Failure(SecurityError.DecryptionFailed($"Failed to verify packed X.509 attestation: {ex.Message}"));
            }
        }

        // Case 2: Self-Attestation (Surrogate Attestation)
        if (_options is { AllowUntrustedAttestation: false, AllowNoneAttestation: false })
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.Attestation.SelfAttestationProhibited",
                "Packed self-attestation is prohibited when Relying Party policy requires trusted CA-anchored attestation."));
        }

        if (authData.AttestedCredentialData is null)
        {
            return Result.Failure(SecurityError.InvalidToken("Packed self-attestation requires attestedCredentialData in authData."));
        }

        var pubKey = authData.AttestedCredentialData.PublicKey;
        if (pubKey.Algorithm != alg)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.Attestation.AlgorithmMismatch",
                $"Packed self-attestation algorithm '{alg}' does not match credential public key algorithm '{pubKey.Algorithm}'."));
        }

        return VerifySignatureWithCoseKey(pubKey, signedData, statement.Signature, alg);
    }

    internal static Result ValidateFidoAaguidExtension(X509Extension extension, Guid? expectedAaguid)
    {
        if (extension.Critical)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.Attestation.PackedAaguid",
                "FIDO AAGUID X.509 extension (1.3.6.1.4.1.45724.1.1.4) must not be marked critical."));
        }

        var raw = extension.RawData;
        if (raw is null || raw.Length != 18 || raw[0] != 0x04 || raw[1] != 0x10)
        {
            return Result.Failure(SecurityError.InvalidToken(
                "FIDO AAGUID X.509 extension (1.3.6.1.4.1.45724.1.1.4) has an invalid ASN.1 DER OCTET STRING encoding."));
        }

        if (!expectedAaguid.HasValue)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.Attestation.PackedAaguid",
                "FIDO AAGUID X.509 extension is present on certificate, but authenticatorData lacks attestedCredentialData."));
        }

        Span<byte> expectedBytes = stackalloc byte[16];
        expectedAaguid.Value.TryWriteBytes(expectedBytes, bigEndian: true, out _);

        if (!CryptographicOperations.FixedTimeEquals(raw.AsSpan(2, 16), expectedBytes))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.Attestation.PackedAaguid",
                "Certificate FIDO AAGUID extension (1.3.6.1.4.1.45724.1.1.4) does not match authenticatorData AAGUID."));
        }

        return Result.Success();
    }

    private static Result VerifySignatureWithCoseKey(
        CosePublicKey pubKey,
        byte[] signedData,
        byte[] signature,
        CoseAlgorithmIdentifier algorithm)
    {
        try
        {
            if (pubKey.KeyType == CoseKeyType.Ec2 && pubKey.X is not null && pubKey.Y is not null)
            {
                var curve = pubKey.Curve == CoseEllipticCurve.P384 ? ECCurve.NamedCurves.nistP384
                    : pubKey.Curve == CoseEllipticCurve.P521 ? ECCurve.NamedCurves.nistP521
                    : ECCurve.NamedCurves.nistP256;

                var ecParams = new ECParameters
                {
                    Curve = curve,
                    Q = new ECPoint { X = pubKey.X, Y = pubKey.Y }
                };

                ecParams.Validate();
                using var ecdsa = ECDsa.Create(ecParams);
                var hashAlg = GetHashAlgorithmName(algorithm);
                var valid = ecdsa.VerifyData(signedData, signature, hashAlg, DSASignatureFormat.Rfc3279DerSequence) ||
                            ecdsa.VerifyData(signedData, signature, hashAlg);

                return valid
                    ? Result.Success()
                    : Result.Failure(SecurityError.DecryptionFailed("Self-attestation ECDSA signature verification failed."));
            }

            if (pubKey.KeyType == CoseKeyType.Rsa && pubKey.Modulus is not null && pubKey.Exponent is not null)
            {
                var rsaParams = new RSAParameters
                {
                    Modulus = pubKey.Modulus,
                    Exponent = pubKey.Exponent
                };

                using var rsa = RSA.Create(rsaParams);
                var hashAlg = GetHashAlgorithmName(algorithm);
                var padding = IsRsaPssAlgorithm(algorithm) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
                var valid = rsa.VerifyData(signedData, signature, hashAlg, padding);

                return valid
                    ? Result.Success()
                    : Result.Failure(SecurityError.DecryptionFailed("Self-attestation RSA signature verification failed."));
            }

            if (pubKey.KeyType == CoseKeyType.Okp && pubKey.Curve == CoseEllipticCurve.Ed25519 && pubKey.X is { Length: 32 })
            {
                var valid = Cryptography.Ed25519Verifier.Verify(pubKey.X, signedData, signature);
                return valid
                    ? Result.Success()
                    : Result.Failure(SecurityError.DecryptionFailed("Self-attestation EdDSA signature verification failed."));
            }

            return Result.Failure(SecurityError.InvalidKey($"Unsupported key type for self-attestation: {pubKey.KeyType}."));
        }
        catch (Exception ex)
        {
            return Result.Failure(SecurityError.DecryptionFailed($"Self-attestation verification error: {ex.Message}"));
        }
    }

    private static bool IsEcdsaAlgorithm(CoseAlgorithmIdentifier alg) =>
        alg is CoseAlgorithmIdentifier.ES256 or CoseAlgorithmIdentifier.ES384 or CoseAlgorithmIdentifier.ES512;

    private static bool IsRsaAlgorithm(CoseAlgorithmIdentifier alg) =>
        alg is CoseAlgorithmIdentifier.RS256 or CoseAlgorithmIdentifier.RS384 or CoseAlgorithmIdentifier.RS512 or
               CoseAlgorithmIdentifier.PS256 or CoseAlgorithmIdentifier.PS384 or CoseAlgorithmIdentifier.PS512;

    private static bool IsRsaPssAlgorithm(CoseAlgorithmIdentifier alg) =>
        alg is CoseAlgorithmIdentifier.PS256 or CoseAlgorithmIdentifier.PS384 or CoseAlgorithmIdentifier.PS512;

    private static HashAlgorithmName GetHashAlgorithmName(CoseAlgorithmIdentifier alg) => alg switch
    {
        CoseAlgorithmIdentifier.ES384 or CoseAlgorithmIdentifier.RS384 or CoseAlgorithmIdentifier.PS384 => HashAlgorithmName.SHA384,
        CoseAlgorithmIdentifier.ES512 or CoseAlgorithmIdentifier.RS512 or CoseAlgorithmIdentifier.PS512 => HashAlgorithmName.SHA512,
        _ => HashAlgorithmName.SHA256
    };
}
