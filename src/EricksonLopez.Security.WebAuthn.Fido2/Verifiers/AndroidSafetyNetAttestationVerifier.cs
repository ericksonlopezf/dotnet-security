// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Verifiers;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Verifies the "android-safetynet" WebAuthn attestation statement format.
/// </summary>
public sealed class AndroidSafetyNetAttestationVerifier : IAttestationVerifier
{
    private static readonly TimeSpan DefaultFutureClockSkew = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan DefaultMaxStatementAge = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets the attestation statement format identifier ("android-safetynet").
    /// </summary>
    public string Format => "android-safetynet";

    private readonly IAttestationTrustStore? _trustStore;
    private readonly WebAuthnOptions? _options;
    private readonly TimeProvider? _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="AndroidSafetyNetAttestationVerifier"/> class.
    /// </summary>
    /// <param name="trustStore">The optional attestation trust store.</param>
    /// <param name="options">The optional WebAuthn options.</param>
    /// <param name="timeProvider">The optional time provider for validating SafetyNet timestamp freshness.</param>
    public AndroidSafetyNetAttestationVerifier(
        IAttestationTrustStore? trustStore = null,
        Microsoft.Extensions.Options.IOptions<WebAuthnOptions>? options = null,
        TimeProvider? timeProvider = null)
    {
        _trustStore = trustStore;
        _options = options?.Value;
        _timeProvider = timeProvider;
    }

    /// <inheritdoc />
    public Result Verify(AttestationStatement statement, AuthenticatorData authData, byte[] clientDataHash)
    {
        if (statement.RawBytes.Length == 0)
        {
            return Result.Failure(SecurityError.InvalidToken(
                "AndroidSafetyNet attestation statement is empty."));
        }

        string jwtString;
        try
        {
            jwtString = DecodeJwsUtf8(statement.RawBytes);
        }
        catch (Exception ex)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"AndroidSafetyNet: failed to decode JWS response bytes: {ex.Message}"));
        }

        var parts = jwtString.Split('.');
        if (parts.Length != 3)
        {
            return Result.Failure(SecurityError.InvalidToken(
                "AndroidSafetyNet JWS does not have the expected 3-part structure (header.payload.signature)."));
        }

        var headerBase64 = parts[0];
        var payloadBase64 = parts[1];
        var signatureBase64 = parts[2];

        byte[] payloadBytes;
        try
        {
            payloadBytes = DecodeBase64Url(payloadBase64);
        }
        catch (Exception ex)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"AndroidSafetyNet: failed to decode JWS payload: {ex.Message}"));
        }

        JsonDocument payloadDoc;
        try
        {
            payloadDoc = JsonDocument.Parse(payloadBytes);
        }
        catch (JsonException ex)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"AndroidSafetyNet: JWS payload is not valid JSON: {ex.Message}"));
        }

        using (payloadDoc)
        {
            var root = payloadDoc.RootElement;

            // 1. Verify nonce binding: Base64(SHA-256(authData || clientDataHash)) must match payload.nonce
            var nonceData = new byte[authData.RawBytes.Length + clientDataHash.Length];
            Buffer.BlockCopy(authData.RawBytes, 0, nonceData, 0, authData.RawBytes.Length);
            Buffer.BlockCopy(clientDataHash, 0, nonceData, authData.RawBytes.Length, clientDataHash.Length);
            var expectedNonceHash = SHA256.HashData(nonceData);

            if (!root.TryGetProperty("nonce", out var nonceElement))
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "AndroidSafetyNet: JWS payload is missing the 'nonce' field."));
            }

            var actualNonce = nonceElement.ValueKind == JsonValueKind.String ? nonceElement.GetString() ?? string.Empty : string.Empty;
            byte[] nonceDecoded;
            try
            {
                nonceDecoded = Convert.FromBase64String(actualNonce);
            }
            catch
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "AndroidSafetyNet: 'nonce' field in JWS payload is not valid Base64."));
            }

            if (!CryptographicOperations.FixedTimeEquals(expectedNonceHash, nonceDecoded))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.SafetyNet.Nonce",
                    "AndroidSafetyNet attestation nonce does not match the expected authenticator data hash. Possible tampering."));
            }

            // 2. Require and verify device integrity claims (ctsProfileMatch == true && basicIntegrity == true)
            if (!root.TryGetProperty("ctsProfileMatch", out var ctsElement) ||
                ctsElement.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "AndroidSafetyNet: JWS payload is missing required boolean 'ctsProfileMatch' claim."));
            }

            if (!ctsElement.GetBoolean())
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.SafetyNet.CtsProfileMatch",
                    "AndroidSafetyNet: ctsProfileMatch is false. The device does not pass the Android compatibility test suite."));
            }

            if (!root.TryGetProperty("basicIntegrity", out var integrityElement) ||
                integrityElement.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "AndroidSafetyNet: JWS payload is missing required boolean 'basicIntegrity' claim."));
            }

            if (!integrityElement.GetBoolean())
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.SafetyNet.BasicIntegrity",
                    "AndroidSafetyNet: basicIntegrity is false. The device has been rooted, unlocked, or tampered."));
            }

            // 3. Require and validate timestampMs freshness window via TimeProvider
            if (!root.TryGetProperty("timestampMs", out var tsElement) ||
                tsElement.ValueKind != JsonValueKind.Number ||
                !tsElement.TryGetInt64(out var timestampMs))
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "AndroidSafetyNet: JWS payload is missing required numeric 'timestampMs' claim."));
            }

            DateTimeOffset statementTime;
            try
            {
                statementTime = DateTimeOffset.FromUnixTimeMilliseconds(timestampMs);
            }
            catch (ArgumentOutOfRangeException)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "AndroidSafetyNet: 'timestampMs' claim is out of valid Unix timestamp range."));
            }

            var clock = _timeProvider ?? _options?.TimeProvider ?? TimeProvider.System;
            var now = clock.GetUtcNow();
            var maxAge = _options?.SafetyNetMaxAge ?? DefaultMaxStatementAge;
            if (statementTime < now - maxAge || statementTime > now + DefaultFutureClockSkew)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "WebAuthn.SafetyNet.Timestamp",
                    $"AndroidSafetyNet attestation timestamp ({statementTime:O}) is outside the permitted freshness window relative to {now:O}."));
            }

            // 4. Decode and validate JWS header ('alg' + 'x5c')
            byte[] headerBytes;
            try
            {
                headerBytes = DecodeBase64Url(headerBase64);
            }
            catch (Exception ex)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    $"AndroidSafetyNet: failed to decode JWS header: {ex.Message}"));
            }

            JsonDocument headerDoc;
            try
            {
                headerDoc = JsonDocument.Parse(headerBytes);
            }
            catch (JsonException ex)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    $"AndroidSafetyNet: JWS header is not valid JSON: {ex.Message}"));
            }

            using (headerDoc)
            {
                var headerRoot = headerDoc.RootElement;

                if (!headerRoot.TryGetProperty("alg", out var algElement) || algElement.ValueKind != JsonValueKind.String)
                {
                    return Result.Failure(SecurityError.InvalidToken(
                        "AndroidSafetyNet: JWS header is missing required 'alg' property."));
                }

                var jwsAlg = algElement.GetString() ?? string.Empty;
                if (!TryResolveJwsAlgorithm(jwsAlg, out var hashAlg, out var isRsaAlg, out var rsaPadding))
                {
                    return Result.Failure(SecurityError.SecurityPolicyViolation(
                        "WebAuthn.SafetyNet.Algorithm",
                        $"AndroidSafetyNet: JWS algorithm '{jwsAlg}' is not permitted."));
                }

                if (!headerRoot.TryGetProperty("x5c", out var x5cElement) || x5cElement.ValueKind != JsonValueKind.Array)
                {
                    return Result.Failure(SecurityError.InvalidToken(
                        "AndroidSafetyNet: JWS header is missing the 'x5c' certificate chain."));
                }

                X509Certificate2? leafCert = null;
                var x5cBytesList = new List<byte[]>();
                try
                {
                    try
                    {
                        foreach (var certElement in x5cElement.EnumerateArray())
                        {
                            var certBase64 = certElement.GetString();
                            if (string.IsNullOrEmpty(certBase64))
                            {
                                continue;
                            }

                            var certDer = Convert.FromBase64String(certBase64);
                            x5cBytesList.Add(certDer);
                            if (leafCert is null)
                            {
                                leafCert = X509CertificateLoader.LoadCertificate(certDer);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        return Result.Failure(SecurityError.InvalidToken(
                            $"AndroidSafetyNet: failed to parse certificate chain from x5c: {ex.Message}"));
                    }

                    if (leafCert is null)
                    {
                        return Result.Failure(SecurityError.InvalidToken(
                            "AndroidSafetyNet: x5c array is empty or contains no valid certificate."));
                    }

                    foreach (var ext in leafCert.Extensions)
                    {
                        if (ext is X509BasicConstraintsExtension bc && bc.CertificateAuthority)
                        {
                            return Result.Failure(SecurityError.SecurityPolicyViolation(
                                "WebAuthn.SafetyNet.LeafCertificate",
                                "AndroidSafetyNet: leaf certificate must not be a CA certificate."));
                        }
                    }

                    // 5. Validate certificate chain strictly against configured trust roots (never fall back to unpinned OS System store)
                    var trustAnchors = _trustStore?.GetTrustAnchors(Format, authData.AttestedCredentialData?.Aaguid) ?? Array.Empty<X509Certificate2>();
                    var allowUntrusted = _options?.AllowUntrustedAttestation ?? false;
                    var trustResult = AttestationTrustValidator.ValidateTrustChain(
                        leafCert,
                        x5cBytesList,
                        trustAnchors,
                        allowUntrusted,
                        clock);
                    if (trustResult.IsFailure)
                    {
                        return trustResult;
                    }

                    // 6. Verify the JWS signature using the leaf certificate's public key
                    byte[] signatureBytes;
                    try
                    {
                        signatureBytes = DecodeBase64Url(signatureBase64);
                    }
                    catch (Exception ex)
                    {
                        return Result.Failure(SecurityError.InvalidToken(
                            $"AndroidSafetyNet: failed to decode JWS signature: {ex.Message}"));
                    }

                    var signingInput = Encoding.UTF8.GetBytes(headerBase64 + "." + payloadBase64);
                    var isSignatureValid = false;

                    if (isRsaAlg)
                    {
                        using var rsa = leafCert.GetRSAPublicKey();
                        if (rsa is not null && rsa.KeySize >= 2048)
                        {
                            isSignatureValid = rsa.VerifyData(
                                signingInput,
                                signatureBytes,
                                hashAlg,
                                rsaPadding!);
                        }
                    }
                    else
                    {
                        using var ecdsa = leafCert.GetECDsaPublicKey();
                        if (ecdsa is not null)
                        {
                            isSignatureValid = ecdsa.VerifyData(
                                signingInput,
                                signatureBytes,
                                hashAlg,
                                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                        }
                    }

                    if (!isSignatureValid)
                    {
                        return Result.Failure(SecurityError.SecurityPolicyViolation(
                            "WebAuthn.SafetyNet.Signature",
                            "AndroidSafetyNet: JWS signature verification failed. The attestation may have been tampered."));
                    }

                    // 7. Validate leaf certificate hostname ('attest.android.com')
                    var subjectCn = leafCert.GetNameInfo(X509NameType.DnsName, forIssuer: false);
                    if (!string.Equals(subjectCn, "attest.android.com", StringComparison.OrdinalIgnoreCase))
                    {
                        return Result.Failure(SecurityError.SecurityPolicyViolation(
                            "WebAuthn.SafetyNet.CertificateSubject",
                            $"AndroidSafetyNet: leaf certificate subject does not match 'attest.android.com'. Got: '{subjectCn}'."));
                    }

                    return Result.Success();
                }
                finally
                {
                    leafCert?.Dispose();
                }
            }
        }
    }

    private static bool TryResolveJwsAlgorithm(
        string jwsAlg,
        out HashAlgorithmName hashAlg,
        out bool isRsa,
        out RSASignaturePadding? padding)
    {
        switch (jwsAlg)
        {
            case "RS256":
                hashAlg = HashAlgorithmName.SHA256;
                isRsa = true;
                padding = RSASignaturePadding.Pkcs1;
                return true;
            case "RS384":
                hashAlg = HashAlgorithmName.SHA384;
                isRsa = true;
                padding = RSASignaturePadding.Pkcs1;
                return true;
            case "RS512":
                hashAlg = HashAlgorithmName.SHA512;
                isRsa = true;
                padding = RSASignaturePadding.Pkcs1;
                return true;
            case "PS256":
                hashAlg = HashAlgorithmName.SHA256;
                isRsa = true;
                padding = RSASignaturePadding.Pss;
                return true;
            case "PS384":
                hashAlg = HashAlgorithmName.SHA384;
                isRsa = true;
                padding = RSASignaturePadding.Pss;
                return true;
            case "PS512":
                hashAlg = HashAlgorithmName.SHA512;
                isRsa = true;
                padding = RSASignaturePadding.Pss;
                return true;
            case "ES256":
                hashAlg = HashAlgorithmName.SHA256;
                isRsa = false;
                padding = null;
                return true;
            case "ES384":
                hashAlg = HashAlgorithmName.SHA384;
                isRsa = false;
                padding = null;
                return true;
            case "ES512":
                hashAlg = HashAlgorithmName.SHA512;
                isRsa = false;
                padding = null;
                return true;
            default:
                hashAlg = default;
                isRsa = false;
                padding = null;
                return false;
        }
    }

    private static byte[] DecodeBase64Url(string base64Url)
    {
        var standardBase64 = base64Url
            .Replace('-', '+')
            .Replace('_', '/');

        switch (standardBase64.Length % 4)
        {
            case 2:
                standardBase64 += "==";
                break;
            case 3:
                standardBase64 += "=";
                break;
        }

        return Convert.FromBase64String(standardBase64);
    }

    internal static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    private static string DecodeJwsUtf8(byte[] rawBytes) =>
        StrictUtf8.GetString(rawBytes).Trim();
}
