// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides a hardened, zero-reflection, Native AOT-compatible RFC 9449 DPoP proof validator.
/// Verifies the RFC 7638 JWK SHA-256 thumbprint (<c>jkt</c>) in constant time and RSA modulus bit bounds
/// prior to instantiating <see cref="RSA"/> or <see cref="ECDsa"/> primitives to defeat asymmetric CPU DoS attacks.
/// </summary>
public sealed class DPoPProofValidator : IDPoPProofValidator
{
    private readonly IDPoPReplayStore _replayStore;
    private readonly DPoPValidationOptions _options;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="DPoPProofValidator"/> class.
    /// </summary>
    /// <param name="replayStore">The atomic <c>jti</c> anti-replay store.</param>
    /// <param name="options">Optional DPoP validation options.</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="replayStore"/> is <see langword="null"/>.</exception>
    public DPoPProofValidator(
        IDPoPReplayStore replayStore,
        IOptions<DPoPValidationOptions>? options = null,
        TimeProvider? timeProvider = null)
    {
        _replayStore = replayStore ?? throw new ArgumentNullException(nameof(replayStore));
        _options = options?.Value ?? new DPoPValidationOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Computes the canonical RFC 7638 SHA-256 thumbprint (<c>jkt</c>) of a public RSA or EC JWK JSON object,
    /// returning <see langword="false"/> if malformed or if any private/symmetric parameter is present.
    /// </summary>
    /// <param name="jwkJson">The UTF-16 JSON representation of the JWK.</param>
    /// <param name="thumbprint">When successful, receives the Base64Url-encoded SHA-256 JWK thumbprint.</param>
    /// <returns><see langword="true"/> if the JWK is a valid public RSA or EC JWK; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeJwkThumbprint(ReadOnlySpan<char> jwkJson, out string thumbprint)
    {
        thumbprint = string.Empty;
        if (jwkJson.IsWhiteSpace())
        {
            return false;
        }

        var utf8 = Encoding.UTF8.GetBytes(jwkJson.ToString());
        try
        {
            using var doc = JsonDocument.Parse(utf8, new JsonDocumentOptions { MaxDepth = 8 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (ContainsForbiddenJwkMemberOrDuplicates(doc.RootElement, out bool hasForbiddenPrivateMember))
            {
                _ = hasForbiddenPrivateMember;
                return false;
            }

            if (!doc.RootElement.TryGetProperty("kty", out var ktyProp) || ktyProp.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var jwkType = ktyProp.GetString();
            if (jwkType == "RSA")
            {
                if (!TryGetNonEmptyString(doc.RootElement, "n", out var nStr) ||
                    !TryGetNonEmptyString(doc.RootElement, "e", out var eStr) ||
                    !TryBase64UrlDecode(nStr, out var nBytes) ||
                    !TryBase64UrlDecode(eStr, out var eBytes) ||
                    nBytes.Length == 0 || nBytes[0] == 0 ||
                    eBytes.Length == 0 || eBytes[0] == 0)
                {
                    return false;
                }

                thumbprint = ComputeRsaThumbprint(eStr, nStr);
                return true;
            }

            if (jwkType == "EC")
            {
                if (!TryGetNonEmptyString(doc.RootElement, "crv", out var crvStr) ||
                    !TryGetNonEmptyString(doc.RootElement, "x", out var xStr) ||
                    !TryGetNonEmptyString(doc.RootElement, "y", out var yStr) ||
                    !TryBase64UrlDecode(xStr, out var xBytes) ||
                    !TryBase64UrlDecode(yStr, out var yBytes) ||
                    xBytes.Length == 0 || yBytes.Length == 0)
                {
                    return false;
                }

                thumbprint = ComputeEcThumbprint(crvStr, xStr, yStr);
                return true;
            }

            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Computes the RFC 9449 §4.2 <c>ath</c> claim value (<c>Base64Url(SHA-256(ASCII(rawAccessToken)))</c>) for an ASCII access token.
    /// </summary>
    /// <param name="rawAccessToken">The raw ASCII access token string.</param>
    /// <returns>The Base64Url-encoded SHA-256 access token digest.</returns>
    /// <exception cref="ArgumentException"><paramref name="rawAccessToken"/> is null, whitespace, or contains non-ASCII characters.</exception>
    public static string ComputeAccessTokenHash(string rawAccessToken)
    {
        if (string.IsNullOrWhiteSpace(rawAccessToken))
        {
            throw new ArgumentException("Raw access token cannot be null or whitespace.", nameof(rawAccessToken));
        }

        if (!Ascii.IsValid(rawAccessToken))
        {
            throw new ArgumentException("Raw access token must contain only ASCII characters.", nameof(rawAccessToken));
        }

        var asciiBytes = Encoding.ASCII.GetBytes(rawAccessToken);
        Span<byte> sha256 = stackalloc byte[32];
        SHA256.HashData(asciiBytes, sha256);
        return Base64UrlEncode(sha256);
    }

    /// <inheritdoc />
    public async ValueTask<DPoPProofValidationResult> ValidateAsync(
        DPoPProofValidationRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (request.RequireKeyBinding && string.IsNullOrWhiteSpace(request.ExpectedKeyThumbprint))
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MissingTokenKeyBinding,
                "DPOP_TOKEN_BINDING_MISSING",
                "Access token is missing mandatory DPoP key thumbprint binding (cnf.jkt).");
        }

        if (string.IsNullOrWhiteSpace(request.ProofJwt))
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MissingOrDuplicateProofHeader,
                "DPOP_PROOF_MISSING",
                "Missing DPoP proof header.");
        }

        int maxProofLength = _options.MaximumProofTokenLength is > 0 and <= 8_192
            ? _options.MaximumProofTokenLength
            : (_options.MaximumProofTokenLength > 8_192 ? _options.MaximumProofTokenLength : 8_192);

        if (_options.MaximumProofTokenLength <= 0 ||
            request.ProofJwt.Length > maxProofLength ||
            !IsCompactJwtAsciiWithoutWhitespace(request.ProofJwt))
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MalformedProof,
                "DPOP_MALFORMED",
                "Malformed or oversized DPoP proof token.");
        }

        int firstDot = request.ProofJwt.IndexOf('.');
        if (firstDot <= 0)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MalformedProof,
                "DPOP_MALFORMED",
                "Malformed DPoP proof token structure.");
        }

        int secondDot = request.ProofJwt.IndexOf('.', firstDot + 1);
        if (secondDot <= firstDot + 1 || secondDot >= request.ProofJwt.Length - 1)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MalformedProof,
                "DPOP_MALFORMED",
                "Malformed DPoP proof token structure.");
        }

        if (request.ProofJwt.IndexOf('.', secondDot + 1) >= 0)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MalformedProof,
                "DPOP_MALFORMED",
                "DPoP proof must be a 3-segment JWS compact serialization.");
        }

        var headerB64 = request.ProofJwt.AsSpan(0, firstDot);
        var payloadB64 = request.ProofJwt.AsSpan(firstDot + 1, secondDot - firstDot - 1);
        var sigB64 = request.ProofJwt.AsSpan(secondDot + 1);

        if (!TryBase64UrlDecode(headerB64, out var headerBytes) ||
            !TryBase64UrlDecode(payloadB64, out var payloadBytes) ||
            !TryBase64UrlDecode(sigB64, out var sigBytes) ||
            headerBytes.Length == 0 ||
            payloadBytes.Length == 0 ||
            sigBytes.Length == 0)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MalformedProof,
                "DPOP_MALFORMED",
                "DPoP proof segments are not valid Base64Url.");
        }

        string alg;
        string computedJkt;
        byte[]? rsaModulus = null;
        byte[]? rsaExponent = null;
        string? ecCurveName = null;
        byte[]? ecX = null;
        byte[]? ecY = null;

        try
        {
            using var headerDoc = JsonDocument.Parse(headerBytes, new JsonDocumentOptions { MaxDepth = 8 });
            var headerRoot = headerDoc.RootElement;
            if (headerRoot.ValueKind != JsonValueKind.Object || HasDuplicatePropertyNames(headerRoot))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MalformedProof,
                    "DPOP_MALFORMED",
                    "DPoP proof header must be a valid JSON object without duplicate members.");
            }

            // (a) Enforce typ == "dpop+jwt" (ASCII case-insensitive) and allowed asymmetric alg
            if (!TryGetNonEmptyString(headerRoot, "typ", out var typ) ||
                !Ascii.EqualsIgnoreCase(typ.AsSpan(), "dpop+jwt".AsSpan()))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.InvalidTypHeader,
                    "DPOP_TYP_INVALID",
                    "DPoP proof 'typ' header must be 'dpop+jwt'.");
            }

            if (!TryGetNonEmptyString(headerRoot, "alg", out alg) || !IsAllowedAsymmetricAlgorithm(alg))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.UnsupportedAlgorithm,
                    "DPOP_ALG_UNSUPPORTED",
                    "DPoP proof 'alg' header must specify a supported asymmetric signature algorithm.");
            }

            // (b) Parse embedded jwk and strictly reject private or symmetric key parameters
            if (!headerRoot.TryGetProperty("jwk", out var jwkElement) || jwkElement.ValueKind != JsonValueKind.Object)
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MissingOrInvalidJwk,
                    "DPOP_JWK_MISSING",
                    "DPoP proof header is missing a valid 'jwk' public key object.");
            }

            if (ContainsForbiddenJwkMemberOrDuplicates(jwkElement, out bool hasPrivateMember))
            {
                if (hasPrivateMember)
                {
                    return DPoPProofValidationResult.Failure(
                        DPoPFailureReason.PrivateKeyMaterialInJwk,
                        "DPOP_JWK_PRIVATE_KEY_FORBIDDEN",
                        "DPoP proof 'jwk' header must not contain private or symmetric key parameters.");
                }

                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MissingOrInvalidJwk,
                    "DPOP_JWK_INVALID",
                    "DPoP proof 'jwk' header contains duplicate JSON properties.");
            }

            if (!TryGetNonEmptyString(jwkElement, "kty", out var jwkType))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MissingOrInvalidJwk,
                    "DPOP_JWK_INVALID",
                    "DPoP proof 'jwk' header is missing 'kty'.");
            }

            // (c) Validate key parameters, RSA bit size [2048..4096], and RFC 7638 jkt BEFORE RSA.Create()/ECDsa.Create()
            if (IsRsaAlgorithm(alg))
            {
                if (jwkType != "RSA" ||
                    !TryGetNonEmptyString(jwkElement, "n", out var nStr) ||
                    !TryGetNonEmptyString(jwkElement, "e", out var eStr) ||
                    !TryBase64UrlDecode(nStr, out rsaModulus) ||
                    !TryBase64UrlDecode(eStr, out rsaExponent) ||
                    rsaModulus.Length == 0 || rsaModulus[0] == 0 ||
                    rsaExponent.Length == 0 || rsaExponent[0] == 0 ||
                    (rsaExponent[^1] & 1) == 0 ||
                    (rsaExponent.Length == 1 && rsaExponent[0] < 3))
                {
                    return DPoPProofValidationResult.Failure(
                        DPoPFailureReason.MissingOrInvalidJwk,
                        "DPOP_JWK_INVALID",
                        "DPoP RSA 'jwk' public parameters are invalid.");
                }

                int modulusBits = ComputeModulusBitLength(rsaModulus);
                if (modulusBits < _options.MinimumRsaKeySizeBits || modulusBits > _options.MaximumRsaKeySizeBits)
                {
                    return DPoPProofValidationResult.Failure(
                        DPoPFailureReason.InvalidKeySize,
                        "DPOP_RSA_KEY_SIZE_INVALID",
                        $"DPoP RSA modulus length ({modulusBits} bits) must be between {_options.MinimumRsaKeySizeBits} and {_options.MaximumRsaKeySizeBits} bits.");
                }

                computedJkt = ComputeRsaThumbprint(eStr, nStr);
            }
            else
            {
                if (jwkType != "EC" ||
                    !TryGetNonEmptyString(jwkElement, "crv", out ecCurveName) ||
                    !TryGetNonEmptyString(jwkElement, "x", out var xStr) ||
                    !TryGetNonEmptyString(jwkElement, "y", out var yStr) ||
                    !TryMatchCurveCoordinateBytes(alg, ecCurveName, out int expectedCoordBytes) ||
                    !TryBase64UrlDecode(xStr, out ecX) ||
                    !TryBase64UrlDecode(yStr, out ecY) ||
                    ecX.Length != expectedCoordBytes ||
                    ecY.Length != expectedCoordBytes)
                {
                    return DPoPProofValidationResult.Failure(
                        DPoPFailureReason.MissingOrInvalidJwk,
                        "DPOP_JWK_INVALID",
                        "DPoP EC 'jwk' curve or coordinate parameters are invalid.");
                }

                computedJkt = ComputeEcThumbprint(ecCurveName, xStr, yStr);
            }
        }
        catch (JsonException)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MalformedProof,
                "DPOP_MALFORMED",
                "DPoP proof header is not valid JSON.");
        }

        // Pre-signature constant-time jkt check (mitigates asymmetric CPU DoS FND-027)
        if (!string.IsNullOrWhiteSpace(request.ExpectedKeyThumbprint))
        {
            var expectedThumbprintUtf8 = Encoding.UTF8.GetBytes(request.ExpectedKeyThumbprint.Trim());
            var computedThumbprintUtf8 = Encoding.UTF8.GetBytes(computedJkt);
            if (!CryptographicOperations.FixedTimeEquals(computedThumbprintUtf8, expectedThumbprintUtf8))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.KeyThumbprintMismatch,
                    "DPOP_KEY_MISMATCH",
                    "DPoP proof public key thumbprint does not match the bound access token 'jkt' claim.");
            }
        }

        // (d) Verify cryptographic signature over ASCII "<headerB64>.<payloadB64>" with deterministic handle disposal
        var signingInputAscii = Encoding.ASCII.GetBytes(request.ProofJwt.Substring(0, secondDot));
        bool isSignatureValid = rsaModulus is not null
            ? VerifyRsaSignature(alg, rsaModulus, rsaExponent!, signingInputAscii, sigBytes)
            : VerifyEcdsaSignature(alg, ecCurveName!, ecX!, ecY!, signingInputAscii, sigBytes);

        if (!isSignatureValid)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.InvalidSignature,
                "DPOP_SIGNATURE_INVALID",
                "DPoP proof cryptographic signature verification failed.");
        }

        string htm;
        string htu;
        long iatUnixSeconds;
        string? claimedAth = null;
        string jti;

        try
        {
            using var payloadDoc = JsonDocument.Parse(payloadBytes, new JsonDocumentOptions { MaxDepth = 8 });
            var payloadRoot = payloadDoc.RootElement;
            if (payloadRoot.ValueKind != JsonValueKind.Object || HasDuplicatePropertyNames(payloadRoot))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MalformedProof,
                    "DPOP_MALFORMED",
                    "DPoP proof payload must be a valid JSON object without duplicate members.");
            }

            // (e) Validate htm
            if (!TryGetNonEmptyString(payloadRoot, "htm", out htm) ||
                string.IsNullOrWhiteSpace(request.HttpMethod) ||
                !Ascii.EqualsIgnoreCase(htm.AsSpan(), request.HttpMethod.Trim().AsSpan()))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.HttpMethodMismatch,
                    "DPOP_METHOD_MISMATCH",
                    "DPoP proof 'htm' claim does not match the HTTP request method.");
            }

            // (f) Validate full htu (scheme + host[:port] + path, stripping ?query and #fragment, rejecting path-only or scheme/host mismatch)
            if (!TryGetNonEmptyString(payloadRoot, "htu", out htu) ||
                !MatchesCanonicalHttpUri(htu, request.HttpUri))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.HttpUriMismatch,
                    "DPOP_URI_MISMATCH",
                    "DPoP proof 'htu' claim does not match the full canonical HTTP request URI.");
            }

            // (g) Validate iat freshness via TimeProvider
            if (!payloadRoot.TryGetProperty("iat", out var iatElement) ||
                iatElement.ValueKind != JsonValueKind.Number ||
                !iatElement.TryGetInt64(out iatUnixSeconds) ||
                iatUnixSeconds <= 0)
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.ProofExpiredOrFuture,
                    "DPOP_PROOF_EXPIRED",
                    "DPoP proof 'iat' claim is missing or invalid.");
            }

            long nowUnixSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            long maxFutureSeconds = Math.Max(0L, (long)_options.ClockSkew.TotalSeconds);
            long maxPastSeconds = Math.Max(0L, (long)(_options.MaxProofAge + _options.ClockSkew).TotalSeconds);

            if (iatUnixSeconds > nowUnixSeconds + maxFutureSeconds ||
                nowUnixSeconds - iatUnixSeconds > maxPastSeconds)
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.ProofExpiredOrFuture,
                    "DPOP_PROOF_EXPIRED",
                    "DPoP proof 'iat' timestamp is expired or outside the permitted clock skew window.");
            }

            if (payloadRoot.TryGetProperty("ath", out var athElement))
            {
                if (athElement.ValueKind != JsonValueKind.String)
                {
                    return DPoPProofValidationResult.Failure(
                        DPoPFailureReason.InvalidAccessTokenHash,
                        "DPOP_ATH_INVALID",
                        "DPoP proof 'ath' claim must be a string.");
                }

                claimedAth = athElement.GetString();
            }

            if (!TryGetNonEmptyString(payloadRoot, "jti", out jti) || jti.Length > _options.MaximumJtiLength)
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MissingOrInvalidJti,
                    "DPOP_JTI_MISSING",
                    "DPoP proof 'jti' claim is missing, empty, or exceeds maximum length.");
            }
        }
        catch (JsonException)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.MalformedProof,
                "DPOP_MALFORMED",
                "DPoP proof payload is not valid JSON.");
        }

        // (h) Validate ath (Base64Url(SHA-256(ASCII(rawAccessToken))) via FixedTimeEquals) fail-closed when bound
        if (request.RequireAccessTokenHash)
        {
            if (string.IsNullOrWhiteSpace(request.RawAccessToken))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MissingAccessToken,
                    "DPOP_ACCESS_TOKEN_MISSING",
                    "DPoP-bound request has no extractable raw access token for 'ath' verification.");
            }

            if (string.IsNullOrWhiteSpace(claimedAth))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.MissingAccessTokenHash,
                    "DPOP_ATH_MISSING",
                    "DPoP proof is missing the mandatory 'ath' access token hash claim.");
            }

            if (!Ascii.IsValid(request.RawAccessToken))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.InvalidAccessTokenHash,
                    "DPOP_ATH_MISMATCH",
                    "Presented access token contains invalid non-ASCII characters.");
            }

            var expectedAth = ComputeAccessTokenHash(request.RawAccessToken);
            var expectedAthUtf8 = Encoding.UTF8.GetBytes(expectedAth);
            var claimedAthUtf8 = Encoding.UTF8.GetBytes(claimedAth);
            if (!CryptographicOperations.FixedTimeEquals(claimedAthUtf8, expectedAthUtf8))
            {
                return DPoPProofValidationResult.Failure(
                    DPoPFailureReason.InvalidAccessTokenHash,
                    "DPOP_ATH_MISMATCH",
                    "DPoP proof 'ath' claim does not match the presented access token.");
            }
        }

        // (i) Atomic jti anti-replay enforcement
        var effectiveTtl = _options.ReplayCacheTtl > TimeSpan.Zero
            ? _options.ReplayCacheTtl
            : _options.MaxProofAge + _options.ClockSkew;

        bool acquired = await _replayStore.TryAcquireJtiAsync(jti, effectiveTtl, cancellationToken).ConfigureAwait(false);
        if (!acquired)
        {
            return DPoPProofValidationResult.Failure(
                DPoPFailureReason.ReplayDetected,
                "DPOP_REPLAYED",
                "DPoP proof 'jti' has already been presented or could not be recorded atomically.");
        }

        return DPoPProofValidationResult.Success(
            jti: jti,
            jwkThumbprint: computedJkt,
            issuedAtUtc: DateTimeOffset.FromUnixTimeSeconds(iatUnixSeconds));
    }

    private static bool VerifyRsaSignature(
        string alg,
        byte[] modulus,
        byte[] exponent,
        ReadOnlySpan<byte> signingInputAscii,
        ReadOnlySpan<byte> signatureBytes)
    {
        if (signatureBytes.Length != modulus.Length)
        {
            return false;
        }

        var (hashAlg, padding) = alg switch
        {
            "RS256" => (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            "RS384" => (HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
            "RS512" => (HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
            "PS256" => (HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            "PS384" => (HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
            "PS512" => (HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
            _ => (default, null)
        };

        if (padding is null)
        {
            return false;
        }

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters
            {
                Modulus = modulus,
                Exponent = exponent
            });
            return rsa.VerifyData(signingInputAscii, signatureBytes, hashAlg, padding);
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool VerifyEcdsaSignature(
        string alg,
        string curveName,
        byte[] x,
        byte[] y,
        ReadOnlySpan<byte> signingInputAscii,
        ReadOnlySpan<byte> signatureBytes)
    {
        if (signatureBytes.Length != x.Length * 2)
        {
            return false;
        }

        var hashAlg = alg switch
        {
            "ES256" => HashAlgorithmName.SHA256,
            "ES384" => HashAlgorithmName.SHA384,
            "ES512" => HashAlgorithmName.SHA512,
            _ => default
        };

        if (hashAlg.Name is null)
        {
            return false;
        }

        var curve = curveName switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => default
        };

        try
        {
            var ecParams = new ECParameters
            {
                Curve = curve,
                Q = new ECPoint { X = x, Y = y }
            };

            using var ecdsa = ECDsa.Create(ecParams);
            return ecdsa.VerifyData(
                signingInputAscii,
                signatureBytes,
                hashAlg,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool MatchesCanonicalHttpUri(string proofHtu, string expectedRequestUri)
    {
        if (string.IsNullOrWhiteSpace(proofHtu) || string.IsNullOrWhiteSpace(expectedRequestUri))
        {
            return false;
        }

        // RFC 9449 §4.2: proof 'htu' MUST NOT contain query, fragment, userinfo, or dot-segments (literal or percent-encoded).
        if (proofHtu.AsSpan().IndexOfAny('?', '#') >= 0)
        {
            return false;
        }

        if (!HasHttpOrHttpsPrefix(proofHtu) || !HasHttpOrHttpsPrefix(expectedRequestUri))
        {
            return false;
        }

        if (ContainsUserInfoOrDotSegmentsInRawUri(proofHtu) ||
            ContainsUserInfoOrDotSegmentsInRawUri(expectedRequestUri))
        {
            return false;
        }

        if (!Uri.TryCreate(proofHtu, UriKind.Absolute, out var proofUri) ||
            !Uri.TryCreate(expectedRequestUri, UriKind.Absolute, out var expectedUri))
        {
            return false;
        }

        if ((proofUri.Scheme != Uri.UriSchemeHttp && proofUri.Scheme != Uri.UriSchemeHttps) ||
            (expectedUri.Scheme != Uri.UriSchemeHttp && expectedUri.Scheme != Uri.UriSchemeHttps))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(proofUri.UserInfo) || !string.IsNullOrEmpty(expectedUri.UserInfo))
        {
            return false;
        }

        if (string.IsNullOrEmpty(proofUri.IdnHost) || string.IsNullOrEmpty(expectedUri.IdnHost))
        {
            return false;
        }

        return string.Equals(proofUri.Scheme, expectedUri.Scheme, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(proofUri.IdnHost, expectedUri.IdnHost, StringComparison.OrdinalIgnoreCase) &&
               proofUri.Port == expectedUri.Port &&
               string.Equals(proofUri.AbsolutePath, expectedUri.AbsolutePath, StringComparison.Ordinal);
    }

    private static bool HasHttpOrHttpsPrefix(string uriText) =>
        uriText.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
        uriText.StartsWith("http://", StringComparison.OrdinalIgnoreCase);

    private static bool ContainsUserInfoOrDotSegmentsInRawUri(string uriText)
    {
        int schemeSep = uriText.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep < 0)
        {
            return true;
        }

        int authorityStart = schemeSep + 3;
        int queryOrFrag = uriText.IndexOfAny(['?', '#'], authorityStart);
        var authorityAndPath = queryOrFrag >= 0
            ? uriText.AsSpan(authorityStart, queryOrFrag - authorityStart)
            : uriText.AsSpan(authorityStart);

        int pathStartOffset = authorityAndPath.IndexOf('/');
        var rawAuthority = pathStartOffset >= 0
            ? authorityAndPath[..pathStartOffset]
            : authorityAndPath;

        if (rawAuthority.IsEmpty || rawAuthority.Contains('@') || rawAuthority.Contains('\\'))
        {
            return true;
        }

        if (pathStartOffset < 0)
        {
            return false;
        }

        var rawPath = authorityAndPath[pathStartOffset..];
        if (rawPath.Contains('\\'))
        {
            return true;
        }

        // Scan raw path before Uri normalization for malformed %XX, encoded NUL/slash/backslash/dot (%00, %2f, %5c, %2e).
        for (int i = 0; i < rawPath.Length; i++)
        {
            if (rawPath[i] != '%')
            {
                continue;
            }

            if (i + 2 >= rawPath.Length ||
                !TryParseHexNibble(rawPath[i + 1], out int hi) ||
                !TryParseHexNibble(rawPath[i + 2], out int lo))
            {
                return true;
            }

            int decodedByte = (hi << 4) | lo;
            if (decodedByte <= 0x1F ||
                decodedByte == 0x7F ||
                decodedByte == '.' ||
                decodedByte == '/' ||
                decodedByte == '\\')
            {
                return true;
            }

            i += 2;
        }

        // Verify no literal '.' or '..' path segments exist.
        var remaining = rawPath;
        while (!remaining.IsEmpty)
        {
            if (remaining[0] == '/')
            {
                remaining = remaining[1..];
            }

            int nextSlash = remaining.IndexOf('/');
            var segment = nextSlash >= 0 ? remaining[..nextSlash] : remaining;
            if (segment is "." or "..")
            {
                return true;
            }

            if (nextSlash < 0)
            {
                break;
            }

            remaining = remaining[nextSlash..];
        }

        return false;
    }

    private static bool TryParseHexNibble(char c, out int nibble)
    {
        if (c is >= '0' and <= '9')
        {
            nibble = c - '0';
            return true;
        }

        if (c is >= 'a' and <= 'f')
        {
            nibble = c - 'a' + 10;
            return true;
        }

        if (c is >= 'A' and <= 'F')
        {
            nibble = c - 'A' + 10;
            return true;
        }

        nibble = 0;
        return false;
    }

    private static bool IsAllowedAsymmetricAlgorithm(string alg) =>
        alg is "RS256" or "RS384" or "RS512" or
               "PS256" or "PS384" or "PS512" or
               "ES256" or "ES384" or "ES512";

    private static bool IsRsaAlgorithm(string alg) =>
        alg is "RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512";

    private static bool TryMatchCurveCoordinateBytes(string alg, string crv, out int coordBytes)
    {
        switch (alg)
        {
            case "ES256" when crv == "P-256":
                coordBytes = 32;
                return true;
            case "ES384" when crv == "P-384":
                coordBytes = 48;
                return true;
            case "ES512" when crv == "P-521":
                coordBytes = 66;
                return true;
            default:
                coordBytes = 0;
                return false;
        }
    }

    private static int ComputeModulusBitLength(ReadOnlySpan<byte> modulusBigEndian) =>
        ((modulusBigEndian.Length - 1) * 8) + (32 - BitOperations.LeadingZeroCount(modulusBigEndian[0]));

    private static string ComputeRsaThumbprint(string eBase64Url, string nBase64Url)
    {
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("e", eBase64Url);
            writer.WriteString("kty", "RSA");
            writer.WriteString("n", nBase64Url);
            writer.WriteEndObject();
        }

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(buffer.WrittenSpan, digest);
        return Base64UrlEncode(digest);
    }

    private static string ComputeEcThumbprint(string crv, string xBase64Url, string yBase64Url)
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("crv", crv);
            writer.WriteString("kty", "EC");
            writer.WriteString("x", xBase64Url);
            writer.WriteString("y", yBase64Url);
            writer.WriteEndObject();
        }

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(buffer.WrittenSpan, digest);
        return Base64UrlEncode(digest);
    }

    private static bool ContainsForbiddenJwkMemberOrDuplicates(JsonElement jwkElement, out bool hasForbiddenPrivateMember)
    {
        hasForbiddenPrivateMember = false;
        var seenNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in jwkElement.EnumerateObject())
        {
            if (IsForbiddenPrivateOrSymmetricJwkMember(prop.Name))
            {
                hasForbiddenPrivateMember = true;
                return true;
            }

            if (!seenNames.Add(prop.Name))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsForbiddenPrivateOrSymmetricJwkMember(string memberName) =>
        string.Equals(memberName, "d", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(memberName, "p", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(memberName, "q", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(memberName, "dp", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(memberName, "dq", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(memberName, "qi", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(memberName, "oth", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(memberName, "k", StringComparison.OrdinalIgnoreCase);

    private static bool HasDuplicatePropertyNames(JsonElement jsonObject)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in jsonObject.EnumerateObject())
        {
            if (!seen.Add(prop.Name))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryGetNonEmptyString(JsonElement obj, string propertyName, out string value)
    {
        if (obj.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            var str = prop.GetString();
            if (!string.IsNullOrWhiteSpace(str))
            {
                value = str;
                return true;
            }
        }

        value = string.Empty;
        return false;
    }

    private static bool IsCompactJwtAsciiWithoutWhitespace(ReadOnlySpan<char> chars)
    {
        for (int i = 0; i < chars.Length; i++)
        {
            char c = chars[i];
            if (c <= 0x20 || c >= 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static bool TryBase64UrlDecode(ReadOnlySpan<char> chars, out byte[] decoded)
    {
        int mod = chars.Length % 4;
        if (chars.IsEmpty || mod == 1)
        {
            decoded = Array.Empty<byte>();
            return false;
        }

        int paddedLen = chars.Length + ((4 - mod) % 4);
        var buffer = ArrayPool<char>.Shared.Rent(paddedLen);
        try
        {
            for (int i = 0; i < chars.Length; i++)
            {
                char c = chars[i];
                if (c is '+' or '/' or '=')
                {
                    decoded = Array.Empty<byte>();
                    return false;
                }

                buffer[i] = c switch
                {
                    '-' => '+',
                    '_' => '/',
                    _ => c
                };
            }

            for (int i = chars.Length; i < paddedLen; i++)
            {
                buffer[i] = '=';
            }

            try
            {
                decoded = Convert.FromBase64CharArray(buffer, 0, paddedLen);
                return true;
            }
            catch (FormatException)
            {
                decoded = Array.Empty<byte>();
                return false;
            }
        }
        finally
        {
            ArrayPool<char>.Shared.Return(buffer, clearArray: true);
        }
    }
}
