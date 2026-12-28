// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

/// <summary>
/// Categorizes specific RFC 9449 DPoP proof or token-binding validation failures.
/// </summary>
public enum DPoPFailureReason
{
    /// <summary>
    /// Specifies that validation succeeded with no failure.
    /// </summary>
    None = 0,

    /// <summary>
    /// Indicates that the <c>DPoP</c> HTTP header is missing, empty, or duplicated.
    /// </summary>
    MissingOrDuplicateProofHeader = 1,

    /// <summary>
    /// Indicates that the DPoP proof JWT is syntactically malformed, oversized, or contains invalid JSON / Base64Url segments.
    /// </summary>
    MalformedProof = 2,

    /// <summary>
    /// Indicates that the JWS <c>typ</c> header is missing or does not equal <c>"dpop+jwt"</c>.
    /// </summary>
    InvalidTypHeader = 3,

    /// <summary>
    /// Indicates that the JWS <c>alg</c> header is missing, <c>"none"</c>, symmetric (<c>HS*</c>), or otherwise unsupported.
    /// </summary>
    UnsupportedAlgorithm = 4,

    /// <summary>
    /// Indicates that the JWS <c>jwk</c> header is missing or lacks required public key parameters.
    /// </summary>
    MissingOrInvalidJwk = 5,

    /// <summary>
    /// Indicates that the embedded <c>jwk</c> contains forbidden private or symmetric key material (<c>d</c>, <c>p</c>, <c>q</c>, <c>dp</c>, <c>dq</c>, <c>qi</c>, <c>oth</c>, <c>k</c>).
    /// </summary>
    PrivateKeyMaterialInJwk = 6,

    /// <summary>
    /// Indicates that the embedded RSA modulus bit length falls outside the configured <c>[MinimumRsaKeySizeBits..MaximumRsaKeySizeBits]</c> bounds.
    /// </summary>
    InvalidKeySize = 7,

    /// <summary>
    /// Indicates that the access token is missing a required <c>cnf.jkt</c> / <c>jkt</c> key-binding claim or has a malformed <c>cnf</c> claim.
    /// </summary>
    MissingTokenKeyBinding = 8,

    /// <summary>
    /// Indicates that the RFC 7638 JWK SHA-256 thumbprint does not match the bound access token's <c>jkt</c> claim.
    /// </summary>
    KeyThumbprintMismatch = 9,

    /// <summary>
    /// Indicates that the asymmetric cryptographic signature over the DPoP proof is invalid.
    /// </summary>
    InvalidSignature = 10,

    /// <summary>
    /// Indicates that the <c>htm</c> claim does not match the HTTP request method.
    /// </summary>
    HttpMethodMismatch = 11,

    /// <summary>
    /// Indicates that the <c>htu</c> claim is missing, relative/path-only, or does not match the canonical scheme, host, port, and path of the HTTP request.
    /// </summary>
    HttpUriMismatch = 12,

    /// <summary>
    /// Indicates that the <c>iat</c> claim is missing, non-numeric, expired beyond <c>MaxProofAge</c>, or in the future beyond <c>ClockSkew</c>.
    /// </summary>
    ProofExpiredOrFuture = 13,

    /// <summary>
    /// Indicates that a DPoP-bound request presented no extractable raw access token for <c>ath</c> verification.
    /// </summary>
    MissingAccessToken = 14,

    /// <summary>
    /// Indicates that the DPoP proof is missing the mandatory <c>ath</c> access token hash claim.
    /// </summary>
    MissingAccessTokenHash = 15,

    /// <summary>
    /// Indicates that the <c>ath</c> claim does not match <c>Base64Url(SHA-256(ASCII(rawAccessToken)))</c>.
    /// </summary>
    InvalidAccessTokenHash = 16,

    /// <summary>
    /// Indicates that the <c>jti</c> claim is missing, empty, or exceeds the maximum permitted length.
    /// </summary>
    MissingOrInvalidJti = 17,

    /// <summary>
    /// Indicates that the <c>jti</c> identifier has already been consumed or the replay store rejected acquisition fail-closed.
    /// </summary>
    ReplayDetected = 18,

    /// <summary>
    /// Indicates that the incoming HTTP <c>Host</c> header is missing or not permitted by <see cref="DPoPValidationOptions.AllowedHosts"/>.
    /// </summary>
    UntrustedHost = 19
}
