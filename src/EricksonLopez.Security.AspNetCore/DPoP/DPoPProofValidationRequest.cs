// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

/// <summary>
/// Encapsulates the inputs required to validate an RFC 9449 DPoP proof JWT against an HTTP request and bound access token.
/// </summary>
/// <param name="ProofJwt">The compact serialized DPoP proof JWT extracted from the <c>DPoP</c> HTTP request header.</param>
/// <param name="HttpMethod">The HTTP request method (for example, <c>"POST"</c> or <c>"GET"</c>).</param>
/// <param name="HttpUri">The full canonical HTTP target URI (<c>scheme://host[:port]/path</c>; query and fragment are stripped per RFC 9449 §4.3).</param>
/// <param name="ExpectedKeyThumbprint">The expected RFC 7638 JWK SHA-256 thumbprint (<c>cnf.jkt</c> / <c>jkt</c>) bound to the access token, when validating a resource request.</param>
/// <param name="RawAccessToken">The raw ASCII access token presented on the request, used to verify the <c>ath</c> claim when <paramref name="RequireAccessTokenHash"/> is <see langword="true"/>.</param>
/// <param name="RequireKeyBinding">When <see langword="true"/> (default for resource servers), <paramref name="ExpectedKeyThumbprint"/> is mandatory and verified in constant time before asymmetric key construction.</param>
/// <param name="RequireAccessTokenHash">When <see langword="true"/> (default for resource servers), <paramref name="RawAccessToken"/> and the proof's <c>ath</c> claim are mandatory and verified in constant time.</param>
public sealed record DPoPProofValidationRequest(
    string ProofJwt,
    string HttpMethod,
    string HttpUri,
    string? ExpectedKeyThumbprint,
    string? RawAccessToken = null,
    bool RequireKeyBinding = true,
    bool RequireAccessTokenHash = true);
