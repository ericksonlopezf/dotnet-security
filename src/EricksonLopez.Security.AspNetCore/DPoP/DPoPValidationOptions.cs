// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;
using System.Collections.Generic;

/// <summary>
/// Configures RFC 9449 Demonstrating Proof-of-Possession (DPoP) cryptographic validation,
/// URI canonicalization, freshness windows, and replay defense options.
/// </summary>
public sealed class DPoPValidationOptions
{
    /// <summary>
    /// Gets or sets the maximum permitted age of a DPoP proof <c>iat</c> timestamp.
    /// </summary>
    /// <value>The proof age window. The default value is <c>300</c> seconds (<c>TimeSpan.FromSeconds(300)</c>).</value>
    public TimeSpan MaxProofAge { get; set; } = TimeSpan.FromSeconds(300);

    /// <summary>
    /// Gets or sets the tolerated clock skew for <c>iat</c> timestamps slightly in the future or past.
    /// </summary>
    /// <value>The tolerated clock skew duration. The default value is <c>30</c> seconds (<c>TimeSpan.FromSeconds(30)</c>).</value>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets the time-to-live duration for tracked <c>jti</c> identifiers in <see cref="IDPoPReplayStore"/>.
    /// </summary>
    /// <value>The replay cache entry lifetime. The default value is <c>330</c> seconds (<c>TimeSpan.FromSeconds(330)</c>).</value>
    public TimeSpan ReplayCacheTtl { get; set; } = TimeSpan.FromSeconds(330);

    /// <summary>
    /// Gets or sets a value indicating whether raw access tokens may be extracted from a query-string parameter
    /// (for example, browser WebSocket / SignalR upgrade handshakes) when no <c>Authorization</c> header is present.
    /// </summary>
    /// <value><see langword="true"/> to permit query-string access tokens; otherwise, <see langword="false"/>. The default value is <see langword="false"/>.</value>
    public bool AllowQueryStringAccessToken { get; set; }

    /// <summary>
    /// Gets or sets the query-string parameter name inspected when <see cref="AllowQueryStringAccessToken"/> is <see langword="true"/>.
    /// </summary>
    /// <value>The query-string parameter name. The default value is <c>"access_token"</c>.</value>
    public string QueryStringTokenParameterName { get; set; } = "access_token";

    /// <summary>
    /// Gets an optional allowlist of request path prefixes (for example, <c>"/hubs"</c>) where query-string token extraction is permitted
    /// when <see cref="AllowQueryStringAccessToken"/> is <see langword="true"/>.
    /// </summary>
    /// <value>
    /// A case-insensitive set of allowed path prefixes. When empty, all paths are eligible when <see cref="AllowQueryStringAccessToken"/> is enabled.
    /// The default value is an empty set.
    /// </value>
    public ISet<string> QueryStringTokenAllowedPathPrefixes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Gets or sets an optional canonical URI scheme override (for example, <c>"https"</c>) used when reconstructing the expected <c>htu</c> target URI.
    /// </summary>
    /// <value>The URI scheme override, or <see langword="null"/> to use <c>HttpRequest.Scheme</c>. The default value is <see langword="null"/>.</value>
    public string? CanonicalScheme { get; set; }

    /// <summary>
    /// Gets or sets an optional canonical authority (<c>host[:port]</c>) override used when reconstructing the expected <c>htu</c> target URI.
    /// </summary>
    /// <value>The canonical host override, or <see langword="null"/> to use <c>HttpRequest.Host</c>. The default value is <see langword="null"/>.</value>
    public string? CanonicalHost { get; set; }

    /// <summary>
    /// Gets an optional allowlist of permitted HTTP <c>Host</c> authorities (<c>host</c> or <c>host:port</c>).
    /// </summary>
    /// <value>
    /// A case-insensitive set of permitted host authorities; when non-empty, requests whose <c>Host</c> header is absent from
    /// <see cref="AllowedHosts"/> are rejected fail-closed with HTTP 401. The default value is an empty set.
    /// </value>
    public ISet<string> AllowedHosts { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Gets or sets the minimum permitted RSA modulus size in bits for embedded DPoP public keys.
    /// </summary>
    /// <value>The minimum RSA modulus length in bits. The default value is <c>2048</c> bits.</value>
    public int MinimumRsaKeySizeBits { get; set; } = 2048;

    /// <summary>
    /// Gets or sets the maximum permitted RSA modulus size in bits for embedded DPoP public keys to prevent asymmetric CPU DoS.
    /// </summary>
    /// <value>The maximum RSA modulus length in bits. The default value is <c>4096</c> bits.</value>
    public int MaximumRsaKeySizeBits { get; set; } = 4096;

    /// <summary>
    /// Gets or sets the maximum permitted length in characters of a compact DPoP proof JWT header value.
    /// </summary>
    /// <value>A positive integer character ceiling. The default value is <c>8,192</c> characters.</value>
    public int MaximumProofTokenLength { get; set; } = 8_192;

    /// <summary>
    /// Gets or sets the maximum permitted length in characters of a DPoP <c>jti</c> claim.
    /// </summary>
    /// <value>A positive integer character ceiling. The default value is <c>256</c> characters.</value>
    public int MaximumJtiLength { get; set; } = 256;

    /// <summary>
    /// Gets or sets the HTTP request header name carrying the DPoP proof JWT.
    /// </summary>
    /// <value>The HTTP header name. The default value is <c>"DPoP"</c>.</value>
    public string ProofHeaderName { get; set; } = "DPoP";

    /// <summary>
    /// Gets or sets a value indicating whether all authenticated requests must be DPoP-bound, rejecting plain Bearer tokens lacking <c>cnf.jkt</c>.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to require DPoP on all authenticated requests; <see langword="false"/> to enforce DPoP only on bound tokens
    /// or requests using the <c>DPoP</c> authorization scheme. The default value is <see langword="false"/>.
    /// </value>
    public bool RequireDPoPForAllAuthenticatedRequests { get; set; }
}
