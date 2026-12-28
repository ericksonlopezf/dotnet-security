// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Security.Cryptography;

/// <summary>
/// Configures RFC 6960 Online Certificate Status Protocol (OCSP) revocation requests.
/// </summary>
public sealed class OcspRequestOptions
{
    /// <summary>
    /// Gets or sets an explicit OCSP responder URI.
    /// </summary>
    /// <value>
    /// The explicit HTTP or HTTPS OCSP responder URI, or <see langword="null"/> to extract the URI
    /// from the certificate's Authority Information Access (AIA) extension. The default value is <see langword="null"/>.
    /// </value>
    public Uri? ResponderUri { get; set; }

    /// <summary>
    /// Gets or sets the hash algorithm used to compute <c>CertID</c> issuer hashes.
    /// </summary>
    /// <value>
    /// A supported <see cref="HashAlgorithmName"/> (<c>SHA256</c>, <c>SHA384</c>, <c>SHA512</c>, or <c>SHA1</c>).
    /// The default value is <see cref="HashAlgorithmName.SHA256"/>.
    /// </value>
    public HashAlgorithmName HashAlgorithm { get; set; } = HashAlgorithmName.SHA256;

    /// <summary>
    /// Gets or sets a value indicating whether an OCSP cryptographic nonce is sent and strictly verified
    /// to prevent replay attacks.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to require and verify a 16-byte cryptographic nonce; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool RequireNonce { get; set; } = true;

    /// <summary>
    /// Gets or sets the maximum acceptable clock skew when evaluating <c>thisUpdate</c> and <c>nextUpdate</c>.
    /// </summary>
    /// <value>
    /// A non-negative <see cref="TimeSpan"/> representing the allowed clock skew.
    /// The default value is 5 minutes.
    /// </value>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the maximum duration an OCSP response may be cached even if <c>nextUpdate</c> is further in the future.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> bounding the in-memory cache lifetime.
    /// The default value is 1 hour.
    /// </value>
    public TimeSpan MaxCacheDuration { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Gets or sets the maximum number of cached OCSP responses held in memory.
    /// </summary>
    /// <value>
    /// A non-negative integer specifying the cache entry limit (<c>0</c> disables caching).
    /// The default value is <c>1024</c>.
    /// </value>
    public int MaxCacheEntries { get; set; } = 1024;

    /// <summary>
    /// Gets or sets the maximum accepted HTTP response size, in bytes.
    /// </summary>
    /// <value>
    /// A positive integer specifying the maximum OCSP response size in bytes.
    /// The default value is <c>1048576</c> (1 MiB).
    /// </value>
    public int MaxResponseBytes { get; set; } = 1_048_576;

    /// <summary>
    /// Gets or sets the HTTP request timeout for OCSP queries.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> greater than <see cref="TimeSpan.Zero"/> specifying the request timeout.
    /// The default value is 10 seconds.
    /// </value>
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets a value indicating whether private or loopback responder addresses are permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit private or loopback OCSP responder addresses; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowPrivateNetworkResponders { get; set; }
}
