// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;

/// <summary>
/// Configures X.509 Certificate Revocation List (CRL) retrieval, caching, and freshness verification.
/// </summary>
public sealed class CrlCheckOptions
{
    /// <summary>
    /// Gets or sets an explicit CRL URI.
    /// </summary>
    /// <value>
    /// The explicit HTTP or HTTPS CRL URI, or <see langword="null"/> to extract URIs from the certificate's
    /// CRL Distribution Points (CDP) extension (<c>2.5.29.31</c>). The default value is <see langword="null"/>.
    /// </value>
    public Uri? CrlUri { get; set; }

    /// <summary>
    /// Gets or sets the maximum acceptable clock skew when evaluating <c>thisUpdate</c> and <c>nextUpdate</c>.
    /// </summary>
    /// <value>
    /// A non-negative <see cref="TimeSpan"/> representing the allowed clock skew.
    /// The default value is 5 minutes.
    /// </value>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the maximum CRL payload size, in bytes.
    /// </summary>
    /// <value>
    /// A positive integer specifying the maximum accepted CRL response size in bytes.
    /// The default value is <c>16777216</c> (16 MiB).
    /// </value>
    public int MaxCrlBytes { get; set; } = 16 * 1024 * 1024;

    /// <summary>
    /// Gets or sets the maximum number of parsed CRLs retained in the bounded memory cache.
    /// </summary>
    /// <value>
    /// A non-negative integer specifying the cache entry limit (<c>0</c> disables caching).
    /// The default value is <c>256</c>.
    /// </value>
    public int MaxCacheEntries { get; set; } = 256;

    /// <summary>
    /// Gets or sets the HTTP request timeout for CRL retrieval.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> greater than <see cref="TimeSpan.Zero"/> specifying the request timeout.
    /// The default value is 15 seconds.
    /// </value>
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>
    /// Gets or sets a value indicating whether a CRL without a <c>nextUpdate</c> field is permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit CRLs omitting <c>nextUpdate</c>; otherwise, <see langword="false"/> (fail-closed).
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowMissingNextUpdate { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether private or loopback CRL distribution point addresses are permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to allow private or loopback responder addresses; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowPrivateNetworkResponders { get; set; }
}
