// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Specifies configuration options for X.509 certificate chain validation and revocation verification.
/// </summary>
public sealed class CertificateValidationOptions
{
    /// <summary>
    /// Specifies the minimum permitted RSA public key size, in bits (<c>2048</c>).
    /// </summary>
    public const int AbsoluteMinimumRsaKeySizeBits = 2048;

    /// <summary>
    /// Specifies the minimum permitted ECDSA public key size, in bits (<c>256</c>).
    /// </summary>
    public const int AbsoluteMinimumEcdsaKeySizeBits = 256;

    /// <summary>
    /// Specifies the maximum permitted network URL retrieval timeout for revocation and AIA checks (30 seconds).
    /// </summary>
    public static readonly TimeSpan MaxUrlRetrievalTimeout = TimeSpan.FromSeconds(30);

    private int _minimumRsaKeySize = AbsoluteMinimumRsaKeySizeBits;
    private int _minimumEcdsaKeySize = AbsoluteMinimumEcdsaKeySizeBits;
    private TimeSpan _urlRetrievalTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Gets or sets the revocation checking mode.
    /// </summary>
    /// <value>
    /// The <see cref="X509RevocationMode"/> applied during chain building.
    /// The default value is <see cref="X509RevocationMode.Online"/>.
    /// </value>
    public X509RevocationMode RevocationMode { get; set; } = X509RevocationMode.Online;

    /// <summary>
    /// Gets or sets the revocation flag specifying whether to check revocation for the entire chain or end-entity only.
    /// </summary>
    /// <value>
    /// The <see cref="X509RevocationFlag"/> applied during chain building.
    /// The default value is <see cref="X509RevocationFlag.EntireChain"/>.
    /// </value>
    public X509RevocationFlag RevocationFlag { get; set; } = X509RevocationFlag.EntireChain;

    /// <summary>
    /// Gets or sets a collection of custom trusted root CA certificates.
    /// </summary>
    /// <value>
    /// A list of custom trust anchor certificates used when non-empty.
    /// The default value is an empty list.
    /// </value>
    public IList<X509Certificate2> CustomTrustAnchors { get; set; } = new List<X509Certificate2>();

    /// <summary>
    /// Gets or sets an optional collection of untrusted intermediate CA certificates supplied to <see cref="X509ChainPolicy.ExtraStore"/>
    /// for offline multi-tier chain building without trusting them as root anchors.
    /// </summary>
    /// <value>
    /// A read-only list of intermediate certificates, or <see langword="null"/> when none are provided.
    /// The default value is <see langword="null"/>.
    /// </value>
    public IReadOnlyList<X509Certificate2>? IntermediateCertificates { get; set; }

    /// <summary>
    /// Gets or sets an optional expected host name (FQDN) to validate against the certificate's Subject Alternative Names (SAN) or Subject Common Name.
    /// </summary>
    /// <value>
    /// The expected hostname string, or <see langword="null"/> to skip hostname validation.
    /// The default value is <see langword="null"/>.
    /// </value>
    public string? ExpectedHostName { get; set; }

    /// <summary>
    /// Gets or sets an optional required Extended Key Usage (EKU) OID (for example, <c>"1.3.6.1.5.5.7.3.1"</c> for Server Authentication).
    /// </summary>
    /// <value>
    /// A single required EKU OID string, or <see langword="null"/> if not specified.
    /// The default value is <see langword="null"/>.
    /// </value>
    public string? RequiredExtendedKeyUsageOid { get; set; }

    /// <summary>
    /// Gets or sets a collection of required Extended Key Usage (EKU) OIDs enforced across the certificate chain and end-entity leaf.
    /// </summary>
    /// <value>
    /// A list of required EKU OID strings. The default value is an empty list.
    /// </value>
    public IList<string> RequiredExtendedKeyUsages { get; set; } = new List<string>();

    /// <summary>
    /// Gets or sets the minimum allowed RSA key size, in bits.
    /// </summary>
    /// <value>
    /// The minimum RSA public key size in bits; must be at least <c>2048</c>.
    /// The default value is <c>2048</c>.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than 2048.</exception>
    public int MinimumRsaKeySize
    {
        get => _minimumRsaKeySize;
        set
        {
            if (value < AbsoluteMinimumRsaKeySizeBits)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "Minimum RSA key size must be at least 2048 bits.");
            }

            _minimumRsaKeySize = value;
        }
    }

    /// <summary>
    /// Gets or sets the minimum allowed ECDSA key size, in bits.
    /// </summary>
    /// <value>
    /// The minimum ECDSA public key size in bits; must be at least <c>256</c>.
    /// The default value is <c>256</c>.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than 256.</exception>
    public int MinimumEcdsaKeySize
    {
        get => _minimumEcdsaKeySize;
        set
        {
            if (value < AbsoluteMinimumEcdsaKeySizeBits)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "Minimum ECDSA key size must be at least 256 bits.");
            }

            _minimumEcdsaKeySize = value;
        }
    }

    /// <summary>
    /// Gets or sets the network timeout for certificate revocation and chain retrieval.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> greater than <see cref="TimeSpan.Zero"/> and at most 30 seconds.
    /// The default value is 5 seconds.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is less than or equal to zero or exceeds 30 seconds.</exception>
    public TimeSpan UrlRetrievalTimeout
    {
        get => _urlRetrievalTimeout;
        set
        {
            if (value <= TimeSpan.Zero || value > MaxUrlRetrievalTimeout)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "UrlRetrievalTimeout must be greater than zero and at most 30 seconds.");
            }

            _urlRetrievalTimeout = value;
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether network downloading of missing intermediate certificates via AIA is disabled.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to disable AIA network certificate downloads and mitigate SSRF or latency spikes; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool DisableCertificateDownloads { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether network retrieval of missing intermediate certificates via AIA is permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to allow AIA network retrieval (the logical inverse of <see cref="DisableCertificateDownloads"/>); otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowNetworkRetrieval
    {
        get => !DisableCertificateDownloads;
        set => DisableCertificateDownloads = !value;
    }
}
