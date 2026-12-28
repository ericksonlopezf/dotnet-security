// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;

/// <summary>
/// Configures Public Key Infrastructure (PKI) validation, revocation, and timestamping services.
/// </summary>
public sealed class PkiOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether OCSP, CRL, and TSA HTTP requests are permitted
    /// to connect to private or loopback IP addresses.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit private or loopback responder addresses; otherwise, <see langword="false"/> (SSRF-safe).
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowPrivateNetworkResponders { get; set; }

    /// <summary>
    /// Gets or sets default OCSP client options.
    /// </summary>
    /// <value>
    /// The <see cref="OcspRequestOptions"/> applied by default. The default value is a new <see cref="OcspRequestOptions"/> instance.
    /// </value>
    public OcspRequestOptions Ocsp { get; set; } = new();

    /// <summary>
    /// Gets or sets default CRL cache options.
    /// </summary>
    /// <value>
    /// The <see cref="CrlCheckOptions"/> applied by default. The default value is a new <see cref="CrlCheckOptions"/> instance.
    /// </value>
    public CrlCheckOptions Crl { get; set; } = new();

    /// <summary>
    /// Gets or sets default RFC 3161 timestamping client options.
    /// </summary>
    /// <value>
    /// The <see cref="TimeStampRequestOptions"/> applied by default. The default value is a new <see cref="TimeStampRequestOptions"/> instance.
    /// </value>
    public TimeStampRequestOptions TimeStamp { get; set; } = new();

    /// <summary>
    /// Gets or sets an optional <see cref="TimeProvider"/> override for PKI freshness evaluation.
    /// </summary>
    /// <value>
    /// A custom <see cref="TimeProvider"/>, or <see langword="null"/> to fall back to the DI-registered provider or <see cref="TimeProvider.System"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public TimeProvider? TimeProvider { get; set; }
}
