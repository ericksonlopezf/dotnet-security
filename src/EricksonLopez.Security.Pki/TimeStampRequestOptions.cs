// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Configures RFC 3161 Time-Stamp Protocol (TSP) requests and token verification.
/// </summary>
public sealed class TimeStampRequestOptions
{
    /// <summary>
    /// Gets or sets the hash algorithm matching the supplied data imprint.
    /// </summary>
    /// <value>
    /// A supported <see cref="HashAlgorithmName"/> (<c>SHA256</c>, <c>SHA384</c>, or <c>SHA512</c>).
    /// The default value is <see cref="HashAlgorithmName.SHA256"/>.
    /// </value>
    public HashAlgorithmName HashAlgorithm { get; set; } = HashAlgorithmName.SHA256;

    /// <summary>
    /// Gets or sets an optional TSA policy OID requested in <c>reqPolicy</c>.
    /// </summary>
    /// <value>
    /// A dotted-decimal OID string, or <see langword="null"/> to omit <c>reqPolicy</c>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public string? PolicyOid { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the TSA is requested to embed its signing certificate in the token (<c>certReq</c>).
    /// </summary>
    /// <value>
    /// <see langword="true"/> to request signer certificates in the response; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool RequestSignerCertificates { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the TSA signing certificate chain and <c>id-kp-timeStamping</c> EKU must be validated.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to validate the TSA signer certificate chain; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool ValidateSignerChain { get; set; } = true;

    /// <summary>
    /// Gets or sets optional custom trust anchors for validating the TSA signing certificate chain.
    /// </summary>
    /// <value>
    /// A collection of custom trust anchor certificates, or <see langword="null"/> to use the system trust store
    /// when <see cref="ValidateSignerChain"/> is <see langword="true"/>. The default value is <see langword="null"/>.
    /// </value>
    public IReadOnlyCollection<X509Certificate2>? CustomTrustAnchors { get; set; }

    /// <summary>
    /// Gets or sets optional extra intermediate certificates used when validating the TSA token and chain.
    /// </summary>
    /// <value>
    /// An <see cref="X509Certificate2Collection"/> of intermediate certificates, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public X509Certificate2Collection? ExtraCertificates { get; set; }

    /// <summary>
    /// Gets or sets the maximum accepted TSA HTTP response size, in bytes.
    /// </summary>
    /// <value>
    /// A positive integer specifying the maximum response size in bytes.
    /// The default value is <c>1048576</c> (1 MiB).
    /// </value>
    public int MaxResponseBytes { get; set; } = 1_048_576;

    /// <summary>
    /// Gets or sets the HTTP request timeout for TSA requests.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> greater than <see cref="TimeSpan.Zero"/> specifying the request timeout.
    /// The default value is 10 seconds.
    /// </value>
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets a value indicating whether private or loopback TSA addresses are permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit private or loopback TSA responder addresses; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowPrivateNetworkResponders { get; set; }
}
