// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Hosting;

using System.Net;

/// <summary>
/// Configures hardened Kestrel dual-port network listener separation, server-header suppression, and default request body size limits.
/// </summary>
public sealed class KestrelPerimeterOptions
{
    /// <summary>
    /// Specifies the default configuration section name (<c>"KestrelDualPort"</c>).
    /// </summary>
    public const string SectionName = "KestrelDualPort";

    /// <summary>
    /// Gets or sets a value indicating whether explicit dual-port listener binding (<see cref="PublicPort"/> and <see cref="InternalS2SPort"/>) is active.
    /// Transport hardening (<c>AddServerHeader = false</c> and <see cref="DefaultMaxRequestBodySize"/>) always applies regardless of this flag.
    /// </summary>
    /// <value><see langword="true"/> to bind separate public and internal ports; otherwise, <see langword="false"/>. The default value is <see langword="false"/>.</value>
    public bool Enabled { get; set; }

    /// <summary>
    /// Gets or sets the external public REST API TCP port (HTTP/1.1 + HTTP/2).
    /// </summary>
    /// <value>A TCP port number in <c>[1..65535]</c> distinct from <see cref="InternalS2SPort"/>. The default value is <c>8445</c>.</value>
    public int PublicPort { get; set; } = 8445;

    /// <summary>
    /// Gets or sets the internal service-to-service / admin / gRPC TCP port (HTTP/2).
    /// </summary>
    /// <value>A TCP port number in <c>[1..65535]</c> distinct from <see cref="PublicPort"/>. The default value is <c>9445</c>.</value>
    public int InternalS2SPort { get; set; } = 9445;

    /// <summary>
    /// Gets or sets the network interface IP address to which <see cref="InternalS2SPort"/> binds.
    /// </summary>
    /// <value>
    /// The bind IP address for the internal listener. The default value is <see cref="IPAddress.Loopback"/> (<c>127.0.0.1</c>)
    /// so internal/admin listeners are not accidentally exposed on <c>0.0.0.0</c>.
    /// </value>
    public IPAddress InternalBindAddress { get; set; } = IPAddress.Loopback;

    /// <summary>
    /// Gets or sets the default maximum request body size in bytes enforced at the Kestrel transport layer.
    /// </summary>
    /// <value>
    /// A positive byte limit (individual upload endpoints may opt in to higher limits via <c>[RequestSizeLimit]</c>).
    /// The default value is <c>1,048,576</c> bytes (1 MiB).
    /// </value>
    public long DefaultMaxRequestBodySize { get; set; } = 1_048_576;

    /// <summary>
    /// Gets or sets an optional PKCS#12 (<c>.pfx</c>) TLS certificate path used when <see cref="Enabled"/> is <see langword="true"/>.
    /// </summary>
    /// <value>The file system path to the <c>.pfx</c> certificate, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public string? CertificatePath { get; set; }

    /// <summary>
    /// Gets or sets an optional password for <see cref="CertificatePath"/>.
    /// </summary>
    /// <value>The PKCS#12 certificate password, or <see langword="null"/>. The default value is <see langword="null"/>.</value>
    public string? CertificatePassword { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether plaintext HTTP listener binding is permitted when <see cref="Enabled"/> is <see langword="true"/>
    /// and <see cref="CertificatePath"/> is not provided.
    /// </summary>
    /// <value><see langword="true"/> to permit plaintext HTTP listeners; otherwise, <see langword="false"/> (fail-closed TLS enforcement). The default value is <see langword="false"/>.</value>
    public bool AllowInsecurePlaintextHttp { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether mutual TLS client certificates are required on <see cref="InternalS2SPort"/>.
    /// </summary>
    /// <value><see langword="true"/> to require client certificates on the internal port; otherwise, <see langword="false"/>. The default value is <see langword="false"/>.</value>
    public bool RequireClientCertificateOnInternalPort { get; set; }
}
