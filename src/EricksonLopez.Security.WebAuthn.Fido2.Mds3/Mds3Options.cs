// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3;

using System;
using System.Collections.Generic;

/// <summary>
/// Specifies configuration options for the FIDO Alliance MDS3 metadata service.
/// </summary>
public sealed class Mds3Options
{
    /// <summary>
    /// Gets or sets the URL of the FIDO Alliance MDS3 BLOB endpoint.
    /// </summary>
    /// <value>
    /// The MDS3 BLOB HTTP or HTTPS endpoint URL. The default value is <c>"https://mds3.fidoalliance.org/"</c>.
    /// </value>
    public string MetadataBlobUrl { get; set; } = "https://mds3.fidoalliance.org/";

    /// <summary>
    /// Gets or sets the maximum duration to cache the MDS3 BLOB in memory before re-fetching.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> capping the cache expiration alongside the BLOB's <c>nextUpdate</c> timestamp.
    /// The default value is 24 hours.
    /// </value>
    public TimeSpan CacheDuration { get; set; } = TimeSpan.FromHours(24);

    /// <summary>
    /// Gets or sets a value indicating whether to validate the MDS3 BLOB JWT signature and <c>x5c</c> chain against trusted FIDO Alliance root certificates.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to verify the JWS signature and certificate chain; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool ValidateJwtSignature { get; set; } = true;

    /// <summary>
    /// Gets or sets the set of <see cref="AuthenticatorStatus"/> values that cause authenticator validation to fail.
    /// </summary>
    /// <value>
    /// An array of disallowed <see cref="AuthenticatorStatus"/> values. The default value contains
    /// <see cref="AuthenticatorStatus.Revoked"/>, <see cref="AuthenticatorStatus.AttestationKeyCompromise"/>,
    /// <see cref="AuthenticatorStatus.UserVerificationBypass"/>, <see cref="AuthenticatorStatus.UserKeyRemoteCompromise"/>,
    /// and <see cref="AuthenticatorStatus.UserKeyPhysicalCompromise"/>.
    /// </value>
    public AuthenticatorStatus[] DisallowedStatuses { get; set; } =
    [
        AuthenticatorStatus.Revoked,
        AuthenticatorStatus.AttestationKeyCompromise,
        AuthenticatorStatus.UserVerificationBypass,
        AuthenticatorStatus.UserKeyRemoteCompromise,
        AuthenticatorStatus.UserKeyPhysicalCompromise,
    ];

    /// <summary>
    /// Gets or sets a value indicating whether authenticators not found in the MDS3 metadata BLOB are permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit unknown AAGUIDs (when <see cref="RequireFidoCertified"/> is <see langword="false"/>);
    /// otherwise, <see langword="false"/>. The default value is <see langword="true"/>.
    /// </value>
    public bool AllowUnknownAuthenticators { get; set; } = true;

    /// <summary>
    /// Gets or sets the list of trusted root certificates used to anchor MDS3 JWT certificate chain validation.
    /// </summary>
    /// <value>
    /// A list of trusted root certificates; when empty, the official FIDO Alliance root certificates (GlobalSign Root R3 and R46) are used.
    /// The default value is an empty list.
    /// </value>
    public IList<System.Security.Cryptography.X509Certificates.X509Certificate2> TrustedRootCertificates { get; set; } =
        new List<System.Security.Cryptography.X509Certificates.X509Certificate2>();

    /// <summary>
    /// Gets or sets the certificate revocation mode for MDS3 certificate chain verification.
    /// </summary>
    /// <value>
    /// The <see cref="System.Security.Cryptography.X509Certificates.X509RevocationMode"/> applied during chain verification.
    /// The default value is <see cref="System.Security.Cryptography.X509Certificates.X509RevocationMode.Online"/>.
    /// </value>
    public System.Security.Cryptography.X509Certificates.X509RevocationMode RevocationMode { get; set; } =
        System.Security.Cryptography.X509Certificates.X509RevocationMode.Online;

    /// <summary>
    /// Gets or sets a value indicating whether to reject stale MDS3 BLOBs whose payload <c>nextUpdate</c> has passed.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to enforce <c>nextUpdate</c> freshness; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool EnforceFreshness { get; set; } = true;

    /// <summary>
    /// Gets or sets the maximum clock skew tolerance for certificate validity and <c>nextUpdate</c> checks.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> representing the allowed clock skew tolerance.
    /// The default value is 5 minutes.
    /// </value>
    public TimeSpan MaxClockSkew { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the maximum permitted size, in bytes, of the downloaded MDS3 JWS BLOB stream.
    /// </summary>
    /// <value>
    /// A positive integer specifying the maximum BLOB payload size in bytes (non-positive values fail validation).
    /// The default value is <c>16777216</c> (16 MiB).
    /// </value>
    public int MaxBlobSizeBytes { get; set; } = 16 * 1024 * 1024;

    /// <summary>
    /// Gets or sets a value indicating whether authenticators must hold an active FIDO certification status.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to require an active FIDO certification (rejecting unknown authenticators as well as
    /// <see cref="AuthenticatorStatus.NotFidoCertified"/> and <see cref="AuthenticatorStatus.SelfAssertionSubmitted"/>);
    /// otherwise, <see langword="false"/>. The default value is <see langword="false"/>.
    /// </value>
    public bool RequireFidoCertified { get; set; }
}
