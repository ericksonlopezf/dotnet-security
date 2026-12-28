// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;

namespace EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Specifies global configuration options for the WebAuthn / FIDO2 Relying Party engine.
/// </summary>
public sealed class WebAuthnOptions
{
    /// <summary>
    /// Gets or sets the Relying Party identifier (domain name, e.g. <c>"example.com"</c> or <c>"localhost"</c>).
    /// </summary>
    /// <value>
    /// The RP ID domain string used for origin and <c>rpIdHash</c> validation. The default value is <c>"localhost"</c>.
    /// </value>
    public string RpId { get; set; } = "localhost";

    /// <summary>
    /// Gets or sets the Relying Party display name.
    /// </summary>
    /// <value>
    /// The human-palatable Relying Party name. The default value is <c>"EricksonLopez Platform"</c>.
    /// </value>
    public string RpName { get; set; } = "EricksonLopez Platform";

    /// <summary>
    /// Gets or sets the expected application origins (e.g. <c>"https://example.com"</c>, <c>"http://localhost:5000"</c>).
    /// </summary>
    /// <value>
    /// A set of permitted origins compared case-insensitively.
    /// The default value contains <c>"https://localhost"</c>, <c>"https://localhost:5001"</c>, and <c>"http://localhost:5000"</c>.
    /// </value>
    public ISet<string> AllowedOrigins { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "https://localhost",
        "https://localhost:5001",
        "http://localhost:5000"
    };

    /// <summary>
    /// Gets or sets the supported cryptographic algorithms in order of preference.
    /// </summary>
    /// <value>
    /// A list of <see cref="CoseAlgorithmIdentifier"/> values. The default value contains
    /// <see cref="CoseAlgorithmIdentifier.ES256"/>, <see cref="CoseAlgorithmIdentifier.ES384"/>,
    /// <see cref="CoseAlgorithmIdentifier.ES512"/>, and <see cref="CoseAlgorithmIdentifier.RS256"/>.
    /// </value>
    public IList<CoseAlgorithmIdentifier> SupportedAlgorithms { get; set; } = new List<CoseAlgorithmIdentifier>
    {
        CoseAlgorithmIdentifier.ES256,
        CoseAlgorithmIdentifier.ES384,
        CoseAlgorithmIdentifier.ES512,
        CoseAlgorithmIdentifier.RS256
    };

    /// <summary>
    /// Gets or sets the ceremony timeout, in milliseconds.
    /// </summary>
    /// <value>
    /// The client ceremony timeout in milliseconds. The default value is <c>60000</c>.
    /// </value>
    public ulong CeremonyTimeoutMilliseconds { get; set; } = 60000;

    /// <summary>
    /// Gets or sets the challenge length, in bytes.
    /// </summary>
    /// <value>
    /// The number of random challenge bytes generated per ceremony; must be at least <c>16</c> bytes.
    /// The default value is <c>32</c>.
    /// </value>
    public int ChallengeLengthBytes { get; set; } = 32;

    /// <summary>
    /// Gets or sets the default user verification requirement.
    /// </summary>
    /// <value>
    /// The <see cref="UserVerificationRequirement"/> value. The default value is <see cref="UserVerificationRequirement.Preferred"/>.
    /// </value>
    public UserVerificationRequirement DefaultUserVerification { get; set; } = UserVerificationRequirement.Preferred;

    /// <summary>
    /// Gets or sets the default resident key requirement.
    /// </summary>
    /// <value>
    /// The <see cref="ResidentKeyRequirement"/> value. The default value is <see cref="ResidentKeyRequirement.Preferred"/>.
    /// </value>
    public ResidentKeyRequirement DefaultResidentKey { get; set; } = ResidentKeyRequirement.Preferred;

    /// <summary>
    /// Gets or sets a value indicating whether cross-origin requests in <c>clientDataJSON</c> are permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit cross-origin ceremonies; otherwise, <see langword="false"/> per W3C WebAuthn Level 3 §7.1 / §7.2.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowCrossOrigin { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether untrusted or self-signed attestation certificates are accepted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to bypass attestation certificate trust chain validation; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowUntrustedAttestation { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether <c>"none"</c> attestation is permitted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to allow privacy-preserving <c>"none"</c> attestation; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool AllowNoneAttestation { get; set; } = true;

    /// <summary>
    /// Gets or sets trusted root certificates for validating attestation statement <c>x5c</c> chains.
    /// </summary>
    /// <value>
    /// A collection of trusted <see cref="System.Security.Cryptography.X509Certificates.X509Certificate2"/> root anchors.
    /// The default value is an empty list.
    /// </value>
    public ICollection<System.Security.Cryptography.X509Certificates.X509Certificate2> AttestationRootCertificates { get; set; } =
        new List<System.Security.Cryptography.X509Certificates.X509Certificate2>();

    /// <summary>
    /// Gets or sets the time provider used for attestation certificate validity and SafetyNet timestamp checks.
    /// </summary>
    /// <value>
    /// The <see cref="System.TimeProvider"/> instance used for temporal checks. The default value is <see cref="TimeProvider.System"/>.
    /// </value>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>
    /// Gets or sets the maximum permitted age for Android SafetyNet JWS <c>timestampMs</c> claims.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> bounding SafetyNet attestation freshness. The default value is 5 minutes.
    /// </value>
    public TimeSpan SafetyNetMaxAge { get; set; } = TimeSpan.FromMinutes(5);
}
