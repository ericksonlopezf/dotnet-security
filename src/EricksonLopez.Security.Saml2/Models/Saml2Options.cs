// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Models;

using System;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Security.Saml2.Enums;

/// <summary>
/// Specifies configuration options for SAML 2.0 Service Provider operations.
/// </summary>
public sealed class Saml2Options
{
    /// <summary>
    /// Gets or sets the Service Provider Entity ID (URI).
    /// </summary>
    /// <value>
    /// The SP Entity ID URI. The default value is <c>"https://localhost/saml2/sp"</c>.
    /// </value>
    public string SpEntityId { get; set; } = "https://localhost/saml2/sp";

    /// <summary>
    /// Gets or sets the Identity Provider Entity ID (URI).
    /// </summary>
    /// <value>
    /// The expected IdP Entity ID URI. The default value is <see cref="string.Empty"/>.
    /// </value>
    public string IdpEntityId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the Identity Provider Single Sign-On (SSO) destination URL.
    /// </summary>
    /// <value>
    /// The IdP SSO endpoint URL. The default value is <see cref="string.Empty"/>.
    /// </value>
    public string IdpSingleSignOnUrl { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the Assertion Consumer Service (ACS) callback URL on this Service Provider.
    /// </summary>
    /// <value>
    /// The SP ACS endpoint URL. The default value is <c>"https://localhost/saml2/acs"</c>.
    /// </value>
    public string AssertionConsumerServiceUrl { get; set; } = "https://localhost/saml2/acs";

    /// <summary>
    /// Gets or sets the protocol binding for AuthnRequests.
    /// </summary>
    /// <value>
    /// The <see cref="Saml2Binding"/> used for outgoing authentication requests.
    /// The default value is <see cref="Saml2Binding.HttpRedirect"/>.
    /// </value>
    public Saml2Binding AuthnRequestBinding { get; set; } = Saml2Binding.HttpRedirect;

    /// <summary>
    /// Gets or sets the requested NameID format.
    /// </summary>
    /// <value>
    /// The <see cref="Saml2NameIdFormat"/> requested in AuthnRequests and advertised in SP metadata.
    /// The default value is <see cref="Saml2NameIdFormat.EmailAddress"/>.
    /// </value>
    public Saml2NameIdFormat DefaultNameIdFormat { get; set; } = Saml2NameIdFormat.EmailAddress;

    /// <summary>
    /// Gets or sets the IdP signing certificate for verifying digital signatures on responses and assertions.
    /// </summary>
    /// <value>
    /// The IdP public signing certificate, or <see langword="null"/> if not configured.
    /// The default value is <see langword="null"/>.
    /// </value>
    public X509Certificate2? IdpSigningCertificate { get; set; }

    /// <summary>
    /// Gets or sets the SP decryption certificate for decrypting <c>&lt;saml:EncryptedAssertion&gt;</c> payloads.
    /// </summary>
    /// <value>
    /// The SP certificate with an RSA private key (&gt;= 2048 bits), or <see langword="null"/> if assertion encryption is not used.
    /// The default value is <see langword="null"/>.
    /// </value>
    public X509Certificate2? SpDecryptionCertificate { get; set; }

    /// <summary>
    /// Gets or sets the SP signing certificate for signing outgoing <c>AuthnRequest</c> and <c>LogoutRequest</c> messages.
    /// </summary>
    /// <value>
    /// The SP certificate with an RSA private key (&gt;= 2048 bits), or <see langword="null"/> if outgoing signing is not used.
    /// The default value is <see langword="null"/>.
    /// </value>
    public X509Certificate2? SpSigningCertificate { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether outgoing AuthnRequests must be digitally signed.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to sign outgoing <c>AuthnRequest</c> messages when <see cref="SpSigningCertificate"/> is configured;
    /// otherwise, <see langword="false"/>. The default value is <see langword="false"/>.
    /// </value>
    public bool SignAuthnRequests { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether inbound assertions or responses must be signed.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to require valid XMLDSig signatures on inbound SAML messages; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool RequireSignedMessages { get; set; } = true;

    /// <summary>
    /// Gets or sets the allowable clock skew for assertion timestamp verification.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> specifying the clock skew tolerance around <c>NotBefore</c>, <c>NotOnOrAfter</c>, and <c>IssueInstant</c>.
    /// The default value is 5 minutes.
    /// </value>
    public TimeSpan AllowedClockSkew { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets a value indicating whether assertion conditions must strictly contain a <c>NotOnOrAfter</c> expiration attribute.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to require <c>NotOnOrAfter</c> on <c>&lt;saml:Conditions&gt;</c> and <c>&lt;saml:SubjectConfirmationData&gt;</c>
    /// per SAML 2.0 Core Section 2.5.1.2; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.
    /// </value>
    public bool RequireAssertionExpiration { get; set; } = true;

    /// <summary>
    /// Gets or sets the claim type URI used when mapping the SAML NameID.
    /// </summary>
    /// <value>
    /// The target claim type string. The default value is <c>"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"</c>.
    /// </value>
    public string NameIdClaimType { get; set; } = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";

    /// <summary>
    /// Gets or sets the Identity Provider Single Logout Service (SLS) URL.
    /// Required when initiating SP-initiated Single Logout.
    /// </summary>
    /// <value>
    /// The IdP SLS endpoint URL, or <see langword="null"/> if SLO is not configured.
    /// The default value is <see langword="null"/>.
    /// </value>
    public string? IdpSingleLogoutUrl { get; set; }

    /// <summary>
    /// Gets or sets the Service Provider Single Logout Service (SLS) callback URL where the IdP sends <c>&lt;samlp:LogoutResponse&gt;</c>.
    /// </summary>
    /// <value>
    /// The SP SLS callback URL, or <see langword="null"/> if SLO is not configured.
    /// The default value is <see langword="null"/>.
    /// </value>
    public string? SpSingleLogoutUrl { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether outgoing <c>&lt;samlp:LogoutRequest&gt;</c> and <c>&lt;samlp:LogoutResponse&gt;</c> messages must be digitally signed.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to sign outgoing SLO messages when <see cref="SpSigningCertificate"/> is configured; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool SignLogoutRequests { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether IdP-initiated SSO responses (responses without <c>InResponseTo</c>) are accepted.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit unsolicited IdP-initiated SSO (with replay cache enforcement); otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowIdpInitiatedSso { get; set; }

    /// <summary>
    /// Gets or sets the maximum age of an assertion acceptable for IdP-initiated SSO and Single Logout messages,
    /// also used as the minimum replay cache retention window.
    /// </summary>
    /// <value>
    /// A <see cref="TimeSpan"/> bounding message freshness and replay retention.
    /// The default value is 5 minutes.
    /// </value>
    public TimeSpan IdpInitiatedSsoMaxAssertionAge { get; set; } = TimeSpan.FromMinutes(5);
}
