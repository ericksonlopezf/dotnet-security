// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;

namespace EricksonLopez.Security.Cryptography.XmlDSig;

/// <summary>
/// Specifies configuration options for verifying W3C XML Digital Signatures (XMLDSig).
/// </summary>
public sealed class XmlVerificationOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether embedded certificates in <c>&lt;KeyInfo&gt;</c> must be validated against an explicit trust anchor or evaluator.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to require explicit trust validation; the default value is <see langword="true"/>.
    /// </value>
    /// <remarks>
    /// Unanchored <c>&lt;KeyInfo&gt;</c> certificates never fall back to the operating system WebPKI store,
    /// and <see cref="XmlDigitalSignatureService"/> unconditionally enforces explicit trust validation even if this property is set to <see langword="false"/>.
    /// When <c>expectedCertificate</c> is <see langword="null"/>, either <see cref="CustomTrustAnchors"/> or
    /// <see cref="CertificateTrustEvaluator"/> must always be configured.
    /// </remarks>
    public bool RequireTrustedCertificate { get; set; } = true;

    /// <summary>
    /// Gets or sets a collection of custom trusted root certificates for evaluating embedded certificates.
    /// </summary>
    /// <value>
    /// The collection of custom trust anchors. The default value is an empty list.
    /// </value>
    public IList<X509Certificate2> CustomTrustAnchors { get; set; } = new List<X509Certificate2>();

    /// <summary>
    /// Gets or sets a custom certificate trust evaluator predicate.
    /// </summary>
    /// <value>
    /// A delegate that returns <see langword="true"/> when the embedded certificate is trusted, or <see langword="null"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public Func<X509Certificate2, bool>? CertificateTrustEvaluator { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the XML digital signature must cover the root element of the document.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to reject subtree signatures that do not cover the document root; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool RequireRootElementCoverage { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether to allow documents containing multiple <c>&lt;Signature&gt;</c> elements.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit multiple <c>&lt;Signature&gt;</c> elements; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    /// <remarks>
    /// When <see langword="false"/> (the default, secure setting), XML documents with more than one
    /// <c>&lt;Signature&gt;</c> element are rejected with a validation error. This prevents XML Signature Wrapping (XSW)
    /// and signature selection ambiguity attacks where an untrusted signature wraps or precedes an authentic signature.
    /// Set to <see langword="true"/> only if multi-signature documents are explicitly expected and handled.
    /// </remarks>
    public bool AllowMultipleSignatures { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether duplicate ID attributes are permitted in the XML document.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to allow duplicate ID attributes; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    /// <remarks>
    /// When <see langword="false"/> (the default, secure setting), documents with duplicate ID attributes
    /// are rejected with a validation error to prevent XML Signature Wrapping (XSW) and element confusion attacks.
    /// </remarks>
    public bool AllowDuplicateIds { get; set; }

    /// <summary>
    /// Gets or sets the maximum number of characters allowed in the XML document when verifying raw XML strings, preventing memory exhaustion DoS attacks.
    /// </summary>
    /// <value>
    /// The maximum permitted character count. The default value is <c>10_000_000</c> characters.
    /// </value>
    public long MaxCharactersInDocument { get; set; } = 10_000_000;

    /// <summary>
    /// Gets or sets the set of allowed XMLDSig canonicalization method URIs.
    /// </summary>
    /// <value>
    /// A case-insensitive set of allowed canonicalization URIs.
    /// The default value contains W3C C14N 1.0, C14N 1.1, and Exclusive C14N 1.0 (with and without comments).
    /// </value>
    public ISet<string> AllowedCanonicalizationMethods { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        XmlDSigConstants.C14nTransformUrl,
        XmlDSigConstants.C14nWithCommentsTransformUrl,
        XmlDSigConstants.C14n11TransformUrl,
        XmlDSigConstants.C14n11WithCommentsTransformUrl,
        XmlDSigConstants.ExcC14nTransformUrl,
        XmlDSigConstants.ExcC14nWithCommentsTransformUrl,
    };

    /// <summary>
    /// Gets or sets the set of allowed XMLDSig transform algorithm URIs.
    /// Dangerous or non-XML transforms such as XSLT, XPath, and Base64 are rejected by default.
    /// </summary>
    /// <value>
    /// A case-insensitive set of allowed transform URIs.
    /// The default value contains the Enveloped Signature transform plus W3C C14N 1.0, C14N 1.1, and Exclusive C14N 1.0 (with and without comments).
    /// </value>
    public ISet<string> AllowedTransformAlgorithms { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        XmlDSigConstants.EnvelopedSignatureTransformUrl,
        XmlDSigConstants.C14nTransformUrl,
        XmlDSigConstants.C14nWithCommentsTransformUrl,
        XmlDSigConstants.C14n11TransformUrl,
        XmlDSigConstants.C14n11WithCommentsTransformUrl,
        XmlDSigConstants.ExcC14nTransformUrl,
        XmlDSigConstants.ExcC14nWithCommentsTransformUrl,
    };

    /// <summary>
    /// Gets or sets the set of allowed XMLDSig signature method URIs.
    /// Insecure algorithms like SHA-1 and MD5 are rejected by default.
    /// </summary>
    /// <value>
    /// A case-insensitive set of allowed signature method URIs.
    /// The default value contains RSA-SHA256/384/512 and ECDSA-SHA256/384/512.
    /// </value>
    public ISet<string> AllowedSignatureMethods { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
    };

    /// <summary>
    /// Gets or sets the set of allowed XMLDSig digest method URIs.
    /// Insecure algorithms like SHA-1 and MD5 are rejected by default.
    /// </summary>
    /// <value>
    /// A case-insensitive set of allowed digest method URIs.
    /// The default value contains SHA-256, SHA-384, and SHA-512.
    /// </value>
    public ISet<string> AllowedDigestMethods { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "http://www.w3.org/2001/04/xmlenc#sha256",
        "http://www.w3.org/2001/04/xmldsig-more#sha384",
        "http://www.w3.org/2001/04/xmlenc#sha512",
    };
}
