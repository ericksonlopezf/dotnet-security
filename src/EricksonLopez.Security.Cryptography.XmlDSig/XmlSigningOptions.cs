// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;

namespace EricksonLopez.Security.Cryptography.XmlDSig;

/// <summary>
/// Specifies configuration options for W3C XML Digital Signature (XMLDSig) generation.
/// </summary>
public sealed class XmlSigningOptions
{
    // XML-003/XML-004 fix: Allowlists of approved algorithm URIs. Callers cannot specify arbitrary URIs
    // that might enable weak algorithms (SHA-1, MD5) or dangerous transforms (XPath exfiltration).

    /// <summary>
    /// Gets the set of permitted canonicalization method URIs.
    /// Attempts to set a URI not in this list will throw <see cref="ArgumentException"/>.
    /// </summary>
    public static readonly IReadOnlySet<string> AllowedCanonicalizationMethods = new HashSet<string>(StringComparer.Ordinal)
    {
        XmlDSigConstants.C14nTransformUrl,
        XmlDSigConstants.C14nWithCommentsTransformUrl,
        XmlDSigConstants.C14n11TransformUrl,
        XmlDSigConstants.C14n11WithCommentsTransformUrl,
        XmlDSigConstants.ExcC14nTransformUrl,
        XmlDSigConstants.ExcC14nWithCommentsTransformUrl,
    };

    /// <summary>
    /// Gets the set of permitted signature method algorithm URIs.
    /// Attempts to set a URI not in this list will throw <see cref="ArgumentException"/>.
    /// SHA-1 based methods are intentionally excluded.
    /// </summary>
    public static readonly IReadOnlySet<string> AllowedSignatureMethods = new HashSet<string>(StringComparer.Ordinal)
    {
        XmlDSigConstants.RsaSha256Url,
        XmlDSigConstants.RsaSha384Url,
        XmlDSigConstants.RsaSha512Url,
        XmlDSigConstants.EcdsaSha256Url,
        XmlDSigConstants.EcdsaSha384Url,
        XmlDSigConstants.EcdsaSha512Url,
    };

    /// <summary>
    /// Gets the set of permitted digest method algorithm URIs.
    /// Attempts to set a URI not in this list will throw <see cref="ArgumentException"/>.
    /// SHA-1 and MD5 digests are intentionally excluded.
    /// </summary>
    public static readonly IReadOnlySet<string> AllowedDigestMethods = new HashSet<string>(StringComparer.Ordinal)
    {
        XmlDSigConstants.Sha256DigestUrl,
        XmlDSigConstants.Sha384DigestUrl,
        XmlDSigConstants.Sha512DigestUrl,
    };

    private string _canonicalizationMethod = XmlDSigConstants.C14nTransformUrl;
    private string _signatureMethod = XmlDSigConstants.RsaSha256Url;
    private string _digestMethod = XmlDSigConstants.Sha256DigestUrl;

    /// <summary>
    /// Gets or sets the URI of the canonicalization method algorithm.
    /// </summary>
    /// <value>
    /// A URI contained in <see cref="AllowedCanonicalizationMethods"/>.
    /// The default value is <see cref="XmlDSigConstants.C14nTransformUrl"/> (<c>http://www.w3.org/TR/2001/REC-xml-c14n-20010315</c>).
    /// </value>
    /// <exception cref="ArgumentException">The specified URI is not in <see cref="AllowedCanonicalizationMethods"/>.</exception>
    public string CanonicalizationMethod
    {
        get => _canonicalizationMethod;
        set
        {
            // XML-003 fix: validate against allowlist to prevent dangerous transforms like XPath.
            if (!AllowedCanonicalizationMethods.Contains(value))
            {
                throw new ArgumentException(
                    $"Canonicalization method '{value}' is not in the list of approved algorithms. " +
                    $"Use one of: {string.Join(", ", AllowedCanonicalizationMethods)}",
                    nameof(value));
            }
            _canonicalizationMethod = value;
        }
    }

    /// <summary>
    /// Gets or sets the URI of the signature method algorithm.
    /// SHA-1 based methods are not permitted.
    /// </summary>
    /// <value>
    /// A URI contained in <see cref="AllowedSignatureMethods"/>.
    /// The default value is <see cref="XmlDSigConstants.RsaSha256Url"/> (<c>http://www.w3.org/2001/04/xmldsig-more#rsa-sha256</c>).
    /// </value>
    /// <exception cref="ArgumentException">The specified URI is not in <see cref="AllowedSignatureMethods"/>.</exception>
    public string SignatureMethod
    {
        get => _signatureMethod;
        set
        {
            // XML-004 fix: validate against allowlist to prevent weak signature methods (e.g., RSA-SHA1).
            if (!AllowedSignatureMethods.Contains(value))
            {
                throw new ArgumentException(
                    $"Signature method '{value}' is not in the list of approved algorithms. " +
                    $"Weak methods (e.g., RSA-SHA1) are not permitted. " +
                    $"Use one of: {string.Join(", ", AllowedSignatureMethods)}",
                    nameof(value));
            }
            _signatureMethod = value;
        }
    }

    /// <summary>
    /// Gets or sets the URI of the reference digest method algorithm.
    /// SHA-1 and MD5 digests are not permitted.
    /// </summary>
    /// <value>
    /// A URI contained in <see cref="AllowedDigestMethods"/>.
    /// The default value is <see cref="XmlDSigConstants.Sha256DigestUrl"/> (<c>http://www.w3.org/2001/04/xmlenc#sha256</c>).
    /// </value>
    /// <exception cref="ArgumentException">The specified URI is not in <see cref="AllowedDigestMethods"/>.</exception>
    public string DigestMethod
    {
        get => _digestMethod;
        set
        {
            if (!AllowedDigestMethods.Contains(value))
            {
                throw new ArgumentException(
                    $"Digest method '{value}' is not in the list of approved algorithms. " +
                    $"Use one of: {string.Join(", ", AllowedDigestMethods)}",
                    nameof(value));
            }
            _digestMethod = value;
        }
    }

    /// <summary>
    /// Gets or sets the reference URI pointing to the signed element.
    /// </summary>
    /// <value>
    /// An empty string (<c>""</c>) to cover the entire document or a fragment identifier (<c>"#elementId"</c>).
    /// The default value is <see cref="string.Empty"/>.
    /// </value>
    public string ReferenceUri { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether to embed the public X.509 certificate in the <c>&lt;KeyInfo&gt;</c> element.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to embed the certificate in <c>&lt;KeyInfo&gt;</c>; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool IncludeKeyInfo { get; set; } = true;

    /// <summary>
    /// Gets or sets the maximum number of characters allowed in the XML document when signing raw XML strings, preventing memory exhaustion DoS attacks.
    /// </summary>
    /// <value>
    /// The maximum permitted character count. The default value is <c>10_000_000</c> characters.
    /// </value>
    public long MaxCharactersInDocument { get; set; } = 10_000_000;
}
