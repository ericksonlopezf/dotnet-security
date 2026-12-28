// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.XmlDSig;

/// <summary>
/// Defines canonical W3C XML Digital Signature (XMLDSig) and Canonical XML (C14N) namespace and algorithm URIs.
/// </summary>
public static class XmlDSigConstants
{
    /// <summary>
    /// Specifies the W3C XMLDSig namespace URI (<c>http://www.w3.org/2000/09/xmldsig#</c>).
    /// </summary>
    public const string XmlDsigNamespaceUrl = "http://www.w3.org/2000/09/xmldsig#";

    /// <summary>
    /// Specifies the W3C Exclusive XML Canonicalization namespace URI (<c>http://www.w3.org/2001/10/xml-exc-c14n#</c>).
    /// </summary>
    public const string ExcC14nNamespaceUrl = "http://www.w3.org/2001/10/xml-exc-c14n#";

    /// <summary>
    /// Specifies the W3C Canonical XML 1.0 (without comments) URI.
    /// </summary>
    public const string C14nTransformUrl = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

    /// <summary>
    /// Specifies the W3C Canonical XML 1.0 (with comments) URI.
    /// </summary>
    public const string C14nWithCommentsTransformUrl = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

    /// <summary>
    /// Specifies the W3C Canonical XML 1.1 (without comments) URI.
    /// </summary>
    public const string C14n11TransformUrl = "http://www.w3.org/2006/12/xml-c14n11";

    /// <summary>
    /// Specifies the W3C Canonical XML 1.1 (with comments) URI.
    /// </summary>
    public const string C14n11WithCommentsTransformUrl = "http://www.w3.org/2006/12/xml-c14n11#WithComments";

    /// <summary>
    /// Specifies the W3C Exclusive XML Canonicalization 1.0 (without comments) URI.
    /// </summary>
    public const string ExcC14nTransformUrl = "http://www.w3.org/2001/10/xml-exc-c14n#";

    /// <summary>
    /// Specifies the W3C Exclusive XML Canonicalization 1.0 (with comments) URI.
    /// </summary>
    public const string ExcC14nWithCommentsTransformUrl = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

    /// <summary>
    /// Specifies the W3C XMLDSig Enveloped Signature transform URI.
    /// </summary>
    public const string EnvelopedSignatureTransformUrl = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

    /// <summary>
    /// Specifies the RSA-SHA256 XMLDSig signature algorithm URI.
    /// </summary>
    public const string RsaSha256Url = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    /// <summary>
    /// Specifies the RSA-SHA384 XMLDSig signature algorithm URI.
    /// </summary>
    public const string RsaSha384Url = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";

    /// <summary>
    /// Specifies the RSA-SHA512 XMLDSig signature algorithm URI.
    /// </summary>
    public const string RsaSha512Url = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

    /// <summary>
    /// Specifies the ECDSA-SHA256 XMLDSig signature algorithm URI.
    /// </summary>
    public const string EcdsaSha256Url = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

    /// <summary>
    /// Specifies the ECDSA-SHA384 XMLDSig signature algorithm URI.
    /// </summary>
    public const string EcdsaSha384Url = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

    /// <summary>
    /// Specifies the ECDSA-SHA512 XMLDSig signature algorithm URI.
    /// </summary>
    public const string EcdsaSha512Url = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";

    /// <summary>
    /// Specifies the SHA-256 digest algorithm URI.
    /// </summary>
    public const string Sha256DigestUrl = "http://www.w3.org/2001/04/xmlenc#sha256";

    /// <summary>
    /// Specifies the SHA-384 digest algorithm URI.
    /// </summary>
    public const string Sha384DigestUrl = "http://www.w3.org/2001/04/xmldsig-more#sha384";

    /// <summary>
    /// Specifies the SHA-512 digest algorithm URI.
    /// </summary>
    public const string Sha512DigestUrl = "http://www.w3.org/2001/04/xmlenc#sha512";
}
