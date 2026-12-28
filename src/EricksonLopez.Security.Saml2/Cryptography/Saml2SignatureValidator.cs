// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Cryptography;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.Models;
using EricksonLopez.Security.Saml2.Xsw;
using Result = global::EricksonLopez.Result.Result;

/// <summary>
/// Validates and signs SAML 2.0 XML messages using strict XMLDSig rules and XPath-free ID resolution.
/// </summary>
public sealed class Saml2SignatureValidator : ISaml2SignatureValidator
{
    private const string XmlDSigNamespace = "http://www.w3.org/2000/09/xmldsig#";
    private const int MinimumRsaKeySizeBits = 2048;

    private static readonly HashSet<string> AllowedCanonicalizationMethods = new(StringComparer.Ordinal)
    {
        SignedXml.XmlDsigExcC14NTransformUrl,
        SignedXml.XmlDsigExcC14NWithCommentsTransformUrl,
        SignedXml.XmlDsigC14NTransformUrl,
        SignedXml.XmlDsigC14NWithCommentsTransformUrl,
    };

    private static readonly HashSet<string> AllowedSignatureMethods = new(StringComparer.Ordinal)
    {
        SignedXml.XmlDsigRSASHA256Url,
        SignedXml.XmlDsigRSASHA384Url,
        SignedXml.XmlDsigRSASHA512Url,
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
    };

    private static readonly HashSet<string> AllowedDigestMethods = new(StringComparer.Ordinal)
    {
        SignedXml.XmlDsigSHA256Url,
        SignedXml.XmlDsigSHA384Url,
        SignedXml.XmlDsigSHA512Url,
    };

    private static readonly HashSet<string> AllowedTransforms = new(StringComparer.Ordinal)
    {
        SignedXml.XmlDsigEnvelopedSignatureTransformUrl,
        SignedXml.XmlDsigExcC14NTransformUrl,
        SignedXml.XmlDsigExcC14NWithCommentsTransformUrl,
        SignedXml.XmlDsigC14NTransformUrl,
        SignedXml.XmlDsigC14NWithCommentsTransformUrl,
    };

    /// <inheritdoc />
    public Result VerifySignature(XmlElement element, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(element);
        ArgumentNullException.ThrowIfNull(certificate);

        try
        {
            var ownerDoc = element.OwnerDocument!;
            ownerDoc.XmlResolver = null;

            // 1. Locate direct child <ds:Signature> element (reject 0 or multiple signatures on the target element)
            XmlElement? signatureElement = null;
            int directSignatureCount = 0;
            foreach (XmlNode child in element.ChildNodes)
            {
                if (child is XmlElement childElem &&
                    string.Equals(childElem.LocalName, "Signature", StringComparison.Ordinal) &&
                    string.Equals(childElem.NamespaceURI, XmlDSigNamespace, StringComparison.Ordinal))
                {
                    directSignatureCount++;
                    signatureElement = childElem;
                }
            }

            if (directSignatureCount == 0 || signatureElement is null)
            {
                return Result.Failure(SecurityError.InvalidToken("No XMLDSig <ds:Signature> element found in the target element."));
            }

            if (directSignatureCount > 1)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    "Target SAML element contains multiple XMLDSig <ds:Signature> elements."));
            }

            // 2. Extract target element ID across ID/Id/id attributes (reject multiple ID attributes on one element)
            if (!Saml2XswValidator.TryGetSingleElementId(element, out var targetId, out var idError))
            {
                return Result.Failure(idError!);
            }

            if (string.IsNullOrEmpty(targetId))
            {
                return Result.Failure(SecurityError.InvalidToken("Target element does not contain a valid non-empty 'ID' attribute."));
            }

            if (!Saml2RequestId.IsValidXmlNcName(targetId))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    "Target element ID is not a valid XML NCName."));
            }

            // 3. Enforce global case-insensitive ID uniqueness across the entire DOM without XPath interpolation
            var globalIdResult = Saml2XswValidator.ValidateGlobalUniqueIds(ownerDoc, out var resolvedTargetForId, targetId);
            if (globalIdResult.IsFailure)
            {
                return globalIdResult;
            }

            // Pre-validate <CanonicalizationMethod> and <SignatureMethod> on raw XML BEFORE SignedXml.LoadXml
            // calls CryptoConfig.CreateFromName on untrusted algorithm URIs.
            XmlElement? rawSignedInfo = null;
            foreach (XmlNode sigChild in signatureElement.ChildNodes)
            {
                if (sigChild is XmlElement childEl &&
                    string.Equals(childEl.LocalName, "SignedInfo", StringComparison.Ordinal) &&
                    string.Equals(childEl.NamespaceURI, XmlDSigNamespace, StringComparison.Ordinal))
                {
                    rawSignedInfo = childEl;
                    break;
                }
            }

            if (rawSignedInfo is not null)
            {
                foreach (XmlNode siChild in rawSignedInfo.ChildNodes)
                {
                    if (siChild is XmlElement siEl && string.Equals(siEl.NamespaceURI, XmlDSigNamespace, StringComparison.Ordinal))
                    {
                        if (string.Equals(siEl.LocalName, "CanonicalizationMethod", StringComparison.Ordinal))
                        {
                            var rawC14n = siEl.GetAttribute("Algorithm");
                            if (string.IsNullOrEmpty(rawC14n) || !AllowedCanonicalizationMethods.Contains(rawC14n))
                            {
                                return Result.Failure(SecurityError.SecurityPolicyViolation(
                                    "SAML.Signature",
                                    $"Canonicalization algorithm '{rawC14n}' is not permitted by SAML signature policy."));
                            }
                        }
                        else if (string.Equals(siEl.LocalName, "SignatureMethod", StringComparison.Ordinal))
                        {
                            var rawSig = siEl.GetAttribute("Algorithm");
                            if (string.IsNullOrEmpty(rawSig) || !AllowedSignatureMethods.Contains(rawSig))
                            {
                                return Result.Failure(SecurityError.SecurityPolicyViolation(
                                    "SAML.Signature",
                                    $"Signature algorithm '{rawSig}' is not permitted by SAML signature policy."));
                            }
                        }
                    }
                }
            }

            var signedXml = new StrictSamlSignedXml(ownerDoc);
            signedXml.LoadXml(signatureElement);

            if (signedXml.SignedInfo is null || signedXml.SignedInfo.References.Count == 0)
            {
                return Result.Failure(SecurityError.InvalidToken("XMLDSig signature contains no signed references."));
            }

            if (signedXml.SignedInfo.References.Count != 1)
            {
                return Result.Failure(SecurityError.InvalidToken("XMLDSig must contain exactly one Reference element."));
            }

            var c14nMethod = signedXml.SignedInfo.CanonicalizationMethod;
            if (string.IsNullOrEmpty(c14nMethod) || !AllowedCanonicalizationMethods.Contains(c14nMethod))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    $"Canonicalization algorithm '{c14nMethod}' is not permitted by SAML signature policy."));
            }

            var sigMethod = signedXml.SignedInfo.SignatureMethod;
            if (string.IsNullOrEmpty(sigMethod) || !AllowedSignatureMethods.Contains(sigMethod))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    $"Signature algorithm '{sigMethod}' is not permitted by SAML signature policy."));
            }

            var reference = (Reference)signedXml.SignedInfo.References[0]!;
            var expectedUri = "#" + targetId;
            if (!string.Equals(reference.Uri, expectedUri, StringComparison.Ordinal))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    $"Signature reference URI '{reference.Uri}' does not match element ID '{targetId}'."));
            }

            if (string.IsNullOrEmpty(reference.DigestMethod) || !AllowedDigestMethods.Contains(reference.DigestMethod))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    $"Digest algorithm '{reference.DigestMethod}' is not permitted by SAML signature policy."));
            }

            // 4. Enforce strict transform allowlist and require enveloped-signature transform
            var rawTransformNodes = signatureElement.GetElementsByTagName("Transform", XmlDSigNamespace);
            foreach (XmlNode tNode in rawTransformNodes)
            {
                if (tNode is XmlElement tElem)
                {
                    var algAttr = tElem.GetAttribute("Algorithm");
                    if (string.IsNullOrEmpty(algAttr) || !AllowedTransforms.Contains(algAttr))
                    {
                        return Result.Failure(SecurityError.SecurityPolicyViolation(
                            "SAML.Signature",
                            $"XML transform algorithm '{algAttr}' is not permitted by SAML signature policy."));
                    }
                }
            }

            bool hasEnvelopedTransform = false;
            int transformCount = 0;
            if (reference.TransformChain is not null)
            {
                foreach (Transform transform in reference.TransformChain)
                {
                    transformCount++;
                    if (string.IsNullOrEmpty(transform.Algorithm) || !AllowedTransforms.Contains(transform.Algorithm))
                    {
                        return Result.Failure(SecurityError.SecurityPolicyViolation(
                            "SAML.Signature",
                            $"XML transform algorithm '{transform.Algorithm}' is not permitted by SAML signature policy."));
                    }

                    if (string.Equals(transform.Algorithm, SignedXml.XmlDsigEnvelopedSignatureTransformUrl, StringComparison.Ordinal))
                    {
                        hasEnvelopedTransform = true;
                    }
                }
            }

            if (!hasEnvelopedTransform || transformCount > 2)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    "SAML enveloped XMLDSig signature must include the enveloped-signature transform and at most one canonicalization transform."));
            }

            // 5. Confirm unique DOM binding between targetId and target element
            var strictResolved = signedXml.GetIdElement(ownerDoc, targetId);
            if (resolvedTargetForId is null ||
                !ReferenceEquals(resolvedTargetForId, element) ||
                !ReferenceEquals(strictResolved, element))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Signature",
                    $"Target element ID '{targetId}' is not uniquely bound to the target element."));
            }

            // 6. Verify cryptographic signature with strongly typed public key matching SignatureMethod
            bool isEcdsa = sigMethod.Contains("ecdsa-", StringComparison.Ordinal);
            bool isValid;
            if (isEcdsa)
            {
                using var ecdsaKey = certificate.GetECDsaPublicKey();
                if (ecdsaKey is null)
                {
                    return Result.Failure(SecurityError.InvalidKey("Certificate does not contain an ECDSA public key matching the XMLDSig signature algorithm."));
                }

                isValid = signedXml.CheckSignature(ecdsaKey);
            }
            else
            {
                using var rsaKey = certificate.GetRSAPublicKey();
                if (rsaKey is null || rsaKey.KeySize < MinimumRsaKeySizeBits)
                {
                    return Result.Failure(SecurityError.InvalidKey($"Certificate does not contain a valid >= {MinimumRsaKeySizeBits}-bit RSA public key."));
                }

                isValid = signedXml.CheckSignature(rsaKey);
            }

            return isValid
                ? Result.Success()
                : Result.Failure(SecurityError.DecryptionFailed("XMLDSig signature verification failed with provided certificate."));
        }
        catch (Exception ex)
        {
            return Result.Failure(SecurityError.DecryptionFailed($"XMLDSig signature evaluation error: {ex.Message}"));
        }
    }

    /// <inheritdoc />
    public Result SignElement(XmlElement element, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(element);
        ArgumentNullException.ThrowIfNull(certificate);

        if (!certificate.HasPrivateKey)
        {
            return Result.Failure(SecurityError.InvalidKey("Certificate does not contain a private key for signing."));
        }

        try
        {
            var targetId = element.GetAttribute("ID");
            if (string.IsNullOrEmpty(targetId))
            {
                targetId = Saml2RequestId.Create().Value;
                element.SetAttribute("ID", targetId);
            }

            using var rsaKey = certificate.GetRSAPrivateKey();
            if (rsaKey is null)
            {
                return Result.Failure(SecurityError.InvalidKey("Could not extract RSA private key from certificate."));
            }

            if (rsaKey.KeySize < MinimumRsaKeySizeBits)
            {
                return Result.Failure(SecurityError.InvalidKey($"RSA signing key must be at least {MinimumRsaKeySizeBits} bits."));
            }

            var ownerDoc = element.OwnerDocument!;
            ownerDoc.XmlResolver = null;
            var signedXml = new StrictSamlSignedXml(ownerDoc)
            {
                SigningKey = rsaKey,
            };

            signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
            signedXml.SignedInfo!.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;

            var reference = new Reference
            {
                Uri = "#" + targetId,
            };
            reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
            reference.AddTransform(new XmlDsigExcC14NTransform());
            reference.DigestMethod = SignedXml.XmlDsigSHA256Url;

            signedXml.AddReference(reference);

            var keyInfo = new KeyInfo();
            keyInfo.AddClause(new KeyInfoX509Data(certificate));
            signedXml.KeyInfo = keyInfo;

            signedXml.ComputeSignature();
            var xmlDigitalSignature = signedXml.GetXml();

            // Append signature after <saml:Issuer> if present, or as last child
            XmlElement? issuerNode = null;
            foreach (XmlNode child in element.ChildNodes)
            {
                if (child is XmlElement childElem && string.Equals(childElem.LocalName, "Issuer", StringComparison.Ordinal))
                {
                    issuerNode = childElem;
                    break;
                }
            }

            if (issuerNode is not null && issuerNode.NextSibling is not null)
            {
                element.InsertAfter(ownerDoc.ImportNode(xmlDigitalSignature, true), issuerNode);
            }
            else
            {
                element.AppendChild(ownerDoc.ImportNode(xmlDigitalSignature, true));
            }

            return Result.Success();
        }
        catch (Exception ex)
        {
            return Result.Failure(SecurityError.EncryptionFailed($"Failed to sign XML element: {ex.Message}"));
        }
    }

    private sealed class StrictSamlSignedXml : SignedXml
    {
        public StrictSamlSignedXml(XmlDocument document)
            : base(document)
        {
            Resolver = null!;
        }

        public override XmlElement? GetIdElement(XmlDocument? document, string idValue)
        {
            if (document is null || !Saml2RequestId.IsValidXmlNcName(idValue))
            {
                return null;
            }

            var uniqueCheck = Saml2XswValidator.ValidateGlobalUniqueIds(document, out var match, idValue);
            if (uniqueCheck.IsFailure)
            {
                throw new CryptographicException(uniqueCheck.Error.Description);
            }

            return match;
        }
    }
}
