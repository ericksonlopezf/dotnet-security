// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.XmlDSig;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using EricksonLopez.Result;

/// <summary>
/// Provides Native AOT-compatible W3C XML Digital Signature (XMLDSig) generation and verification operations
/// without <c>SignedXml</c> or runtime reflection.
/// </summary>
public sealed class XmlDigitalSignatureService : IXmlDigitalSigner, IXmlDigitalSignatureVerifier
{
    private const int MinimumRsaKeySizeBits = 2048;

    /// <summary>
    /// Gets the default shared singleton instance of <see cref="XmlDigitalSignatureService"/>.
    /// </summary>
    public static readonly XmlDigitalSignatureService Instance = new();

    /// <inheritdoc />
    public Result<string> SignXml(string xmlContent, X509Certificate2 certificate, XmlSigningOptions? options = null)
    {
        if (string.IsNullOrWhiteSpace(xmlContent))
        {
            return Error.Validation("XmlDigitalSignatureService.EmptyXml", "XML content cannot be null or empty.");
        }

        ArgumentNullException.ThrowIfNull(certificate);

        try
        {
            var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
            using var stringReader = new StringReader(xmlContent);
            using var xmlReader = XmlReader.Create(stringReader, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = options?.MaxCharactersInDocument ?? 10_000_000,
            });
            doc.Load(xmlReader);

            var signResult = SignXml(doc, certificate, options);
            if (signResult.IsFailure)
            {
                return signResult.Error;
            }

            return Result<string>.Success(doc.OuterXml);
        }
        catch (Exception ex)
        {
            return Error.Failure("XmlDigitalSignatureService.SignXmlFailed", $"XML signing failed: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public Result<XmlDocument> SignXml(XmlDocument document, X509Certificate2 certificate, XmlSigningOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(certificate);

        document.XmlResolver = null;
        if (document.DocumentElement is null)
        {
            return Error.Validation("XmlDigitalSignatureService.EmptyDocument", "XML document has no root element.");
        }

        options ??= new XmlSigningOptions();
        bool isEcdsaMethod = options.SignatureMethod.Contains("ecdsa-", StringComparison.OrdinalIgnoreCase);

        using RSA? rsaKey = isEcdsaMethod ? null : certificate.GetRSAPrivateKey();
        using ECDsa? ecdsaKey = isEcdsaMethod ? certificate.GetECDsaPrivateKey() : null;

        if (isEcdsaMethod)
        {
            if (ecdsaKey is null)
            {
                return Error.Forbidden("XmlDigitalSignatureService.NoPrivateKey", "The certificate does not contain an accessible ECDSA private key.");
            }
        }
        else
        {
            if (rsaKey is null)
            {
                return Error.Forbidden("XmlDigitalSignatureService.NoPrivateKey", "The certificate does not contain an accessible RSA private key.");
            }

            if (rsaKey.KeySize < MinimumRsaKeySizeBits)
            {
                return Error.Validation("XmlDigitalSignatureService.WeakKey", $"RSA signing key must be at least {MinimumRsaKeySizeBits} bits.");
            }
        }

        XmlElement? appendedSignature = null;
        try
        {
            XmlElement? targetElement;
            if (string.IsNullOrEmpty(options.ReferenceUri))
            {
                targetElement = document.DocumentElement;
            }
            else if (options.ReferenceUri.StartsWith('#'))
            {
                targetElement = FindElementByIdSafe(document, options.ReferenceUri.Substring(1));
                if (targetElement is null)
                {
                    return Error.Failure(
                        "XmlDigitalSignatureService.ComputationFailed",
                        $"Failed to compute XML signature: reference target '{options.ReferenceUri}' does not exist in the document.");
                }
            }
            else
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.ExternalReferenceNotAllowed",
                    "External or non-fragment XML signature reference URIs are not permitted.");
            }

            // Use the configured C14N algorithm for reference canonicalization (defaulting to C14N 1.0)
            string refC14nAlgorithm = options.CanonicalizationMethod;
            byte[] targetBytes = CanonicalXmlSerializer.Canonicalize(targetElement, refC14nAlgorithm);
            byte[] digestBytes = ComputeDigest(options.DigestMethod, targetBytes);
            string digestBase64 = Convert.ToBase64String(digestBytes);

            var signatureElem = document.CreateElement("Signature", XmlDSigConstants.XmlDsigNamespaceUrl);
            signatureElem.SetAttribute("xmlns", XmlDSigConstants.XmlDsigNamespaceUrl);
            var signedInfoElem = document.CreateElement("SignedInfo", XmlDSigConstants.XmlDsigNamespaceUrl);

            var c14nElem = document.CreateElement("CanonicalizationMethod", XmlDSigConstants.XmlDsigNamespaceUrl);
            c14nElem.SetAttribute("Algorithm", options.CanonicalizationMethod);
            signedInfoElem.AppendChild(c14nElem);

            var sigMethodElem = document.CreateElement("SignatureMethod", XmlDSigConstants.XmlDsigNamespaceUrl);
            sigMethodElem.SetAttribute("Algorithm", options.SignatureMethod);
            signedInfoElem.AppendChild(sigMethodElem);

            var referenceElem = document.CreateElement("Reference", XmlDSigConstants.XmlDsigNamespaceUrl);
            referenceElem.SetAttribute("URI", options.ReferenceUri);

            var transformsElem = document.CreateElement("Transforms", XmlDSigConstants.XmlDsigNamespaceUrl);
            var envelopedTransformElem = document.CreateElement("Transform", XmlDSigConstants.XmlDsigNamespaceUrl);
            envelopedTransformElem.SetAttribute("Algorithm", XmlDSigConstants.EnvelopedSignatureTransformUrl);
            transformsElem.AppendChild(envelopedTransformElem);

            var c14nTransformElem = document.CreateElement("Transform", XmlDSigConstants.XmlDsigNamespaceUrl);
            c14nTransformElem.SetAttribute("Algorithm", refC14nAlgorithm);
            transformsElem.AppendChild(c14nTransformElem);
            referenceElem.AppendChild(transformsElem);

            var digestMethodElem = document.CreateElement("DigestMethod", XmlDSigConstants.XmlDsigNamespaceUrl);
            digestMethodElem.SetAttribute("Algorithm", options.DigestMethod);
            referenceElem.AppendChild(digestMethodElem);

            var digestValueElem = document.CreateElement("DigestValue", XmlDSigConstants.XmlDsigNamespaceUrl);
            digestValueElem.InnerText = digestBase64;
            referenceElem.AppendChild(digestValueElem);

            signedInfoElem.AppendChild(referenceElem);
            signatureElem.AppendChild(signedInfoElem);

            var sigValueElem = document.CreateElement("SignatureValue", XmlDSigConstants.XmlDsigNamespaceUrl);
            signatureElem.AppendChild(sigValueElem);

            if (options.IncludeKeyInfo)
            {
                var keyInfoElem = document.CreateElement("KeyInfo", XmlDSigConstants.XmlDsigNamespaceUrl);
                var x509DataElem = document.CreateElement("X509Data", XmlDSigConstants.XmlDsigNamespaceUrl);
                var x509CertElem = document.CreateElement("X509Certificate", XmlDSigConstants.XmlDsigNamespaceUrl);
                x509CertElem.InnerText = Convert.ToBase64String(certificate.RawData);
                x509DataElem.AppendChild(x509CertElem);
                keyInfoElem.AppendChild(x509DataElem);
                signatureElem.AppendChild(keyInfoElem);
            }

            // Append before canonicalizing <SignedInfo> so ancestor namespaces are accurately reflected
            document.DocumentElement.AppendChild(signatureElem);
            appendedSignature = signatureElem;

            byte[] signedInfoBytes = CanonicalXmlSerializer.Canonicalize(signedInfoElem, options.CanonicalizationMethod);
            byte[] signatureBytes = SignData(options.SignatureMethod, signedInfoBytes, rsaKey, ecdsaKey);
            sigValueElem.InnerText = Convert.ToBase64String(signatureBytes);

            return Result<XmlDocument>.Success(document);
        }
        catch (Exception ex)
        {
            if (appendedSignature is not null && appendedSignature.ParentNode is not null)
            {
                appendedSignature.ParentNode.RemoveChild(appendedSignature);
            }

            return Error.Failure("XmlDigitalSignatureService.ComputationFailed", $"Failed to compute XML signature: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public Result<bool> VerifyXml(string xmlContent, X509Certificate2? expectedCertificate = null) =>
        VerifyXml(xmlContent, expectedCertificate, options: null);

    /// <inheritdoc />
    public Result<bool> VerifyXml(string xmlContent, X509Certificate2? expectedCertificate, XmlVerificationOptions? options)
    {
        if (string.IsNullOrWhiteSpace(xmlContent))
        {
            return Error.Validation("XmlDigitalSignatureService.EmptyXml", "XML content cannot be null or empty.");
        }

        try
        {
            var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
            using var stringReader = new StringReader(xmlContent);
            using var xmlReader = XmlReader.Create(stringReader, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = options?.MaxCharactersInDocument ?? 10_000_000,
            });
            doc.Load(xmlReader);

            return VerifyXml(doc, expectedCertificate, options);
        }
        catch (Exception ex)
        {
            return Error.Failure("XmlDigitalSignatureService.VerifyXmlFailed", $"XML verification failed: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public Result<bool> VerifyXml(XmlDocument document, X509Certificate2? expectedCertificate = null) =>
        VerifyXml(document, expectedCertificate, options: null);

    /// <inheritdoc />
    public Result<bool> VerifyXml(XmlDocument document, X509Certificate2? expectedCertificate, XmlVerificationOptions? options)
    {
        var extractResult = VerifyAndExtractSignedElement(document, expectedCertificate, options);
        if (extractResult.IsFailure)
        {
            return extractResult.Error;
        }

        if (expectedCertificate is null)
        {
            extractResult.Value.SigningCertificate?.Dispose();
        }

        return Result<bool>.Success(extractResult.Value.IsValid);
    }

    /// <inheritdoc />
    public Result<XmlVerificationResult> VerifyAndExtractSignedElement(
        XmlDocument document,
        X509Certificate2? expectedCertificate = null,
        XmlVerificationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        document.XmlResolver = null;

        var signatureNodes = document.GetElementsByTagName("Signature", XmlDSigConstants.XmlDsigNamespaceUrl);
        if (signatureNodes.Count == 0)
        {
            return Error.NotFound("XmlDigitalSignatureService.SignatureNotFound", "No <Signature> element found in the document.");
        }

        var opt = options ?? new XmlVerificationOptions();
        if (signatureNodes.Count > 1 && !opt.AllowMultipleSignatures)
        {
            return Error.Validation(
                "XmlDigitalSignatureService.MultipleSignaturesNotAllowed",
                $"Found {signatureNodes.Count} <Signature> elements in XML document. Multiple signatures are rejected by default to prevent signature ambiguity attacks.");
        }

        try
        {
            if (!opt.AllowDuplicateIds)
            {
                var duplicateCheck = ValidateUniqueIdsBounded(document);
                if (duplicateCheck.IsFailure)
                {
                    return duplicateCheck.Error;
                }
            }

            var sigElem = (XmlElement)signatureNodes[0]!;

            if (opt.AllowedTransformAlgorithms is not null)
            {
                var transformNodes = sigElem.GetElementsByTagName("Transform", XmlDSigConstants.XmlDsigNamespaceUrl);
                foreach (XmlNode tNode in transformNodes)
                {
                    if (tNode is XmlElement tElem)
                    {
                        var alg = tElem.GetAttribute("Algorithm");
                        if (string.IsNullOrEmpty(alg) || !opt.AllowedTransformAlgorithms.Contains(alg))
                        {
                            return Error.Validation(
                                "XmlDigitalSignatureService.DisallowedTransform",
                                $"XML transform algorithm '{alg}' is not permitted by verification policy.");
                        }
                    }
                }
            }

            // 1. Pre-validate <SignedInfo>, <CanonicalizationMethod>, and <SignatureMethod> before decoding untrusted Base64
            XmlElement? signedInfoElem = FindDirectDsigChild(sigElem, "SignedInfo");
            if (signedInfoElem is null)
            {
                return Error.Forbidden("XmlDigitalSignatureService.InvalidSignature", "The XML digital signature is missing SignedInfo.");
            }

            XmlElement? c14nElem = FindDirectDsigChild(signedInfoElem, "CanonicalizationMethod");
            XmlElement? sigMethodElem = FindDirectDsigChild(signedInfoElem, "SignatureMethod");

            var rawC14nAlg = c14nElem?.GetAttribute("Algorithm");
            if (string.IsNullOrEmpty(rawC14nAlg) ||
                !CanonicalXmlSerializer.IsSupportedAlgorithm(rawC14nAlg) ||
                (opt.AllowedCanonicalizationMethods is not null && !opt.AllowedCanonicalizationMethods.Contains(rawC14nAlg)))
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.DisallowedCanonicalizationMethod",
                    $"Canonicalization algorithm '{rawC14nAlg}' is not permitted by verification policy.");
            }

            var rawSigAlg = sigMethodElem?.GetAttribute("Algorithm");
            if (string.IsNullOrEmpty(rawSigAlg) ||
                !IsSupportedSignatureAlgorithm(rawSigAlg) ||
                opt.AllowedSignatureMethods is null ||
                !opt.AllowedSignatureMethods.Contains(rawSigAlg))
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.DisallowedSignatureMethod",
                    $"Signature algorithm '{rawSigAlg}' is not permitted by verification policy.");
            }

            // Defense-in-depth re-check against mutable/TOCTOU policy sets
            if (opt.AllowedCanonicalizationMethods is not null && !opt.AllowedCanonicalizationMethods.Contains(rawC14nAlg))
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.DisallowedCanonicalizationMethod",
                    $"Canonicalization algorithm '{rawC14nAlg}' is not permitted by verification policy.");
            }

            if (!opt.AllowedSignatureMethods.Contains(rawSigAlg))
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.DisallowedSignatureMethod",
                    $"Signature algorithm '{rawSigAlg}' is not permitted by verification policy.");
            }

            // 2. Enforce single <Reference>
            var referenceElems = FindDirectDsigChildren(signedInfoElem, "Reference");
            if (referenceElems.Count == 0)
            {
                return Error.Forbidden("XmlDigitalSignatureService.InvalidSignature", "The XML digital signature contains no Reference elements.");
            }

            if (referenceElems.Count != 1)
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.MultipleReferencesNotAllowed",
                    $"Found {referenceElems.Count} <Reference> elements in SignedInfo. Exactly one Reference is permitted.");
            }

            var referenceElem = referenceElems[0];
            var digestMethodElem = FindDirectDsigChild(referenceElem, "DigestMethod");
            var digestMethod = digestMethodElem?.GetAttribute("Algorithm");
            if (string.IsNullOrEmpty(digestMethod) ||
                !IsSupportedDigestAlgorithm(digestMethod) ||
                opt.AllowedDigestMethods is null ||
                !opt.AllowedDigestMethods.Contains(digestMethod))
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.DisallowedDigestMethod",
                    $"Digest algorithm '{digestMethod}' is not permitted by verification policy.");
            }

            // 3. Parse <Transforms> inside <Reference>
            bool hasEnvelopedTransform = false;
            string refC14nAlg = XmlDSigConstants.C14nTransformUrl;
            HashSet<string>? refInclusivePrefixes = null;

            var transformsContainer = FindDirectDsigChild(referenceElem, "Transforms");
            if (transformsContainer is not null)
            {
                var transformChildren = FindDirectDsigChildren(transformsContainer, "Transform");
                foreach (var tElem in transformChildren)
                {
                    var alg = tElem.GetAttribute("Algorithm");
                    if (string.Equals(alg, XmlDSigConstants.EnvelopedSignatureTransformUrl, StringComparison.OrdinalIgnoreCase))
                    {
                        hasEnvelopedTransform = true;
                    }
                    else if (CanonicalXmlSerializer.IsSupportedAlgorithm(alg))
                    {
                        refC14nAlg = alg;
                        refInclusivePrefixes = ExtractInclusiveNamespacesPrefixList(tElem);
                    }
                    else
                    {
                        return Error.Validation(
                            "XmlDigitalSignatureService.DisallowedTransform",
                            $"XML transform algorithm '{alg}' is not supported.");
                    }
                }
            }

            // 4. Resolve and validate Reference.Uri BEFORE cryptographic verification to block external SSRF/URI dereferencing and XSW
            XmlElement? signedElement;
            string? refUri = referenceElem.HasAttribute("URI") ? referenceElem.GetAttribute("URI") : null;
            if (string.IsNullOrEmpty(refUri))
            {
                signedElement = document.DocumentElement!;
            }
            else if (refUri.StartsWith('#'))
            {
                string id = refUri.Substring(1);
                if (!IsValidXmlId(id))
                {
                    return Error.Validation("XmlDigitalSignatureService.InvalidReferenceId", "Malformed signature reference ID format.");
                }

                signedElement = FindElementByIdSafe(document, id);
                if (signedElement is null)
                {
                    return Error.Validation(
                        "XmlDigitalSignatureService.ReferenceTargetNotFound",
                        $"The XML signature reference target '#{id}' does not exist in the document.");
                }
            }
            else
            {
                return Error.Validation(
                    "XmlDigitalSignatureService.ExternalReferenceNotAllowed",
                    "External or non-fragment XML signature reference URIs are not permitted.");
            }

            if (opt.RequireRootElementCoverage && document.DocumentElement is not null)
            {
                if (!ReferenceEquals(signedElement, document.DocumentElement))
                {
                    return Error.Validation(
                        "XmlDigitalSignatureService.RootCoverageRequired",
                        "The XML digital signature does not cover the root element. Subtree references are rejected by default to prevent partial document signature attacks.");
                }
            }

            // 5. Decode DigestValue and SignatureValue
            var digestValueElem = FindDirectDsigChild(referenceElem, "DigestValue");
            var sigValueElem = FindDirectDsigChild(sigElem, "SignatureValue");
            if (digestValueElem is null || sigValueElem is null)
            {
                return Error.Forbidden("XmlDigitalSignatureService.InvalidSignature", "The XML digital signature is missing DigestValue or SignatureValue.");
            }

            byte[] expectedDigestBytes;
            byte[] signatureBytes;
            try
            {
                expectedDigestBytes = Convert.FromBase64String(NormalizeBase64(digestValueElem.InnerText));
                signatureBytes = Convert.FromBase64String(NormalizeBase64(sigValueElem.InnerText));
            }
            catch (FormatException)
            {
                return Error.Forbidden("XmlDigitalSignatureService.InvalidSignature", "The XML digital signature contains malformed Base64 digest or signature data.");
            }

            // 6. Validate certificate trust and key constraints BEFORE or alongside signature verification
            bool requiresEcdsa = rawSigAlg.Contains("ecdsa-", StringComparison.OrdinalIgnoreCase);
            X509Certificate2? verifiedCert = expectedCertificate;
            X509Certificate2? embeddedCertToDisposeOnFailure = null;
            X509Certificate2 keySourceCert;

            if (expectedCertificate is not null)
            {
                var keyCheck = ValidatePublicKeyPresent(expectedCertificate, requiresEcdsa, returnErrorOnKeyMismatch: true);
                if (keyCheck.IsFailure)
                {
                    return keyCheck.Error;
                }

                keySourceCert = expectedCertificate;
            }
            else
            {
                var certExtractionResult = XmlSignatureCertificateExtractor.ExtractCertificate(document);
                if (certExtractionResult.IsFailure)
                {
                    return Error.Forbidden(
                        "XmlDigitalSignatureService.CertificateNotFound",
                        "No expected certificate was provided and no valid certificate was found in KeyInfo.");
                }

                var embeddedCert = certExtractionResult.Value;
                embeddedCertToDisposeOnFailure = embeddedCert;
                verifiedCert = embeddedCert;

                // / ANTI-05: Never trust unanchored <KeyInfo> certificates or fall back to OS WebPKI CAs.
                if (opt.CertificateTrustEvaluator is not null)
                {
                    if (!opt.CertificateTrustEvaluator(embeddedCert))
                    {
                        embeddedCert.Dispose();
                        return Error.Forbidden(
                            "XmlDigitalSignatureService.UntrustedCertificate",
                            "The embedded certificate in KeyInfo failed custom trust policy validation.");
                    }
                }
                else if (opt.CustomTrustAnchors is { Count: > 0 })
                {
                    using var chain = new X509Chain();
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.DisableCertificateDownloads = true;
                    chain.ChainPolicy.VerificationTimeIgnored = false;
                    foreach (var anchor in opt.CustomTrustAnchors)
                    {
                        chain.ChainPolicy.CustomTrustStore.Add(anchor);
                    }

                    if (!chain.Build(embeddedCert))
                    {
                        embeddedCert.Dispose();
                        return Error.Forbidden(
                            "XmlDigitalSignatureService.UntrustedCertificate",
                            "The embedded certificate in KeyInfo does not chain to any configured custom trust anchor.");
                    }
                }
                else
                {
                    embeddedCert.Dispose();
                    return Error.Forbidden(
                        "XmlDigitalSignatureService.UntrustedCertificate",
                        "The embedded certificate in KeyInfo is not trusted because no explicit trust anchor was configured. " +
                        "To verify safely, provide the expected certificate, configure custom trust anchors, or specify a CertificateTrustEvaluator.");
                }

                var keyCheck = ValidatePublicKeyPresent(embeddedCert, requiresEcdsa, returnErrorOnKeyMismatch: false);
                if (keyCheck.IsFailure)
                {
                    embeddedCert.Dispose();
                    return keyCheck.Error;
                }

                if (!keyCheck.Value)
                {
                    embeddedCert.Dispose();
                    return Error.Forbidden("XmlDigitalSignatureService.InvalidSignature", "The XML digital signature failed cryptographic verification.");
                }

                keySourceCert = embeddedCert;
            }

            // 7. Compute reference digest and verify in constant time, then verify SignedInfo signature
            byte[] canonicalTarget = CanonicalXmlSerializer.Canonicalize(
                signedElement,
                refC14nAlg,
                refInclusivePrefixes,
                excludedSubtree: hasEnvelopedTransform ? sigElem : null);
            byte[] actualDigest = ComputeDigest(digestMethod, canonicalTarget);

            bool digestValid = actualDigest.Length == expectedDigestBytes.Length &&
                               CryptographicOperations.FixedTimeEquals(actualDigest, expectedDigestBytes);

            bool signatureValid = false;
            if (digestValid)
            {
                HashSet<string>? signedInfoPrefixes = ExtractInclusiveNamespacesPrefixList(c14nElem!);
                byte[] canonicalSignedInfo = CanonicalXmlSerializer.Canonicalize(signedInfoElem, rawC14nAlg, signedInfoPrefixes);
                signatureValid = VerifySignatureBytes(rawSigAlg, canonicalSignedInfo, signatureBytes, keySourceCert, requiresEcdsa);
            }

            if (!digestValid || !signatureValid)
            {
                embeddedCertToDisposeOnFailure?.Dispose();
                return Error.Forbidden("XmlDigitalSignatureService.InvalidSignature", "The XML digital signature failed cryptographic verification.");
            }

            return Result<XmlVerificationResult>.Success(new XmlVerificationResult(
                isValid: true,
                signedElement: signedElement,
                referenceUri: refUri,
                signingCertificate: verifiedCert));
        }
        catch (Exception ex)
        {
            return Error.Failure("XmlDigitalSignatureService.VerificationError", $"Error during XML signature validation: {ex.Message}");
        }
    }

    internal static Result<bool> ValidatePublicKeyPresent(
        X509Certificate2 certificate,
        bool requiresEcdsa,
        bool returnErrorOnKeyMismatch)
    {
        if (requiresEcdsa)
        {
            using var ecdsaPublic = certificate.GetECDsaPublicKey();
            if (ecdsaPublic is null)
            {
                return returnErrorOnKeyMismatch
                    ? Error.Forbidden("XmlDigitalSignatureService.NoPublicKey", "Expected certificate has no ECDSA public key.")
                    : Result<bool>.Success(false);
            }

            return Result<bool>.Success(true);
        }

        using var rsaPublic = certificate.GetRSAPublicKey();
        if (rsaPublic is null)
        {
            return returnErrorOnKeyMismatch
                ? Error.Forbidden("XmlDigitalSignatureService.NoPublicKey", "Expected certificate has no RSA public key.")
                : Result<bool>.Success(false);
        }

        if (rsaPublic.KeySize < MinimumRsaKeySizeBits)
        {
            return Error.Forbidden("XmlDigitalSignatureService.WeakKey", $"RSA public key must be at least {MinimumRsaKeySizeBits} bits.");
        }

        return Result<bool>.Success(true);
    }

    internal static bool VerifySignatureBytes(
        string signatureMethod,
        byte[] canonicalSignedInfo,
        byte[] signatureBytes,
        X509Certificate2 certificate,
        bool requiresEcdsa)
    {
        var hashAlgorithm = ResolveSignatureHashAlgorithm(signatureMethod);
        if (requiresEcdsa)
        {
            using var ecdsa = certificate.GetECDsaPublicKey();
            return ecdsa is not null &&
                   ecdsa.VerifyData(canonicalSignedInfo, signatureBytes, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        using var rsa = certificate.GetRSAPublicKey();
        return rsa is not null &&
               rsa.KeySize >= MinimumRsaKeySizeBits &&
               rsa.VerifyData(canonicalSignedInfo, signatureBytes, hashAlgorithm, RSASignaturePadding.Pkcs1);
    }

    private static byte[] SignData(string signatureMethod, byte[] data, RSA? rsaKey, ECDsa? ecdsaKey)
    {
        var hashAlgorithm = ResolveSignatureHashAlgorithm(signatureMethod);
        return ecdsaKey is not null
            ? ecdsaKey.SignData(data, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            : rsaKey!.SignData(data, hashAlgorithm, RSASignaturePadding.Pkcs1);
    }

    internal static HashAlgorithmName ResolveSignatureHashAlgorithm(string signatureMethod)
    {
        if (string.Equals(signatureMethod, XmlDSigConstants.RsaSha256Url, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(signatureMethod, XmlDSigConstants.EcdsaSha256Url, StringComparison.OrdinalIgnoreCase))
        {
            return HashAlgorithmName.SHA256;
        }

        if (string.Equals(signatureMethod, XmlDSigConstants.RsaSha384Url, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(signatureMethod, XmlDSigConstants.EcdsaSha384Url, StringComparison.OrdinalIgnoreCase))
        {
            return HashAlgorithmName.SHA384;
        }

        if (string.Equals(signatureMethod, XmlDSigConstants.RsaSha512Url, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(signatureMethod, XmlDSigConstants.EcdsaSha512Url, StringComparison.OrdinalIgnoreCase))
        {
            return HashAlgorithmName.SHA512;
        }

        throw new CryptographicException($"Unsupported XMLDSig signature algorithm '{signatureMethod}'.");
    }

    private static bool IsSupportedSignatureAlgorithm(string signatureMethod) =>
        string.Equals(signatureMethod, XmlDSigConstants.RsaSha256Url, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(signatureMethod, XmlDSigConstants.RsaSha384Url, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(signatureMethod, XmlDSigConstants.RsaSha512Url, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(signatureMethod, XmlDSigConstants.EcdsaSha256Url, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(signatureMethod, XmlDSigConstants.EcdsaSha384Url, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(signatureMethod, XmlDSigConstants.EcdsaSha512Url, StringComparison.OrdinalIgnoreCase);

    private static bool IsSupportedDigestAlgorithm(string digestMethod) =>
        string.Equals(digestMethod, XmlDSigConstants.Sha256DigestUrl, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(digestMethod, XmlDSigConstants.Sha384DigestUrl, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(digestMethod, XmlDSigConstants.Sha512DigestUrl, StringComparison.OrdinalIgnoreCase);

    internal static byte[] ComputeDigest(string digestMethod, byte[] data)
    {
        if (string.Equals(digestMethod, XmlDSigConstants.Sha256DigestUrl, StringComparison.OrdinalIgnoreCase))
        {
            return SHA256.HashData(data);
        }

        if (string.Equals(digestMethod, XmlDSigConstants.Sha384DigestUrl, StringComparison.OrdinalIgnoreCase))
        {
            return SHA384.HashData(data);
        }

        if (string.Equals(digestMethod, XmlDSigConstants.Sha512DigestUrl, StringComparison.OrdinalIgnoreCase))
        {
            return SHA512.HashData(data);
        }

        throw new CryptographicException($"Unsupported XMLDSig digest algorithm '{digestMethod}'.");
    }

    private static XmlElement? FindDirectDsigChild(XmlElement parent, string localName)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement elem &&
                string.Equals(elem.LocalName, localName, StringComparison.Ordinal) &&
                string.Equals(elem.NamespaceURI, XmlDSigConstants.XmlDsigNamespaceUrl, StringComparison.Ordinal))
            {
                return elem;
            }
        }

        return null;
    }

    private static List<XmlElement> FindDirectDsigChildren(XmlElement parent, string localName)
    {
        var list = new List<XmlElement>();
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement elem &&
                string.Equals(elem.LocalName, localName, StringComparison.Ordinal) &&
                string.Equals(elem.NamespaceURI, XmlDSigConstants.XmlDsigNamespaceUrl, StringComparison.Ordinal))
            {
                list.Add(elem);
            }
        }

        return list;
    }

    private static HashSet<string>? ExtractInclusiveNamespacesPrefixList(XmlElement parent)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement elem &&
                string.Equals(elem.LocalName, "InclusiveNamespaces", StringComparison.Ordinal) &&
                string.Equals(elem.NamespaceURI, XmlDSigConstants.ExcC14nNamespaceUrl, StringComparison.Ordinal))
            {
                var prefixList = elem.GetAttribute("PrefixList");
                return CanonicalXmlSerializer.ParsePrefixList(prefixList);
            }
        }

        return null;
    }

    private static string NormalizeBase64(string value) =>
        string.Concat(value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static EricksonLopez.Result.Result ValidateUniqueIdsBounded(XmlDocument document)
    {
        var idSet = new HashSet<string>(StringComparer.Ordinal);
        var stack = new Stack<(XmlNode Node, int Depth)>();
        stack.Push((document, 0));

        while (stack.Count > 0)
        {
            var (current, depth) = stack.Pop();
            if (depth > MaxXmlNestingDepth)
            {
                throw new CryptographicException($"XML structure exceeds maximum permitted nesting depth of {MaxXmlNestingDepth}.");
            }

            if (current is XmlElement el)
            {
                int idAttrCountOnElement = 0;
                foreach (XmlAttribute attr in el.Attributes)
                {
                    if (string.Equals(attr.LocalName, "id", StringComparison.OrdinalIgnoreCase))
                    {
                        idAttrCountOnElement++;
                        if (idAttrCountOnElement > 1)
                        {
                            return Error.Validation(
                                "XmlDigitalSignatureService.DuplicateIdDetected",
                                $"Element '<{el.Name}>' defines multiple case-variant ID attributes (XSW mitigation).");
                        }

                        var idVal = attr.Value;
                        if (!string.IsNullOrEmpty(idVal) && !idSet.Add(idVal))
                        {
                            return Error.Validation(
                                "XmlDigitalSignatureService.DuplicateIdDetected",
                                $"Duplicate ID '{idVal}' detected in XML document (XSW mitigation).");
                        }
                    }
                }
            }

            var children = current.ChildNodes;
            for (int i = children.Count - 1; i >= 0; i--)
            {
                var child = children[i];
                if (child is not null)
                {
                    stack.Push((child, depth + 1));
                }
            }
        }

        return EricksonLopez.Result.Result.Success();
    }

    internal static bool IsValidXmlId(string id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 256)
        {
            return false;
        }

        if (!char.IsLetter(id[0]) && id[0] != '_')
        {
            return false;
        }

        for (int i = 1; i < id.Length; i++)
        {
            char c = id[i];
            if (!char.IsLetterOrDigit(c) && c != '.' && c != '-' && c != '_')
            {
                return false;
            }
        }

        return true;
    }

    internal const int MaxXmlNestingDepth = 64;

    internal static XmlElement? FindElementByIdSafe(XmlNode parent, string targetId)
    {
        var stack = new Stack<(XmlNode Node, int Depth)>();
        stack.Push((parent, 0));

        while (stack.Count > 0)
        {
            var (current, depth) = stack.Pop();
            if (depth > MaxXmlNestingDepth)
            {
                throw new CryptographicException($"XML structure exceeds maximum permitted nesting depth of {MaxXmlNestingDepth}.");
            }

            if (current is XmlElement elem)
            {
                foreach (XmlAttribute attr in elem.Attributes)
                {
                    if (string.Equals(attr.LocalName, "id", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(attr.Value, targetId, StringComparison.Ordinal))
                    {
                        return elem;
                    }
                }
            }

            var children = current.ChildNodes;
            for (int i = children.Count - 1; i >= 0; i--)
            {
                var child = children[i];
                if (child is not null)
                {
                    stack.Push((child, depth + 1));
                }
            }
        }

        return null;
    }
}
