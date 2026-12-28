// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using AwesomeAssertions;
using EricksonLopez.Security.Cryptography.XmlDSig.Tests.Fixtures;
using Xunit;

namespace EricksonLopez.Security.Cryptography.XmlDSig.Tests;

public sealed class Wave2CoverageCompletionTests : IClassFixture<XmlSigningCertificatesFixture>
{
    private const string EcdsaSha256Url = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

    private readonly X509Certificate2 _rsaCert;

    public Wave2CoverageCompletionTests(XmlSigningCertificatesFixture fixture)
    {
        ArgumentNullException.ThrowIfNull(fixture);
        _rsaCert = fixture.Cert;
    }

    [Fact]
    public void CanonicalXmlSerializer_C14n10_C14n11_And_ExcC14n_RoundtripAndCrossInterop()
    {
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml("""
            <?xml version="1.0" encoding="UTF-8"?>
            <?pi-before data="1"?>
            <!-- top-comment -->
            <n1:Root xmlns:n1="urn:one" xmlns:unused="urn:unused" xmlns="urn:default" b="2" n1:a="1" a="0">
              <Child xml:base="http://example.org/dir/sub/" xml:lang="en" Id="c1">
                <Empty/>
                <Text><![CDATA[a < b & c > d]]></Text>
              </Child>
              <!-- inner-comment -->
            </n1:Root>
            """);

        var c14nNoComments = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.C14nTransformUrl);
        c14nNoComments.Should().Contain("<?pi-before data=\"1\"?>");
        c14nNoComments.Should().NotContain("top-comment");
        c14nNoComments.Should().NotContain("inner-comment");
        c14nNoComments.Should().Contain("<Empty></Empty>");
        c14nNoComments.Should().Contain("a &lt; b &amp; c &gt; d");
        c14nNoComments.Should().Contain("xmlns=\"urn:default\" xmlns:n1=\"urn:one\" xmlns:unused=\"urn:unused\" a=\"0\" b=\"2\" n1:a=\"1\"");

        var c14nWithComments = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.C14nWithCommentsTransformUrl);
        c14nWithComments.Should().Contain("<!-- top-comment -->");
        c14nWithComments.Should().Contain("<!-- inner-comment -->");

        // Subtree Exclusive C14N omits unused ancestor namespace xmlns:unused unless listed in PrefixList
        var childElem = (XmlElement)doc.GetElementsByTagName("Child")[0]!;
        var excC14n = CanonicalXmlSerializer.CanonicalizeToString(childElem, XmlDSigConstants.ExcC14nTransformUrl);
        excC14n.Should().Contain("xmlns=\"urn:default\"");
        excC14n.Should().NotContain("xmlns:unused");
        excC14n.Should().NotContain("xmlns:n1");

        var prefixSet = CanonicalXmlSerializer.ParsePrefixList("unused #default");
        var excWithPrefixList = CanonicalXmlSerializer.CanonicalizeToString(childElem, XmlDSigConstants.ExcC14nWithCommentsTransformUrl, prefixSet);
        excWithPrefixList.Should().Contain("xmlns:unused=\"urn:unused\"");

        // C14N 1.1 on subtree preserves xml:base and xml:lang
        var c14n11 = CanonicalXmlSerializer.CanonicalizeToString(childElem, XmlDSigConstants.C14n11WithCommentsTransformUrl);
        c14n11.Should().Contain("xml:base=\"http://example.org/dir/sub/\"");
        c14n11.Should().Contain("xml:lang=\"en\"");
    }

    [Fact]
    public void SignAndVerifyXml_CrossInteroperatesWithDotNetSignedXml()
    {
        const string xml = "<Invoice xmlns=\"urn:invoice\" xmlns:ext=\"urn:ext\" Id=\"inv-1\"><ext:Meta>M</ext:Meta><Amount>100.00</Amount></Invoice>";

        // 1. Signed by EricksonLopez pure AOT service -> verified by .NET SignedXml
        var aotSigned = XmlDigitalSignatureService.Instance.SignXml(
            xml,
            _rsaCert,
            new XmlSigningOptions { CanonicalizationMethod = XmlDSigConstants.ExcC14nTransformUrl });
        aotSigned.IsSuccess.Should().BeTrue();

        var docForBcl = LoadXmlDocument(aotSigned.Value);
        var bclVerifier = new SignedXml(docForBcl);
        bclVerifier.LoadXml((XmlElement)docForBcl.GetElementsByTagName("Signature", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!);
        using var rsaPub = _rsaCert.GetRSAPublicKey()!;
        bclVerifier.CheckSignature(rsaPub).Should().BeTrue();

        // 2. Signed by .NET SignedXml -> verified by EricksonLopez pure AOT service
        var docFromBcl = SignDocumentWithRawSignedXml(xml, _rsaCert);
        var aotVerify = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(docFromBcl, _rsaCert);
        aotVerify.IsSuccess.Should().BeTrue();
        aotVerify.Value.IsValid.Should().BeTrue();
    }

    [Fact]
    public void SignXml_EcdsaMethodWithoutEcdsaPrivateKey_ReturnsNoPrivateKey()
    {
        var options = new XmlSigningOptions
        {
            SignatureMethod = EcdsaSha256Url,
        };

        var result = XmlDigitalSignatureService.Instance.SignXml("<Doc><Item>1</Item></Doc>", _rsaCert, options);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("XmlDigitalSignatureService.NoPrivateKey");
    }

    [Fact]
    public void SignXml_WeakRsaKey1024Bits_ReturnsWeakKeyValidationError()
    {
        using var weakCert = CreateRsaCertificate(1024);

        var result = XmlDigitalSignatureService.Instance.SignXml("<Doc><Item>1</Item></Doc>", weakCert);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("XmlDigitalSignatureService.WeakKey");
    }

    [Fact]
    public void VerifyAndExtractSignedElement_SubtreeReference_ExposesReferenceUriAndEnforcesRootCoverage()
    {
        const string xml = "<Envelope><Body Id=\"body1\"><Value>42</Value></Body></Envelope>";
        var signOptions = new XmlSigningOptions
        {
            ReferenceUri = "#body1",
        };

        var signed = XmlDigitalSignatureService.Instance.SignXml(xml, _rsaCert, signOptions);
        signed.IsSuccess.Should().BeTrue();

        var doc = LoadXmlDocument(signed.Value);

        // Default RequireRootElementCoverage = true rejects subtree signature
        var rejected = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(doc, _rsaCert);
        rejected.IsFailure.Should().BeTrue();
        rejected.Error.Code.Should().Be("XmlDigitalSignatureService.RootCoverageRequired");

        // Relaxing RequireRootElementCoverage succeeds and exposes ReferenceUri
        var allowed = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            doc,
            _rsaCert,
            new XmlVerificationOptions { RequireRootElementCoverage = false });

        allowed.IsSuccess.Should().BeTrue();
        allowed.Value.IsValid.Should().BeTrue();
        allowed.Value.ReferenceUri.Should().Be("#body1");
        allowed.Value.SignedElement.Should().NotBeNull();
        allowed.Value.SignedElement!.LocalName.Should().Be("Body");
        allowed.Value.SigningCertificate.Should().BeSameAs(_rsaCert);
    }

    [Fact]
    public void VerifyAndExtractSignedElement_SignatureMissingSignedInfo_ReturnsInvalidSignature()
    {
        const string xml = """
            <Doc>
              <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                <SignatureValue>AAAA</SignatureValue>
              </Signature>
            </Doc>
            """;
        var doc = LoadXmlDocument(xml);

        var result = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(doc, _rsaCert);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");
    }

    [Fact]
    public void VerifyAndExtractSignedElement_DisallowedSignatureAndDigestMethods_ReturnValidationErrors()
    {
        var signed = XmlDigitalSignatureService.Instance.SignXml("<Doc><Item>1</Item></Doc>", _rsaCert);
        signed.IsSuccess.Should().BeTrue();
        var doc = LoadXmlDocument(signed.Value);

        // Disallowed SignatureMethod via raw pre-validation
        var sigRejected = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            doc,
            _rsaCert,
            new XmlVerificationOptions
            {
                AllowedSignatureMethods = new HashSet<string>(StringComparer.Ordinal) { EcdsaSha256Url },
            });
        sigRejected.IsFailure.Should().BeTrue();
        sigRejected.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");

        // Null AllowedSignatureMethods
        var nullSigAllowed = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            doc,
            _rsaCert,
            new XmlVerificationOptions
            {
                AllowedSignatureMethods = null!,
            });
        nullSigAllowed.IsFailure.Should().BeTrue();
        nullSigAllowed.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");

        // Disallowed DigestMethod
        var digestRejected = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            doc,
            _rsaCert,
            new XmlVerificationOptions
            {
                AllowedDigestMethods = new HashSet<string>(StringComparer.Ordinal) { SignedXml.XmlDsigSHA512Url },
            });
        digestRejected.IsFailure.Should().BeTrue();
        digestRejected.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedDigestMethod");

        // Null AllowedDigestMethods
        var nullDigestAllowed = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            doc,
            _rsaCert,
            new XmlVerificationOptions
            {
                AllowedDigestMethods = null!,
            });
        nullDigestAllowed.IsFailure.Should().BeTrue();
        nullDigestAllowed.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedDigestMethod");
    }

    [Fact]
    public void VerifyAndExtractSignedElement_MissingC14nOrSignatureMethodElements_AndNullOptionalAllowlists()
    {
        // SignedInfo with no CanonicalizationMethod child (covers rawC14nElem?.GetAttribute null branch)
        const string missingC14nXml = """
            <Doc>
              <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                <SignedInfo />
                <SignatureValue>AAAA</SignatureValue>
              </Signature>
            </Doc>
            """;
        var missingC14nResult = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            LoadXmlDocument(missingC14nXml),
            _rsaCert);
        missingC14nResult.IsFailure.Should().BeTrue();
        missingC14nResult.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedCanonicalizationMethod");

        // SignedInfo with CanonicalizationMethod but no SignatureMethod child (covers rawSigMethodElem?.GetAttribute null branch)
        const string missingSigMethodXml = """
            <Doc>
              <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                <SignedInfo>
                  <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315" />
                </SignedInfo>
                <SignatureValue>AAAA</SignatureValue>
              </Signature>
            </Doc>
            """;
        var missingSigResult = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            LoadXmlDocument(missingSigMethodXml),
            _rsaCert);
        missingSigResult.IsFailure.Should().BeTrue();
        missingSigResult.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");

        // Valid signature verified when optional AllowedCanonicalizationMethods and AllowedTransformAlgorithms are null
        var signed = XmlDigitalSignatureService.Instance.SignXml("<Doc><Item>ok</Item></Doc>", _rsaCert);
        signed.IsSuccess.Should().BeTrue();
        var validWithNullOptionalSets = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            LoadXmlDocument(signed.Value),
            _rsaCert,
            new XmlVerificationOptions
            {
                AllowedCanonicalizationMethods = null!,
                AllowedTransformAlgorithms = null!,
            });
        validWithNullOptionalSets.IsSuccess.Should().BeTrue();
        validWithNullOptionalSets.Value.IsValid.Should().BeTrue();
    }

    [Fact]
    public void VerifyAndExtractSignedElement_ToctouAllowlistRevocation_RejectsChangedAllowlists()
    {
        var signed = XmlDigitalSignatureService.Instance.SignXml("<Doc><Item>1</Item></Doc>", _rsaCert);
        signed.IsSuccess.Should().BeTrue();

        // 1. TOCTOU policy revocation on AllowedCanonicalizationMethods between pre-check and second check.
        var c14nToctouResult = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            LoadXmlDocument(signed.Value),
            _rsaCert,
            new XmlVerificationOptions
            {
                AllowedCanonicalizationMethods = new SingleReadAllowSet(XmlDSigConstants.C14nTransformUrl),
            });
        c14nToctouResult.IsFailure.Should().BeTrue();
        c14nToctouResult.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedCanonicalizationMethod");

        // 2. TOCTOU policy revocation on AllowedSignatureMethods between pre-check and second check.
        var sigToctouResult = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            LoadXmlDocument(signed.Value),
            _rsaCert,
            new XmlVerificationOptions
            {
                AllowedSignatureMethods = new SingleReadAllowSet(XmlDSigConstants.RsaSha256Url),
            });
        sigToctouResult.IsFailure.Should().BeTrue();
        sigToctouResult.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");
    }

    private sealed class SingleReadAllowSet : HashSet<string>, ISet<string>
    {
        private readonly string _target;
        private int _reads;

        public SingleReadAllowSet(string target)
            : base(StringComparer.Ordinal)
        {
            _target = target;
            Add(target);
        }

        bool ICollection<string>.Contains(string item)
        {
            if (string.Equals(item, _target, StringComparison.Ordinal))
            {
                _reads++;
                return _reads == 1;
            }

            return false;
        }
    }

    [Fact]
    public void VerifyAndExtractSignedElement_EmbeddedWeakRsaCertificate_DisposesCertAndReturnsWeakKey()
    {
        using var weakCert = CreateRsaCertificate(1024);
        var doc = SignDocumentWithRawSignedXml("<Doc><Item>weak</Item></Doc>", weakCert);

        // Embedded cert path (expectedCertificate: null)
        var embeddedResult = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            doc,
            expectedCertificate: null,
            new XmlVerificationOptions
            {
                CertificateTrustEvaluator = _ => true,
            });
        embeddedResult.IsFailure.Should().BeTrue();
        embeddedResult.Error.Code.Should().Be("XmlDigitalSignatureService.WeakKey");

        // Expected cert path
        var expectedResult = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(doc, weakCert);
        expectedResult.IsFailure.Should().BeTrue();
        expectedResult.Error.Code.Should().Be("XmlDigitalSignatureService.WeakKey");
    }

    [Fact]
    public void VerifyAndExtractSignedElement_EcdsaAndRsaKeyTypeMismatch_CoversExpectedAndEmbeddedBranches()
    {
        using var ecdsaCert = CreateEcdsaCertificate();
        var ecdsaOptions = new XmlSigningOptions
        {
            SignatureMethod = EcdsaSha256Url,
        };

        var ecdsaSigned = XmlDigitalSignatureService.Instance.SignXml("<Doc><Item>ecdsa</Item></Doc>", ecdsaCert, ecdsaOptions);
        ecdsaSigned.IsSuccess.Should().BeTrue();
        var ecdsaDoc = LoadXmlDocument(ecdsaSigned.Value);

        // Branch 1: requiresEcdsa == true, expectedCertificate is RSA -> returnErrorOnKeyMismatch == true -> NoPublicKey
        var expectedMismatch = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(ecdsaDoc, _rsaCert);
        expectedMismatch.IsFailure.Should().BeTrue();
        expectedMismatch.Error.Code.Should().Be("XmlDigitalSignatureService.NoPublicKey");

        // Branch 2: requiresEcdsa == true, embedded KeyInfo certificate swapped to RSA -> returnErrorOnKeyMismatch == false -> InvalidSignature
        var swappedEcdsaDoc = LoadXmlDocument(ecdsaSigned.Value);
        var certNode = swappedEcdsaDoc.GetElementsByTagName("X509Certificate", SignedXml.XmlDsigNamespaceUrl)[0]!;
        certNode.InnerText = Convert.ToBase64String(_rsaCert.RawData);

        var embeddedMismatch = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            swappedEcdsaDoc,
            expectedCertificate: null,
            new XmlVerificationOptions
            {
                CertificateTrustEvaluator = _ => true,
            });
        embeddedMismatch.IsFailure.Should().BeTrue();
        embeddedMismatch.Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");

        // Also test RSA signature with embedded ECDSA certificate (returnErrorOnKeyMismatch == false on RSA branch)
        var rsaSigned = XmlDigitalSignatureService.Instance.SignXml("<Doc><Item>rsa</Item></Doc>", _rsaCert);
        rsaSigned.IsSuccess.Should().BeTrue();
        var swappedRsaDoc = LoadXmlDocument(rsaSigned.Value);
        var rsaCertNode = swappedRsaDoc.GetElementsByTagName("X509Certificate", SignedXml.XmlDsigNamespaceUrl)[0]!;
        rsaCertNode.InnerText = Convert.ToBase64String(ecdsaCert.RawData);

        var embeddedRsaMismatch = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(
            swappedRsaDoc,
            expectedCertificate: null,
            new XmlVerificationOptions
            {
                CertificateTrustEvaluator = _ => true,
            });
        embeddedRsaMismatch.IsFailure.Should().BeTrue();
        embeddedRsaMismatch.Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");
    }

    [Fact]
    public void VerifyAndExtractSignedElement_ExcessiveXmlNestingDepth_ReturnsVerificationError()
    {
        var sb = new StringBuilder();
        sb.Append("<Root>");
        for (int i = 0; i < 66; i++)
        {
            sb.Append("<N>");
        }

        for (int i = 0; i < 66; i++)
        {
            sb.Append("</N>");
        }

        sb.Append("<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignatureValue>AAAA</SignatureValue></Signature>");
        sb.Append("</Root>");

        var doc = LoadXmlDocument(sb.ToString());
        var result = XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement(doc, _rsaCert);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("XmlDigitalSignatureService.VerificationError");
    }

    private static XmlDocument LoadXmlDocument(string xml)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml(xml);
        return doc;
    }

    private static XmlDocument SignDocumentWithRawSignedXml(string xml, X509Certificate2 cert)
    {
        var doc = LoadXmlDocument(xml);
        using var rsa = cert.GetRSAPrivateKey()!;
        var signedXml = new SignedXml(doc) { SigningKey = rsa };
        var reference = new Reference("");
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigC14NTransform());
        signedXml.AddReference(reference);
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signedXml.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;

        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoX509Data(cert));
        signedXml.KeyInfo = keyInfo;

        signedXml.ComputeSignature();
        doc.DocumentElement!.AppendChild(doc.ImportNode(signedXml.GetXml(), true));
        return doc;
    }

    private static X509Certificate2 CreateRsaCertificate(int keySizeBits)
    {
        using var rsa = RSA.Create(keySizeBits);
        var req = new CertificateRequest("CN=Test RSA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var raw = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        var pfx = raw.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    private static X509Certificate2 CreateEcdsaCertificate()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=Test ECDSA", ecdsa, HashAlgorithmName.SHA256);
        using var raw = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        var pfx = raw.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }
}
