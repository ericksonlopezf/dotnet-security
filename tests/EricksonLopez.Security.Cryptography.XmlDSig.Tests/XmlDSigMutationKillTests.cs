// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.XmlDSig.Tests;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using AwesomeAssertions;
using Xunit;

public sealed class XmlDSigMutationKillTests
{
    [Fact]
    public void CanonicalXmlSerializer_AllAlgorithmsEdgeCasesAndDepthLimit_BehavePerSpec()
    {
        ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(null!, XmlDSigConstants.C14nTransformUrl)))
            .Should().Throw<ArgumentNullException>();
        var doc = new XmlDocument { PreserveWhitespace = true };
        ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(doc, " "))).Should().Throw<ArgumentException>();
        // Assert exact exception messages for invalid inputs
        var blankAlgEx = ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(doc, "   ")))
            .Should().Throw<ArgumentException>().Which;
        blankAlgEx.ParamName.Should().Be("algorithmUri");
        blankAlgEx.Message.Should().NotContain("Unsupported");

        var badAlgEx = ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(doc, "urn:unsupported")))
            .Should().Throw<ArgumentException>().Which;
        badAlgEx.Message.Should().Contain("Unsupported XML canonicalization algorithm 'urn:unsupported'");
        badAlgEx.ParamName.Should().Be("algorithmUri");

        // Empty XmlDocument returns empty string
        CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.C14nTransformUrl).Should().BeEmpty();

        // Non-element/non-document node throws ArgumentException with exact message
        var commentNode = doc.CreateComment("bad");
        var badNodeEx = ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(commentNode, XmlDSigConstants.C14nTransformUrl)))
            .Should().Throw<ArgumentException>().Which;
        badNodeEx.Message.Should().Contain("XmlDocument or XmlElement");

        // C14N 1.1 without comments omits comments; relative xml:base on non-absolute ancestor does not throw
        var relBaseDoc = new XmlDocument { PreserveWhitespace = true };
        relBaseDoc.LoadXml("<A xml:base=\"rel/\"><!-- omit-me --><B xml:base=\"sub/\"><Target/></B></A>");
        var relC11 = CanonicalXmlSerializer.CanonicalizeToString(relBaseDoc, XmlDSigConstants.C14n11TransformUrl);
        relC11.Should().NotContain("omit-me");
        var relTargetC11 = CanonicalXmlSerializer.CanonicalizeToString((XmlElement)relBaseDoc.GetElementsByTagName("Target")[0]!, XmlDSigConstants.C14n11TransformUrl);
        relTargetC11.Should().Contain("xml:base=\"sub/\"");

        // Escaping including trailing \r at end of text & attribute (tests i+1 < Length boundary)
        var escDoc = new XmlDocument { PreserveWhitespace = true };
        var escRoot = escDoc.CreateElement("Esc");
        escDoc.AppendChild(escRoot);
        var escAttr = escDoc.CreateAttribute("a");
        escAttr.Value = "v1\tv2\nv3\r\nv4\rv5\"&<\r";
        escRoot.Attributes.Append(escAttr);
        escRoot.AppendChild(escDoc.CreateTextNode("t1\r\nt2\rt3&<>\r"));
        escRoot.AppendChild(escDoc.CreateProcessingInstruction("pi-empty", ""));
        escRoot.AppendChild(escDoc.CreateProcessingInstruction("pi-nl", "line1\r\nline2"));
        escRoot.AppendChild(escDoc.CreateComment("c1\r\nc2"));

        var escOut = CanonicalXmlSerializer.CanonicalizeToString(escDoc, XmlDSigConstants.C14nWithCommentsTransformUrl);
        escOut.Should().Contain("a=\"v1&#x9;v2&#xA;v3&#xA;v4&#xD;v5&quot;&amp;&lt;&#xD;\"");
        escOut.Should().Contain("t1\nt2&#xD;t3&amp;&lt;&gt;&#xD;");
        escOut.Should().Contain("<?pi-empty?>");
        escOut.Should().Contain("<?pi-nl line1\nline2?>");
        escOut.Should().Contain("<!--c1\nc2-->");

        // C14N 1.1 multi-level xml:base resolution + xml:id exclusion
        var baseDoc = new XmlDocument { PreserveWhitespace = true };
        baseDoc.LoadXml("<A xml:base=\"http://example.org/dir/\" xml:id=\"id-a\"><B xml:base=\"sub/\"><Target/></B></A>");
        var targetNode = (XmlElement)baseDoc.GetElementsByTagName("Target")[0]!;
        var targetC11 = CanonicalXmlSerializer.CanonicalizeToString(targetNode, XmlDSigConstants.C14n11TransformUrl);
        targetC11.Should().Contain("xml:base=\"http://example.org/dir/sub/\"");
        targetC11.Should().NotContain("xml:id");

        // Programmatically constructed DOM elements/attributes without explicit xmlns attributes
        var domDoc = new XmlDocument();
        var domRoot = domDoc.CreateElement("Root", "urn:r");
        domRoot.SetAttribute("xmlns", "urn:r");
        domDoc.AppendChild(domRoot);
        var domChild = domDoc.CreateElement("Unns"); // empty NamespaceURI inside default xmlns="urn:r"
        var domAttr = domDoc.CreateAttribute("p", "k", "urn:p");
        domAttr.Value = "val";
        domChild.Attributes.Append(domAttr);
        domRoot.AppendChild(domChild);
        var domC14n = CanonicalXmlSerializer.CanonicalizeToString(domDoc, XmlDSigConstants.C14nTransformUrl);
        domC14n.Should().Contain("<Unns xmlns=\"\" xmlns:p=\"urn:p\" p:k=\"val\"></Unns>");

        // Exc-C14N document vs subtree element with attribute prefix visibly utilized + #default undeclaration
        var domDocExc = CanonicalXmlSerializer.CanonicalizeToString(domDoc, XmlDSigConstants.ExcC14nTransformUrl);
        domDocExc.Should().Contain("<Unns xmlns=\"\" xmlns:p=\"urn:p\" p:k=\"val\"></Unns>");
        var domChildExc = CanonicalXmlSerializer.CanonicalizeToString(domChild, XmlDSigConstants.ExcC14nTransformUrl, CanonicalXmlSerializer.ParsePrefixList("#default"));
        domChildExc.Should().Be("<Unns xmlns:p=\"urn:p\" p:k=\"val\"></Unns>");

        // PIs and comments both before and after DocumentElement across all 6 canonicalization URIs
        doc.LoadXml("<?pi-top a=\"1\"?><!-- c-before --><Root xml:base=\"http://x.org/a/\" xml:lang=\"en\"><Sub xmlns:p=\"urn:p\" p:k=\"v\">txt</Sub></Root><!-- c-after --><?pi-bot b=\"2\"?>");
        var c10No = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.C14nTransformUrl);
        c10No.Should().Be("<?pi-top a=\"1\"?>\n<Root xml:base=\"http://x.org/a/\" xml:lang=\"en\"><Sub xmlns:p=\"urn:p\" p:k=\"v\">txt</Sub></Root>\n<?pi-bot b=\"2\"?>");

        var c10Yes = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.C14nWithCommentsTransformUrl);
        c10Yes.Should().Be("<?pi-top a=\"1\"?>\n<!-- c-before -->\n<Root xml:base=\"http://x.org/a/\" xml:lang=\"en\"><Sub xmlns:p=\"urn:p\" p:k=\"v\">txt</Sub></Root>\n<!-- c-after -->\n<?pi-bot b=\"2\"?>");

        var c11 = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.C14n11TransformUrl);
        c11.Should().Contain("<Root xml:base=\"http://x.org/a/\" xml:lang=\"en\">");
        var c11Yes = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.C14n11WithCommentsTransformUrl);
        c11Yes.Should().Contain("<!-- c-after -->");

        var excNo = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.ExcC14nTransformUrl);
        excNo.Should().NotContain("c-before");
        var excYes = CanonicalXmlSerializer.CanonicalizeToString(doc, XmlDSigConstants.ExcC14nWithCommentsTransformUrl);
        excYes.Should().Contain("<!-- c-before -->");

        // Subtree element canonicalization: C14N10 copies xml:lang (not xml:base), C14N11 inherits xml:base, Exc omits unused inherited xml:*
        var sub = (XmlElement)doc.GetElementsByTagName("Sub")[0]!;
        var subC10 = CanonicalXmlSerializer.CanonicalizeToString(sub, XmlDSigConstants.C14nTransformUrl);
        subC10.Should().Contain("xml:lang=\"en\"");
        var subC11 = CanonicalXmlSerializer.CanonicalizeToString(sub, XmlDSigConstants.C14n11TransformUrl);
        subC11.Should().Contain("xml:base=\"http://x.org/a/\"");
        var subExc = CanonicalXmlSerializer.CanonicalizeToString(sub, XmlDSigConstants.ExcC14nTransformUrl);
        subExc.Should().NotContain("xml:base");

        // ParsePrefixList branches
        CanonicalXmlSerializer.ParsePrefixList(null).Should().BeEmpty();
        CanonicalXmlSerializer.ParsePrefixList("   ").Should().BeEmpty();
        var set = CanonicalXmlSerializer.ParsePrefixList("  #default   ns1  ns2 ");
        set.Should().BeEquivalentTo([string.Empty, "ns1", "ns2"]);

        // MaxDepth (>128) guard on both document and subtree element paths
        var deepDoc = new XmlDocument();
        var cur = deepDoc.CreateElement("N");
        deepDoc.AppendChild(cur);
        for (var i = 0; i < 130; i++)
        {
            var next = deepDoc.CreateElement("N");
            cur.AppendChild(next);
            cur = next;
        }
        var depthEx = ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(deepDoc, XmlDSigConstants.C14nTransformUrl)))
            .Should().Throw<CryptographicException>().Which;
        depthEx.Message.Should().Contain("128");
        ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(cur, XmlDSigConstants.C14nTransformUrl)))
            .Should().Throw<CryptographicException>();

        // IsSupportedAlgorithm null/empty/valid check
        CanonicalXmlSerializer.IsSupportedAlgorithm(null).Should().BeFalse();
        CanonicalXmlSerializer.IsSupportedAlgorithm(" ").Should().BeFalse();
        CanonicalXmlSerializer.IsSupportedAlgorithm(XmlDSigConstants.C14n11TransformUrl).Should().BeTrue();
    }

    [Fact]
    public void SignAndVerifyXml_RsaAndEcdsaAlgorithmsTrustAndFailureModes_AreEnforced()
    {
        using var rsa = RSA.Create(2048);
        using var rsaCert = new CertificateRequest("CN=RsaTest", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        // SignXml null / invalid guards
        ((Action)(() => XmlDigitalSignatureService.Instance.SignXml(new XmlDocument(), null!)))
            .Should().Throw<ArgumentNullException>();
        var emptyXmlSign = XmlDigitalSignatureService.Instance.SignXml("   ", rsaCert);
        emptyXmlSign.Error.Code.Should().Be("XmlDigitalSignatureService.EmptyXml");

        // Rollback when SignXml fails mid-signing (e.g. disallowed SignatureMethod caught pre-append vs runtime exception on public-only cert)
        using var pubOnlyCert = X509CertificateLoader.LoadCertificate(rsaCert.RawData);
        var noPrivDoc = new XmlDocument { PreserveWhitespace = true };
        noPrivDoc.LoadXml("<Doc><Item>1</Item></Doc>");
        var noPrivSign = XmlDigitalSignatureService.Instance.SignXml(noPrivDoc, pubOnlyCert);
        noPrivSign.IsFailure.Should().BeTrue();
        noPrivDoc.GetElementsByTagName("Signature", XmlDSigConstants.XmlDsigNamespaceUrl).Count.Should().Be(0);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecdsaCert = new CertificateRequest("CN=EcdsaTest", ecdsa, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        var svc = XmlDigitalSignatureService.Instance;
        const string xml = "<Envelope><Payload Id=\"item-1\">Hello</Payload></Envelope>";

        // RSA-384 / SHA-384, RSA-512 / SHA-512, fragment URI, C14N11
        var rsa512 = svc.SignXml(xml, rsaCert, new XmlSigningOptions
        {
            ReferenceUri = "#item-1",
            CanonicalizationMethod = XmlDSigConstants.C14n11TransformUrl,
            DigestMethod = XmlDSigConstants.Sha512DigestUrl,
            SignatureMethod = XmlDSigConstants.RsaSha512Url,
            IncludeKeyInfo = false,
        });
        rsa512.IsSuccess.Should().BeTrue();
        rsa512.Value.Should().NotContain("<KeyInfo>");

        var verifyStrict = svc.VerifyXml(rsa512.Value, rsaCert, new XmlVerificationOptions
        {
            RequireRootElementCoverage = false,
            AllowedCanonicalizationMethods = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.C14n11TransformUrl },
            AllowedSignatureMethods = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.RsaSha512Url },
            AllowedDigestMethods = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.Sha512DigestUrl },
            AllowedTransformAlgorithms = new HashSet<string>(StringComparer.Ordinal)
            {
                XmlDSigConstants.EnvelopedSignatureTransformUrl,
                XmlDSigConstants.C14n11TransformUrl,
            },
        });
        verifyStrict.IsSuccess.Should().BeTrue(verifyStrict.IsFailure ? $"{verifyStrict.Error.Code}: {verifyStrict.Error.Message}" : string.Empty);
        verifyStrict.Value.Should().BeTrue();

        // KeyInfo omitted -> VerifyXml without expectedCertificate returns CertificateNotFound
        var noExpected = svc.VerifyXml(rsa512.Value, expectedCertificate: null, new XmlVerificationOptions { RequireRootElementCoverage = false });
        noExpected.IsFailure.Should().BeTrue();
        noExpected.Error.Code.Should().Be("XmlDigitalSignatureService.CertificateNotFound");

        // ECDSA-256 / SHA-384 with KeyInfo + CustomTrustAnchors + CertificateTrustEvaluator
        var ecdsaSigned = svc.SignXml(xml, ecdsaCert, new XmlSigningOptions
        {
            SignatureMethod = XmlDSigConstants.EcdsaSha256Url,
            DigestMethod = XmlDSigConstants.Sha384DigestUrl,
            CanonicalizationMethod = XmlDSigConstants.ExcC14nTransformUrl,
            IncludeKeyInfo = true,
        });
        ecdsaSigned.IsSuccess.Should().BeTrue();

        // CustomTrustAnchors match succeeds
        var trustOk = svc.VerifyXml(ecdsaSigned.Value, null, new XmlVerificationOptions
        {
            CustomTrustAnchors = [ecdsaCert],
        });
        trustOk.IsSuccess.Should().BeTrue();
        trustOk.Value.Should().BeTrue();

        // Untrusted CustomTrustAnchors fails
        var wrongAnchor = svc.VerifyXml(ecdsaSigned.Value, null, new XmlVerificationOptions
        {
            CustomTrustAnchors = [rsaCert],
        });
        wrongAnchor.IsFailure.Should().BeTrue();
        wrongAnchor.Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");

        // CertificateTrustEvaluator reject fails
        var evalReject = svc.VerifyXml(ecdsaSigned.Value, null, new XmlVerificationOptions
        {
            CertificateTrustEvaluator = _ => false,
        });
        evalReject.IsFailure.Should().BeTrue();
        evalReject.Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");

        // No anchor configured fails closed
        var noAnchor = svc.VerifyXml(ecdsaSigned.Value, null, new XmlVerificationOptions());
        noAnchor.IsFailure.Should().BeTrue();
        noAnchor.Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");

        // Mismatched certificate type (verify ECDSA sig with RSA cert) -> fails
        var keyMismatch = svc.VerifyXml(ecdsaSigned.Value, rsaCert);
        keyMismatch.IsFailure.Should().BeTrue();

        // External ReferenceUri in SignXml fails
        var extRefSign = svc.SignXml(xml, rsaCert, new XmlSigningOptions { ReferenceUri = "https://evil.test/x" });
        extRefSign.IsFailure.Should().BeTrue();
        extRefSign.Error.Code.Should().Be("XmlDigitalSignatureService.ExternalReferenceNotAllowed");

        // Disallowed policy rejections
        svc.VerifyXml(ecdsaSigned.Value, ecdsaCert, new XmlVerificationOptions
        {
            AllowedCanonicalizationMethods = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.C14nTransformUrl },
        }).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedCanonicalizationMethod");

        svc.VerifyXml(ecdsaSigned.Value, ecdsaCert, new XmlVerificationOptions
        {
            AllowedSignatureMethods = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.RsaSha256Url },
        }).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");

        svc.VerifyXml(ecdsaSigned.Value, ecdsaCert, new XmlVerificationOptions
        {
            AllowedDigestMethods = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.Sha256DigestUrl },
        }).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedDigestMethod");

        svc.VerifyXml(ecdsaSigned.Value, ecdsaCert, new XmlVerificationOptions
        {
            AllowedTransformAlgorithms = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.C14nTransformUrl },
        }).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedTransform");

        // Namespace shadow / undeclaration (xmlns="") and Exclusive C14N PrefixList rendering
        var nsDoc = new XmlDocument { PreserveWhitespace = true };
        nsDoc.LoadXml("<Root xmlns=\"urn:outer\" xmlns:a=\"urn:a1\" xmlns:unused=\"urn:u\"><Mid xmlns=\"\" xmlns:a=\"urn:a2\"><a:Leaf a:k=\"1\">x</a:Leaf></Mid></Root>");
        var nsC14n = CanonicalXmlSerializer.CanonicalizeToString(nsDoc, XmlDSigConstants.C14nTransformUrl);
        nsC14n.Should().Contain("<Mid xmlns=\"\" xmlns:a=\"urn:a2\">");
        nsC14n.Should().Contain("<a:Leaf a:k=\"1\">x</a:Leaf>");

        var leafElem = (XmlElement)nsDoc.GetElementsByTagName("Leaf", "urn:a2")[0]!;
        var excLeaf = CanonicalXmlSerializer.CanonicalizeToString(leafElem, XmlDSigConstants.ExcC14nTransformUrl);
        excLeaf.Should().Be("<a:Leaf xmlns:a=\"urn:a2\" a:k=\"1\">x</a:Leaf>");
        var excWithUnused = CanonicalXmlSerializer.CanonicalizeToString(
            leafElem,
            XmlDSigConstants.ExcC14nTransformUrl,
            CanonicalXmlSerializer.ParsePrefixList("unused #default"));
        excWithUnused.Should().Contain("xmlns:unused=\"urn:u\"");

        // RSA-384 & ECDSA-384 / ECDSA-512 signing roundtrips + missing Algorithm/DigestValue/SignatureValue checks
        var rsa384 = svc.SignXml(xml, rsaCert, new XmlSigningOptions
        {
            SignatureMethod = XmlDSigConstants.RsaSha384Url,
            DigestMethod = XmlDSigConstants.Sha384DigestUrl,
        });
        rsa384.IsSuccess.Should().BeTrue();
        svc.VerifyXml(rsa384.Value, rsaCert).Value.Should().BeTrue();

        using var ec384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var ec384Cert = new CertificateRequest("CN=Ec384", ec384, HashAlgorithmName.SHA384).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var ec384Signed = svc.SignXml(xml, ec384Cert, new XmlSigningOptions { SignatureMethod = XmlDSigConstants.EcdsaSha384Url, DigestMethod = XmlDSigConstants.Sha384DigestUrl });
        ec384Signed.IsSuccess.Should().BeTrue();
        svc.VerifyXml(ec384Signed.Value, ec384Cert).Value.Should().BeTrue();

        using var ec521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        using var ec521Cert = new CertificateRequest("CN=Ec521", ec521, HashAlgorithmName.SHA512).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var ec521Signed = svc.SignXml(xml, ec521Cert, new XmlSigningOptions { SignatureMethod = XmlDSigConstants.EcdsaSha512Url, DigestMethod = XmlDSigConstants.Sha512DigestUrl });
        ec521Signed.IsSuccess.Should().BeTrue();
        svc.VerifyXml(ec521Signed.Value, ec521Cert).Value.Should().BeTrue();

        // Missing Algorithm attributes on CanonicalizationMethod, SignatureMethod, DigestMethod, Transform
        var missingC14nAttr = """<Doc><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Doc>""";
        svc.VerifyXml(missingC14nAttr, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedCanonicalizationMethod");

        var missingSigAttr = """<Doc><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod/><Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Doc>""";
        svc.VerifyXml(missingSigAttr, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");

        var missingDigestAttr = """<Doc><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI=""><DigestMethod/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Doc>""";
        svc.VerifyXml(missingDigestAttr, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedDigestMethod");

        var emptyTransformAttr = """<Doc><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI=""><Transforms><Transform/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Doc>""";
        var emptyTransRes = svc.VerifyXml(emptyTransformAttr, rsaCert);
        emptyTransRes.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedTransform");
        emptyTransRes.Error.Message.Should().NotBeNullOrWhiteSpace();

        var missingDigestVal = """<Doc><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Doc>""";
        svc.VerifyXml(missingDigestVal, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");

        var badRefNoEnveloped = """<Doc><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI=""><Transforms><Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Doc>""";
        svc.VerifyXml(badRefNoEnveloped, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");

        // Exact depth inside MaxXmlNestingDepth succeeds, >64 fails safely in SignXml Reference #id lookup
        var d60 = new XmlDocument { PreserveWhitespace = true };
        var r60 = d60.CreateElement("R");
        d60.AppendChild(r60);
        var cur60 = r60;
        for (int i = 0; i < 60; i++)
        {
            var n = d60.CreateElement("N");
            cur60.AppendChild(n);
            cur60 = n;
        }
        cur60.SetAttribute("Id", "deep-target");
        svc.SignXml(d60, rsaCert, new XmlSigningOptions { ReferenceUri = "#deep-target" }).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void XmlDSig_BoundaryDepthPrefixListsAndInvalidMessages_AreVerifiedStrictly()
    {
        var svc = XmlDigitalSignatureService.Instance;
        using var rsa = RSA.Create(2048);
        using var rsaCert = new CertificateRequest("CN=XmlEdge", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        // 1. Exact depth boundaries: CanonicalXmlSerializer MaxDepth=128 (depth 128 passes, depth 129 throws with "128")
        var exactDoc = new XmlDocument();
        var curExact = exactDoc.CreateElement("R");
        exactDoc.AppendChild(curExact);
        for (int i = 0; i < 128; i++) // root=0 + 128 = 128 (exact MaxDepth)
        {
            var next = exactDoc.CreateElement("N");
            curExact.AppendChild(next);
            curExact = next;
        }
        CanonicalXmlSerializer.CanonicalizeToString(exactDoc, XmlDSigConstants.C14nTransformUrl).Should().Contain("<N></N>");

        var overDoc = new XmlDocument();
        var curOver = overDoc.CreateElement("R");
        overDoc.AppendChild(curOver);
        for (int i = 0; i < 129; i++) // root=0 + 129 = 129 (MaxDepth + 1)
        {
            var next = overDoc.CreateElement("N");
            curOver.AppendChild(next);
            curOver = next;
        }
        var c14nOverEx = ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(overDoc, XmlDSigConstants.C14nTransformUrl)))
            .Should().Throw<CryptographicException>().Which;
        c14nOverEx.Message.Should().Contain("128");

        // 2. XmlDigitalSignatureService MaxXmlNestingDepth=64 (depth 64 succeeds, depth 65 fails with "64")
        var doc64 = new XmlDocument { PreserveWhitespace = true };
        var r64 = doc64.CreateElement("R");
        doc64.AppendChild(r64);
        var cur64 = r64;
        for (int i = 0; i < 62; i++) // doc=0, R=1, 62 N's = 63, target attribute node = 63 (or nested child=64)
        {
            var n = doc64.CreateElement("N");
            cur64.AppendChild(n);
            cur64 = n;
        }
        var leaf64 = doc64.CreateElement("N");
        leaf64.SetAttribute("Id", "d64");
        cur64.AppendChild(leaf64); // depth 64
        var d64Sign = svc.SignXml(doc64, rsaCert, new XmlSigningOptions { ReferenceUri = "#d64" });
        d64Sign.IsSuccess.Should().BeTrue();
        svc.VerifyXml(d64Sign.Value, rsaCert, new XmlVerificationOptions { RequireRootElementCoverage = false }).Value.Should().BeTrue();

        var doc65 = new XmlDocument { PreserveWhitespace = true };
        var cur65 = doc65.CreateElement("R");
        doc65.AppendChild(cur65);
        for (int i = 0; i < 64; i++) // R=1 + 64 = 65
        {
            var n = doc65.CreateElement("N");
            cur65.AppendChild(n);
            cur65 = n;
        }
        cur65.SetAttribute("Id", "d65");
        var d65Sign = svc.SignXml(doc65, rsaCert, new XmlSigningOptions { ReferenceUri = "#d65" });
        d65Sign.IsFailure.Should().BeTrue();
        d65Sign.Error.Message.Should().Contain("64");

        // 3. Programmatic prefix element without explicit xmlns attr + Exc-C14N redundant ns suppression + #default ancestor shadow + xml:lang override
        var progDoc = new XmlDocument();
        var progRoot = progDoc.CreateElement("R", "urn:r");
        progRoot.SetAttribute("xmlns", "urn:r");
        progDoc.AppendChild(progRoot);
        var pxElem = progDoc.CreateElement("px", "Tag", "urn:px");
        var xmlSpace = progDoc.CreateAttribute("xml", "space", "http://www.w3.org/XML/1998/namespace");
        xmlSpace.Value = "preserve";
        pxElem.Attributes.Append(xmlSpace);
        progRoot.AppendChild(pxElem);
        var progOut = CanonicalXmlSerializer.CanonicalizeToString(progDoc, XmlDSigConstants.C14nTransformUrl);
        progOut.Should().Contain("<px:Tag xmlns:px=\"urn:px\" xml:space=\"preserve\">");

        // Redundant namespace redeclaration & #default in Exc-C14N when ancestor has default ns and child clears it
        var shadowDoc = new XmlDocument { PreserveWhitespace = true };
        shadowDoc.LoadXml("<Root xmlns=\"urn:outer\" xmlns:a=\"urn:a\" xml:lang=\"fr\"><Mid xmlns=\"\" xmlns:a=\"urn:a\"><Sub xml:lang=\"en\">t\nline</Sub></Mid></Root>");
        var shadowMid = (XmlElement)shadowDoc.GetElementsByTagName("Mid")[0]!;
        var shadowSub = (XmlElement)shadowDoc.GetElementsByTagName("Sub")[0]!;
        CanonicalXmlSerializer.CanonicalizeToString(shadowDoc, XmlDSigConstants.C14nTransformUrl)
            .Should().Contain("<Mid xmlns=\"\"><Sub xml:lang=\"en\">t\nline</Sub></Mid>");
        CanonicalXmlSerializer.CanonicalizeToString(shadowSub, XmlDSigConstants.C14nTransformUrl)
            .Should().Be("<Sub xmlns:a=\"urn:a\" xml:lang=\"en\">t\nline</Sub>");
        CanonicalXmlSerializer.CanonicalizeToString(shadowSub, XmlDSigConstants.ExcC14nTransformUrl)
            .Should().Be("<Sub xml:lang=\"en\">t\nline</Sub>");
        CanonicalXmlSerializer.CanonicalizeToString(shadowMid, XmlDSigConstants.ExcC14nTransformUrl, CanonicalXmlSerializer.ParsePrefixList("#default"))
            .Should().Be("<Mid><Sub xml:lang=\"en\">t\nline</Sub></Mid>");
        CanonicalXmlSerializer.CanonicalizeToString(shadowDoc, XmlDSigConstants.ExcC14nTransformUrl, CanonicalXmlSerializer.ParsePrefixList("#default"))
            .Should().Contain("<Mid xmlns=\"\">");

        // C14N 1.1 relative xml:base + inherited xml:lang + ancestor xmlns on Subtree
        var c11Doc = new XmlDocument { PreserveWhitespace = true };
        c11Doc.LoadXml("<A xmlns:z=\"urn:z\" xml:lang=\"en\" xml:base=\"http://example.org/one/\"><B xml:base=\"two/\"><C/></B></A>");
        var cNode = (XmlElement)c11Doc.GetElementsByTagName("C")[0]!;
        var c11Sub = CanonicalXmlSerializer.CanonicalizeToString(cNode, XmlDSigConstants.C14n11TransformUrl);
        c11Sub.Should().Contain("xml:base=\"http://example.org/one/two/\"");
        c11Sub.Should().Contain("xml:lang=\"en\"");
        c11Sub.Should().Contain("xmlns:z=\"urn:z\"");

        // Default-namespaced document signed by SignXml -> <Signature xmlns="http://www.w3.org/2000/09/xmldsig#"> preserves verify
        var nsXml = "<Order xmlns=\"urn:orders\"><Amount>100</Amount></Order>";
        var nsSigned = svc.SignXml(nsXml, rsaCert);
        nsSigned.IsSuccess.Should().BeTrue();
        nsSigned.Value.Should().Contain("xmlns=\"http://www.w3.org/2000/09/xmldsig#\"");
        svc.VerifyXml(nsSigned.Value, rsaCert).Value.Should().BeTrue();

        // Missing reference target error code + message
        var missingRefSign = svc.SignXml("<Doc><A/></Doc>", rsaCert, new XmlSigningOptions { ReferenceUri = "#missing-id-xyz" });
        missingRefSign.IsFailure.Should().BeTrue();
        missingRefSign.Error.Code.Should().Be("XmlDigitalSignatureService.ComputationFailed");
        missingRefSign.Error.Message.Should().Contain("missing-id-xyz");

        // Unsupported signature/digest algorithms rejected by XmlSigningOptions
        ((Action)(() => _ = new XmlSigningOptions { SignatureMethod = "urn:bad-sig" }))
            .Should().Throw<ArgumentException>().Which.Message.Should().Contain("urn:bad-sig");
        ((Action)(() => _ = new XmlSigningOptions { DigestMethod = "urn:bad-dig" }))
            .Should().Throw<ArgumentException>().Which.Message.Should().Contain("urn:bad-dig");

        // Sign ECDSA cert with RSA algorithm & RSA cert with ECDSA algorithm fail cleanly
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecCert = new CertificateRequest("CN=EcMismatch", ec, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        svc.SignXml("<Doc/>", rsaCert, new XmlSigningOptions { SignatureMethod = XmlDSigConstants.EcdsaSha256Url }).IsFailure.Should().BeTrue();
        svc.SignXml("<Doc/>", ecCert, new XmlSigningOptions { SignatureMethod = XmlDSigConstants.RsaSha256Url }).IsFailure.Should().BeTrue();

        // Verify failure messages: disallowed transform, unsupported transform, unresolved #id, malformed base64, invalid digest, wrong key, InclusiveNamespaces PrefixList
        var signedValid = svc.SignXml("<Doc Id=\"root\"><Body>hello</Body></Doc>", rsaCert).Value;

        var disallowedTransformRes = svc.VerifyXml(signedValid, rsaCert, new XmlVerificationOptions
        {
            AllowedTransformAlgorithms = new HashSet<string>(StringComparer.Ordinal) { XmlDSigConstants.EnvelopedSignatureTransformUrl },
        });
        disallowedTransformRes.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedTransform");
        disallowedTransformRes.Error.Message.Should().Contain("permitted");

        var unsupportedTransformXml = signedValid.Replace(
            $"<Transform Algorithm=\"{XmlDSigConstants.EnvelopedSignatureTransformUrl}\" />",
            $"<Transform Algorithm=\"{XmlDSigConstants.EnvelopedSignatureTransformUrl}\" /><Transform Algorithm=\"urn:bad-xform\" />",
            StringComparison.Ordinal);
        if (unsupportedTransformXml == signedValid)
        {
            unsupportedTransformXml = signedValid.Replace(
                $"<Transform Algorithm=\"{XmlDSigConstants.EnvelopedSignatureTransformUrl}\"/>",
                $"<Transform Algorithm=\"{XmlDSigConstants.EnvelopedSignatureTransformUrl}\"/><Transform Algorithm=\"urn:bad-xform\"/>",
                StringComparison.Ordinal);
        }
        var unsupportedTransformRes = svc.VerifyXml(unsupportedTransformXml, rsaCert);
        unsupportedTransformRes.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedTransform");
        unsupportedTransformRes.Error.Message.Should().Contain("urn:bad-xform");

        var unresolvedRefXml = signedValid.Replace("URI=\"\"", "URI=\"#no-such-node\"", StringComparison.Ordinal);
        var unresolvedRes = svc.VerifyXml(unresolvedRefXml, rsaCert, new XmlVerificationOptions { RequireRootElementCoverage = false });
        unresolvedRes.Error.Code.Should().Be("XmlDigitalSignatureService.ReferenceTargetNotFound");
        unresolvedRes.Error.Message.Should().Contain("no-such-node");

        var badBase64Xml = System.Text.RegularExpressions.Regex.Replace(signedValid, "<DigestValue>[^<]+</DigestValue>", "<DigestValue>!!!NOT_BASE64!!!</DigestValue>");
        var badBase64Res = svc.VerifyXml(badBase64Xml, rsaCert);
        badBase64Res.Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");
        badBase64Res.Error.Message.Should().Contain("Base64");

        var wrongDigestXml = System.Text.RegularExpressions.Regex.Replace(signedValid, "<DigestValue>[^<]+</DigestValue>", "<DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue>");
        var wrongDigestRes = svc.VerifyXml(wrongDigestXml, rsaCert);
        wrongDigestRes.Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");
        wrongDigestRes.Error.Message.Should().Contain("cryptographic");

        // Wrong RSA key & weak 1024-bit RSA key
        using var otherRsa = RSA.Create(2048);
        using var otherRsaCert = new CertificateRequest("CN=OtherRsa", otherRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        svc.VerifyXml(signedValid, otherRsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");

        using var wrongEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongEcCert = new CertificateRequest("CN=WrongEc", wrongEc, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var ecValid = svc.SignXml("<Doc><Body>x</Body></Doc>", ecCert, new XmlSigningOptions { SignatureMethod = XmlDSigConstants.EcdsaSha256Url }).Value;
        svc.VerifyXml(ecValid, wrongEcCert).Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");

        // Exc-C14N Transform & CanonicalizationMethod with InclusiveNamespaces PrefixList="p": real digest+signature
        var prefixPayload = new XmlDocument { PreserveWhitespace = true };
        prefixPayload.LoadXml("<Root xmlns:p=\"urn:p\"><Body>ok</Body></Root>");
        var prefixSet = CanonicalXmlSerializer.ParsePrefixList("p");
        var payloadDigest = Convert.ToBase64String(SHA256.HashData(
            CanonicalXmlSerializer.Canonicalize(prefixPayload, XmlDSigConstants.ExcC14nTransformUrl, prefixSet)));
        var signedInfoTemplate = $"""
            <SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><InclusiveNamespaces xmlns="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p" /></CanonicalizationMethod><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" /><Reference URI=""><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" /><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><InclusiveNamespaces xmlns="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p" /></Transform></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" /><DigestValue>{payloadDigest}</DigestValue></Reference></SignedInfo>
            """;
        var fullWithSigDoc = new XmlDocument { PreserveWhitespace = true };
        fullWithSigDoc.LoadXml($"<Root xmlns:p=\"urn:p\"><Body>ok</Body><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{signedInfoTemplate}<SignatureValue>TEMP</SignatureValue></Signature></Root>");
        var sigInfoNode = (XmlElement)fullWithSigDoc.GetElementsByTagName("SignedInfo", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!;
        var sigBytes = rsa.SignData(
            CanonicalXmlSerializer.Canonicalize(sigInfoNode, XmlDSigConstants.ExcC14nTransformUrl, prefixSet),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        fullWithSigDoc.GetElementsByTagName("SignatureValue", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!.InnerText = Convert.ToBase64String(sigBytes);
        svc.VerifyXml(fullWithSigDoc, rsaCert).Value.Should().BeTrue();

        // XmlDocument SignXml overload checks explicit xmlns attribute on <Signature> and VerifyAndExtractSignedElement ReferenceUri
        var domSignTarget = new XmlDocument { PreserveWhitespace = true };
        domSignTarget.LoadXml("<Root><Payload Id=\"p1\">data</Payload></Root>");
        var domSigned = svc.SignXml(domSignTarget, rsaCert, new XmlSigningOptions { ReferenceUri = "#p1" });
        domSigned.IsSuccess.Should().BeTrue();
        ((XmlElement)domSignTarget.GetElementsByTagName("Signature", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!)
            .HasAttribute("xmlns").Should().BeTrue();
        var details = svc.VerifyAndExtractSignedElement(domSigned.Value, rsaCert, new XmlVerificationOptions { RequireRootElementCoverage = false });
        details.IsSuccess.Should().BeTrue();
        details.Value.ReferenceUri.Should().Be("#p1");

        // Unsupported (non-empty) CanonicalizationMethod, SignatureMethod, DigestMethod in VerifyXml -> kills && vs || mutants
        var badC14nBase = svc.SignXml("<Doc><Body>x</Body></Doc>", rsaCert, new XmlSigningOptions
        {
            CanonicalizationMethod = XmlDSigConstants.ExcC14nTransformUrl,
        }).Value;
        var badC14nAlgXml = badC14nBase.Replace($"CanonicalizationMethod Algorithm=\"{XmlDSigConstants.ExcC14nTransformUrl}\"", "CanonicalizationMethod Algorithm=\"urn:bad-c14n\"", StringComparison.Ordinal);
        svc.VerifyXml(badC14nAlgXml, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedCanonicalizationMethod");

        var badSigAlgXml = signedValid.Replace(XmlDSigConstants.RsaSha256Url, "urn:bad-sig-alg", StringComparison.Ordinal);
        svc.VerifyXml(badSigAlgXml, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");

        var badDigAlgXml = signedValid.Replace(XmlDSigConstants.Sha256DigestUrl, "urn:bad-dig-alg", StringComparison.Ordinal);
        svc.VerifyXml(badDigAlgXml, rsaCert).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedDigestMethod");

        // Weak 1024-bit RSA key rejected in VerifyXml
        using var weakRsa = RSA.Create(1024);
        using var weakCert = new CertificateRequest("CN=Weak1024", weakRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        svc.VerifyXml(signedValid, weakCert).IsFailure.Should().BeTrue();

        // VerifyXml >64 depth triggers ValidateUniqueIdsBounded with "64" in Error.Message
        var verifyDeep = new StringBuilder("<R><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>");
        for (int i = 0; i < 65; i++) { verifyDeep.Append("<N>"); }
        for (int i = 0; i < 65; i++) { verifyDeep.Append("</N>"); }
        verifyDeep.Append("</R>");
        var verifyDeepRes = svc.VerifyXml(verifyDeep.ToString(), rsaCert);
        verifyDeepRes.IsFailure.Should().BeTrue();
        verifyDeepRes.Error.Message.Should().Contain("64");

        // DTD / XXE rejection in XmlSignatureCertificateExtractor
        var xxeXml = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///nonexistent\">]><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>";
        XmlSignatureCertificateExtractor.ExtractCertificate(xxeXml).IsFailure.Should().BeTrue();

        // Text without CR and comment with CR+LF normalization
        var crDoc = new XmlDocument { PreserveWhitespace = true };
        crDoc.LoadXml("<T><!-- c\r\nd -->plain</T>");
        CanonicalXmlSerializer.CanonicalizeToString(crDoc, XmlDSigConstants.C14nWithCommentsTransformUrl)
            .Should().Be("<T><!-- c\nd -->plain</T>");

        // Adding custom/unsupported URIs to Allowed* bypasses allowlist and exercises intrinsic !IsSupported* guards (kills L320/L330/L372/L407/L414/L415)
        var bypassOpts = new XmlVerificationOptions
        {
            AllowedCanonicalizationMethods = new HashSet<string>(StringComparer.Ordinal) { "urn:bad-c14n", XmlDSigConstants.ExcC14nTransformUrl, XmlDSigConstants.C14nTransformUrl },
            AllowedSignatureMethods = new HashSet<string>(StringComparer.Ordinal) { "urn:bad-sig-alg", XmlDSigConstants.RsaSha256Url },
            AllowedDigestMethods = new HashSet<string>(StringComparer.Ordinal) { "urn:bad-dig-alg", XmlDSigConstants.Sha256DigestUrl },
            AllowedTransformAlgorithms = new HashSet<string>(StringComparer.Ordinal) { "urn:bad-xform", XmlDSigConstants.EnvelopedSignatureTransformUrl, XmlDSigConstants.ExcC14nTransformUrl, XmlDSigConstants.C14nTransformUrl },
        };
        svc.VerifyXml(badC14nAlgXml, rsaCert, bypassOpts).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedCanonicalizationMethod");
        svc.VerifyXml(badSigAlgXml, rsaCert, bypassOpts).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedSignatureMethod");
        svc.VerifyXml(badDigAlgXml, rsaCert, bypassOpts).Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedDigestMethod");
        var badXformUnsupported = svc.VerifyXml(unsupportedTransformXml, rsaCert, bypassOpts);
        badXformUnsupported.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedTransform");
        badXformUnsupported.Error.Message.Should().Contain("urn:bad-xform").And.Contain("not supported");

        // Exc-C14N prefix rebinding + redundant suppression on visibly-utilized elements (kills L346/L347)
        var rebindDoc = new XmlDocument { PreserveWhitespace = true };
        rebindDoc.LoadXml("<a:Root xmlns:a=\"urn:a1\"><a:Mid xmlns:a=\"urn:a2\"><a:Leaf xmlns:a=\"urn:a2\"/></a:Mid></a:Root>");
        var rebindOut = CanonicalXmlSerializer.CanonicalizeToString(rebindDoc, XmlDSigConstants.ExcC14nTransformUrl);
        rebindOut.Should().Be("<a:Root xmlns:a=\"urn:a1\"><a:Mid xmlns:a=\"urn:a2\"><a:Leaf></a:Leaf></a:Mid></a:Root>");

        // Exc-C14N #default with programmatic child without xmlns attr inside default-ns root (kills L313/L324)
        var progExcDoc = new XmlDocument();
        var progExcRoot = progExcDoc.CreateElement("Root", "urn:outer");
        progExcRoot.SetAttribute("xmlns", "urn:outer");
        progExcDoc.AppendChild(progExcRoot);
        var progExcMid = progExcDoc.CreateElement("Mid");
        progExcRoot.AppendChild(progExcMid);
        var progExcOut = CanonicalXmlSerializer.CanonicalizeToString(progExcDoc, XmlDSigConstants.ExcC14nTransformUrl, CanonicalXmlSerializer.ParsePrefixList("#default"));
        progExcOut.Should().Be("<Root xmlns=\"urn:outer\"><Mid xmlns=\"\"></Mid></Root>");

        // C14N 1.1 3-level xml:base + xml:lang deduplication (kills L565/L580/L584)
        var base3Doc = new XmlDocument { PreserveWhitespace = true };
        base3Doc.LoadXml("<A xml:base=\"http://example.org/a/\" xml:lang=\"en\"><B xml:base=\"b/\"><C xml:base=\"c/\"><Target/></C></B></A>");
        var target3 = (XmlElement)base3Doc.GetElementsByTagName("Target")[0]!;
        var target3Out = CanonicalXmlSerializer.CanonicalizeToString(target3, XmlDSigConstants.C14n11TransformUrl);
        target3Out.Should().Be("<Target xml:base=\"http://example.org/a/b/c/\" xml:lang=\"en\"></Target>");

        // Embedded certificate key-type mismatch (RSA sig with ECDSA KeyInfo & ECDSA sig with RSA KeyInfo, expectedCert = null) -> kills L625/L636
        var rsaSigWithEcKeyInfo = System.Text.RegularExpressions.Regex.Replace(
            signedValid,
            "<X509Certificate>[^<]+</X509Certificate>",
            $"<X509Certificate>{Convert.ToBase64String(ecCert.RawData)}</X509Certificate>");
        svc.VerifyXml(rsaSigWithEcKeyInfo, null, new XmlVerificationOptions { CustomTrustAnchors = [ecCert] }).IsFailure.Should().BeTrue();

        var ecSigWithRsaKeyInfo = System.Text.RegularExpressions.Regex.Replace(
            ecValid,
            "<X509Certificate>[^<]+</X509Certificate>",
            $"<X509Certificate>{Convert.ToBase64String(rsaCert.RawData)}</X509Certificate>");
        svc.VerifyXml(ecSigWithRsaKeyInfo, null, new XmlVerificationOptions { CustomTrustAnchors = [rsaCert] }).IsFailure.Should().BeTrue();

        // XmlSignatureCertificateExtractor MaxCharactersInDocument (10_000_000) boundary
        var hugeXml = "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">" + new string('a', 10_000_050) + "</Signature>";
        var hugeRes = XmlSignatureCertificateExtractor.ExtractCertificate(hugeXml);
        hugeRes.IsFailure.Should().BeTrue();
        hugeRes.Error.Code.Should().Be("XmlSignatureCertificateExtractor.XmlLoadFailed");

        // Subtree C14N 1.1 exact depth=128 vs depth=129 (kills L500/L502 in CollectInheritedXmlAttributes)
        var subExactDoc = new XmlDocument();
        var subCur = subExactDoc.CreateElement("R");
        subExactDoc.AppendChild(subCur);
        for (int i = 0; i < 128; i++) // 128 ancestors above subCur -> exact MaxDepth=128 passes
        {
            var next = subExactDoc.CreateElement("N");
            subCur.AppendChild(next);
            subCur = next;
        }
        CanonicalXmlSerializer.CanonicalizeToString(subCur, XmlDSigConstants.C14n11TransformUrl).Should().Be("<N></N>");
        var subOver = subExactDoc.CreateElement("N"); // 129 ancestors -> throws!
        subCur.AppendChild(subOver);
        var subOverEx = ((Action)(() => CanonicalXmlSerializer.CanonicalizeToString(subOver, XmlDSigConstants.C14n11TransformUrl)))
            .Should().Throw<CryptographicException>().Which;
        subOverEx.Message.Should().Contain("128");

        // Reference missing URI attribute entirely with valid digest/signature -> rejected ONLY if HasAttribute("URI") is checked (kills L422)
        var noUriBody = new XmlDocument { PreserveWhitespace = true };
        noUriBody.LoadXml("<Root><Body>ok</Body></Root>");
        var noUriDigest = Convert.ToBase64String(SHA256.HashData(CanonicalXmlSerializer.Canonicalize(noUriBody, XmlDSigConstants.ExcC14nTransformUrl)));
        var noUriSi = $"""
            <SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" /><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" /><Reference><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" /><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" /></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" /><DigestValue>{noUriDigest}</DigestValue></Reference></SignedInfo>
            """;
        var noUriFull = new XmlDocument { PreserveWhitespace = true };
        noUriFull.LoadXml($"<Root><Body>ok</Body><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{noUriSi}<SignatureValue>TEMP</SignatureValue></Signature></Root>");
        var noUriSiNode = (XmlElement)noUriFull.GetElementsByTagName("SignedInfo", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!;
        var noUriSigBytes = rsa.SignData(CanonicalXmlSerializer.Canonicalize(noUriSiNode, XmlDSigConstants.ExcC14nTransformUrl), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        noUriFull.GetElementsByTagName("SignatureValue", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!.InnerText = Convert.ToBase64String(noUriSigBytes);
        var noUriDetails = svc.VerifyAndExtractSignedElement(noUriFull, rsaCert);
        noUriDetails.IsSuccess.Should().BeTrue();
        noUriDetails.Value.ReferenceUri.Should().BeNull();

        // Embedded key-type mismatch WITHOUT CustomTrustAnchors fails UntrustedCertificate
        svc.VerifyXml(rsaSigWithEcKeyInfo, null, new XmlVerificationOptions()).Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");
        svc.VerifyXml(ecSigWithRsaKeyInfo, null, new XmlVerificationOptions()).Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");

        // Programmatic attr with prefix "p" and empty NamespaceURI + xml:space in Exc-C14N + xmlns:xml on ancestor
        var weirdAttrDoc = new XmlDocument();
        var weirdRoot = weirdAttrDoc.CreateElement("Root");
        weirdRoot.SetAttribute("xmlns:xml", "http://www.w3.org/XML/1998/namespace");
        weirdRoot.SetAttribute("foo", "bar");
        var weirdSub = weirdAttrDoc.CreateElement("Sub");
        var pEmptyNs = weirdAttrDoc.CreateAttribute("p", "k", string.Empty);
        pEmptyNs.Value = "v";
        weirdSub.Attributes.Append(pEmptyNs);
        var xmlSp = weirdAttrDoc.CreateAttribute("xml", "space", "http://www.w3.org/XML/1998/namespace");
        xmlSp.Value = "preserve";
        weirdSub.Attributes.Append(xmlSp);
        weirdRoot.AppendChild(weirdSub);
        weirdAttrDoc.AppendChild(weirdRoot);
        CanonicalXmlSerializer.CanonicalizeToString(weirdSub, XmlDSigConstants.ExcC14nTransformUrl)
            .Should().Be("<Sub p:k=\"v\" xml:space=\"preserve\"></Sub>");

        // C14N 1.0 subtree with xmlns:xml & normal attr on ancestor (kills L515/L516)
        var xmlNsDoc = new XmlDocument();
        xmlNsDoc.LoadXml("<Root xmlns:xml=\"http://www.w3.org/XML/1998/namespace\" foo=\"bar\" xml:lang=\"en\"><Sub/></Root>");
        var xmlNsSub = (XmlElement)xmlNsDoc.GetElementsByTagName("Sub")[0]!;
        CanonicalXmlSerializer.CanonicalizeToString(xmlNsSub, XmlDSigConstants.C14nTransformUrl)
            .Should().Be("<Sub xml:lang=\"en\"></Sub>");

        // Malformed parent xml:base URI in C14N 1.1 does not throw NullReferenceException (kills L584)
        var malBaseDoc = new XmlDocument();
        malBaseDoc.LoadXml("<A xml:base=\"http://[invalid\"><B xml:base=\"sub/\"><Target/></B></A>");
        var malTarget = (XmlElement)malBaseDoc.GetElementsByTagName("Target")[0]!;
        CanonicalXmlSerializer.CanonicalizeToString(malTarget, XmlDSigConstants.C14n11TransformUrl)
            .Should().Contain("xml:base=");

        // Internal ResolveSignatureHashAlgorithm & ComputeDigest unsupported errors (kills L704/L737 4x)
        ((Action)(() => XmlDigitalSignatureService.ResolveSignatureHashAlgorithm("urn:bad-sig")))
            .Should().Throw<CryptographicException>().Which.Message.Should().Contain("urn:bad-sig");
        ((Action)(() => XmlDigitalSignatureService.ComputeDigest("urn:bad-dig", [])))
            .Should().Throw<CryptographicException>().Which.Message.Should().Contain("urn:bad-dig");

        // Internal ValidatePublicKeyPresent & VerifySignatureBytes direct key/size boundaries (kills L615/L626/L645)
        XmlDigitalSignatureService.ValidatePublicKeyPresent(rsaCert, requiresEcdsa: true, returnErrorOnKeyMismatch: false).Value.Should().BeFalse();
        XmlDigitalSignatureService.ValidatePublicKeyPresent(ecCert, requiresEcdsa: false, returnErrorOnKeyMismatch: false).Value.Should().BeFalse();
        var weakValidSig = weakRsa.SignData([1, 2, 3], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        XmlDigitalSignatureService.VerifySignatureBytes(XmlDSigConstants.RsaSha256Url, [1, 2, 3], weakValidSig, weakCert, requiresEcdsa: false).Should().BeFalse();

        // Reference Transform C14nWithCommentsTransformUrl on XML containing comment -> kills L399
        var commentXmlDoc = new XmlDocument { PreserveWhitespace = true };
        commentXmlDoc.LoadXml("<Root><!-- keep-in-digest --><Body>ok</Body></Root>");
        var commentDigest = Convert.ToBase64String(SHA256.HashData(CanonicalXmlSerializer.Canonicalize(commentXmlDoc, XmlDSigConstants.C14nWithCommentsTransformUrl)));
        var commentSi = $"""
            <SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments" /><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" /><Reference URI=""><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" /><Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments" /></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" /><DigestValue>{commentDigest}</DigestValue></Reference></SignedInfo>
            """;
        var commentFull = new XmlDocument { PreserveWhitespace = true };
        commentFull.LoadXml($"<Root><!-- keep-in-digest --><Body>ok</Body><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{commentSi}<SignatureValue>TEMP</SignatureValue></Signature></Root>");
        var commentSiNode = (XmlElement)commentFull.GetElementsByTagName("SignedInfo", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!;
        var commentSigBytes = rsa.SignData(CanonicalXmlSerializer.Canonicalize(commentSiNode, XmlDSigConstants.C14nWithCommentsTransformUrl), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        commentFull.GetElementsByTagName("SignatureValue", XmlDSigConstants.XmlDsigNamespaceUrl)[0]!.InnerText = Convert.ToBase64String(commentSigBytes);
        svc.VerifyXml(commentFull, rsaCert).Value.Should().BeTrue();

        // Prefixed subtree <p:Sub> inside <Root xmlns="urn:r" foo="bar"> in C14N 1.0 kills L515/L516
        var ancScopeDoc = new XmlDocument();
        ancScopeDoc.LoadXml("<Root xmlns=\"urn:r\" foo=\"bar\"><p:Sub xmlns:p=\"urn:p\"/></Root>");
        var ancSub = (XmlElement)ancScopeDoc.GetElementsByTagName("Sub", "urn:p")[0]!;
        CanonicalXmlSerializer.CanonicalizeToString(ancSub, XmlDSigConstants.C14nTransformUrl)
            .Should().Be("<p:Sub xmlns=\"urn:r\" xmlns:p=\"urn:p\"></p:Sub>");

        // Programmatic attr with prefix "p" and empty NamespaceURI inside <Root xmlns:p="urn:p"> in Exc-C14N omits xmlns:p (kills L281)
        var emptyNsAttrDoc = new XmlDocument();
        var emptyNsRoot = emptyNsAttrDoc.CreateElement("Root");
        emptyNsRoot.SetAttribute("xmlns:p", "urn:p");
        var emptyNsSub = emptyNsAttrDoc.CreateElement("Sub");
        var emptyNsPAttr = emptyNsAttrDoc.CreateAttribute("p", "k", string.Empty);
        emptyNsPAttr.Value = "v";
        emptyNsSub.Attributes.Append(emptyNsPAttr);
        emptyNsRoot.AppendChild(emptyNsSub);
        emptyNsAttrDoc.AppendChild(emptyNsRoot);
        CanonicalXmlSerializer.CanonicalizeToString(emptyNsSub, XmlDSigConstants.ExcC14nTransformUrl)
            .Should().Be("<Sub xmlns:p=\"urn:p\" p:k=\"v\"></Sub>");

        // Programmatic SetAttribute("xmlns", "urn:unused") in Exc-C14N is treated as namespace declaration and omitted
        var unusedSetAttrDoc = new XmlDocument();
        var unusedSetRoot = unusedSetAttrDoc.CreateElement("p", "Root", "urn:p");
        unusedSetRoot.SetAttribute("xmlns", "urn:unused");
        unusedSetAttrDoc.AppendChild(unusedSetRoot);
        CanonicalXmlSerializer.CanonicalizeToString(unusedSetRoot, XmlDSigConstants.ExcC14nTransformUrl)
            .Should().Be("<p:Root xmlns:p=\"urn:p\"></p:Root>");

        // Parsed LoadXml Exc-C14N #default with <p:Mid xmlns="" xmlns:p="urn:p">
        var parsedPrefExc = new XmlDocument();
        parsedPrefExc.LoadXml("<Root xmlns=\"urn:outer\"><p:Mid xmlns=\"\" xmlns:p=\"urn:p\"/></Root>");
        CanonicalXmlSerializer.CanonicalizeToString(parsedPrefExc, XmlDSigConstants.ExcC14nTransformUrl, CanonicalXmlSerializer.ParsePrefixList("#default"))
            .Should().Be("<Root xmlns=\"urn:outer\"><p:Mid xmlns=\"\" xmlns:p=\"urn:p\"></p:Mid></Root>");

        // Exc-C14N #default on prefixed element <p:Mid xmlns=""> inside default-ns <Root xmlns="urn:outer"> (kills L313/L324)
        var prefExcDoc = new XmlDocument();
        var prefExcRoot = prefExcDoc.CreateElement("Root", "urn:outer");
        prefExcRoot.SetAttribute("xmlns", "urn:outer");
        var prefExcMid = prefExcDoc.CreateElement("p", "Mid", "urn:p");
        prefExcMid.SetAttribute("xmlns", string.Empty);
        prefExcRoot.AppendChild(prefExcMid);
        prefExcDoc.AppendChild(prefExcRoot);
        CanonicalXmlSerializer.CanonicalizeToString(prefExcDoc, XmlDSigConstants.ExcC14nTransformUrl, CanonicalXmlSerializer.ParsePrefixList("#default"))
            .Should().Be("<Root xmlns=\"urn:outer\"><p:Mid xmlns=\"\" xmlns:p=\"urn:p\"></p:Mid></Root>");
    }
}
