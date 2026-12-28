// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.XmlDSig.Tests;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using AwesomeAssertions;
using EricksonLopez.Security.Cryptography.XmlDSig.Tests.Fixtures;
using Xunit;

public sealed class XmlDigitalSignatureAdversarialTests : IClassFixture<XmlSigningCertificatesFixture>
{
    private readonly X509Certificate2 _cert;

    public XmlDigitalSignatureAdversarialTests(XmlSigningCertificatesFixture fixture)
    {
        ArgumentNullException.ThrowIfNull(fixture);
        _cert = fixture.Cert;
    }

    [Fact]
    public void VerifyXml_UnanchoredKeyInfoCertificate_EvenWhenRequireTrustedCertificateIsFalse_FailsClosed_SEC079()
    {
        using var attackerRsa = RSA.Create(2048);
        var attackerReq = new CertificateRequest("CN=AttackerKeyInfo", attackerRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var attackerCert = attackerReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));

        var signedByAttacker = XmlDigitalSignatureService.Instance.SignXml("<Payment><Amount>999999</Amount></Payment>", attackerCert);
        signedByAttacker.IsSuccess.Should().BeTrue();

        var defaultVerify = XmlDigitalSignatureService.Instance.VerifyXml(signedByAttacker.Value, expectedCertificate: null);
        defaultVerify.IsFailure.Should().BeTrue();
        defaultVerify.Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");

        var relaxedVerify = XmlDigitalSignatureService.Instance.VerifyXml(
            signedByAttacker.Value,
            expectedCertificate: null,
            new XmlVerificationOptions { RequireTrustedCertificate = false });
        relaxedVerify.IsFailure.Should().BeTrue();
        relaxedVerify.Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");
    }

    [Fact]
    public void VerifyXml_CaIssuedLeafCertificate_VerifiesOnlyAgainstPinnedCustomTrustAnchor_SEC079()
    {
        using var caRsa = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=EnterpriseXmlRootCA", caRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var rootCaWithKey = caReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(365));

        using var leafRsa = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=FiscalInvoiceSigner", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var issuedLeafPub = leafReq.Create(
            rootCaWithKey,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(90),
            [1, 2, 3, 4, 5, 6, 7, 8]);
        using var leafWithKey = issuedLeafPub.CopyWithPrivateKey(leafRsa);

        using var pinnedRootCa = X509CertificateLoader.LoadCertificate(rootCaWithKey.RawData);

        var signedResult = XmlDigitalSignatureService.Instance.SignXml("<Invoice Id=\"inv1\"><Amount>450.00</Amount></Invoice>", leafWithKey);
        signedResult.IsSuccess.Should().BeTrue();

        // Without custom trust anchor -> rejected (never falls back to OS trust store)
        var unanchoredResult = XmlDigitalSignatureService.Instance.VerifyXml(signedResult.Value, expectedCertificate: null);
        unanchoredResult.IsFailure.Should().BeTrue();
        unanchoredResult.Error.Code.Should().Be("XmlDigitalSignatureService.UntrustedCertificate");

        // With pinned CustomTrustAnchors -> succeeds
        var anchoredResult = XmlDigitalSignatureService.Instance.VerifyXml(
            signedResult.Value,
            expectedCertificate: null,
            new XmlVerificationOptions { CustomTrustAnchors = new List<X509Certificate2> { pinnedRootCa } });
        anchoredResult.IsSuccess.Should().BeTrue();
        anchoredResult.Value.Should().BeTrue();
    }

    [Fact]
    public void SignAndVerifyXml_EcdsaP256P384P521_RoundtripsAndRejectsTampering()
    {
        var curves = new (ECCurve Curve, HashAlgorithmName CertHash, string SigMethod, string DigestMethod)[]
        {
            (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", SignedXml.XmlDsigSHA256Url),
            (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", SignedXml.XmlDsigSHA384Url),
            (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", SignedXml.XmlDsigSHA512Url),
        };

        foreach (var (curve, certHash, sigMethod, digestMethod) in curves)
        {
            using var ecdsa = ECDsa.Create(curve);
            var req = new CertificateRequest("CN=EcdsaXmlSigner", ecdsa, certHash);
            using var rawCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
            var pfx = rawCert.Export(X509ContentType.Pfx);
            using var certWithKey = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
            using var certPub = X509CertificateLoader.LoadCertificate(rawCert.RawData);

            var signOpts = new XmlSigningOptions
            {
                CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl,
                SignatureMethod = sigMethod,
                DigestMethod = digestMethod,
            };

            var signResult = XmlDigitalSignatureService.Instance.SignXml("<Order Id=\"ord1\"><Total>250</Total></Order>", certWithKey, signOpts);
            signResult.IsSuccess.Should().BeTrue();

            var verifyResult = XmlDigitalSignatureService.Instance.VerifyXml(signResult.Value, certPub);
            verifyResult.IsSuccess.Should().BeTrue();
            verifyResult.Value.Should().BeTrue();

            var tampered = signResult.Value.Replace("<Total>250</Total>", "<Total>9999</Total>", StringComparison.Ordinal);
            var tamperedResult = XmlDigitalSignatureService.Instance.VerifyXml(tampered, certPub);
            tamperedResult.IsFailure.Should().BeTrue();
            tamperedResult.Error.Code.Should().Be("XmlDigitalSignatureService.InvalidSignature");
        }
    }

    [Theory]
    [InlineData("http://www.w3.org/2000/09/xmldsig#base64")]
    [InlineData("http://www.w3.org/TR/1999/REC-xslt-19991116")]
    [InlineData("http://www.w3.org/TR/1999/REC-xpath-19991116")]
    [InlineData("http://www.w3.org/2002/06/xmldsig-filter2")]
    public void VerifyXml_DangerousOrNonXmlTransforms_RejectedByDefault(string disallowedTransform)
    {
        var signResult = XmlDigitalSignatureService.Instance.SignXml("<Doc><Payload>Data</Payload></Doc>", _cert);
        signResult.IsSuccess.Should().BeTrue();

        var injectedXml = signResult.Value.Replace(
            $"Algorithm=\"{SignedXml.XmlDsigC14NTransformUrl}\"",
            $"Algorithm=\"{disallowedTransform}\"",
            StringComparison.Ordinal);

        var verifyResult = XmlDigitalSignatureService.Instance.VerifyXml(injectedXml, _cert);
        verifyResult.IsFailure.Should().BeTrue();
        verifyResult.Error.Code.Should().Be("XmlDigitalSignatureService.DisallowedTransform");
    }

    [Fact]
    public void VerifyXml_MultipleReferencesInSignedInfo_RejectedBeforeCheckSignature()
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml("<Root Id=\"r1\"><Child Id=\"c1\">Value</Child></Root>");

        var signedXml = new SignedXml(doc) { SigningKey = _cert.GetRSAPrivateKey() };
        var ref1 = new Reference("#r1") { DigestMethod = SignedXml.XmlDsigSHA256Url };
        ref1.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        ref1.AddTransform(new XmlDsigExcC14NTransform());
        var ref2 = new Reference("#c1") { DigestMethod = SignedXml.XmlDsigSHA256Url };
        ref2.AddTransform(new XmlDsigExcC14NTransform());

        signedXml.AddReference(ref1);
        signedXml.AddReference(ref2);
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signedXml.SignedInfo!.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        signedXml.ComputeSignature();
        doc.DocumentElement!.AppendChild(doc.ImportNode(signedXml.GetXml(), true));

        var verifyResult = XmlDigitalSignatureService.Instance.VerifyXml(doc, _cert);
        verifyResult.IsFailure.Should().BeTrue();
        verifyResult.Error.Code.Should().Be("XmlDigitalSignatureService.MultipleReferencesNotAllowed");
    }

    [Fact]
    public void VerifyXml_ExternalReferenceUriOrMissingFragmentTarget_RejectedBeforeCheckSignature()
    {
        var signResult = XmlDigitalSignatureService.Instance.SignXml("<Root><Data>OK</Data></Root>", _cert);
        signResult.IsSuccess.Should().BeTrue();

        var externalRefXml = signResult.Value.Replace("URI=\"\"", "URI=\"http://127.0.0.1:65530/ssrf.xml\"", StringComparison.Ordinal);
        var extResult = XmlDigitalSignatureService.Instance.VerifyXml(externalRefXml, _cert);
        extResult.IsFailure.Should().BeTrue();
        extResult.Error.Code.Should().Be("XmlDigitalSignatureService.ExternalReferenceNotAllowed");

        var missingTargetXml = signResult.Value.Replace("URI=\"\"", "URI=\"#does_not_exist\"", StringComparison.Ordinal);
        var missingResult = XmlDigitalSignatureService.Instance.VerifyXml(missingTargetXml, _cert);
        missingResult.IsFailure.Should().BeTrue();
        missingResult.Error.Code.Should().Be("XmlDigitalSignatureService.ReferenceTargetNotFound");
    }

    [Fact]
    public void VerifyXml_CaseVariantDuplicateIdsOnSameOrDifferentElements_Rejected()
    {
        var crossCaseXml = "<Doc><Section ID=\"target_1\">Legit</Section><Wrapper id=\"target_1\">Evil</Wrapper></Doc>";
        var signedCross = XmlDigitalSignatureService.Instance.SignXml(crossCaseXml, _cert);
        signedCross.IsSuccess.Should().BeTrue();

        var verifyCross = XmlDigitalSignatureService.Instance.VerifyXml(signedCross.Value, _cert);
        verifyCross.IsFailure.Should().BeTrue();
        verifyCross.Error.Code.Should().Be("XmlDigitalSignatureService.DuplicateIdDetected");

        var sameElemXml = "<Doc Id=\"first_id\" ID=\"second_id\"><Data>Payload</Data></Doc>";
        var signedSame = XmlDigitalSignatureService.Instance.SignXml(sameElemXml, _cert);
        signedSame.IsSuccess.Should().BeTrue();

        var verifySame = XmlDigitalSignatureService.Instance.VerifyXml(signedSame.Value, _cert);
        verifySame.IsFailure.Should().BeTrue();
        verifySame.Error.Code.Should().Be("XmlDigitalSignatureService.DuplicateIdDetected");
    }

    [Fact]
    public void XmlOperations_XxeAndDtdPayloads_DeterministicallyProhibited()
    {
        const string xxePayload = """
            <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
            <Root>&xxe;</Root>
            """;

        XmlDigitalSignatureService.Instance.SignXml(xxePayload, _cert).IsFailure.Should().BeTrue();
        XmlDigitalSignatureService.Instance.VerifyXml(xxePayload, _cert).IsFailure.Should().BeTrue();
        XmlSignatureCertificateExtractor.ExtractCertificate(xxePayload).IsFailure.Should().BeTrue();
    }
}
