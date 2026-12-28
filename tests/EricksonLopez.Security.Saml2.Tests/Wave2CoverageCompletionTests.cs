// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.Claims;
using EricksonLopez.Security.Saml2.Cryptography;
using EricksonLopez.Security.Saml2.Enums;
using EricksonLopez.Security.Saml2.Models;
using EricksonLopez.Security.Saml2.Services;
using EricksonLopez.Security.Saml2.Tests.Fixtures;
using EricksonLopez.Security.Saml2.Xsw;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Xunit;

namespace EricksonLopez.Security.Saml2.Tests;

public sealed class Wave2CoverageCompletionTests : IClassFixture<SamlTestCertificatesFixture>
{
    private const string Saml2ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string Saml2AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string XmlEncNs = "http://www.w3.org/2001/04/xmlenc#";
    private const string XmlEnc11Ns = "http://www.w3.org/2009/xmlenc11#";
    private const string XmlDsigNs = "http://www.w3.org/2000/09/xmldsig#";

    private static readonly DateTimeOffset FixedNow = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly X509Certificate2 _idpCert;
    private readonly X509Certificate2 _spCert;
    private readonly X509Certificate2 _spDecCert;

    public Wave2CoverageCompletionTests(SamlTestCertificatesFixture fixture)
    {
        ArgumentNullException.ThrowIfNull(fixture);
        _idpCert = fixture.IdpCert;
        _spCert = fixture.SpCert;
        _spDecCert = fixture.SpDecCert;
    }

    [Fact]
    public async Task DefaultInterfaceMethods_And_Saml2RequestId_And_ReplayCache_CoverAllBranches()
    {
        // 1. ISaml2AssertionDecryptor default interface method
        ISaml2AssertionDecryptor defaultDecryptor = new MinimalDecryptorStub();
        var dummyDoc = LoadXml("<EncryptedAssertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" />");
        var defDecRes = defaultDecryptor.DecryptAssertion(dummyDoc.DocumentElement!, _spDecCert, outerResponseSignatureVerified: true);
        defDecRes.IsSuccess.Should().BeTrue();
        defDecRes.Value.LocalName.Should().Be("Assertion");

        // 2. ISaml2Service default interface method ProcessLogoutRequestAsync
        ISaml2Service defaultService = new MinimalSaml2ServiceStub();
        var defSloRes = await defaultService.ProcessLogoutRequestAsync("<LogoutRequest />");
        defSloRes.IsFailure.Should().BeTrue();
        defSloRes.Error.Code.Should().Be("Security.PolicyViolation");

        // 3. Saml2RequestId conversions, ToString, and >256 length NCName boundary
        Saml2RequestId reqId = "_req_123";
        string reqIdStr = reqId;
        reqIdStr.Should().Be("_req_123");
        reqId.ToString().Should().Be("_req_123");
        Saml2RequestId.IsValidXmlNcName(null).Should().BeFalse();
        Assert.Throws<ArgumentException>(() => new Saml2RequestId(new string('a', 257)));

        // 4. InMemorySaml2ReplayCache: MaxCapacity <= 0, 1024-op sweep, and ContainsAsync branches
        var fakeTime = new FakeTimeProvider(FixedNow);
        var cache = new InMemorySaml2ReplayCache(fakeTime, maxCapacity: 0);
        (await cache.TryAddAsync("_zero", FixedNow.AddMinutes(5))).Should().BeFalse();

        cache.MaxCapacity = 2000;
        await Assert.ThrowsAnyAsync<ArgumentException>(() => cache.ContainsAsync(""));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cache.ContainsAsync("_id", cts.Token));

        (await cache.ContainsAsync("_missing")).Should().BeFalse();
        (await cache.TryAddAsync("_shortLived", FixedNow.AddSeconds(10))).Should().BeTrue();
        (await cache.ContainsAsync("_shortLived")).Should().BeTrue();

        fakeTime.Advance(TimeSpan.FromSeconds(30));
        (await cache.ContainsAsync("_shortLived")).Should().BeFalse();

        // Insert an item that will expire, advance time, then perform 1024 insertions to trigger periodic sweep
        (await cache.TryAddAsync("_toSweep", fakeTime.GetUtcNow().AddSeconds(5))).Should().BeTrue();
        fakeTime.Advance(TimeSpan.FromSeconds(10));
        var future = fakeTime.GetUtcNow().AddMinutes(10);
        for (int i = 0; i < 1025; i++)
        {
            (await cache.TryAddAsync($"_bulk_{i}", future)).Should().BeTrue();
        }
    }

    [Fact]
    public void Saml2XswValidator_DepthLimitsInvalidIdsProtocolWrappersAndGlobalUniqueIds()
    {
        var validator = new Saml2XswValidator();

        // 1. ValidateAndExtractAssertion: depth > 64 and invalid NCName ID
        var deepAssertionDoc = BuildDeeplyNestedXml(66, "urn:oasis:names:tc:SAML:2.0:protocol", "Response");
        validator.ValidateAndExtractAssertion(deepAssertionDoc).IsFailure.Should().BeTrue();

        var invalidIdResponseDoc = LoadXml("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"123-bad\" />");
        validator.ValidateAndExtractAssertion(invalidIdResponseDoc).IsFailure.Should().BeTrue();

        // 2. ValidateProtocolDocumentIdsAndStructure
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(new XmlDocument(), "LogoutRequest").IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(LoadXml("<Wrong xmlns=\"urn:wrong\" />"), "LogoutRequest").IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(BuildDeeplyNestedXml(66, Saml2ProtocolNs, "LogoutRequest"), "LogoutRequest").IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml("<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_a\" Id=\"_b\" />"),
            "LogoutRequest").IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml("<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_a\"><Wrap><samlp:LogoutRequest ID=\"_b\" /></Wrap></samlp:LogoutRequest>"),
            "LogoutRequest").IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml("<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_a\"><samlp:Extensions><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_c\" /></samlp:Extensions></samlp:LogoutRequest>"),
            "LogoutRequest").IsFailure.Should().BeTrue();

        // 3. ValidateGlobalUniqueIds
        Saml2XswValidator.ValidateGlobalUniqueIds(new XmlDocument(), out _).IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateGlobalUniqueIds(BuildDeeplyNestedXml(66, Saml2ProtocolNs, "Response"), out _).IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"_a\" id=\"_b\" />"), out _).IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"123-bad\" />"), out _).IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"_dup\"><Child Id=\"_DUP\" /></Root>"), out _).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void Saml2AssertionDecryptor_AesGcmAndCbcKeySizesPeerEncryptedKeyAndOaepPaddingBranches()
    {
        var decryptor = new Saml2AssertionDecryptor();
        const string validAssertionXml = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_dec1\" Version=\"2.0\" IssueInstant=\"2026-06-15T12:00:00Z\" />";

        // 1. AES-128-GCM and AES-192-GCM with OAEP-SHA384, OAEP-SHA512, and OAEP-1.1 SHA1 + peer EncryptedKey
        var aes128GcmPeer = BuildEncryptedAssertionElement(
            validAssertionXml,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            oaepPadding: RSAEncryptionPadding.OaepSHA384,
            digestMethodUri: SignedXml.XmlDsigSHA384Url,
            mgfUri: "http://www.w3.org/2009/xmlenc11#mgf1sha384",
            placeKeyAsPeer: true);
        decryptor.DecryptAssertion(aes128GcmPeer, _spDecCert).IsSuccess.Should().BeTrue();

        var aes192GcmSha512 = BuildEncryptedAssertionElement(
            validAssertionXml,
            "http://www.w3.org/2009/xmlenc11#aes192-gcm",
            keySizeBytes: 24,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            oaepPadding: RSAEncryptionPadding.OaepSHA512,
            digestMethodUri: SignedXml.XmlDsigSHA512Url,
            mgfUri: "http://www.w3.org/2009/xmlenc11#mgf1sha512",
            placeKeyAsPeer: false,
            includeCommentInEncryptionMethod: true);
        decryptor.DecryptAssertion(aes192GcmSha512, _spDecCert).IsSuccess.Should().BeTrue();

        var aes128GcmOaep11Sha1 = BuildEncryptedAssertionElement(
            validAssertionXml,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: SignedXml.XmlDsigSHA1Url,
            mgfUri: "http://www.w3.org/2009/xmlenc11#mgf1sha1",
            placeKeyAsPeer: false);
        decryptor.DecryptAssertion(aes128GcmOaep11Sha1, _spDecCert).IsSuccess.Should().BeTrue();

        // 2. AES-128-CBC and AES-192-CBC when outerResponseSignatureVerified == true
        var aes128Cbc = BuildEncryptedAssertionElement(
            validAssertionXml,
            EncryptedXml.XmlEncAES128Url,
            keySizeBytes: 16,
            isGcm: false,
            keyAlgUri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: null,
            mgfUri: null,
            placeKeyAsPeer: false);
        decryptor.DecryptAssertion(aes128Cbc, _spDecCert, outerResponseSignatureVerified: true).IsSuccess.Should().BeTrue();

        var aes192Cbc = BuildEncryptedAssertionElement(
            validAssertionXml,
            EncryptedXml.XmlEncAES192Url,
            keySizeBytes: 24,
            isGcm: false,
            keyAlgUri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: null,
            mgfUri: null,
            placeKeyAsPeer: false);
        decryptor.DecryptAssertion(aes192Cbc, _spDecCert, outerResponseSignatureVerified: true).IsSuccess.Should().BeTrue();

        // 3. Error branches: empty CipherData, empty EncryptedKey CipherValue, wrong key length, truncated GCM payload, non-Assertion plaintext
        var emptyDataCipher = LoadXml("""
            <saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
              <xenc:EncryptedData>
                <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm" />
                <xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData>
              </xenc:EncryptedData>
            </saml:EncryptedAssertion>
            """).DocumentElement!;
        decryptor.DecryptAssertion(emptyDataCipher, _spDecCert).IsFailure.Should().BeTrue();

        var emptyKeyCipher = LoadXml("""
            <saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
              <xenc:EncryptedData>
                <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm" />
                <xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>
              </xenc:EncryptedData>
              <xenc:EncryptedKey>
                <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" />
                <xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData>
              </xenc:EncryptedKey>
            </saml:EncryptedAssertion>
            """).DocumentElement!;
        decryptor.DecryptAssertion(emptyKeyCipher, _spDecCert).IsFailure.Should().BeTrue();

        // Wrong unwrapped key size (16-byte key wrapped for aes256-gcm expecting 32 bytes)
        var wrongKeyLenElem = BuildEncryptedAssertionElement(
            validAssertionXml,
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: null,
            mgfUri: null,
            placeKeyAsPeer: true);
        decryptor.DecryptAssertion(wrongKeyLenElem, _spDecCert).IsFailure.Should().BeTrue();

        // Short AES-GCM CipherValue (<= 28 bytes)
        var shortGcmElem = BuildEncryptedAssertionElement(
            validAssertionXml,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: null,
            mgfUri: null,
            placeKeyAsPeer: true,
            overrideCipherBytes: new byte[20]);
        decryptor.DecryptAssertion(shortGcmElem, _spDecCert).IsFailure.Should().BeTrue();

        // Valid AES-128-GCM decryption of non-Assertion XML root
        var nonAssertionDecrypted = BuildEncryptedAssertionElement(
            "<WrongElement xmlns=\"urn:wrong\" />",
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: null,
            mgfUri: null,
            placeKeyAsPeer: false);
        decryptor.DecryptAssertion(nonAssertionDecrypted, _spDecCert).IsFailure.Should().BeTrue();

        // OAEP digest/MGF policy rejections: unknown digest, rsa-oaep-mgf1p with SHA-256, unknown MGF, mismatched MGF
        foreach (var (keyAlg, digest, mgf) in new (string, string?, string?)[]
        {
            ("http://www.w3.org/2009/xmlenc11#rsa-oaep", "urn:unknown-digest", null),
            ("http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", SignedXml.XmlDsigSHA256Url, null),
            ("http://www.w3.org/2009/xmlenc11#rsa-oaep", SignedXml.XmlDsigSHA256Url, "urn:unknown-mgf"),
            ("http://www.w3.org/2009/xmlenc11#rsa-oaep", SignedXml.XmlDsigSHA256Url, "http://www.w3.org/2009/xmlenc11#mgf1sha1"),
        })
        {
            var badOaep = BuildEncryptedAssertionElement(
                validAssertionXml,
                "http://www.w3.org/2009/xmlenc11#aes128-gcm",
                keySizeBytes: 16,
                isGcm: true,
                keyAlgUri: keyAlg,
                oaepPadding: RSAEncryptionPadding.OaepSHA1,
                digestMethodUri: digest,
                mgfUri: mgf,
                placeKeyAsPeer: true);
            var res = decryptor.DecryptAssertion(badOaep, _spDecCert);
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be("Security.PolicyViolation");
        }
    }

    [Fact]
    public void Saml2SignatureValidator_GuardBranchesEcdsaAndWeakKeyChecks()
    {
        var validator = new Saml2SignatureValidator();

        // 1. Multiple <ds:Signature> children
        validator.VerifySignature(
            LoadXml("<El ID=\"_a\"><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" /><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" /></El>").DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 2. Multiple case-variant ID attributes, missing ID, invalid NCName ID, duplicate global ID
        validator.VerifySignature(
            LoadXml("<El ID=\"_a\" Id=\"_b\"><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" /></El>").DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();
        validator.VerifySignature(
            LoadXml("<El><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" /></El>").DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();
        validator.VerifySignature(
            LoadXml("<El ID=\"123-bad\"><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" /></El>").DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();
        validator.VerifySignature(
            LoadXml("<El ID=\"_dup\"><Child ID=\"_dup\" /><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" /></El>").DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 3. Disallowed raw SignatureMethod (rsa-sha1)
        validator.VerifySignature(
            LoadXml("""
                <El ID="_a">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1" />
                    </SignedInfo>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 4. Multiple <Reference> elements in SignedInfo
        validator.VerifySignature(
            LoadXml("""
                <El ID="_a">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
                      <Reference URI="#_a"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" /><DigestValue>AAAA</DigestValue></Reference>
                      <Reference URI="#_a"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" /><DigestValue>AAAA</DigestValue></Reference>
                    </SignedInfo>
                    <SignatureValue>AAAA</SignatureValue>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 5. Disallowed DigestMethod (sha1)
        validator.VerifySignature(
            LoadXml("""
                <El ID="_a">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
                      <Reference URI="#_a"><DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1" /><DigestValue>AAAA</DigestValue></Reference>
                    </SignedInfo>
                    <SignatureValue>AAAA</SignatureValue>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 6. Disallowed Transform (XPath), missing enveloped-signature transform, and >2 transforms
        validator.VerifySignature(
            LoadXml("""
                <El ID="_a">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
                      <Reference URI="#_a">
                        <Transforms><Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116" /></Transforms>
                        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
                        <DigestValue>AAAA</DigestValue>
                      </Reference>
                    </SignedInfo>
                    <SignatureValue>AAAA</SignatureValue>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        validator.VerifySignature(
            LoadXml("""
                <El ID="_a">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
                      <Reference URI="#_a">
                        <Transforms><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" /></Transforms>
                        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
                        <DigestValue>AAAA</DigestValue>
                      </Reference>
                    </SignedInfo>
                    <SignatureValue>AAAA</SignatureValue>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        validator.VerifySignature(
            LoadXml("""
                <El ID="_a">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
                      <Reference URI="#_a">
                        <Transforms>
                          <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" />
                          <Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                          <Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315" />
                        </Transforms>
                        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
                        <DigestValue>AAAA</DigestValue>
                      </Reference>
                    </SignedInfo>
                    <SignatureValue>AAAA</SignatureValue>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 7. Malformed SignatureValue triggering LoadXml catch
        validator.VerifySignature(
            LoadXml("""
                <El ID="_a">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
                      <Reference URI="#_a">
                        <Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" /></Transforms>
                        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
                        <DigestValue>AAAA</DigestValue>
                      </Reference>
                    </SignedInfo>
                    <SignatureValue>%%%not-base64%%%</SignatureValue>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 8. ECDSA signature algorithm with RSA cert (ecdsaKey is null) and with ECDSA cert (ecdsaKey non-null)
        using var ecdsaCert = CreateEcdsaCertificate();
        var ecdsaClaimingElem = LoadXml("""
            <El ID="_ec1">
              <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                <SignedInfo>
                  <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                  <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" />
                  <Reference URI="#_ec1">
                    <Transforms>
                      <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" />
                      <Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                    </Transforms>
                    <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
                    <DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue>
                  </Reference>
                </SignedInfo>
                <SignatureValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</SignatureValue>
              </Signature>
            </El>
            """).DocumentElement!;
        validator.VerifySignature(ecdsaClaimingElem, _idpCert).IsFailure.Should().BeTrue();
        validator.VerifySignature(ecdsaClaimingElem, ecdsaCert).IsFailure.Should().BeTrue();

        // 9. Weak 1024-bit RSA cert for SignElement and VerifySignature + ECDSA cert on RSA VerifySignature
        using var weakRsaCert = CreateWeakRsaCertificate();
        var signTarget = LoadXml("<El />").DocumentElement!;
        validator.SignElement(signTarget, weakRsaCert).IsFailure.Should().BeTrue();
        validator.SignElement(signTarget, ecdsaCert).IsFailure.Should().BeTrue();

        var validSignedDoc = LoadXml("<El ID=\"_valid\"><Data>1</Data></El>");
        validator.SignElement(validSignedDoc.DocumentElement!, _idpCert).IsSuccess.Should().BeTrue();
        validator.VerifySignature(validSignedDoc.DocumentElement!, weakRsaCert).IsFailure.Should().BeTrue();
        validator.VerifySignature(validSignedDoc.DocumentElement!, ecdsaCert).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task Saml2Service_SsoResponseEdgeBranchesAndSubjectConfirmationGuards()
    {
        var fakeTime = new FakeTimeProvider(FixedNow);

        // MaxReplayCacheCapacity getter/setter on both InMemory and custom ISaml2ReplayCache
        var inMemSvc = CreateService(timeProvider: fakeTime);
        inMemSvc.MaxReplayCacheCapacity = 123;
        inMemSvc.MaxReplayCacheCapacity.Should().Be(123);

        var customCache = Substitute.For<ISaml2ReplayCache>();
        customCache.TryAddAsync(Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>()).Returns(true);
        var customCacheSvc = CreateService(replayCache: customCache, timeProvider: fakeTime);
        customCacheSvc.MaxReplayCacheCapacity = 456;
        customCacheSvc.MaxReplayCacheCapacity.Should().Be(456);
        customCacheSvc.PruneExpiredAssertionIds();

        // Direct ValidateAssertionTimestamps without <Conditions>
        var noCondDoc = LoadXml("<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" />");
        Saml2Service.ValidateAssertionTimestamps(
            noCondDoc.DocumentElement!,
            new XmlNamespaceManager(noCondDoc.NameTable),
            FixedNow,
            TimeSpan.FromMinutes(1)).IsFailure.Should().BeTrue();

        // 1. Wrong root element
        (await inMemSvc.ProcessSpInitiatedResponseAsync("<WrongRoot xmlns=\"urn:wrong\" />", "_req1")).IsFailure.Should().BeTrue();

        // 2. Destination mismatch
        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(destination: "https://evil.example.com/acs"),
            "_req1")).IsFailure.Should().BeTrue();

        // 3. Comment inside Response <saml:Issuer>
        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(rawResponseIssuerXml: "<saml:Issuer>https://idp<!--c-->.example.com</saml:Issuer>"),
            "_req1")).IsFailure.Should().BeTrue();

        // 4. Outer Response has <ds:Signature> when IdpSigningCertificate is null
        var noIdpCertSvc = CreateService(opts => opts.IdpSigningCertificate = null, timeProvider: fakeTime);
        (await noIdpCertSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(includeDummyOuterSignature: true),
            "_req1")).IsFailure.Should().BeTrue();

        // 5. EncryptedAssertion when RequireSignedMessages=true and IdpSigningCertificate=null
        var reqSignedNoIdpCertSvc = CreateService(
            opts =>
            {
                opts.RequireSignedMessages = true;
                opts.IdpSigningCertificate = null;
            },
            timeProvider: fakeTime);
        (await reqSignedNoIdpCertSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: "<saml:EncryptedAssertion />"),
            "_req1")).IsFailure.Should().BeTrue();

        // 6. EncryptedAssertion post-decryption duplicate ID against outer Response ID ("_resp1")
        var collidingInnerAssertion = BuildAssertionXml(assertionId: "_resp1");
        var encCollidingElem = BuildEncryptedAssertionElement(
            collidingInnerAssertion,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: null,
            mgfUri: null,
            placeKeyAsPeer: false);
        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(responseId: "_resp1", customAssertionXml: encCollidingElem.OuterXml),
            "_req1")).IsFailure.Should().BeTrue();

        // 7. Custom XSW validator failures pre- and post-decryption and non-Assertion post-decrypt element
        var failingXsw = Substitute.For<ISaml2XswValidator>();
        failingXsw.ValidateAndExtractAssertion(Arg.Any<XmlDocument>())
            .Returns(Result<XmlElement>.Failure(SecurityError.InvalidToken("xsw fail")));
        var failingXswSvc = CreateService(xswValidator: failingXsw, timeProvider: fakeTime);
        (await failingXswSvc.ProcessSpInitiatedResponseAsync(BuildSamlResponse(), "_req1")).IsFailure.Should().BeTrue();

        var validInnerAssertion = BuildAssertionXml(assertionId: "_inner_dec_1");
        var validEncElem = BuildEncryptedAssertionElement(
            validInnerAssertion,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: null,
            mgfUri: null,
            placeKeyAsPeer: false);

        int xswCalls = 0;
        var postDecFailXsw = Substitute.For<ISaml2XswValidator>();
        postDecFailXsw.ValidateAndExtractAssertion(Arg.Any<XmlDocument>())
            .Returns(ci => ++xswCalls == 1
                ? new Saml2XswValidator().ValidateAndExtractAssertion(ci.Arg<XmlDocument>())
                : Result<XmlElement>.Failure(SecurityError.InvalidToken("post-decrypt xsw fail")));
        var postDecFailSvc = CreateService(xswValidator: postDecFailXsw, timeProvider: fakeTime);
        (await postDecFailSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: validEncElem.OuterXml),
            "_req1")).IsFailure.Should().BeTrue();

        int xswCalls2 = 0;
        var postDecWrongElemXsw = Substitute.For<ISaml2XswValidator>();
        postDecWrongElemXsw.ValidateAndExtractAssertion(Arg.Any<XmlDocument>())
            .Returns(ci => ++xswCalls2 == 1
                ? new Saml2XswValidator().ValidateAndExtractAssertion(ci.Arg<XmlDocument>())
                : Result<XmlElement>.Success(LoadXml("<Wrong xmlns=\"urn:wrong\" />").DocumentElement!));
        var postDecWrongSvc = CreateService(xswValidator: postDecWrongElemXsw, timeProvider: fakeTime);
        (await postDecWrongSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: validEncElem.OuterXml),
            "_req1")).IsFailure.Should().BeTrue();

        // 8. Inner Assertion has <ds:Signature>: IdpSigningCertificate == null, and invalid inner signature
        (await noIdpCertSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(includeDummySignature: true)),
            "_req1")).IsFailure.Should().BeTrue();
        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(includeDummySignature: true)),
            "_req1")).IsFailure.Should().BeTrue();

        // 9. Assertion Issuer comment injection, whitespace NameID, multiple Conditions, Audience comment injection, missing AudienceRestriction
        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(rawIssuerXml: "<saml:Issuer>https://idp<!--c-->.example.com</saml:Issuer>")),
            "_req1")).IsFailure.Should().BeTrue();

        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(nameIdValue: "   ")),
            "_req1")).IsFailure.Should().BeTrue();

        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(extraConditionsXml: "<saml:Conditions />")),
            "_req1")).IsFailure.Should().BeTrue();

        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(rawConditionsInnerXml: "<saml:AudienceRestriction><saml:Audience>https://sp<!--c-->.example.com</saml:Audience></saml:AudienceRestriction>")),
            "_req1")).IsFailure.Should().BeTrue();

        (await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(rawConditionsInnerXml: "")),
            "_req1")).IsFailure.Should().BeTrue();

        // 10. SubjectConfirmation edge cases:
        // holder-of-key only, missing SubjectConfirmationData, NotBefore on SubjectConfirmationData,
        // missing NotOnOrAfter when RequireAssertionExpiration=true, expired NotOnOrAfter, malformed NotOnOrAfter,
        // unexpected InResponseTo on IdP-initiated, mismatched InResponseTo on SP-initiated
        foreach (var scXml in new[]
        {
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:holder-of-key\" />",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\" />",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotBefore=\"2026-06-15T11:55:00Z\" Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_req1\" NotOnOrAfter=\"2026-06-15T12:10:00Z\" /></saml:SubjectConfirmation>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_req1\" NotOnOrAfter=\"2026-06-15T11:00:00Z\" /></saml:SubjectConfirmation>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_req1\" NotOnOrAfter=\"not-a-timestamp\" /></saml:SubjectConfirmation>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_wrong_req\" NotOnOrAfter=\"2026-06-15T12:10:00Z\" /></saml:SubjectConfirmation>",
        })
        {
            var res = await inMemSvc.ProcessSpInitiatedResponseAsync(
                BuildSamlResponse(customAssertionXml: BuildAssertionXml(rawSubjectConfirmationXml: scXml)),
                "_req1");
            res.IsFailure.Should().BeTrue();
        }

        var reqExpSvc = CreateService(opts => opts.RequireAssertionExpiration = true, timeProvider: fakeTime);
        (await reqExpSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(
                rawSubjectConfirmationXml: "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation>")),
            "_req1")).IsFailure.Should().BeTrue();

        (await inMemSvc.ProcessIdpInitiatedResponseAsync(
            BuildSamlResponse(
                inResponseTo: null,
                customAssertionXml: BuildAssertionXml(
                    rawSubjectConfirmationXml: "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_unexpected\" NotOnOrAfter=\"2026-06-15T12:10:00Z\" /></saml:SubjectConfirmation>")))).IsFailure.Should().BeTrue();

        // 11. SP-initiated success without Conditions/@NotOnOrAfter when RequireAssertionExpiration == false (hits line 583)
        var noExpOk = await inMemSvc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(assertionId: "_no_cond_exp", omitConditionsNotOnOrAfter: true)),
            "_req1");
        noExpOk.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Saml2Service_SingleLogoutRequestAndResponseValidationBranches()
    {
        var fakeTime = new FakeTimeProvider(FixedNow);
        var svc = CreateService(timeProvider: fakeTime);

        // Invalid Base64 triggers catch block
        (await svc.ProcessLogoutRequestAsync("%%%invalid-base64%%%")).IsFailure.Should().BeTrue();
        // Wrong root
        (await svc.ProcessLogoutRequestAsync("<Wrong xmlns=\"urn:wrong\" />")).IsFailure.Should().BeTrue();
        // Multiple ID attributes & missing ID
        (await svc.ProcessLogoutRequestAsync("<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_a\" Id=\"_b\" />")).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync("<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" />")).IsFailure.Should().BeTrue();

        // Signature required / present when IdpSigningCertificate is null
        var noIdpCertSvc = CreateService(opts => { opts.RequireSignedMessages = true; opts.IdpSigningCertificate = null; }, timeProvider: fakeTime);
        (await noIdpCertSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml())).IsFailure.Should().BeTrue();

        // Missing/comment Issuer and mismatched Issuer
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issuerXml: ""))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issuerXml: "<saml:Issuer>https://idp<!--c-->.example.com</saml:Issuer>"))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issuerXml: "<saml:Issuer>https://wrong-idp.example.com</saml:Issuer>"))).IsFailure.Should().BeTrue();

        // Destination mismatch vs SpSingleLogoutUrl, and missing Destination when SpSingleLogoutUrl is empty
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(destination: "https://evil.example.com/slo"))).IsFailure.Should().BeTrue();
        var emptySpSloSvc = CreateService(opts => opts.SpSingleLogoutUrl = "", timeProvider: fakeTime);
        (await emptySpSloSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(destination: ""))).IsFailure.Should().BeTrue();

        // IssueInstant: missing/malformed, future, expired
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issueInstant: "bad-date"))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issueInstant: FixedNow.AddMinutes(30).ToString("O")))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issueInstant: FixedNow.AddHours(-2).ToString("O")))).IsFailure.Should().BeTrue();

        // NotOnOrAfter: malformed, expired
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(notOnOrAfter: "bad-date"))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(notOnOrAfter: FixedNow.AddMinutes(-15).ToString("O")))).IsFailure.Should().BeTrue();

        // NameID: missing, comment-injected, whitespace; SessionIndex: comment-injected
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(nameIdXml: ""))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(nameIdXml: "<saml:NameID>user<!--c-->@example.com</saml:NameID>"))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(nameIdXml: "<saml:NameID>   </saml:NameID>"))).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(sessionIndexXml: "<samlp:SessionIndex>s1<!--c--></samlp:SessionIndex>"))).IsFailure.Should().BeTrue();

        // Valid LogoutRequest with extended NotOnOrAfter > replayExpiry + replay detection on second submission
        var validSloReqXml = BuildLogoutRequestXml(
            id: "_slo_req_ok",
            notOnOrAfter: FixedNow.AddHours(2).ToString("O"),
            sessionIndexXml: "<samlp:SessionIndex>sess-42</samlp:SessionIndex>");
        var okReq = await svc.ProcessLogoutRequestAsync(validSloReqXml);
        okReq.IsSuccess.Should().BeTrue();
        okReq.Value.SessionIndex.Should().Be("sess-42");

        var replayedReq = await svc.ProcessLogoutRequestAsync(validSloReqXml);
        replayedReq.IsFailure.Should().BeTrue();

        // Wrong root & invalid Base64
        (await svc.ProcessLogoutResponseAsync("<Wrong xmlns=\"urn:wrong\" />", "_req1")).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutResponseAsync("%%%invalid-base64%%%", "_req1")).IsFailure.Should().BeTrue();

        // Destination mismatch
        (await svc.ProcessLogoutResponseAsync(BuildLogoutResponseXml(destination: "https://evil.example.com/slo"), "_req1")).IsFailure.Should().BeTrue();

        // Comment in Issuer and mismatched Issuer
        (await svc.ProcessLogoutResponseAsync(
            BuildLogoutResponseXml(issuerXml: "<saml:Issuer>https://idp<!--c-->.example.com</saml:Issuer>"),
            "_req1")).IsFailure.Should().BeTrue();
        (await svc.ProcessLogoutResponseAsync(
            BuildLogoutResponseXml(issuerXml: "<saml:Issuer>https://wrong-idp.example.com</saml:Issuer>"),
            "_req1")).IsFailure.Should().BeTrue();

        // Valid LogoutResponse + replay detection on second submission
        var validSloRespXml = BuildLogoutResponseXml(id: "_slo_resp_ok");
        (await svc.ProcessLogoutResponseAsync(validSloRespXml, "_req1")).IsSuccess.Should().BeTrue();
        (await svc.ProcessLogoutResponseAsync(validSloRespXml, "_req1")).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task Saml2_AdditionalBranchCompletionCases()
    {
        var fakeTime = new FakeTimeProvider(FixedNow);
        var svc = CreateService(timeProvider: fakeTime);
        var decryptor = new Saml2AssertionDecryptor();
        var sigValidator = new Saml2SignatureValidator();

        // 1. Saml2SignatureValidator: valid Base64 transform triggers raw disallowed-transform branch post-LoadXml
        sigValidator.VerifySignature(
            LoadXml("""
                <El ID="_b64">
                  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                    <SignedInfo>
                      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
                      <Reference URI="#_b64">
                        <Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#base64" /></Transforms>
                        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
                        <DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue>
                      </Reference>
                    </SignedInfo>
                    <SignatureValue>AAAA</SignatureValue>
                  </Signature>
                </El>
                """).DocumentElement!,
            _idpCert).IsFailure.Should().BeTrue();

        // 2. Saml2XswValidator: Signature/Object/Extensions wrapper traversal with protocol & custom elements, and ValidateGlobalUniqueIds target matching
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml("""
                <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_lr1">
                  <ds:Signature><ds:Object><Custom xmlns="urn:custom" /></ds:Object></ds:Signature>
                  <samlp:Extensions><CustomExt xmlns="urn:custom" /></samlp:Extensions>
                </samlp:LogoutRequest>
                """),
            "LogoutRequest").IsSuccess.Should().BeTrue();

        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml("""
                <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_lr2">
                  <samlp:Extensions><samlp:Status /></samlp:Extensions>
                </samlp:LogoutRequest>
                """),
            "LogoutRequest").IsFailure.Should().BeTrue();

        Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"_TARGET\" />"), out var caseMismatch, "_target").IsSuccess.Should().BeTrue();
        caseMismatch.Should().BeNull();
        Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"_other\" />"), out var noMatch, "_target").IsSuccess.Should().BeTrue();
        noMatch.Should().BeNull();

        // 3. Saml2AssertionDecryptor: missing EncryptionMethod, CipherReference (null CipherValue), and empty DigestMethod Algorithm=""
        decryptor.DecryptAssertion(
            LoadXml("""
                <saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
                  <xenc:EncryptedData>
                    <xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>
                  </xenc:EncryptedData>
                </saml:EncryptedAssertion>
                """).DocumentElement!,
            _spDecCert).IsFailure.Should().BeTrue();

        decryptor.DecryptAssertion(
            LoadXml("""
                <saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
                  <xenc:EncryptedData>
                    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm" />
                    <xenc:CipherData><xenc:CipherReference URI="#ref" /></xenc:CipherData>
                  </xenc:EncryptedData>
                </saml:EncryptedAssertion>
                """).DocumentElement!,
            _spDecCert).IsFailure.Should().BeTrue();

        decryptor.DecryptAssertion(
            LoadXml("""
                <saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
                  <xenc:EncryptedData>
                    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm" />
                    <xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>
                  </xenc:EncryptedData>
                  <xenc:EncryptedKey>
                    <xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>
                  </xenc:EncryptedKey>
                </saml:EncryptedAssertion>
                """).DocumentElement!,
            _spDecCert).IsFailure.Should().BeTrue();

        decryptor.DecryptAssertion(
            LoadXml("""
                <saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
                  <xenc:EncryptedData>
                    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm" />
                    <xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>
                  </xenc:EncryptedData>
                  <xenc:EncryptedKey>
                    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" />
                    <xenc:CipherData><xenc:CipherReference URI="#kref" /></xenc:CipherData>
                  </xenc:EncryptedKey>
                </saml:EncryptedAssertion>
                """).DocumentElement!,
            _spDecCert).IsFailure.Should().BeTrue();

        var emptyDigestOaep = BuildEncryptedAssertionElement(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_dec_ed\" Version=\"2.0\" IssueInstant=\"2026-06-15T12:00:00Z\" />",
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            keySizeBytes: 16,
            isGcm: true,
            keyAlgUri: "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            oaepPadding: RSAEncryptionPadding.OaepSHA1,
            digestMethodUri: string.Empty,
            mgfUri: null,
            placeKeyAsPeer: true);
        decryptor.DecryptAssertion(emptyDigestOaep, _spDecCert).IsSuccess.Should().BeTrue();

        // 4. Saml2Service SSO Response: missing <samlp:Status>, missing <saml:Subject>, missing Recipient, short vs long Conditions expiry, multi-ID assertion
        (await svc.ProcessSpInitiatedResponseAsync(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_no_status\" InResponseTo=\"_req1\" Destination=\"https://sp.example.com/saml/acs\" />",
            "_req1")).IsFailure.Should().BeTrue();

        const string noSubjectResp = """
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r_nosub" InResponseTo="_req1" Destination="https://sp.example.com/saml/acs">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" /></samlp:Status>
              <saml:Assertion ID="_a_nosub" Version="2.0" IssueInstant="2026-06-15T12:00:00Z">
                <saml:Issuer>https://idp.example.com</saml:Issuer>
              </saml:Assertion>
            </samlp:Response>
            """;
        (await svc.ProcessSpInitiatedResponseAsync(noSubjectResp, "_req1")).IsFailure.Should().BeTrue();

        (await svc.ProcessSpInitiatedResponseAsync(
            BuildSamlResponse(customAssertionXml: BuildAssertionXml(
                rawSubjectConfirmationXml: "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"_req1\" NotOnOrAfter=\"2026-06-15T12:10:00Z\" /></saml:SubjectConfirmation>")),
            "_req1")).IsFailure.Should().BeTrue();

        // Short Conditions NotOnOrAfter (< now + IdpInitiatedSsoMaxAssertionAge) exercises condWindow <= minWindow branch
        var shortExpiryAssertion = BuildAssertionXml(assertionId: "_short_cond").Replace(
            "NotOnOrAfter=\"2026-06-15T12:10:00Z\"",
            "NotOnOrAfter=\"2026-06-15T12:00:30Z\"",
            StringComparison.Ordinal);
        (await svc.ProcessSpInitiatedResponseAsync(BuildSamlResponse(customAssertionXml: shortExpiryAssertion), "_req1")).IsSuccess.Should().BeTrue();

        // Custom XSW returning assertion with duplicate case-variant ID attributes hits step 14 TryGetSingleElementId failure
        var dupIdAssertionDoc = LoadXml(BuildAssertionXml(assertionId: "_dup1").Replace("ID=\"_dup1\"", "ID=\"_dup1\" Id=\"_dup2\"", StringComparison.Ordinal));
        var dupIdXsw = Substitute.For<ISaml2XswValidator>();
        dupIdXsw.ValidateAndExtractAssertion(Arg.Any<XmlDocument>()).Returns(Result<XmlElement>.Success(dupIdAssertionDoc.DocumentElement!));
        var dupIdSvc = CreateService(xswValidator: dupIdXsw, timeProvider: fakeTime);
        (await dupIdSvc.ProcessSpInitiatedResponseAsync(BuildSamlResponse(), "_req1")).IsFailure.Should().BeTrue();

        // 5. Saml2Service SLO: IdpInitiatedSsoMaxAssertionAge <= 0 fallback, LogoutResponse missing Status, LogoutResponse error with StatusMessage, RequireSignedMessages with empty SpSingleLogoutUrl
        var zeroAgeSvc = CreateService(opts => opts.IdpInitiatedSsoMaxAssertionAge = TimeSpan.Zero, timeProvider: fakeTime);
        (await zeroAgeSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_zero_age_req"))).IsSuccess.Should().BeTrue();
        (await zeroAgeSvc.ProcessLogoutResponseAsync(BuildLogoutResponseXml(id: "_zero_age_resp"), "_req1")).IsSuccess.Should().BeTrue();

        const string noStatusLogoutResp = """
            <samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr_nostatus" Version="2.0" IssueInstant="2026-06-15T12:00:00Z" InResponseTo="_req1" Destination="https://sp.example.com/saml/slo">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
            </samlp:LogoutResponse>
            """;
        (await svc.ProcessLogoutResponseAsync(noStatusLogoutResp, "_req1")).IsFailure.Should().BeTrue();

        const string msgLogoutResp = """
            <samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr_msg" Version="2.0" IssueInstant="2026-06-15T12:00:00Z" InResponseTo="_req1" Destination="https://sp.example.com/saml/slo">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <samlp:Status>
                <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder" />
                <samlp:StatusMessage>SLO failed upstream</samlp:StatusMessage>
              </samlp:Status>
            </samlp:LogoutResponse>
            """;
        (await svc.ProcessLogoutResponseAsync(msgLogoutResp, "_req1")).IsFailure.Should().BeTrue();

        var signedNoSpSloUrlSvc = CreateService(
            opts =>
            {
                opts.RequireSignedMessages = true;
                opts.SpSingleLogoutUrl = "";
                opts.IdpSigningCertificate = null;
            },
            timeProvider: fakeTime);
        const string noDestLogoutResp = """
            <samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_lr_nodest" Version="2.0" IssueInstant="2026-06-15T12:00:00Z" InResponseTo="_req1" />
            """;
        (await signedNoSpSloUrlSvc.ProcessLogoutResponseAsync(noDestLogoutResp, "_req1")).IsFailure.Should().BeTrue();
    }

    private Saml2Service CreateService(
        Action<Saml2Options>? configure = null,
        ISaml2XswValidator? xswValidator = null,
        ISaml2ReplayCache? replayCache = null,
        TimeProvider? timeProvider = null)
    {
        var opts = new Saml2Options
        {
            SpEntityId = "https://sp.example.com",
            IdpEntityId = "https://idp.example.com",
            IdpSingleSignOnUrl = "https://idp.example.com/sso",
            IdpSingleLogoutUrl = "https://idp.example.com/slo",
            AssertionConsumerServiceUrl = "https://sp.example.com/saml/acs",
            SpSingleLogoutUrl = "https://sp.example.com/saml/slo",
            IdpSigningCertificate = _idpCert,
            SpSigningCertificate = _spCert,
            SpDecryptionCertificate = _spDecCert,
            RequireSignedMessages = false,
            AllowIdpInitiatedSso = true,
            RequireAssertionExpiration = false,
            AllowedClockSkew = TimeSpan.FromMinutes(2),
        };
        configure?.Invoke(opts);

        return new Saml2Service(
            Options.Create(opts),
            xswValidator ?? new Saml2XswValidator(),
            new Saml2SignatureValidator(),
            new Saml2AssertionDecryptor(),
            new Saml2ClaimsMapper(),
            replayCache,
            logger: null,
            timeProvider ?? new FakeTimeProvider(FixedNow));
    }

    private static string BuildSamlResponse(
        string responseId = "_resp_default",
        string? inResponseTo = "_req1",
        string destination = "https://sp.example.com/saml/acs",
        string? rawResponseIssuerXml = "<saml:Issuer>https://idp.example.com</saml:Issuer>",
        bool includeDummyOuterSignature = false,
        string? customAssertionXml = null)
    {
        var inRespAttr = inResponseTo is null ? string.Empty : $" InResponseTo=\"{inResponseTo}\"";
        var sigXml = includeDummyOuterSignature ? "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" />" : string.Empty;
        var assertion = customAssertionXml ?? BuildAssertionXml(inResponseTo: inResponseTo);

        return $"""
            <samlp:Response xmlns:samlp="{Saml2ProtocolNs}" xmlns:saml="{Saml2AssertionNs}" ID="{responseId}" Version="2.0" IssueInstant="2026-06-15T12:00:00Z" Destination="{destination}"{inRespAttr}>
              {rawResponseIssuerXml}
              {sigXml}
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" /></samlp:Status>
              {assertion}
            </samlp:Response>
            """;
    }

    private static string BuildAssertionXml(
        string? assertionId = null,
        string? inResponseTo = "_req1",
        string rawIssuerXml = "<saml:Issuer>https://idp.example.com</saml:Issuer>",
        string nameIdValue = "alice@example.com",
        string? rawSubjectConfirmationXml = null,
        string rawConditionsInnerXml = "<saml:AudienceRestriction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction>",
        string extraConditionsXml = "",
        bool omitConditionsNotOnOrAfter = false,
        bool includeDummySignature = false)
    {
        var id = assertionId ?? ("_assert_" + Guid.NewGuid().ToString("N"));
        var inRespAttr = inResponseTo is null ? string.Empty : $" InResponseTo=\"{inResponseTo}\"";
        var scXml = rawSubjectConfirmationXml ??
            $"<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\"{inRespAttr} NotOnOrAfter=\"2026-06-15T12:10:00Z\" /></saml:SubjectConfirmation>";
        var condExpiryAttr = omitConditionsNotOnOrAfter ? string.Empty : " NotOnOrAfter=\"2026-06-15T12:10:00Z\"";
        var sigXml = includeDummySignature ? "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" />" : string.Empty;

        return $"""
            <saml:Assertion xmlns:saml="{Saml2AssertionNs}" ID="{id}" Version="2.0" IssueInstant="2026-06-15T12:00:00Z">
              {rawIssuerXml}
              {sigXml}
              <saml:Subject>
                <saml:NameID>{nameIdValue}</saml:NameID>
                {scXml}
              </saml:Subject>
              <saml:Conditions NotBefore="2026-06-15T11:55:00Z"{condExpiryAttr}>
                {rawConditionsInnerXml}
              </saml:Conditions>
              {extraConditionsXml}
            </saml:Assertion>
            """;
    }

    private static string BuildLogoutRequestXml(
        string? id = null,
        string destination = "https://sp.example.com/saml/slo",
        string issueInstant = "2026-06-15T12:00:00Z",
        string? notOnOrAfter = null,
        string issuerXml = "<saml:Issuer>https://idp.example.com</saml:Issuer>",
        string nameIdXml = "<saml:NameID>alice@example.com</saml:NameID>",
        string sessionIndexXml = "")
    {
        var reqId = id ?? ("_sloreq_" + Guid.NewGuid().ToString("N"));
        var destAttr = string.IsNullOrEmpty(destination) ? string.Empty : $" Destination=\"{destination}\"";
        var notOnOrAfterAttr = notOnOrAfter is null ? string.Empty : $" NotOnOrAfter=\"{notOnOrAfter}\"";

        return $"""
            <samlp:LogoutRequest xmlns:samlp="{Saml2ProtocolNs}" xmlns:saml="{Saml2AssertionNs}" ID="{reqId}" Version="2.0" IssueInstant="{issueInstant}"{destAttr}{notOnOrAfterAttr}>
              {issuerXml}
              {nameIdXml}
              {sessionIndexXml}
            </samlp:LogoutRequest>
            """;
    }

    private static string BuildLogoutResponseXml(
        string? id = null,
        string inResponseTo = "_req1",
        string destination = "https://sp.example.com/saml/slo",
        string issuerXml = "<saml:Issuer>https://idp.example.com</saml:Issuer>")
    {
        var respId = id ?? ("_sloresp_" + Guid.NewGuid().ToString("N"));
        return $"""
            <samlp:LogoutResponse xmlns:samlp="{Saml2ProtocolNs}" xmlns:saml="{Saml2AssertionNs}" ID="{respId}" Version="2.0" IssueInstant="2026-06-15T12:00:00Z" InResponseTo="{inResponseTo}" Destination="{destination}">
              {issuerXml}
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" /></samlp:Status>
            </samlp:LogoutResponse>
            """;
    }

    private XmlElement BuildEncryptedAssertionElement(
        string plaintextXml,
        string contentAlgUri,
        int keySizeBytes,
        bool isGcm,
        string keyAlgUri,
        RSAEncryptionPadding oaepPadding,
        string? digestMethodUri,
        string? mgfUri,
        bool placeKeyAsPeer,
        bool includeCommentInEncryptionMethod = false,
        byte[]? overrideCipherBytes = null)
    {
        var symKey = RandomNumberGenerator.GetBytes(keySizeBytes);
        byte[] cipherBytes;

        if (overrideCipherBytes is not null)
        {
            cipherBytes = overrideCipherBytes;
        }
        else if (isGcm)
        {
            var pt = Encoding.UTF8.GetBytes(plaintextXml);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ct = new byte[pt.Length];
            var tag = new byte[16];
            using var gcm = new AesGcm(symKey, 16);
            gcm.Encrypt(nonce, pt, ct, tag);
            cipherBytes = new byte[12 + ct.Length + 16];
            Buffer.BlockCopy(nonce, 0, cipherBytes, 0, 12);
            Buffer.BlockCopy(ct, 0, cipherBytes, 12, ct.Length);
            Buffer.BlockCopy(tag, 0, cipherBytes, 12 + ct.Length, 16);
        }
        else
        {
            using var aes = Aes.Create();
            aes.KeySize = keySizeBytes * 8;
            aes.Key = symKey;
            var encXml = new EncryptedXml();
            cipherBytes = encXml.EncryptData(Encoding.UTF8.GetBytes(plaintextXml), aes);
        }

        using var rsaPub = _spDecCert.GetRSAPublicKey()!;
        var wrappedKey = rsaPub.Encrypt(symKey, oaepPadding);

        var encMethodInner = new StringBuilder();
        if (includeCommentInEncryptionMethod)
        {
            encMethodInner.Append("<!--oaep-params-->");
        }

        if (digestMethodUri is not null)
        {
            encMethodInner.Append($"<ds:DigestMethod xmlns:ds=\"{XmlDsigNs}\" Algorithm=\"{digestMethodUri}\" />");
        }

        if (mgfUri is not null)
        {
            encMethodInner.Append($"<xenc11:MGF xmlns:xenc11=\"{XmlEnc11Ns}\" Algorithm=\"{mgfUri}\" />");
        }

        var encryptedKeyXml = $"""
            <xenc:EncryptedKey xmlns:xenc="{XmlEncNs}">
              <xenc:EncryptionMethod Algorithm="{keyAlgUri}">{encMethodInner}</xenc:EncryptionMethod>
              <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(wrappedKey)}</xenc:CipherValue></xenc:CipherData>
            </xenc:EncryptedKey>
            """;

        string fullXml = placeKeyAsPeer
            ? $"""
              <saml:EncryptedAssertion xmlns:saml="{Saml2AssertionNs}" xmlns:xenc="{XmlEncNs}">
                <xenc:EncryptedData>
                  <xenc:EncryptionMethod Algorithm="{contentAlgUri}" />
                  <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(cipherBytes)}</xenc:CipherValue></xenc:CipherData>
                </xenc:EncryptedData>
                {encryptedKeyXml}
              </saml:EncryptedAssertion>
              """
            : $"""
              <saml:EncryptedAssertion xmlns:saml="{Saml2AssertionNs}" xmlns:xenc="{XmlEncNs}" xmlns:ds="{XmlDsigNs}">
                <xenc:EncryptedData>
                  <xenc:EncryptionMethod Algorithm="{contentAlgUri}" />
                  <ds:KeyInfo>{encryptedKeyXml}</ds:KeyInfo>
                  <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(cipherBytes)}</xenc:CipherValue></xenc:CipherData>
                </xenc:EncryptedData>
              </saml:EncryptedAssertion>
              """;

        return LoadXml(fullXml).DocumentElement!;
    }

    private static XmlDocument BuildDeeplyNestedXml(int depth, string rootNs, string rootLocalName)
    {
        var sb = new StringBuilder();
        sb.Append($"<{rootLocalName} xmlns=\"{rootNs}\">");
        for (int i = 0; i < depth; i++)
        {
            sb.Append("<N>");
        }

        for (int i = 0; i < depth; i++)
        {
            sb.Append("</N>");
        }

        sb.Append($"</{rootLocalName}>");
        return LoadXml(sb.ToString());
    }

    private static XmlDocument LoadXml(string xml)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml(xml);
        return doc;
    }

    private static X509Certificate2 CreateWeakRsaCertificate()
    {
        using var rsa = RSA.Create(1024);
        var req = new CertificateRequest("CN=WeakSaml", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var raw = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        var pfx = raw.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    private static X509Certificate2 CreateEcdsaCertificate()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=EcSaml", ec, HashAlgorithmName.SHA256);
        using var raw = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        var pfx = raw.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    private sealed class MinimalDecryptorStub : ISaml2AssertionDecryptor
    {
        public Result<XmlElement> DecryptAssertion(XmlElement encryptedAssertionElement, X509Certificate2 decryptionCertificate) =>
            Result<XmlElement>.Success(LoadXml("<Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" />").DocumentElement!);
    }

    private sealed class MinimalSaml2ServiceStub : ISaml2Service
    {
        public Saml2AuthnRequest CreateAuthnRequest(string? relayState = null) => throw new NotSupportedException();

        public Task<Result<Saml2AuthenticationResult>> ProcessSpInitiatedResponseAsync(string samlResponseXml, Saml2RequestId expectedInResponseTo, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<Result<Saml2AuthenticationResult>> ProcessIdpInitiatedResponseAsync(string samlResponseXml, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Saml2LogoutRequest CreateLogoutRequest(Saml2NameId nameId, string? sessionIndex = null, string? relayState = null) =>
            throw new NotSupportedException();

        public Task<Result<Saml2LogoutResponse>> ProcessLogoutResponseAsync(string samlLogoutResponseXml, string expectedInResponseTo, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Saml2LogoutResponse CreateLogoutResponse(string inResponseTo, string destination, bool success = true) =>
            throw new NotSupportedException();

        public string GenerateSpMetadata() => string.Empty;
    }
}
