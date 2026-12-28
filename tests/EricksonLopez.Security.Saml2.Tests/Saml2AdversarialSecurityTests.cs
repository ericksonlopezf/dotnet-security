// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using AwesomeAssertions;
using EricksonLopez.Result;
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
using Xunit;

public sealed class Saml2AdversarialSecurityTests : IClassFixture<SamlTestCertificatesFixture>
{
    private const string Saml2ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string Saml2AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string XmlDsigNs = "http://www.w3.org/2000/09/xmldsig#";
    private const string XmlEncNs = "http://www.w3.org/2001/04/xmlenc#";
    private const string XmlEnc11Ns = "http://www.w3.org/2009/xmlenc11#";

    private static readonly DateTimeOffset FixedNow = new(2026, 9, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly X509Certificate2 _idpCert;
    private readonly X509Certificate2 _spCert;
    private readonly X509Certificate2 _spDecCert;
    private readonly Saml2SignatureValidator _sigValidator = new();

    public Saml2AdversarialSecurityTests(SamlTestCertificatesFixture fixture)
    {
        ArgumentNullException.ThrowIfNull(fixture);
        _idpCert = fixture.IdpCert;
        _spCert = fixture.SpCert;
        _spDecCert = fixture.SpDecCert;
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    public async Task ProcessSpInitiatedResponseAsync_AllEightSignedXswVariants_AreDeterministicallyRejected_SEC080(int xswVariant)
    {
        var service = CreateStrictProductionService();
        var requestId = Saml2RequestId.Create();
        string attackXml = BuildSignedXswAttackPayload(xswVariant, requestId.Value);

        var result = await service.ProcessSpInitiatedResponseAsync(attackXml, requestId);

        result.IsFailure.Should().BeTrue($"XSW{xswVariant} attack must be rejected before granting admin claims");
    }

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_LegitimateSignedControlPayload_Succeeds()
    {
        var service = CreateStrictProductionService();
        var requestId = Saml2RequestId.Create();
        var legitDoc = CreateCompliantResponseDocument("_resp_legit", "_assert_legit", requestId.Value, "victim@corp.com");
        var assertionElem = GetFirstElementByLocalName(legitDoc.DocumentElement!, "Assertion")!;
        _sigValidator.SignElement(assertionElem, _idpCert).IsSuccess.Should().BeTrue();

        var result = await service.ProcessSpInitiatedResponseAsync(legitDoc.OuterXml, requestId);

        result.IsSuccess.Should().BeTrue();
        result.Value.NameId.Should().Be("victim@corp.com");
    }

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_CaseVariantDuplicateIdAttributes_AreRejected_SEC080()
    {
        var service = CreateStrictProductionService();
        var requestId = Saml2RequestId.Create();

        // Case 1: Dual ID + id attributes on the same <Assertion> element
        var dualAttrDoc = CreateCompliantResponseDocument("_resp_dual", "_assert_legit", requestId.Value, "victim@corp.com");
        var dualAssert = GetFirstElementByLocalName(dualAttrDoc.DocumentElement!, "Assertion")!;
        _sigValidator.SignElement(dualAssert, _idpCert).IsSuccess.Should().BeTrue();
        dualAssert.SetAttribute("id", "_assert_shadow");

        var dualRes = await service.ProcessSpInitiatedResponseAsync(dualAttrDoc.OuterXml, requestId);
        dualRes.IsFailure.Should().BeTrue();
        dualRes.Error.Description.Should().Contain("SAML.XSW");

        // Case 2: Cross-element case-insensitive collision (ID="_Target_1" vs id="_target_1")
        var crossCaseDoc = CreateCompliantResponseDocument("_resp_cross", "_Target_1", requestId.Value, "victim@corp.com");
        var crossAssert = GetFirstElementByLocalName(crossCaseDoc.DocumentElement!, "Assertion")!;
        _sigValidator.SignElement(crossAssert, _idpCert).IsSuccess.Should().BeTrue();
        var statusElem = GetFirstElementByLocalName(crossCaseDoc.DocumentElement!, "Status")!;
        statusElem.SetAttribute("id", "_target_1");

        var crossRes = await service.ProcessSpInitiatedResponseAsync(crossCaseDoc.OuterXml, requestId);
        crossRes.IsFailure.Should().BeTrue();
        crossRes.Error.Description.Should().Contain("Duplicate ID");
    }

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_CommentSplitNameId_UnderExcC14NAndWithComments_Rejected_SEC081()
    {
        var service = CreateStrictProductionService();
        var requestId1 = Saml2RequestId.Create();

        // Attack A: Sign clean "admin@corp.com" with commentless Exc-C14N, then inject <!--.evil.com--> inside <NameID>
        var docCommentless = CreateCompliantResponseDocument("_resp_c1", "_assert_c1", requestId1.Value, "admin@corp.com");
        var assert1 = GetFirstElementByLocalName(docCommentless.DocumentElement!, "Assertion")!;
        _sigValidator.SignElement(assert1, _idpCert).IsSuccess.Should().BeTrue();

        var injectedXml = docCommentless.OuterXml.Replace(
            "<saml:NameID>admin@corp.com</saml:NameID>",
            "<saml:NameID>admin<!--x-->@corp.com</saml:NameID>",
            StringComparison.Ordinal);

        var res1 = await service.ProcessSpInitiatedResponseAsync(injectedXml, requestId1);
        res1.IsFailure.Should().BeTrue();
        res1.Error.Code.Should().Be("Security.PolicyViolation");
        res1.Error.Description.Should().Contain("SAML.CommentInjection");

        // Attack B: Sign <NameID>admin<!--.attacker.com-->@corp.com</NameID> directly using xml-exc-c14n#WithComments
        var requestId2 = Saml2RequestId.Create();
        var docWithComments = CreateCompliantResponseDocument("_resp_c2", "_assert_c2", requestId2.Value, "placeholder");
        var assert2 = GetFirstElementByLocalName(docWithComments.DocumentElement!, "Assertion")!;
        var nameIdNode = GetFirstElementByLocalName(GetFirstElementByLocalName(assert2, "Subject")!, "NameID")!;
        nameIdNode.RemoveAll();
        nameIdNode.AppendChild(docWithComments.CreateTextNode("admin"));
        nameIdNode.AppendChild(docWithComments.CreateComment(".attacker.com"));
        nameIdNode.AppendChild(docWithComments.CreateTextNode("@corp.com"));

        SignElementWithCommentsC14N(assert2, _idpCert);

        var res2 = await service.ProcessSpInitiatedResponseAsync(docWithComments.OuterXml, requestId2);
        res2.IsFailure.Should().BeTrue();
        res2.Error.Code.Should().Be("Security.PolicyViolation");
        res2.Error.Description.Should().Contain("SAML.CommentInjection");
    }

    // ── SEC-082: Bleichenbacher, CBC Padding Oracle & Pre-Decrypt Verification ─

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_ForgedOuterSignatureOnEncryptedAssertion_RejectedBeforeDecryption_SEC082()
    {
        var spyDecryptor = new SpyAssertionDecryptor(new Saml2AssertionDecryptor());
        var service = CreateStrictProductionService(customDecryptor: spyDecryptor);
        var requestId = Saml2RequestId.Create();

        var innerDoc = CreateInnerSignedAssertionDocument("_enc_inner_1", requestId.Value, "ceo@corp.com");
        var envelopeDoc = WrapEncryptedAssertionInResponse("_resp_forged_outer", requestId.Value, innerDoc.DocumentElement!, useAesGcm: true);

        // Sign outer Response with an UNTRUSTED attacker certificate (_spCert instead of _idpCert)
        _sigValidator.SignElement(envelopeDoc.DocumentElement!, _spCert).IsSuccess.Should().BeTrue();

        var result = await service.ProcessSpInitiatedResponseAsync(envelopeDoc.OuterXml, requestId);

        result.IsFailure.Should().BeTrue();
        spyDecryptor.CallCount.Should().Be(0, "outer Response signature MUST be verified BEFORE invoking RSA/AES decryption");
    }

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_UnsignedOuterResponseWithAesCbc_RejectedWhileAes256GcmSucceeds_SEC082()
    {
        var service = CreateStrictProductionService();

        // 1. Unsigned outer <Response> + AES-256-CBC + RSA-OAEP + inner signed <Assertion> -> REJECTED (CBC padding oracle defense!)
        var reqCbc = Saml2RequestId.Create();
        var innerCbc = CreateInnerSignedAssertionDocument("_inner_cbc", reqCbc.Value, "alice@corp.com");
        var unsignedOuterCbc = WrapEncryptedAssertionInResponse("_resp_unsigned_cbc", reqCbc.Value, innerCbc.DocumentElement!, useAesGcm: false);

        var cbcResult = await service.ProcessSpInitiatedResponseAsync(unsignedOuterCbc.OuterXml, reqCbc);
        cbcResult.IsFailure.Should().BeTrue();
        cbcResult.Error.Code.Should().Be("Security.PolicyViolation");
        cbcResult.Error.Description.Should().Contain("AES-CBC");

        // 2. Unsigned outer <Response> + AES-256-GCM (xmlenc11#aes256-gcm) + RSA-OAEP-SHA256 + inner signed <Assertion> -> SUCCEEDS!
        var reqGcm = Saml2RequestId.Create();
        var innerGcm = CreateInnerSignedAssertionDocument("_inner_gcm", reqGcm.Value, "alice@corp.com");
        var unsignedOuterGcm = WrapEncryptedAssertionInResponse("_resp_unsigned_gcm", reqGcm.Value, innerGcm.DocumentElement!, useAesGcm: true);

        var gcmResult = await service.ProcessSpInitiatedResponseAsync(unsignedOuterGcm.OuterXml, reqGcm);
        gcmResult.IsSuccess.Should().BeTrue(gcmResult.IsFailure ? gcmResult.Error.Description : string.Empty);
        gcmResult.Value.NameId.Should().Be("alice@corp.com");

        // 3. Outer IdP-signed <Response> + AES-256-CBC + RSA-OAEP -> SUCCEEDS (ciphertext authenticated by outer IdP signature!)
        var reqSignedCbc = Saml2RequestId.Create();
        var innerSignedCbc = CreateInnerSignedAssertionDocument("_inner_signed_cbc", reqSignedCbc.Value, "bob@corp.com");
        var signedOuterCbc = WrapEncryptedAssertionInResponse("_resp_signed_cbc", reqSignedCbc.Value, innerSignedCbc.DocumentElement!, useAesGcm: false);
        _sigValidator.SignElement(signedOuterCbc.DocumentElement!, _idpCert).IsSuccess.Should().BeTrue();

        var signedCbcResult = await service.ProcessSpInitiatedResponseAsync(signedOuterCbc.OuterXml, reqSignedCbc);
        signedCbcResult.IsSuccess.Should().BeTrue(signedCbcResult.IsFailure ? signedCbcResult.Error.Description : string.Empty);
        signedCbcResult.Value.NameId.Should().Be("bob@corp.com");
    }

    [Fact]
    public void DecryptAssertion_RsaPkcs1v15_TripleDes_MissingEncryptionMethod_AndOracleErrorUniformity_SEC082()
    {
        var decryptor = new Saml2AssertionDecryptor();
        var rsaPub = _spDecCert.GetRSAPublicKey()!;

        // 1. RSA PKCS#1 v1.5 (xmlenc#rsa-1_5) -> prohibited
        var pkcs15Elem = BuildCustomEncryptedAssertion(
            dataAlgUri: Aes256GcmUri,
            keyAlgUri: EncryptedXml.XmlEncRSA15Url,
            wrappedKey: EncryptedXml.EncryptKey(RandomNumberGenerator.GetBytes(32), rsaPub, useOAEP: false),
            cipherBytes: RandomNumberGenerator.GetBytes(64));
        var pkcs15Res = decryptor.DecryptAssertion(pkcs15Elem, _spDecCert, outerResponseSignatureVerified: true);
        pkcs15Res.IsFailure.Should().BeTrue();
        pkcs15Res.Error.Code.Should().Be("Security.PolicyViolation");

        // 2. 3DES (xmlenc#tripledes-cbc) -> prohibited
        var des3Elem = BuildCustomEncryptedAssertion(
            dataAlgUri: EncryptedXml.XmlEncTripleDESUrl,
            keyAlgUri: EncryptedXml.XmlEncRSAOAEPUrl,
            wrappedKey: EncryptedXml.EncryptKey(RandomNumberGenerator.GetBytes(24), rsaPub, useOAEP: true),
            cipherBytes: RandomNumberGenerator.GetBytes(64));
        var des3Res = decryptor.DecryptAssertion(des3Elem, _spDecCert, outerResponseSignatureVerified: true);
        des3Res.IsFailure.Should().BeTrue();
        des3Res.Error.Code.Should().Be("Security.PolicyViolation");

        // 3. Missing EncryptedData EncryptionMethod -> prohibited
        var missingDataAlgElem = BuildCustomEncryptedAssertion(
            dataAlgUri: null,
            keyAlgUri: EncryptedXml.XmlEncRSAOAEPUrl,
            wrappedKey: EncryptedXml.EncryptKey(RandomNumberGenerator.GetBytes(32), rsaPub, useOAEP: true),
            cipherBytes: RandomNumberGenerator.GetBytes(64));
        var missingDataAlgRes = decryptor.DecryptAssertion(missingDataAlgElem, _spDecCert, outerResponseSignatureVerified: true);
        missingDataAlgRes.IsFailure.Should().BeTrue();
        missingDataAlgRes.Error.Code.Should().Be("Security.PolicyViolation");

        // 4. Constant error message uniformity across RSA-OAEP failure vs AES-GCM tag failure (zero oracle leakage)
        var badOaepElem = BuildCustomEncryptedAssertion(
            dataAlgUri: Aes256GcmUri,
            keyAlgUri: EncryptedXml.XmlEncRSAOAEPUrl,
            wrappedKey: RandomNumberGenerator.GetBytes(256),
            cipherBytes: RandomNumberGenerator.GetBytes(64));
        var badOaepRes = decryptor.DecryptAssertion(badOaepElem, _spDecCert, outerResponseSignatureVerified: false);

        var validKey = RandomNumberGenerator.GetBytes(32);
        var badGcmTagElem = BuildCustomEncryptedAssertion(
            dataAlgUri: Aes256GcmUri,
            keyAlgUri: EncryptedXml.XmlEncRSAOAEPUrl,
            wrappedKey: rsaPub.Encrypt(validKey, RSAEncryptionPadding.OaepSHA1),
            cipherBytes: RandomNumberGenerator.GetBytes(64));
        var badGcmRes = decryptor.DecryptAssertion(badGcmTagElem, _spDecCert, outerResponseSignatureVerified: false);

        badOaepRes.IsFailure.Should().BeTrue();
        badGcmRes.IsFailure.Should().BeTrue();
        badOaepRes.Error.Code.Should().Be("Security.DecryptionFailed");
        badGcmRes.Error.Code.Should().Be("Security.DecryptionFailed");
        badOaepRes.Error.Description.Should().Be(badGcmRes.Error.Description);
        badOaepRes.Error.Description.Should().Contain("Failed to decrypt SAML assertion.");
    }

    // ── SEC-083: Mandatory Conditions, Bearer SubjectConfirmation & Atomic Replay ─

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_MissingConditionsOrMissingSubjectConfirmation_Rejected_SEC083()
    {
        var service = CreateStrictProductionService();

        // 1. Omitted <saml:Conditions>
        var req1 = Saml2RequestId.Create();
        var docNoCond = CreateCompliantResponseDocument("_resp_nocond", "_assert_nocond", req1.Value, "user@corp.com");
        var assertNoCond = GetFirstElementByLocalName(docNoCond.DocumentElement!, "Assertion")!;
        var condElem = GetFirstElementByLocalName(assertNoCond, "Conditions")!;
        assertNoCond.RemoveChild(condElem);
        _sigValidator.SignElement(assertNoCond, _idpCert).IsSuccess.Should().BeTrue();

        var resNoCond = await service.ProcessSpInitiatedResponseAsync(docNoCond.OuterXml, req1);
        resNoCond.IsFailure.Should().BeTrue();
        resNoCond.Error.Description.Should().Contain("SAML.Conditions");

        // 2. Omitted <saml:SubjectConfirmation>
        var req2 = Saml2RequestId.Create();
        var docNoSc = CreateCompliantResponseDocument("_resp_nosc", "_assert_nosc", req2.Value, "user@corp.com");
        var assertNoSc = GetFirstElementByLocalName(docNoSc.DocumentElement!, "Assertion")!;
        var subjElem = GetFirstElementByLocalName(assertNoSc, "Subject")!;
        var scElem = GetFirstElementByLocalName(subjElem, "SubjectConfirmation")!;
        subjElem.RemoveChild(scElem);
        _sigValidator.SignElement(assertNoSc, _idpCert).IsSuccess.Should().BeTrue();

        var resNoSc = await service.ProcessSpInitiatedResponseAsync(docNoSc.OuterXml, req2);
        resNoSc.IsFailure.Should().BeTrue();
        resNoSc.Error.Description.Should().Contain("SAML.SubjectConfirmation");
    }

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_Concurrent64WayReplayRace_AcceptsExactlyOne_SEC083()
    {
        var service = CreateStrictProductionService();
        var requestId = Saml2RequestId.Create();
        var doc = CreateCompliantResponseDocument("_resp_race", "_assert_race_unique", requestId.Value, "racer@corp.com");
        var assertElem = GetFirstElementByLocalName(doc.DocumentElement!, "Assertion")!;
        _sigValidator.SignElement(assertElem, _idpCert).IsSuccess.Should().BeTrue();
        var signedPayload = doc.OuterXml;

        const int concurrency = 64;
        using var startGate = new ManualResetEventSlim(false);
        var tasks = new Task<Result<Saml2AuthenticationResult>>[concurrency];
        for (int i = 0; i < concurrency; i++)
        {
            tasks[i] = Task.Run(async () =>
            {
                startGate.Wait();
                return await service.ProcessSpInitiatedResponseAsync(signedPayload, requestId);
            });
        }

        startGate.Set();
        var results = await Task.WhenAll(tasks);

        results.Count(r => r.IsSuccess).Should().Be(1);
        results.Count(r => r.IsFailure && r.Error.Description.Contains("SAML.ReplayAttack", StringComparison.Ordinal)).Should().Be(concurrency - 1);
    }

    // ── SEC-084: Single Logout Fail-Closed & IdP-Initiated ProcessLogoutRequestAsync ─

    [Fact]
    public async Task ProcessLogoutResponseAsync_WhenRequireSignedMessagesTrueAndIdpCertNull_FailsClosed_SEC084()
    {
        var service = CreateStrictProductionService(nullOutIdpCert: true);

        const string unsignedLogoutResp = """
            <samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                  ID="_lo_resp_nullcert"
                                  InResponseTo="_lo_req_1"
                                  Destination="https://sp.example.com/saml/slo"
                                  Version="2.0"
                                  IssueInstant="2026-09-15T12:00:00Z">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
            </samlp:LogoutResponse>
            """;

        var result = await service.ProcessLogoutResponseAsync(unsignedLogoutResp, "_lo_req_1");
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.InvalidKey");
    }

    [Fact]
    public async Task ProcessLogoutRequestAsync_ValidSignedRequestSucceeds_AndAdversarialVariantsFailClosed_SEC084()
    {
        var service = CreateStrictProductionService();

        var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        doc.LoadXml($"""
            <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                 xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                 ID="_idp_slo_req_1"
                                 Version="2.0"
                                 IssueInstant="{FixedNow:O}"
                                 NotOnOrAfter="{FixedNow.AddMinutes(5):O}"
                                 Destination="https://sp.example.com/saml/slo">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <saml:NameID>alice@corp.com</saml:NameID>
              <samlp:SessionIndex>_sess_abc</samlp:SessionIndex>
            </samlp:LogoutRequest>
            """);

        // 1. Unsigned LogoutRequest -> rejected
        var unsignedRes = await service.ProcessLogoutRequestAsync(doc.OuterXml);
        unsignedRes.IsFailure.Should().BeTrue();

        // 2. Signed valid LogoutRequest -> succeeds
        _sigValidator.SignElement(doc.DocumentElement!, _idpCert).IsSuccess.Should().BeTrue();
        var validRes = await service.ProcessLogoutRequestAsync(doc.OuterXml);
        validRes.IsSuccess.Should().BeTrue(validRes.IsFailure ? validRes.Error.Description : string.Empty);
        validRes.Value.Id.Should().Be("_idp_slo_req_1");
        validRes.Value.NameId.Value.Should().Be("alice@corp.com");
        validRes.Value.SessionIndex.Should().Be("_sess_abc");

        // 3. Replaying identical signed LogoutRequest -> rejected
        var replayRes = await service.ProcessLogoutRequestAsync(doc.OuterXml);
        replayRes.IsFailure.Should().BeTrue();
        replayRes.Error.Description.Should().Contain("SAML.SLO.ReplayAttack");

        // 4. Signed with wrong certificate -> rejected
        var docWrongCert = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        docWrongCert.LoadXml($"""
            <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                 xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                 ID="_idp_slo_req_wrongcert"
                                 Version="2.0"
                                 IssueInstant="{FixedNow:O}"
                                 Destination="https://sp.example.com/saml/slo">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <saml:NameID>alice@corp.com</saml:NameID>
            </samlp:LogoutRequest>
            """);
        _sigValidator.SignElement(docWrongCert.DocumentElement!, _spCert).IsSuccess.Should().BeTrue();
        var wrongCertRes = await service.ProcessLogoutRequestAsync(docWrongCert.OuterXml);
        wrongCertRes.IsFailure.Should().BeTrue();

        // 5. Comment injection inside LogoutRequest <saml:NameID> -> rejected
        var docComment = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        docComment.LoadXml($"""
            <samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                 xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                 ID="_idp_slo_req_comment"
                                 Version="2.0"
                                 IssueInstant="{FixedNow:O}"
                                 Destination="https://sp.example.com/saml/slo">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <saml:NameID>alice@corp.com</saml:NameID>
            </samlp:LogoutRequest>
            """);
        _sigValidator.SignElement(docComment.DocumentElement!, _idpCert).IsSuccess.Should().BeTrue();
        var commentXml = docComment.OuterXml.Replace(
            "<saml:NameID>alice@corp.com</saml:NameID>",
            "<saml:NameID>alice<!--evil-->@corp.com</saml:NameID>",
            StringComparison.Ordinal);
        var commentRes = await service.ProcessLogoutRequestAsync(commentXml);
        commentRes.IsFailure.Should().BeTrue();
        commentRes.Error.Description.Should().Contain("SAML.CommentInjection");
    }

    private const string Aes256GcmUri = "http://www.w3.org/2009/xmlenc11#aes256-gcm";

    private Saml2Service CreateStrictProductionService(
        ISaml2AssertionDecryptor? customDecryptor = null,
        bool nullOutIdpCert = false)
    {
        var opts = new Saml2Options
        {
            SpEntityId = "https://sp.example.com",
            IdpEntityId = "https://idp.example.com",
            IdpSingleSignOnUrl = "https://idp.example.com/sso",
            IdpSingleLogoutUrl = "https://idp.example.com/slo",
            AssertionConsumerServiceUrl = "https://sp.example.com/saml/acs",
            SpSingleLogoutUrl = "https://sp.example.com/saml/slo",
            AuthnRequestBinding = Saml2Binding.HttpPost,
            IdpSigningCertificate = nullOutIdpCert ? null : _idpCert,
            SpSigningCertificate = _spCert,
            SpDecryptionCertificate = _spDecCert,
            RequireSignedMessages = true,
            RequireAssertionExpiration = true,
            AllowIdpInitiatedSso = false,
            AllowedClockSkew = TimeSpan.FromMinutes(2),
            IdpInitiatedSsoMaxAssertionAge = TimeSpan.FromMinutes(5),
        };

        var clock = new FakeTimeProvider(FixedNow);
        return new Saml2Service(
            Options.Create(opts),
            new Saml2XswValidator(),
            _sigValidator,
            customDecryptor ?? new Saml2AssertionDecryptor(),
            new Saml2ClaimsMapper(),
            replayCache: new InMemorySaml2ReplayCache(clock),
            logger: null,
            timeProvider: clock);
    }

    private static XmlDocument CreateCompliantResponseDocument(
        string responseId,
        string assertionId,
        string inResponseTo,
        string subjectNameId)
    {
        var xml = $"""
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                            xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                            ID="{responseId}"
                            InResponseTo="{inResponseTo}"
                            Destination="https://sp.example.com/saml/acs"
                            Version="2.0"
                            IssueInstant="{FixedNow:O}">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
              <saml:Assertion ID="{assertionId}" Version="2.0" IssueInstant="{FixedNow:O}">
                <saml:Issuer>https://idp.example.com</saml:Issuer>
                <saml:Subject>
                  <saml:NameID>{subjectNameId}</saml:NameID>
                  <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                    <saml:SubjectConfirmationData Recipient="https://sp.example.com/saml/acs"
                                                  InResponseTo="{inResponseTo}"
                                                  NotOnOrAfter="{FixedNow.AddMinutes(10):O}"/>
                  </saml:SubjectConfirmation>
                </saml:Subject>
                <saml:Conditions NotBefore="{FixedNow.AddMinutes(-1):O}" NotOnOrAfter="{FixedNow.AddMinutes(10):O}">
                  <saml:AudienceRestriction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction>
                </saml:Conditions>
                <saml:AuthnStatement AuthnInstant="{FixedNow:O}" SessionIndex="_sess_1"/>
              </saml:Assertion>
            </samlp:Response>
            """;

        var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        doc.LoadXml(xml);
        return doc;
    }

    private XmlDocument CreateInnerSignedAssertionDocument(string assertionId, string inResponseTo, string subjectNameId)
    {
        var fullResp = CreateCompliantResponseDocument("_tmp_resp", assertionId, inResponseTo, subjectNameId);
        var assertElem = GetFirstElementByLocalName(fullResp.DocumentElement!, "Assertion")!;
        var standaloneDoc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        standaloneDoc.AppendChild(standaloneDoc.ImportNode(assertElem, true));
        _sigValidator.SignElement(standaloneDoc.DocumentElement!, _idpCert).IsSuccess.Should().BeTrue();
        return standaloneDoc;
    }

    private XmlDocument WrapEncryptedAssertionInResponse(
        string responseId,
        string inResponseTo,
        XmlElement plaintextAssertion,
        bool useAesGcm)
    {
        byte[] aesKey = RandomNumberGenerator.GetBytes(32);
        byte[] cipherPayload;
        string dataAlgUri;

        if (useAesGcm)
        {
            dataAlgUri = Aes256GcmUri;
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintextAssertion.OuterXml);
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] ciphertext = new byte[plainBytes.Length];
            byte[] tag = new byte[16];
            using (var gcm = new AesGcm(aesKey, 16))
            {
                gcm.Encrypt(nonce, plainBytes, ciphertext, tag);
            }

            cipherPayload = new byte[12 + ciphertext.Length + 16];
            Buffer.BlockCopy(nonce, 0, cipherPayload, 0, 12);
            Buffer.BlockCopy(ciphertext, 0, cipherPayload, 12, ciphertext.Length);
            Buffer.BlockCopy(tag, 0, cipherPayload, 12 + ciphertext.Length, 16);
        }
        else
        {
            dataAlgUri = EncryptedXml.XmlEncAES256Url;
            using var aes = Aes.Create();
            aes.KeySize = 256;
            aes.Key = aesKey;
            var encXml = new EncryptedXml();
            cipherPayload = encXml.EncryptData(plaintextAssertion, aes, content: false);
        }

        using var rsaPub = _spDecCert.GetRSAPublicKey()!;
        byte[] wrappedKey = useAesGcm
            ? rsaPub.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256)
            : EncryptedXml.EncryptKey(aesKey, rsaPub, useOAEP: true);

        var envDoc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        envDoc.LoadXml($"""
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                            xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                            ID="{responseId}"
                            InResponseTo="{inResponseTo}"
                            Destination="https://sp.example.com/saml/acs"
                            Version="2.0"
                            IssueInstant="{FixedNow:O}">
              <saml:Issuer>https://idp.example.com</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
              <saml:EncryptedAssertion/>
            </samlp:Response>
            """);

        var encAssertElem = GetFirstElementByLocalName(envDoc.DocumentElement!, "EncryptedAssertion")!;
        var encDataXml = useAesGcm
            ? $"""
               <xenc:EncryptedData xmlns:xenc="{XmlEncNs}" Type="{EncryptedXml.XmlEncElementUrl}">
                 <xenc:EncryptionMethod Algorithm="{dataAlgUri}"/>
                 <ds:KeyInfo xmlns:ds="{XmlDsigNs}">
                   <xenc:EncryptedKey>
                     <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">
                       <ds:DigestMethod Algorithm="{SignedXml.XmlDsigSHA256Url}"/>
                       <xenc11:MGF xmlns:xenc11="{XmlEnc11Ns}" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/>
                     </xenc:EncryptionMethod>
                     <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(wrappedKey)}</xenc:CipherValue></xenc:CipherData>
                   </xenc:EncryptedKey>
                 </ds:KeyInfo>
                 <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(cipherPayload)}</xenc:CipherValue></xenc:CipherData>
               </xenc:EncryptedData>
               """
            : $"""
               <xenc:EncryptedData xmlns:xenc="{XmlEncNs}" Type="{EncryptedXml.XmlEncElementUrl}">
                 <xenc:EncryptionMethod Algorithm="{dataAlgUri}"/>
                 <ds:KeyInfo xmlns:ds="{XmlDsigNs}">
                   <xenc:EncryptedKey>
                     <xenc:EncryptionMethod Algorithm="{EncryptedXml.XmlEncRSAOAEPUrl}"/>
                     <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(wrappedKey)}</xenc:CipherValue></xenc:CipherData>
                   </xenc:EncryptedKey>
                 </ds:KeyInfo>
                 <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(cipherPayload)}</xenc:CipherValue></xenc:CipherData>
               </xenc:EncryptedData>
               """;

        var fragDoc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        fragDoc.LoadXml(encDataXml);
        encAssertElem.AppendChild(envDoc.ImportNode(fragDoc.DocumentElement!, true));
        return envDoc;
    }

    private static XmlElement BuildCustomEncryptedAssertion(
        string? dataAlgUri,
        string? keyAlgUri,
        byte[] wrappedKey,
        byte[] cipherBytes)
    {
        var dataMethodXml = dataAlgUri is null ? string.Empty : $"<xenc:EncryptionMethod Algorithm=\"{dataAlgUri}\"/>";
        var keyMethodXml = keyAlgUri is null ? string.Empty : $"<xenc:EncryptionMethod Algorithm=\"{keyAlgUri}\"/>";

        var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        doc.LoadXml($"""
            <saml:EncryptedAssertion xmlns:saml="{Saml2AssertionNs}" xmlns:xenc="{XmlEncNs}" xmlns:ds="{XmlDsigNs}">
              <xenc:EncryptedData Type="{EncryptedXml.XmlEncElementUrl}">
                {dataMethodXml}
                <ds:KeyInfo>
                  <xenc:EncryptedKey>
                    {keyMethodXml}
                    <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(wrappedKey)}</xenc:CipherValue></xenc:CipherData>
                  </xenc:EncryptedKey>
                </ds:KeyInfo>
                <xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(cipherBytes)}</xenc:CipherValue></xenc:CipherData>
              </xenc:EncryptedData>
            </saml:EncryptedAssertion>
            """);
        return doc.DocumentElement!;
    }

    private string BuildSignedXswAttackPayload(int variant, string requestId)
    {
        // Build an authentic victim Response + Assertion and an attacker admin Response + Assertion
        var victimDoc = CreateCompliantResponseDocument("_resp_legit", "_assert_legit", requestId, "victim@corp.com");
        var evilDoc = CreateCompliantResponseDocument("_resp_evil", "_assert_evil", requestId, "admin@corp.com");

        if (variant is 1 or 2)
        {
            // XSW1 & XSW2 operate on Response-level signatures
            _sigValidator.SignElement(victimDoc.DocumentElement!, _idpCert).IsSuccess.Should().BeTrue();
            var victimSig = GetFirstElementByLocalName(victimDoc.DocumentElement!, "Signature")!;
            var strippedVictimResponse = (XmlElement)victimDoc.DocumentElement!.CloneNode(true);
            var sigInClone = GetFirstElementByLocalName(strippedVictimResponse, "Signature")!;
            strippedVictimResponse.RemoveChild(sigInClone);

            var importedSig = (XmlElement)evilDoc.ImportNode(victimSig, true);
            if (variant == 1)
            {
                // XSW1: Embed cloned signed <Response ID="_resp_legit"> inside <ds:Signature><ds:Object> of outer evil <Response>
                var dsObject = evilDoc.CreateElement("ds", "Object", XmlDsigNs);
                dsObject.AppendChild(evilDoc.ImportNode(strippedVictimResponse, true));
                importedSig.AppendChild(dsObject);
                evilDoc.DocumentElement!.AppendChild(importedSig);
            }
            else
            {
                // XSW2: Place signed Response signature onto evil Response while hiding victim Assertion/Response in Extensions
                var extensions = evilDoc.CreateElement("samlp", "Extensions", Saml2ProtocolNs);
                extensions.AppendChild(evilDoc.ImportNode(strippedVictimResponse, true));
                evilDoc.DocumentElement!.InsertBefore(extensions, GetFirstElementByLocalName(evilDoc.DocumentElement!, "Assertion"));
                evilDoc.DocumentElement!.AppendChild(importedSig);
            }

            return evilDoc.OuterXml;
        }

        // XSW3..XSW8 operate on Assertion-level signatures
        var victimAssert = GetFirstElementByLocalName(victimDoc.DocumentElement!, "Assertion")!;
        _sigValidator.SignElement(victimAssert, _idpCert).IsSuccess.Should().BeTrue();
        var evilAssert = GetFirstElementByLocalName(evilDoc.DocumentElement!, "Assertion")!;

        switch (variant)
        {
            case 3:
                {
                    // XSW3: Prepend unsigned evil <Assertion> before genuinely signed <Assertion>
                    var importedEvil = evilDoc.DocumentElement!;
                    victimDoc.DocumentElement!.InsertBefore(
                        victimDoc.ImportNode(evilAssert, true),
                        victimAssert);
                    _ = importedEvil;
                    return victimDoc.OuterXml;
                }
            case 4:
                {
                    // XSW4: Wrap genuinely signed <Assertion> inside unsigned evil <Assertion>
                    evilAssert.AppendChild(evilDoc.ImportNode(victimAssert, true));
                    return evilDoc.OuterXml;
                }
            case 5:
                {
                    // XSW5: Transplant valid <ds:Signature Reference="#_assert_legit"> into evil <Assertion ID="_assert_evil">,
                    // while appending stripped <Assertion ID="_assert_legit"> as trailing sibling so #_assert_legit still resolves
                    var sig = GetFirstElementByLocalName(victimAssert, "Signature")!;
                    victimAssert.RemoveChild(sig);
                    evilAssert.AppendChild(evilDoc.ImportNode(sig, true));
                    evilDoc.DocumentElement!.AppendChild(evilDoc.ImportNode(victimAssert, true));
                    return evilDoc.OuterXml;
                }
            case 6:
                {
                    // XSW6: Transplant valid <ds:Signature Reference="#_assert_legit"> into evil <Assertion>,
                    // placing stripped victim <Assertion ID="_assert_legit"> inside <samlp:StatusDetail>
                    var sig = GetFirstElementByLocalName(victimAssert, "Signature")!;
                    victimAssert.RemoveChild(sig);
                    evilAssert.AppendChild(evilDoc.ImportNode(sig, true));
                    var statusElem = GetFirstElementByLocalName(evilDoc.DocumentElement!, "Status")!;
                    var statusDetail = evilDoc.CreateElement("samlp", "StatusDetail", Saml2ProtocolNs);
                    statusDetail.AppendChild(evilDoc.ImportNode(victimAssert, true));
                    statusElem.AppendChild(statusDetail);
                    return evilDoc.OuterXml;
                }
            case 7:
                {
                    // XSW7: Unsigned evil <Assertion> is direct child of <Response>; genuinely signed victim <Assertion> is inside <samlp:Extensions>
                    var extensions = evilDoc.CreateElement("samlp", "Extensions", Saml2ProtocolNs);
                    extensions.AppendChild(evilDoc.ImportNode(victimAssert, true));
                    evilDoc.DocumentElement!.InsertBefore(extensions, evilAssert);
                    return evilDoc.OuterXml;
                }
            case 8:
            default:
                {
                    // XSW8: Transplant <ds:Signature Reference="#_assert_legit"> into evil <Assertion>,
                    // embedding stripped victim <Assertion ID="_assert_legit"> inside <ds:Signature><ds:Object>
                    var sig = GetFirstElementByLocalName(victimAssert, "Signature")!;
                    victimAssert.RemoveChild(sig);
                    var importedSig = (XmlElement)evilDoc.ImportNode(sig, true);
                    var dsObj = evilDoc.CreateElement("ds", "Object", XmlDsigNs);
                    dsObj.AppendChild(evilDoc.ImportNode(victimAssert, true));
                    importedSig.AppendChild(dsObj);
                    evilAssert.AppendChild(importedSig);
                    return evilDoc.OuterXml;
                }
        }
    }

    private static void SignElementWithCommentsC14N(XmlElement element, X509Certificate2 cert)
    {
        var doc = element.OwnerDocument!;
        var targetId = element.GetAttribute("ID");
        using var rsa = cert.GetRSAPrivateKey()!;
        var signedXml = new SignedXml(doc) { SigningKey = rsa };
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NWithCommentsTransformUrl;
        signedXml.SignedInfo!.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;

        var reference = new Reference("#" + targetId) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NWithCommentsTransform());
        signedXml.AddReference(reference);
        signedXml.ComputeSignature();

        element.AppendChild(doc.ImportNode(signedXml.GetXml(), true));
    }

    private static XmlElement? GetFirstElementByLocalName(XmlElement parent, string localName)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement elem && string.Equals(elem.LocalName, localName, StringComparison.Ordinal))
            {
                return elem;
            }
        }

        return null;
    }

    private sealed class SpyAssertionDecryptor : ISaml2AssertionDecryptor
    {
        private readonly ISaml2AssertionDecryptor _inner;

        public SpyAssertionDecryptor(ISaml2AssertionDecryptor inner) => _inner = inner;

        public int CallCount { get; private set; }

        public Result<XmlElement> DecryptAssertion(XmlElement encryptedAssertionElement, X509Certificate2 decryptionCertificate)
        {
            CallCount++;
            return _inner.DecryptAssertion(encryptedAssertionElement, decryptionCertificate);
        }

        public Result<XmlElement> DecryptAssertion(
            XmlElement encryptedAssertionElement,
            X509Certificate2 decryptionCertificate,
            bool outerResponseSignatureVerified)
        {
            CallCount++;
            return _inner.DecryptAssertion(encryptedAssertionElement, decryptionCertificate, outerResponseSignatureVerified);
        }
    }
}
