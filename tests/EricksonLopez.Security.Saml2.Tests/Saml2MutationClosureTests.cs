// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Tests;

using System;
using System.Collections.Generic;
using System.Globalization;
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
using EricksonLopez.Security.Saml2.DependencyInjection;
using EricksonLopez.Security.Saml2.Models;
using EricksonLopez.Security.Saml2.Services;
using EricksonLopez.Security.Saml2.Tests.Fixtures;
using EricksonLopez.Security.Saml2.Xsw;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Xunit;
using Result = global::EricksonLopez.Result.Result;

public sealed class Saml2MutationClosureTests : IClassFixture<SamlTestCertificatesFixture>
{
    private const string Saml2ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string Saml2AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string XmlDsigNs = "http://www.w3.org/2000/09/xmldsig#";
    private const string XmlEncNs = "http://www.w3.org/2001/04/xmlenc#";
    private const string XmlEnc11Ns = "http://www.w3.org/2009/xmlenc11#";
    private const string BearerMethodUri = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    private static readonly DateTimeOffset FixedNow = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly X509Certificate2 _idpCert;
    private readonly X509Certificate2 _spCert;
    private readonly X509Certificate2 _spDecCert;

    public Saml2MutationClosureTests(SamlTestCertificatesFixture fixture)
    {
        ArgumentNullException.ThrowIfNull(fixture);
        _idpCert = fixture.IdpCert;
        _spCert = fixture.SpCert;
        _spDecCert = fixture.SpDecCert;
    }

    [Fact]
    public async Task ISaml2ServiceDefaultProcessLogoutRequestAsync_WhenCalled_ReturnsExpectedPolicyViolationDetails()
    {
        ISaml2Service service = new DefaultSloServiceStub();

        var result = await service.ProcessLogoutRequestAsync("<samlp:LogoutRequest />");

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Contain("SAML.SLO");
        result.Error.Description.Should().Contain("IdP-initiated Single Logout request processing is not supported by this implementation.");
    }

    [Fact]
    public void AddSaml2Security_DefaultRegistration_RegistersInMemorySaml2ReplayCache()
    {
        var services = new ServiceCollection();
        services.AddSaml2Security();

        using var provider = services.BuildServiceProvider();
        var replayCache = provider.GetRequiredService<ISaml2ReplayCache>();

        replayCache.Should().BeOfType<InMemorySaml2ReplayCache>();
    }

    [Fact]
    public void Saml2RequestId_NullEmptyAndLengthBoundaries_BehavesPredictably()
    {
        Assert.Throws<ArgumentNullException>(() => new Saml2RequestId(null!));
        var emptyEx = Assert.Throws<ArgumentException>(() => new Saml2RequestId("   "));
        emptyEx.ParamName.Should().Be("value");

        var invalidEx = Assert.Throws<ArgumentException>(() => new Saml2RequestId("1invalid"));
        invalidEx.Message.Should().Contain("SAML 2.0 request ID must be a valid XML NCName starting with a letter or underscore.");

        var maxLenId = new Saml2RequestId(new string('a', 256));
        maxLenId.Value.Length.Should().Be(256);

        Assert.Throws<ArgumentException>(() => new Saml2RequestId(new string('a', 257)));
    }

    [Fact]
    public async Task InMemorySaml2ReplayCache_GuardClausesAndZeroCapacityWithExpiredEntry_FailClosed()
    {
        var timeProvider = new MutableTimeProvider(FixedNow);
        var cache = new InMemorySaml2ReplayCache(timeProvider, maxCapacity: 1);

        await Assert.ThrowsAsync<ArgumentNullException>(() => cache.TryAddAsync(null!, FixedNow.AddMinutes(5)));
        await Assert.ThrowsAsync<ArgumentException>(() => cache.TryAddAsync("   ", FixedNow.AddMinutes(5)));

        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() => cache.TryAddAsync("_id1", FixedNow.AddMinutes(5), cts.Token));

        (await cache.TryAddAsync("_exp", FixedNow.AddSeconds(5))).Should().BeTrue();
        timeProvider.Advance(TimeSpan.FromSeconds(10));
        cache.MaxCapacity = 0;

        // Even when existing entry is expired, MaxCapacity <= 0 must fail closed immediately
        (await cache.TryAddAsync("_exp", FixedNow.AddMinutes(5))).Should().BeFalse();
    }

    [Fact]
    public async Task InMemorySaml2ReplayCache_PeriodicSweepAt1024BoundaryAndContainsRemoval_WorkDeterministically()
    {
        var timeProvider = new MutableTimeProvider(FixedNow);
        var cache = new InMemorySaml2ReplayCache(timeProvider, maxCapacity: 5000);

        // Operation #1: add _toSweep expiring at T+5s
        (await cache.TryAddAsync("_toSweep", FixedNow.AddSeconds(5))).Should().BeTrue();
        timeProvider.SetUtcNow(FixedNow.AddSeconds(10));

        // Operations #2..#1023 (1022 ops): sweep at 1024 MUST NOT have run yet
        var future = FixedNow.AddMinutes(30);
        for (int i = 0; i < 1022; i++)
        {
            (await cache.TryAddAsync($"_k_{i}", future)).Should().BeTrue();
        }

        // Temporarily rewind clock to T+1s to verify _toSweep is still present before op #1024
        timeProvider.SetUtcNow(FixedNow.AddSeconds(1));
        (await cache.ContainsAsync("_toSweep")).Should().BeTrue();

        // Advance to T+10s and execute operation #1024 -> triggers sweep
        timeProvider.SetUtcNow(FixedNow.AddSeconds(10));
        (await cache.TryAddAsync("_k_trigger", future)).Should().BeTrue();

        // Rewind clock to T+1s -> _toSweep must have been removed by sweep
        timeProvider.SetUtcNow(FixedNow.AddSeconds(1));
        (await cache.ContainsAsync("_toSweep")).Should().BeFalse();

        // Boundary exp == now in ContainsAsync must return true
        (await cache.TryAddAsync("_exactBoundary", FixedNow.AddSeconds(20))).Should().BeTrue();
        timeProvider.SetUtcNow(FixedNow.AddSeconds(20));
        (await cache.ContainsAsync("_exactBoundary")).Should().BeTrue();

        // Expired ContainsAsync must remove the entry from cache
        timeProvider.SetUtcNow(FixedNow.AddSeconds(21));
        (await cache.ContainsAsync("_exactBoundary")).Should().BeFalse();
        timeProvider.SetUtcNow(FixedNow.AddSeconds(10));
        (await cache.ContainsAsync("_exactBoundary")).Should().BeFalse();
    }

    [Fact]
    public async Task InMemorySaml2ReplayCache_CapacityFullAndManualPrune_PruneOnlyExpiredEntries()
    {
        var timeProvider = new MutableTimeProvider(FixedNow);
        var cache = new InMemorySaml2ReplayCache(timeProvider, maxCapacity: 2);

        // Prune on empty cache should be safe no-op
        cache.Prune();

        (await cache.TryAddAsync("_exp1", FixedNow.AddSeconds(5))).Should().BeTrue();
        (await cache.TryAddAsync("_active1", FixedNow.AddMinutes(10))).Should().BeTrue();

        // Advance past _exp1, full capacity should prune _exp1 and allow _new1
        timeProvider.SetUtcNow(FixedNow.AddSeconds(10));
        (await cache.TryAddAsync("_new1", FixedNow.AddMinutes(10))).Should().BeTrue();

        // Manual Prune removes expired and keeps active
        (await cache.TryAddAsync("_exp2", FixedNow.AddSeconds(15))).Should().BeFalse(); // full (active1, new1)
        cache.MaxCapacity = 3;
        (await cache.TryAddAsync("_exp2", FixedNow.AddSeconds(15))).Should().BeTrue();

        timeProvider.SetUtcNow(FixedNow.AddSeconds(20));
        cache.Prune();

        timeProvider.SetUtcNow(FixedNow.AddSeconds(12));
        (await cache.ContainsAsync("_exp2")).Should().BeFalse();
        (await cache.ContainsAsync("_active1")).Should().BeTrue();
        (await cache.ContainsAsync("_new1")).Should().BeTrue();
    }

    [Fact]
    public void Saml2AssertionDecryptor_TwoArgOverloadAnd4096BitRsaAndErrorDetails_EnforceContracts()
    {
        var decryptor = new Saml2AssertionDecryptor();
        const string validAssertionXml = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_dec1\" Version=\"2.0\" IssueInstant=\"2026-06-15T12:00:00Z\" />";

        // 1. 2-arg overload defaults outerResponseSignatureVerified to false, so AES-CBC must be rejected
        var aes128Cbc = BuildEncryptedAssertionElement(
            validAssertionXml,
            EncryptedXml.XmlEncAES128Url,
            16,
            isGcm: false,
            XmlEnc11Ns + "rsa-oaep",
            RSAEncryptionPadding.OaepSHA256,
            SignedXml.XmlDsigSHA256Url,
            "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            _spDecCert);
        var cbcRes = decryptor.DecryptAssertion(aes128Cbc, _spDecCert);
        cbcRes.IsFailure.Should().BeTrue();
        cbcRes.Error.Description.Should().Contain("SAML.Decryption").And.Contain("Unauthenticated AES-CBC");

        // 2. 4096-bit RSA cert succeeds (kills KeySize > 2048 mutant)
        using var rsa4096 = RSA.Create(4096);
        var req4096 = new CertificateRequest("CN=Test4096", rsa4096, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert4096 = req4096.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(1));
        var gcm4096 = BuildEncryptedAssertionElement(
            validAssertionXml,
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
            32,
            isGcm: true,
            "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            RSAEncryptionPadding.OaepSHA256,
            SignedXml.XmlDsigSHA256Url,
            "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            cert4096);
        decryptor.DecryptAssertion(gcm4096, cert4096).IsSuccess.Should().BeTrue();

        // 3. Missing EncryptedData EncryptionMethod
        var noDataAlgDoc = LoadXml(
            "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\">" +
            "<xenc:EncryptedData><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>" +
            "</saml:EncryptedAssertion>");
        var noDataAlgRes = decryptor.DecryptAssertion(noDataAlgDoc.DocumentElement!, _spDecCert);
        noDataAlgRes.IsFailure.Should().BeTrue();
        noDataAlgRes.Error.Description.Should().Contain("SAML.Decryption").And.Contain("EncryptedData is missing a required EncryptionMethod algorithm");

        // 4. Unsupported content algorithm
        var badDataAlgDoc = LoadXml(
            "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\">" +
            "<xenc:EncryptedData><xenc:EncryptionMethod Algorithm=\"http://example.com/bad-cbc\" /><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>" +
            "</saml:EncryptedAssertion>");
        var badDataAlgRes = decryptor.DecryptAssertion(badDataAlgDoc.DocumentElement!, _spDecCert);
        badDataAlgRes.IsFailure.Should().BeTrue();
        badDataAlgRes.Error.Description.Should().Contain("SAML.Decryption").And.Contain("http://example.com/bad-cbc");

        // 5. Missing EncryptedKey EncryptionMethod
        var noKeyAlgDoc = LoadXml(
            "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\">" +
            "<xenc:EncryptedData><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\" /><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>" +
            "<xenc:EncryptedKey><xenc:CipherData><xenc:CipherValue>BBBB</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>" +
            "</saml:EncryptedAssertion>");
        var noKeyAlgRes = decryptor.DecryptAssertion(noKeyAlgDoc.DocumentElement!, _spDecCert);
        noKeyAlgRes.IsFailure.Should().BeTrue();
        noKeyAlgRes.Error.Description.Should().Contain("SAML.Decryption").And.Contain("EncryptedKey is missing a required EncryptionMethod algorithm");

        // 6. Insecure key transport algorithm
        var badKeyAlgDoc = LoadXml(
            "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\">" +
            "<xenc:EncryptedData><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\" /><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>" +
            "<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-1_5\" /><xenc:CipherData><xenc:CipherValue>BBBB</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>" +
            "</saml:EncryptedAssertion>");
        var badKeyAlgRes = decryptor.DecryptAssertion(badKeyAlgDoc.DocumentElement!, _spDecCert);
        badKeyAlgRes.IsFailure.Should().BeTrue();
        badKeyAlgRes.Error.Description.Should().Contain("SAML.Decryption").And.Contain("http://www.w3.org/2001/04/xmlenc#rsa-1_5");

        // 7. Unsupported OAEP digest / MGF1 mismatch
        var badOaepDoc = LoadXml(
            "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" +
            "<xenc:EncryptedData><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\" /><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>" +
            "<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\" /></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>BBBB</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>" +
            "</saml:EncryptedAssertion>");
        var badOaepRes = decryptor.DecryptAssertion(badOaepDoc.DocumentElement!, _spDecCert);
        badOaepRes.IsFailure.Should().BeTrue();
        badOaepRes.Error.Description.Should().Contain("SAML.Decryption").And.Contain("Unsupported RSA-OAEP digest or MGF1 hash configuration");

        // 8. Decrypted payload with wrong root LocalName (valid namespace) vs wrong Namespace (valid LocalName)
        var wrongLocal = BuildEncryptedAssertionElement(
            "<saml:NotAnAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_w1\" />",
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
            32,
            isGcm: true,
            "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            RSAEncryptionPadding.OaepSHA256,
            SignedXml.XmlDsigSHA256Url,
            "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            _spDecCert);
        decryptor.DecryptAssertion(wrongLocal, _spDecCert).IsFailure.Should().BeTrue();

        var wrongNs = BuildEncryptedAssertionElement(
            "<Assertion xmlns=\"urn:wrong\" ID=\"_w2\" />",
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
            32,
            isGcm: true,
            "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            RSAEncryptionPadding.OaepSHA256,
            SignedXml.XmlDsigSHA256Url,
            "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            _spDecCert);
        decryptor.DecryptAssertion(wrongNs, _spDecCert).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void Saml2XswValidator_DepthBoundary64Vs65AndWrapperContainers_EnforceInvariants()
    {
        var validator = new Saml2XswValidator();

        // 1. ValidateAndExtractAssertion: depth 64 succeeds, depth 65 fails (even with valid Assertion present!)
        var doc64 = BuildResponseWithNestedWrapperInAssertion(64);
        validator.ValidateAndExtractAssertion(doc64).IsSuccess.Should().BeTrue();

        var doc65 = BuildResponseWithNestedWrapperInAssertion(65);
        var res65 = validator.ValidateAndExtractAssertion(doc65);
        res65.IsFailure.Should().BeTrue();
        res65.Error.Description.Should().Contain("SAML.XSW").And.Contain("64");

        // 2. Wrong namespace on Assertion
        var wrongNsAssertion = LoadXml(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r1\">" +
            "<bad:Assertion xmlns:bad=\"urn:bad\" ID=\"_a1\" />" +
            "</samlp:Response>");
        var wrongNsRes = validator.ValidateAndExtractAssertion(wrongNsAssertion);
        wrongNsRes.IsFailure.Should().BeTrue();
        wrongNsRes.Error.Description.Should().Contain("SAML.XSW").And.Contain("invalid SAML assertion namespace");

        // 3. Disallowed wrapper containers (Signature, Object, Extensions, StatusDetail, and deeply nested inside Object)
        string[] wrappers =
        [
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></ds:Signature>",
            $"<ds:Object xmlns:ds=\"{XmlDsigNs}\"><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></ds:Object>",
            $"<ds:Object xmlns:ds=\"{XmlDsigNs}\"><Wrap><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></Wrap></ds:Object>",
            $"<samlp:Extensions><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></samlp:Extensions>",
            $"<samlp:StatusDetail><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></samlp:StatusDetail>",
        ];
        foreach (var wrapper in wrappers)
        {
            var doc = LoadXml($"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r1\">{wrapper}</samlp:Response>");
            var res = validator.ValidateAndExtractAssertion(doc);
            res.IsFailure.Should().BeTrue();
            res.Error.Description.Should().Contain("SAML.XSW").And.Contain("untrusted wrapper container");
        }

        // Displaced assertion (not direct child of Response) and non-DSig Object wrapper (must fail at direct-child check, not wrapper check)
        var displaced = LoadXml(
            $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r1\">" +
            $"<Wrap><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></Wrap>" +
            "</samlp:Response>");
        var displacedRes = validator.ValidateAndExtractAssertion(displaced);
        displacedRes.IsFailure.Should().BeTrue();
        displacedRes.Error.Description.Should().Contain("SAML.XSW").And.Contain("not a direct child");

        var customObjectWrapper = LoadXml(
            $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r1\">" +
            $"<custom:Object xmlns:custom=\"urn:other\"><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></custom:Object>" +
            "</samlp:Response>");
        validator.ValidateAndExtractAssertion(customObjectWrapper)
            .Error.Description.Should().Contain("not a direct child");

        // 5. Invalid NCName ID
        var badNcName = LoadXml($"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"123-bad\"><saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a1\" /></samlp:Response>");
        var badNcRes = validator.ValidateAndExtractAssertion(badNcName);
        badNcRes.IsFailure.Should().BeTrue();
        badNcRes.Error.Description.Should().Contain("SAML.XSW").And.Contain("Invalid XML NCName ID '123-bad'");
    }

    [Fact]
    public void Saml2XswValidator_ProtocolDocumentAndGlobalUniqueIds_EnforceAllBranches()
    {
        // Null guard
        Assert.Throws<ArgumentNullException>(() => Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(null!, "LogoutRequest"));

        // LocalName match + wrong namespace, and wrong LocalName + protocol namespace
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml("<LogoutRequest xmlns=\"urn:wrong\" ID=\"_a\" />"),
            "LogoutRequest").IsFailure.Should().BeTrue();
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml($"<samlp:Other xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_a\" />"),
            "LogoutRequest").IsFailure.Should().BeTrue();

        // Depth 64 succeeds, depth 65 fails with message
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            BuildProtocolWithDepth(64, "LogoutRequest"),
            "LogoutRequest").IsSuccess.Should().BeTrue();
        var deepProto = Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            BuildProtocolWithDepth(65, "LogoutRequest"),
            "LogoutRequest");
        deepProto.IsFailure.Should().BeTrue();
        deepProto.Error.Description.Should().Contain("SAML.XSW").And.Contain("64");

        // Nested LogoutRequest
        var nestedRes = Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml($"<samlp:LogoutRequest xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_a\"><Wrap><samlp:LogoutRequest ID=\"_b\" /></Wrap></samlp:LogoutRequest>"),
            "LogoutRequest");
        nestedRes.IsFailure.Should().BeTrue();
        nestedRes.Error.Description.Should().Contain("SAML.XSW").And.Contain("Nested or wrapped");

        // Prohibited SAML element inside ds:Signature, ds:Object, and nested inside ds:Object
        string[] prohibitedWrappers =
        [
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><saml:Issuer xmlns:saml=\"{Saml2AssertionNs}\">idp</saml:Issuer></ds:Signature>",
            $"<ds:Object xmlns:ds=\"{XmlDsigNs}\"><saml:Issuer xmlns:saml=\"{Saml2AssertionNs}\">idp</saml:Issuer></ds:Object>",
            $"<ds:Object xmlns:ds=\"{XmlDsigNs}\"><Wrap><saml:Issuer xmlns:saml=\"{Saml2AssertionNs}\">idp</saml:Issuer></Wrap></ds:Object>",
        ];
        foreach (var w in prohibitedWrappers)
        {
            var r = Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
                LoadXml($"<samlp:LogoutRequest xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_a\">{w}</samlp:LogoutRequest>"),
                "LogoutRequest");
            r.IsFailure.Should().BeTrue();
            r.Error.Description.Should().Contain("SAML.XSW").And.Contain("prohibited inside");
        }

        // Non-DSig element with LocalName Object should NOT trigger ds:Object wrapper rule
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml($"<samlp:LogoutRequest xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_a\"><custom:Object xmlns:custom=\"urn:other\"><saml:Issuer xmlns:saml=\"{Saml2AssertionNs}\">idp</saml:Issuer></custom:Object></samlp:LogoutRequest>"),
            "LogoutRequest").IsSuccess.Should().BeTrue();

        // DSig element with LocalName Other should NOT trigger ds:Signature/Object wrapper rule
        Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(
            LoadXml($"<samlp:LogoutRequest xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_a\"><ds:Other xmlns:ds=\"{XmlDsigNs}\"><saml:Issuer xmlns:saml=\"{Saml2AssertionNs}\">idp</saml:Issuer></ds:Other></samlp:LogoutRequest>"),
            "LogoutRequest").IsSuccess.Should().BeTrue();

        // ValidateGlobalUniqueIds depth 64 succeeds, 65 fails with message; malformed ID; duplicate ID; case-variant ID attributes
        Saml2XswValidator.ValidateGlobalUniqueIds(BuildProtocolWithDepth(64, "Response"), out _).IsSuccess.Should().BeTrue();
        var global65 = Saml2XswValidator.ValidateGlobalUniqueIds(BuildProtocolWithDepth(65, "Response"), out _);
        global65.IsFailure.Should().BeTrue();
        global65.Error.Description.Should().Contain("SAML.XSW").And.Contain("64");

        var globalBadId = Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"123-bad\" />"), out _);
        globalBadId.IsFailure.Should().BeTrue();
        globalBadId.Error.Description.Should().Contain("SAML.XSW").And.Contain("Malformed XML ID '123-bad'");

        var globalDupId = Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"_a\"><Child Id=\"_A\" /></Root>"), out _);
        globalDupId.IsFailure.Should().BeTrue();
        globalDupId.Error.Description.Should().Contain("SAML.XSW").And.Contain("Duplicate ID '_A'");

        var globalMultiAttr = Saml2XswValidator.ValidateGlobalUniqueIds(LoadXml("<Root ID=\"_a\" id=\"_b\" />"), out _);
        globalMultiAttr.IsFailure.Should().BeTrue();
        globalMultiAttr.Error.Description.Should().Contain("multiple case-variant ID attributes");
    }

    [Theory]
    [InlineData("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256")]
    [InlineData("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384")]
    [InlineData("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512")]
    public void Saml2SignatureValidator_EcdsaAlgorithms_ReachKeyTypeValidation(string sigMethodUri)
    {
        var doc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_ec1\">" +
            "<saml:Issuer>idp</saml:Issuer>" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:SignatureMethod Algorithm=\"{sigMethodUri}\" />" +
            "<ds:Reference URI=\"#_ec1\"><ds:Transforms>" +
            $"<ds:Transform Algorithm=\"{SignedXml.XmlDsigEnvelopedSignatureTransformUrl}\" />" +
            $"<ds:Transform Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"</ds:Transforms><ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA256Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></saml:Assertion>");

        var validator = new Saml2SignatureValidator();

        // Cross-type key mismatch: RSA cert reaches ECDSA key check (proving sigMethodUri passed allowlist!)
        var rsaMismatch = validator.VerifySignature(doc.DocumentElement!, _idpCert);
        rsaMismatch.IsFailure.Should().BeTrue();
        rsaMismatch.Error.Description.Should().Contain("does not contain an ECDSA public key");

        // With an actual ECDSA cert, it passes the ecdsaKey null check and reaches CheckSignature
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=TestECDSA", ecdsa, HashAlgorithmName.SHA256);
        using var ecCert = req.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(1));
        var ecRes = validator.VerifySignature(doc.DocumentElement!, ecCert);
        ecRes.IsFailure.Should().BeTrue();
        ecRes.Error.Description.Should().NotContain("does not contain an ECDSA public key");
    }

    [Fact]
    public void Saml2SignatureValidator_Rsa4096AndKeyMismatchAndSignInsertOrder_BehaveCorrectly()
    {
        var validator = new Saml2SignatureValidator();

        // 4096-bit RSA cert signs and verifies
        using var rsa4096 = RSA.Create(4096);
        var req4096 = new CertificateRequest("CN=TestRSA4096", rsa4096, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert4096 = req4096.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(1));

        var doc = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_r4096\"><saml:Issuer>idp1</saml:Issuer><saml:Issuer>idp2</saml:Issuer><saml:Subject /></saml:Assertion>");
        validator.SignElement(doc.DocumentElement!, cert4096).IsSuccess.Should().BeTrue();
        validator.VerifySignature(doc.DocumentElement!, cert4096).IsSuccess.Should().BeTrue();

        // Signature must be inserted immediately after the FIRST <saml:Issuer>
        doc.DocumentElement!.ChildNodes[1]!.LocalName.Should().Be("Signature");

        // Adding a non-DSig <Transform xmlns=""> inside <ds:Object> must not trigger XmlDSig Transform allowlist failure
        var dsSig = doc.GetElementsByTagName("Signature", XmlDsigNs)[0]!;
        var dsObj = doc.CreateElement("ds", "Object", XmlDsigNs);
        var foreignTransform = doc.CreateElement("Transform");
        foreignTransform.SetAttribute("Algorithm", "http://evil.example.com/bad-transform");
        dsObj.AppendChild(foreignTransform);
        dsSig.AppendChild(dsObj);
        validator.VerifySignature(doc.DocumentElement!, cert4096).IsSuccess.Should().BeTrue();

        // Verifying RSA signature with ECDSA cert fails cleanly
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecReq = new CertificateRequest("CN=OnlyEC", ecdsa, HashAlgorithmName.SHA256);
        using var ecCert = ecReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(1));
        var ecMismatch = validator.VerifySignature(doc.DocumentElement!, ecCert);
        ecMismatch.IsFailure.Should().BeTrue();
        ecMismatch.Error.Description.Should().Contain("2048-bit RSA public key");

        // SignElement with 1024-bit RSA key fails with exact message
        using var rsa1024 = RSA.Create(1024);
        var req1024 = new CertificateRequest("CN=WeakRSA", rsa1024, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert1024 = req1024.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(1));
        var weakDoc = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_w1\"><saml:Issuer>idp</saml:Issuer></saml:Assertion>");
        var signWeak = validator.SignElement(weakDoc.DocumentElement!, cert1024);
        signWeak.IsFailure.Should().BeTrue();
        signWeak.Error.Description.Should().Contain("at least 2048 bits");
    }

    [Fact]
    public void Saml2SignatureValidator_InvalidStructuresAndPolicyViolations_ReturnDetailedErrors()
    {
        var validator = new Saml2SignatureValidator();

        // 1. Multiple direct <ds:Signature> elements
        var multiSigDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_ms1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\" /><ds:Signature xmlns:ds=\"{XmlDsigNs}\" />" +
            "</saml:Assertion>");
        var multiSigRes = validator.VerifySignature(multiSigDoc.DocumentElement!, _idpCert);
        multiSigRes.IsFailure.Should().BeTrue();
        multiSigRes.Error.Description.Should().Contain("SAML.Signature").And.Contain("multiple XMLDSig");

        // 2. Missing ID and invalid NCName ID and case-variant ID attributes
        var noIdDoc = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\"><ds:Signature xmlns:ds=\"{XmlDsigNs}\" /></saml:Assertion>");
        validator.VerifySignature(noIdDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("non-empty 'ID' attribute");

        var badIdDoc = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"999-bad\"><ds:Signature xmlns:ds=\"{XmlDsigNs}\" /></saml:Assertion>");
        var badIdRes = validator.VerifySignature(badIdDoc.DocumentElement!, _idpCert);
        badIdRes.Error.Description.Should().Contain("SAML.Signature").And.Contain("not a valid XML NCName");

        var multiIdDoc = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_a\" id=\"_b\"><ds:Signature xmlns:ds=\"{XmlDsigNs}\" /></saml:Assertion>");
        validator.VerifySignature(multiIdDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("multiple case-variant ID attributes");

        // 3. Duplicate ID in ownerDoc
        var dupIdDoc = LoadXml(
            $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_dup\">" +
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_DUP\"><ds:Signature xmlns:ds=\"{XmlDsigNs}\" /></saml:Assertion>" +
            "</samlp:Response>");
        var assertionInDup = (XmlElement)dupIdDoc.DocumentElement!.FirstChild!;
        validator.VerifySignature(assertionInDup, _idpCert).Error.Description.Should().Contain("Duplicate ID");

        // 4. Multiple References
        var twoRefsDoc = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_tr1\"><saml:Issuer>idp</saml:Issuer></saml:Assertion>");
        validator.SignElement(twoRefsDoc.DocumentElement!, _idpCert).IsSuccess.Should().BeTrue();
        var signedInfoNode = twoRefsDoc.GetElementsByTagName("SignedInfo", XmlDsigNs)[0]!;
        var refClone = twoRefsDoc.GetElementsByTagName("Reference", XmlDsigNs)[0]!.CloneNode(true);
        signedInfoNode.AppendChild(refClone);
        validator.VerifySignature(twoRefsDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("exactly one Reference element");

        // 5. Missing CanonicalizationMethod / SignatureMethod inside SignedInfo
        var noC14nDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_nc1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:SignatureMethod Algorithm=\"{SignedXml.XmlDsigRSASHA256Url}\" />" +
            $"<ds:Reference URI=\"#_nc1\"><ds:Transforms><ds:Transform Algorithm=\"{SignedXml.XmlDsigEnvelopedSignatureTransformUrl}\" /></ds:Transforms>" +
            $"<ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA256Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></saml:Assertion>");
        validator.VerifySignature(noC14nDoc.DocumentElement!, _idpCert).IsFailure.Should().BeTrue();

        var noSigAlgDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_ns1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:Reference URI=\"#_ns1\"><ds:Transforms><ds:Transform Algorithm=\"{SignedXml.XmlDsigEnvelopedSignatureTransformUrl}\" /></ds:Transforms>" +
            $"<ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA256Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></saml:Assertion>");
        validator.VerifySignature(noSigAlgDoc.DocumentElement!, _idpCert).IsFailure.Should().BeTrue();

        // 6. Disallowed C14N, SigMethod, DigestMethod, Transform
        var badC14nDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_bc1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            "<ds:CanonicalizationMethod Algorithm=\"http://example.com/bad-c14n\" />" +
            $"<ds:SignatureMethod Algorithm=\"{SignedXml.XmlDsigRSASHA256Url}\" />" +
            "</ds:SignedInfo></ds:Signature></saml:Assertion>");
        validator.VerifySignature(badC14nDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("SAML.Signature").And.Contain("Canonicalization algorithm");

        var badSigAlgDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_bs1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\" />" +
            "</ds:SignedInfo></ds:Signature></saml:Assertion>");
        validator.VerifySignature(badSigAlgDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("SAML.Signature").And.Contain("Signature algorithm");

        var badDigestDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_bd1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:SignatureMethod Algorithm=\"{SignedXml.XmlDsigRSASHA256Url}\" />" +
            $"<ds:Reference URI=\"#_bd1\"><ds:Transforms><ds:Transform Algorithm=\"{SignedXml.XmlDsigEnvelopedSignatureTransformUrl}\" /></ds:Transforms>" +
            $"<ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA1Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></saml:Assertion>");
        validator.VerifySignature(badDigestDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("SAML.Signature").And.Contain("Digest algorithm");

        var badTransformDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_bt1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:SignatureMethod Algorithm=\"{SignedXml.XmlDsigRSASHA256Url}\" />" +
            $"<ds:Reference URI=\"#_bt1\"><ds:Transforms><ds:Transform Algorithm=\"{SignedXml.XmlDsigBase64TransformUrl}\" /></ds:Transforms>" +
            $"<ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA256Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></saml:Assertion>");
        validator.VerifySignature(badTransformDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("SAML.Signature").And.Contain("XML transform algorithm");

        // 7. Missing enveloped-signature transform, and > 2 transforms (enveloped + 2 c14n)
        var noEnvelopedDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_ne1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:SignatureMethod Algorithm=\"{SignedXml.XmlDsigRSASHA256Url}\" />" +
            $"<ds:Reference URI=\"#_ne1\"><ds:Transforms><ds:Transform Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" /></ds:Transforms>" +
            $"<ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA256Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></saml:Assertion>");
        validator.VerifySignature(noEnvelopedDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("SAML.Signature").And.Contain("enveloped-signature transform");

        var threeTransformsDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_tt1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:SignatureMethod Algorithm=\"{SignedXml.XmlDsigRSASHA256Url}\" />" +
            $"<ds:Reference URI=\"#_tt1\"><ds:Transforms>" +
            $"<ds:Transform Algorithm=\"{SignedXml.XmlDsigEnvelopedSignatureTransformUrl}\" />" +
            $"<ds:Transform Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:Transform Algorithm=\"{SignedXml.XmlDsigC14NTransformUrl}\" />" +
            "</ds:Transforms>" +
            $"<ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA256Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></saml:Assertion>");
        validator.VerifySignature(threeTransformsDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("SAML.Signature").And.Contain("at most one canonicalization transform");

        // 8. Detached element (resolvedTargetForId == null)
        var hostDoc = LoadXml($"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_host\" />");
        var detachedElem = hostDoc.CreateElement("saml", "Assertion", Saml2AssertionNs);
        detachedElem.SetAttribute("ID", "_det1");
        var sigEl = hostDoc.CreateElement("ds", "Signature", XmlDsigNs);
        sigEl.SetAttribute("xmlns:ds", XmlDsigNs);
        sigEl.InnerXml =
            $"<ds:SignedInfo>" +
            $"<ds:CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<ds:SignatureMethod Algorithm=\"{SignedXml.XmlDsigRSASHA256Url}\" />" +
            $"<ds:Reference URI=\"#_det1\"><ds:Transforms>" +
            $"<ds:Transform Algorithm=\"{SignedXml.XmlDsigEnvelopedSignatureTransformUrl}\" />" +
            $"</ds:Transforms><ds:DigestMethod Algorithm=\"{SignedXml.XmlDsigSHA256Url}\" /><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>" +
            "</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue>";
        detachedElem.AppendChild(sigEl);
        var detRes = validator.VerifySignature(detachedElem, _idpCert);
        detRes.IsFailure.Should().BeTrue();
        detRes.Error.Description.Should().Contain("SAML.Signature").And.Contain("not uniquely bound");

        // 9. Malformed SignatureValue triggers catch block
        var corruptSigDoc = LoadXml(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_cs1\">" +
            $"<ds:Signature xmlns:ds=\"{XmlDsigNs}\"><ds:SignedInfo /></ds:Signature></saml:Assertion>");
        validator.VerifySignature(corruptSigDoc.DocumentElement!, _idpCert).Error.Description.Should().Contain("XMLDSig signature evaluation error");
    }

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_NullRequestIdAndErrorPaths_ReturnDetailedErrors()
    {
        var service = CreateService();

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            service.ProcessSpInitiatedResponseAsync("<samlp:Response />", default(Saml2RequestId)));

        // Wrong root LocalName / wrong root Namespace
        var wrongLocal = await service.ProcessSpInitiatedResponseAsync(
            $"<samlp:NotResponse xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r1\" />", "_req1");
        wrongLocal.Error.Description.Should().Contain("payload root element must be <samlp:Response>");

        var wrongNs = await service.ProcessSpInitiatedResponseAsync(
            "<Response xmlns=\"urn:wrong\" ID=\"_r1\" />", "_req1");
        wrongNs.Error.Description.Should().Contain("payload root element must be <samlp:Response>");

        // Missing Status and Status with StatusMessage
        var noStatus = await service.ProcessSpInitiatedResponseAsync(
            $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r1\" />", "_req1");
        noStatus.Error.Description.Should().Contain("SAML.Status").And.Contain("''");

        var errStatus = await service.ProcessSpInitiatedResponseAsync(
            $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r1\">" +
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Responder\" /><samlp:StatusMessage>IdpRejected</samlp:StatusMessage></samlp:Status>" +
            "</samlp:Response>",
            "_req1");
        errStatus.Error.Description.Should().Contain("IdpRejected");

        // Destination mismatch & comment in Response Issuer
        var badDest = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(destination: "https://wrong.example.com/acs"),
            "_req1");
        badDest.Error.Description.Should().Contain("SAML.Destination").And.Contain("Destination mismatch");

        var commentRespIssuer = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(responseIssuerInnerXml: "https://idp.example.com<!--bad-->"),
            "_req1");
        commentRespIssuer.Error.Description.Should().Contain("SAML.CommentInjection").And.Contain("Response <saml:Issuer>");

        // Missing Conditions, multiple Conditions, comment in Audience, missing AudienceRestriction
        var noCond = await service.ProcessSpInitiatedResponseAsync(BuildSsoXml(includeConditions: false), "_req1");
        noCond.Error.Description.Should().Contain("lifetime and audience constraints");

        var multiCond = await service.ProcessSpInitiatedResponseAsync(BuildSsoXml(extraConditions: true), "_req1");
        multiCond.Error.Description.Should().Contain("SAML.Conditions").And.Contain("multiple <saml:Conditions>");

        var commentAud = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(audienceInnerXml: "https://sp.example.com<!--x-->"), "_req1");
        commentAud.Error.Description.Should().Contain("SAML.CommentInjection").And.Contain("<saml:Audience>");

        var noAudRest = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(includeAudienceRestriction: false), "_req1");
        noAudRest.Error.Description.Should().Contain("SAML.Audience").And.Contain("missing mandatory <saml:AudienceRestriction>");

        // Missing Subject, Comment in NameID, Empty NameID, Comment in Assertion Issuer, Missing Assertion ID
        var noSubj = await service.ProcessSpInitiatedResponseAsync(BuildSsoXml(includeSubject: false), "_req1");
        noSubj.Error.Description.Should().Contain("Assertion missing required <saml:NameID>");

        var commentNameId = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(nameIdInnerXml: "alice<!--@evil.com-->@example.com"), "_req1");
        commentNameId.Error.Description.Should().Contain("comment-truncation attack mitigated");

        var emptyNameId = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(nameIdInnerXml: "   "), "_req1");
        emptyNameId.Error.Description.Should().Contain("Assertion missing required <saml:NameID>");

        var commentAssertIssuer = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionIssuerInnerXml: "https://idp.example.com<!--x-->"), "_req1");
        commentAssertIssuer.Error.Description.Should().Contain("SAML.CommentInjection").And.Contain("Assertion <saml:Issuer>");

        var noAssertId = await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: ""), "_req1");
        noAssertId.Error.Description.Should().Contain("valid XML NCName 'ID' attribute");
    }

    [Fact]
    public async Task ProcessSpInitiatedResponseAsync_SubjectConfirmationAndOptionsEdges_EnforceAllChecks()
    {
        var time = new MutableTimeProvider(FixedNow);
        var service = CreateService(timeProvider: time, requireExpiration: true);

        // 1. Multiple SubjectConfirmations: unsupported first, bearer second -> succeeds; and bearer first followed by broken bearer -> succeeds (break works)
        var validExpiry = FixedNow.AddMinutes(5).ToString("o");
        var multiScXml = BuildSsoXml(
            conditionsNotOnOrAfter: validExpiry,
            customSubjectConfirmationXml:
                "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:holder-of-key\" />" +
                $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" NotOnOrAfter=\"{validExpiry}\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation>");
        (await service.ProcessSpInitiatedResponseAsync(multiScXml, "_req1")).IsSuccess.Should().BeTrue();

        var bearerThenBrokenXml = BuildSsoXml(
            assertionId: "_a_break",
            conditionsNotOnOrAfter: validExpiry,
            customSubjectConfirmationXml:
                $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" NotOnOrAfter=\"{validExpiry}\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation>" +
                $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\" />");
        (await service.ProcessSpInitiatedResponseAsync(bearerThenBrokenXml, "_req1")).IsSuccess.Should().BeTrue();

        // 2. Two unsupported SubjectConfirmation methods -> reports FIRST unsupported method
        var twoUnsupported = BuildSsoXml(
            conditionsNotOnOrAfter: validExpiry,
            customSubjectConfirmationXml:
                "<saml:SubjectConfirmation Method=\"urn:first-unsupported\" />" +
                "<saml:SubjectConfirmation Method=\"urn:second-unsupported\" />");
        var unsupRes = await service.ProcessSpInitiatedResponseAsync(twoUnsupported, "_req1");
        unsupRes.Error.Description.Should().Contain("SAML.SubjectConfirmation").And.Contain("urn:first-unsupported");

        // 3. Missing SubjectConfirmation / Missing SubjectConfirmationData / NotBefore / Missing NotOnOrAfter / Boundary Expired / Malformed / InResponseTo
        (await service.ProcessSpInitiatedResponseAsync(BuildSsoXml(conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: ""), "_req1"))
            .Error.Description.Should().Contain("missing mandatory bearer");

        (await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\" />"), "_req1"))
            .Error.Description.Should().Contain("SAML.SubjectConfirmation").And.Contain("missing mandatory <saml:SubjectConfirmationData>");

        (await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData NotBefore=\"{FixedNow:o}\" Recipient=\"https://sp.example.com/saml/acs\" NotOnOrAfter=\"{validExpiry}\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation>"), "_req1"))
            .Error.Description.Should().Contain("SAML.SubjectConfirmation").And.Contain("must not contain a NotBefore attribute");

        (await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation>"), "_req1"))
            .Error.Description.Should().Contain("SAML.Timestamp").And.Contain("missing required NotOnOrAfter");

        // Boundary: now - skew == NotOnOrAfter -> must fail (>=)
        var exactExpiry = FixedNow.AddMinutes(-5); // FixedNow - 5m skew == exactExpiry
        (await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" NotOnOrAfter=\"{exactExpiry:o}\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation>"), "_req1"))
            .Error.Description.Should().Contain("SAML.Timestamp").And.Contain("SubjectConfirmationData has expired");

        (await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" NotOnOrAfter=\"not-a-date\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation>"), "_req1"))
            .Error.Description.Should().Contain("SAML.Timestamp").And.Contain("malformed NotOnOrAfter");

        (await service.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" NotOnOrAfter=\"{validExpiry}\" InResponseTo=\"_wrong\" /></saml:SubjectConfirmation>"), "_req1"))
            .Error.Description.Should().Contain("SAML.InResponseTo").And.Contain("SubjectConfirmationData InResponseTo mismatch");

        // IdP-initiated with unexpected SubjectConfirmationData/@InResponseTo
        (await service.ProcessIdpInitiatedResponseAsync(
            BuildSsoXml(inResponseTo: null, conditionsNotOnOrAfter: validExpiry, customSubjectConfirmationXml: $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" NotOnOrAfter=\"{validExpiry}\" InResponseTo=\"_unexpected\" /></saml:SubjectConfirmation>")))
            .Error.Description.Should().Contain("SAML.InResponseTo").And.Contain("Unexpected InResponseTo");

        // Missing IdpSigningCertificate checks (outer signed, encrypted with RequireSignedMessages, inner signed)
        var noCertService = CreateService(idpCert: null, requireSigned: true);
        var outerSignedDoc = LoadXml(BuildSsoXml(responseId: "_resp_sig"));
        new Saml2SignatureValidator().SignElement(outerSignedDoc.DocumentElement!, _idpCert);
        (await noCertService.ProcessSpInitiatedResponseAsync(outerSignedDoc.OuterXml, "_req1"))
            .Error.Description.Should().Contain("IdpSigningCertificate is not configured");

        var innerSignedDoc = LoadXml(BuildSsoXml(assertionId: "_asrt_sig"));
        var assertEl = (XmlElement)innerSignedDoc.GetElementsByTagName("Assertion", Saml2AssertionNs)[0]!;
        new Saml2SignatureValidator().SignElement(assertEl, _idpCert);
        (await noCertService.ProcessSpInitiatedResponseAsync(innerSignedDoc.OuterXml, "_req1"))
            .Error.Description.Should().Contain("IdpSigningCertificate is not configured");

        var encAssert = BuildEncryptedAssertionElement(
            $"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_ea1\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\" />",
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
            32,
            isGcm: true,
            "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            RSAEncryptionPadding.OaepSHA256,
            SignedXml.XmlDsigSHA256Url,
            "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            _spDecCert);
        var encRespXml = $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r_enc\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\" InResponseTo=\"_req1\" Destination=\"https://sp.example.com/saml/acs\"><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\" /></samlp:Status>{encAssert.OuterXml}</samlp:Response>";
        (await noCertService.ProcessSpInitiatedResponseAsync(encRespXml, "_req1"))
            .Error.Description.Should().Contain("IdpSigningCertificate is not configured");
    }

    [Fact]
    public async Task ProcessResponse_ReplayExpiryWindowAndIssuerAndIssueInstantAndMockedValidators_CoverAllBranches()
    {
        var time = new MutableTimeProvider(FixedNow);

        // 1. Empty IdpEntityId with non-empty Response Issuer, and configured IdpEntityId with empty Response Issuer
        var openIdpService = CreateService(timeProvider: time, idpEntityId: "", requireExpiration: false);
        (await openIdpService.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_open1", responseIssuerInnerXml: "https://any-idp.example.com"), "_req1")).IsSuccess.Should().BeTrue();

        var emptyRespIssuerService = CreateService(timeProvider: time, idpEntityId: "https://idp.example.com", requireExpiration: false);
        (await emptyRespIssuerService.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_emptyRespIss", responseIssuerInnerXml: ""), "_req1")).IsSuccess.Should().BeTrue();

        // 2. Assertion IssueInstant parsing vs fallback to now
        var explicitInstant = new DateTimeOffset(2026, 6, 15, 11, 45, 0, TimeSpan.Zero);
        var withIssueInstant = await emptyRespIssuerService.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_ii1", assertionIssueInstant: explicitInstant.ToString("o")), "_req1");
        withIssueInstant.Value.Assertion.IssueInstant.Should().Be(explicitInstant);

        var withoutIssueInstant = await emptyRespIssuerService.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_ii2", assertionIssueInstant: null), "_req1");
        withoutIssueInstant.Value.Assertion.IssueInstant.Should().Be(FixedNow);

        // 3. Replay expiry calculation cases (using recording mock cache)
        var capturedExpiries = new List<DateTimeOffset>();
        var mockCache = Substitute.For<ISaml2ReplayCache>();
        mockCache.TryAddAsync(Arg.Any<string>(), Arg.Do<DateTimeOffset>(d => capturedExpiries.Add(d)), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(true));

        // Case A: SP-initiated, NotOnOrAfter = +30m, skew = 5m, maxAge = 5m -> condWindow (+35m) > minWindow (+5m)
        var svcA = CreateService(timeProvider: time, replayCache: mockCache, requireExpiration: true, maxAge: TimeSpan.FromMinutes(5));
        (await svcA.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_expA", conditionsNotOnOrAfter: FixedNow.AddMinutes(30).ToString("o")), "_req1")).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(35));

        // Case B: SP-initiated, NotOnOrAfter = +1m, skew = 5m, maxAge = 20m -> condWindow (+6m) < minWindow (+20m)
        var svcB = CreateService(timeProvider: time, replayCache: mockCache, requireExpiration: true, maxAge: TimeSpan.FromMinutes(20));
        (await svcB.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_expB", conditionsNotOnOrAfter: FixedNow.AddMinutes(1).ToString("o")), "_req1")).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(20));

        // Case C: SP-initiated, NotOnOrAfter = +5m, skew = 5m, maxAge = 10m -> condWindow (+10m) == minWindow (+10m)
        var svcC = CreateService(timeProvider: time, replayCache: mockCache, requireExpiration: true, maxAge: TimeSpan.FromMinutes(10));
        (await svcC.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_expC", conditionsNotOnOrAfter: FixedNow.AddMinutes(5).ToString("o")), "_req1")).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(10));

        // Case D: IdP-initiated, RequireAssertionExpiration = false, WITH NotOnOrAfter = +30m -> MUST use maxAge (+7m), not +35m
        var svcD = CreateService(timeProvider: time, replayCache: mockCache, requireExpiration: false, maxAge: TimeSpan.FromMinutes(7));
        (await svcD.ProcessIdpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_expD", inResponseTo: null, conditionsNotOnOrAfter: FixedNow.AddMinutes(30).ToString("o")))).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(7));

        // Case E: IdP-initiated, RequireAssertionExpiration = true, WITH NotOnOrAfter = +30m -> MUST use +35m
        var svcE = CreateService(timeProvider: time, replayCache: mockCache, requireExpiration: true, maxAge: TimeSpan.FromMinutes(7));
        (await svcE.ProcessIdpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_expE", inResponseTo: null, conditionsNotOnOrAfter: FixedNow.AddMinutes(30).ToString("o")))).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(35));

        // Case F: SP-initiated, RequireAssertionExpiration = false, NO NotOnOrAfter -> MUST use maxAge (+7m)
        (await svcD.ProcessSpInitiatedResponseAsync(
            BuildSsoXml(assertionId: "_expF", conditionsNotOnOrAfter: null), "_req1")).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(7));

        // 4. PruneExpiredAssertionIds and default replayCache: null
        var defaultReplayService = CreateService(timeProvider: time, replayCache: null, requireExpiration: false, maxAge: TimeSpan.FromMinutes(2));
        var validXml = BuildSsoXml(assertionId: "_pruneMe");
        (await defaultReplayService.ProcessSpInitiatedResponseAsync(validXml, "_req1")).IsSuccess.Should().BeTrue();
        // Advance past expiry (2m), prune, rewind time, and replay -> succeeds only if PruneExpiredAssertionIds actually pruned!
        time.SetUtcNow(FixedNow.AddMinutes(3));
        defaultReplayService.PruneExpiredAssertionIds();
        time.SetUtcNow(FixedNow.AddMinutes(1));
        (await defaultReplayService.ProcessSpInitiatedResponseAsync(validXml, "_req1")).IsSuccess.Should().BeTrue();

        // 5. Mocked XSW and Decryptor post-decryption failure paths
        var xswMock = Substitute.For<ISaml2XswValidator>();
        xswMock.ValidateAndExtractAssertion(Arg.Any<XmlDocument>())
            .Returns(Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation("SAML.XSW", "MockedXswFailure")));
        var svcMockXsw = new Saml2Service(
            Options.Create(new Saml2Options
            {
                SpEntityId = "https://sp.example.com",
                IdpEntityId = "https://idp.example.com",
                AssertionConsumerServiceUrl = "https://sp.example.com/saml/acs",
                RequireSignedMessages = false,
                RequireAssertionExpiration = false,
            }),
            xswMock,
            new Saml2SignatureValidator(),
            new Saml2AssertionDecryptor(),
            new Saml2ClaimsMapper(),
            timeProvider: time);
        (await svcMockXsw.ProcessSpInitiatedResponseAsync(BuildSsoXml(), "_req1"))
            .Error.Description.Should().Contain("MockedXswFailure");

        // Strict outer XSW check blocks wrapped assertion even if injected ISaml2XswValidator returns Success
        var permissiveXswMock = Substitute.For<ISaml2XswValidator>();
        var wrappedDoc = LoadXml(
            $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_r_wrap\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\" InResponseTo=\"_req1\" Destination=\"https://sp.example.com/saml/acs\">" +
            "<saml:Issuer>https://idp.example.com</saml:Issuer>" +
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\" /></samlp:Status>" +
            $"<samlp:Extensions><saml:Assertion ID=\"_a_wrap\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>u@e.com</saml:NameID><saml:SubjectConfirmation Method=\"{BearerMethodUri}\"><saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\" InResponseTo=\"_req1\" /></saml:SubjectConfirmation></saml:Subject><saml:Conditions><saml:AudienceRestriction><saml:Audience>https://sp.example.com</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Extensions>" +
            "</samlp:Response>");
        permissiveXswMock.ValidateAndExtractAssertion(Arg.Any<XmlDocument>())
            .Returns(Result<XmlElement>.Success((XmlElement)wrappedDoc.GetElementsByTagName("Assertion", Saml2AssertionNs)[0]!));
        var svcStrictOuter = new Saml2Service(
            Options.Create(new Saml2Options
            {
                SpEntityId = "https://sp.example.com",
                IdpEntityId = "https://idp.example.com",
                AssertionConsumerServiceUrl = "https://sp.example.com/saml/acs",
                RequireSignedMessages = false,
                RequireAssertionExpiration = false,
            }),
            permissiveXswMock,
            new Saml2SignatureValidator(),
            new Saml2AssertionDecryptor(),
            new Saml2ClaimsMapper(),
            timeProvider: time);
        (await svcStrictOuter.ProcessSpInitiatedResponseAsync(wrappedDoc.OuterXml, "_req1"))
            .Error.Description.Should().Contain("SAML.XSW");

        // Post-decrypt mock returning non-Assertion element
        var xswPostMock = Substitute.For<ISaml2XswValidator>();
        var decMock = Substitute.For<ISaml2AssertionDecryptor>();
        var outerEncDoc = LoadXml(
            $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_r1\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\" InResponseTo=\"_req1\" Destination=\"https://sp.example.com/saml/acs\">" +
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\" /></samlp:Status>" +
            $"<saml:EncryptedAssertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_ea1\" /></samlp:Response>");
        var innerWrongNsDoc = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_decA\" />");
        var wrongRootDoc = LoadXml($"<saml:Assertion xmlns:saml=\"urn:wrong\" ID=\"_wr1\" />");

        xswPostMock.ValidateAndExtractAssertion(Arg.Any<XmlDocument>())
            .Returns(
                Result<XmlElement>.Success((XmlElement)outerEncDoc.GetElementsByTagName("EncryptedAssertion", Saml2AssertionNs)[0]!),
                Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation("SAML.XSW", "PostDecryptMockFail")),
                Result<XmlElement>.Success((XmlElement)outerEncDoc.GetElementsByTagName("EncryptedAssertion", Saml2AssertionNs)[0]!),
                Result<XmlElement>.Success(wrongRootDoc.DocumentElement!));
        decMock.DecryptAssertion(Arg.Any<XmlElement>(), Arg.Any<X509Certificate2>(), Arg.Any<bool>())
            .Returns(Result<XmlElement>.Success(innerWrongNsDoc.DocumentElement!));

        var svcPostDec = new Saml2Service(
            Options.Create(new Saml2Options
            {
                SpEntityId = "https://sp.example.com",
                IdpEntityId = "https://idp.example.com",
                AssertionConsumerServiceUrl = "https://sp.example.com/saml/acs",
                SpDecryptionCertificate = _spDecCert,
                RequireSignedMessages = false,
                RequireAssertionExpiration = false,
            }),
            xswPostMock,
            new Saml2SignatureValidator(),
            decMock,
            new Saml2ClaimsMapper(),
            timeProvider: time);

        (await svcPostDec.ProcessSpInitiatedResponseAsync(outerEncDoc.OuterXml, "_req1"))
            .Error.Description.Should().Contain("PostDecryptMockFail");
        (await svcPostDec.ProcessSpInitiatedResponseAsync(outerEncDoc.OuterXml, "_req1"))
            .Error.Description.Should().Contain("SAML.XSW").And.Contain("single <saml:Assertion>");

        // ValidateAssertionTimestamps direct call missing Conditions
        var nsMgr = new XmlNamespaceManager(new NameTable());
        var emptyAssertion = LoadXml($"<saml:Assertion xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_x\" />").DocumentElement!;
        var tsRes = Saml2Service.ValidateAssertionTimestamps(emptyAssertion, nsMgr, FixedNow, TimeSpan.FromMinutes(5));
        tsRes.Error.Description.Should().Contain("SAML.Conditions").And.Contain("missing required <saml:Conditions>");
    }

    [Fact]
    public async Task ProcessLogoutRequestAsync_AllGuardClausesBoundariesAndErrors_BehaveStrictly()
    {
        var time = new MutableTimeProvider(FixedNow);
        var capturedExpiries = new List<DateTimeOffset>();
        var mockCache = Substitute.For<ISaml2ReplayCache>();
        mockCache.TryAddAsync(Arg.Any<string>(), Arg.Do<DateTimeOffset>(d => capturedExpiries.Add(d)), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(true));

        var service = CreateService(timeProvider: time, replayCache: mockCache, maxAge: TimeSpan.FromMinutes(5));

        // 1. Null / Canceled
        await Assert.ThrowsAsync<ArgumentNullException>(() => service.ProcessLogoutRequestAsync(null!));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() => service.ProcessLogoutRequestAsync("<samlp:LogoutRequest />", cts.Token));

        // 2. Missing / Invalid ID
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: null)))
            .Error.Description.Should().Contain("NCName 'ID' attribute");
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "123-bad")))
            .Error.Description.Should().Contain("SAML.XSW");

        // 3. RequireSignedMessages without IdpSigningCertificate, and invalid signature
        var noCertSvc = CreateService(timeProvider: time, idpCert: null, requireSigned: true);
        (await noCertSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml()))
            .Error.Description.Should().Contain("IdpSigningCertificate is not configured");

        var signedReq = LoadXml(BuildLogoutRequestXml());
        new Saml2SignatureValidator().SignElement(signedReq.DocumentElement!, _spCert); // wrong cert!
        (await service.ProcessLogoutRequestAsync(signedReq.OuterXml))
            .Error.Description.Should().Contain("signature verification failed");

        // 4. Issuer missing / comment / mismatch
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issuerXml: "")))
            .Error.Description.Should().Contain("valid comment-free <saml:Issuer>");
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issuerInner: "https://idp.example.com<!--x-->")))
            .Error.Description.Should().Contain("valid comment-free <saml:Issuer>");
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issuerInner: "https://evil.example.com")))
            .Error.Description.Should().Contain("SAML.SLO.Issuer").And.Contain("LogoutRequest issuer mismatch");

        // 5. Destination mismatch, and SpSingleLogoutUrl empty with whitespace/missing Destination
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(destination: "https://wrong.example.com/slo")))
            .Error.Description.Should().Contain("SAML.SLO.Destination").And.Contain("LogoutRequest Destination mismatch");

        var noSloUrlSvc = CreateService(timeProvider: time, spSingleLogoutUrl: "");
        (await noSloUrlSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_valid_dest", destination: "https://sp.example.com/saml/slo")))
            .IsSuccess.Should().BeTrue();
        (await noSloUrlSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(destination: "   ")))
            .Error.Description.Should().Contain("missing a required 'Destination' attribute");
        (await noSloUrlSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(destination: null)))
            .Error.Description.Should().Contain("missing a required 'Destination' attribute");

        // 6. IssueInstant missing / future / expired boundary / maxAge <= 0 fallback / custom maxAge 12m
        var twelveMinSvc = CreateService(timeProvider: time, replayCache: mockCache, maxAge: TimeSpan.FromMinutes(12));
        (await twelveMinSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_12m", issueInstant: FixedNow.AddMinutes(-16).ToString("o"))))
            .IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(17));
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issueInstant: "")))
            .Error.Description.Should().Contain("SAML.SLO.Timestamp").And.Contain("IssueInstant attribute");

        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(issueInstant: FixedNow.AddMinutes(6).ToString("o"))))
            .Error.Description.Should().Contain("SAML.SLO.Timestamp").And.Contain("is in the future");

        // Exact boundary: now - skew(5m) - maxAge(5m) == now - 10m -> MUST SUCCEED
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_ok", issueInstant: FixedNow.AddMinutes(-10).ToString("o"))))
            .IsSuccess.Should().BeTrue();
        // 1 second older -> MUST FAIL
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_old", issueInstant: FixedNow.AddMinutes(-10).AddSeconds(-1).ToString("o"))))
            .Error.Description.Should().Contain("has expired");

        // maxAge <= 0 falls back to 5 minutes (so -9m succeeds with 5m skew, -11m fails)
        var zeroMaxAgeSvc = CreateService(timeProvider: time, maxAge: TimeSpan.Zero);
        (await zeroMaxAgeSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_zero_ok", issueInstant: FixedNow.AddMinutes(-9).ToString("o"))))
            .IsSuccess.Should().BeTrue();
        (await zeroMaxAgeSvc.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_zero_old", issueInstant: FixedNow.AddMinutes(-11).ToString("o"))))
            .Error.Description.Should().Contain("has expired");

        // 7. NotOnOrAfter malformed / boundary / replayExpiry extension
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(notOnOrAfter: "bad-date")))
            .Error.Description.Should().Contain("SAML.SLO.Timestamp").And.Contain("malformed NotOnOrAfter");
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(notOnOrAfter: FixedNow.AddMinutes(-5).ToString("o"))))
            .Error.Description.Should().Contain("LogoutRequest has expired");

        // candidateExpiry > replayExpiry (NotOnOrAfter = +20m -> +25m > +10m)
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_ext", notOnOrAfter: FixedNow.AddMinutes(20).ToString("o"))))
            .IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(25));

        // candidateExpiry < replayExpiry (NotOnOrAfter = +1m -> +6m < +10m)
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_short", notOnOrAfter: FixedNow.AddMinutes(1).ToString("o"))))
            .IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(10));

        // candidateExpiry == replayExpiry (NotOnOrAfter = +5m -> +10m)
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_eq", notOnOrAfter: FixedNow.AddMinutes(5).ToString("o"))))
            .IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(10));

        // 8. NameID missing / comment / empty, and SessionIndex comment
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(nameIdXml: "")))
            .Error.Description.Should().Contain("missing a required <saml:NameID>");
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(nameIdInner: "user<!--x-->")))
            .Error.Description.Should().Contain("inside LogoutRequest <saml:NameID>");
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(nameIdInner: "   ")))
            .Error.Description.Should().Contain("cannot be empty");
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(sessionIndexInner: "s1<!--x-->")))
            .Error.Description.Should().Contain("SAML.CommentInjection").And.Contain("<samlp:SessionIndex>");

        // 9. Replay attack
        mockCache.TryAddAsync("_lr_replay", Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult(false));
        (await service.ProcessLogoutRequestAsync(BuildLogoutRequestXml(id: "_lr_replay")))
            .Error.Description.Should().Contain("LogoutRequest '_lr_replay' has already been processed");
    }

    [Fact]
    public async Task ProcessLogoutResponseAsync_AllChecksAndReplayWindows_EnforceStrictValidation()
    {
        var time = new MutableTimeProvider(FixedNow);
        var capturedExpiries = new List<DateTimeOffset>();
        var mockCache = Substitute.For<ISaml2ReplayCache>();
        mockCache.TryAddAsync(Arg.Any<string>(), Arg.Do<DateTimeOffset>(d => capturedExpiries.Add(d)), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(true));

        var service = CreateService(timeProvider: time, replayCache: mockCache, maxAge: TimeSpan.FromMinutes(15));

        // 1. Structure error, XSW wrapper with otherwise valid fields, & multi-ID attribute error
        (await service.ProcessLogoutResponseAsync("<WrongRoot />", "_req1")).IsFailure.Should().BeTrue();
        var wrappedLogoutResp =
            $"<samlp:LogoutResponse xmlns:samlp=\"{Saml2ProtocolNs}\" xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_lr_xsw\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\" InResponseTo=\"_req1\" Destination=\"https://sp.example.com/saml/slo\">" +
            "<saml:Issuer>https://idp.example.com</saml:Issuer>" +
            "<samlp:Extensions><saml:Issuer>https://evil.example.com</saml:Issuer></samlp:Extensions>" +
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\" /></samlp:Status>" +
            "</samlp:LogoutResponse>";
        (await service.ProcessLogoutResponseAsync(wrappedLogoutResp, "_req1"))
            .Error.Description.Should().Contain("SAML.XSW");
        (await service.ProcessLogoutResponseAsync(
            $"<samlp:LogoutResponse xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_a\" id=\"_b\" InResponseTo=\"_req1\" />", "_req1"))
            .Error.Description.Should().Contain("multiple case-variant ID");

        // 2. RequireSignedMessages = true + SpSingleLogoutUrl = "" + NO Destination attribute -> must succeed!
        //    RequireSignedMessages = true + non-empty SpSingleLogoutUrl + NO Destination attribute -> must fail Destination mismatch!
        var noSloUrlSignedSvc = CreateService(timeProvider: time, idpCert: _idpCert, useExplicitIdpCert: true, spSingleLogoutUrl: "", requireSigned: true, maxAge: TimeSpan.Zero);
        var signedRespDoc = LoadXml(BuildLogoutResponseXml(id: "_lresp1", destination: null));
        new Saml2SignatureValidator().SignElement(signedRespDoc.DocumentElement!, _idpCert);
        (await noSloUrlSignedSvc.ProcessLogoutResponseAsync(signedRespDoc.OuterXml, "_req1")).IsSuccess.Should().BeTrue();

        var withSloUrlSignedSvc = CreateService(timeProvider: time, idpCert: _idpCert, useExplicitIdpCert: true, spSingleLogoutUrl: "https://sp.example.com/saml/slo", requireSigned: true);
        var signedRespNoDest = LoadXml(BuildLogoutResponseXml(id: "_lresp_nodest", destination: null));
        new Saml2SignatureValidator().SignElement(signedRespNoDest.DocumentElement!, _idpCert);
        (await withSloUrlSignedSvc.ProcessLogoutResponseAsync(signedRespNoDest.OuterXml, "_req1"))
            .Error.Description.Should().Contain("SAML.SLO.Destination").And.Contain("LogoutResponse Destination mismatch");

        // 3. Destination mismatch
        (await service.ProcessLogoutResponseAsync(BuildLogoutResponseXml(destination: "https://wrong.example.com/slo"), "_req1"))
            .Error.Description.Should().Contain("SAML.SLO.Destination").And.Contain("LogoutResponse Destination mismatch");

        // 4. Comment in Issuer & Issuer mismatch
        (await service.ProcessLogoutResponseAsync(BuildLogoutResponseXml(issuerInner: "https://idp.example.com<!--x-->"), "_req1"))
            .Error.Description.Should().Contain("SAML.CommentInjection").And.Contain("LogoutResponse <saml:Issuer>");
        (await service.ProcessLogoutResponseAsync(BuildLogoutResponseXml(issuerInner: "https://evil.example.com"), "_req1"))
            .Error.Description.Should().Contain("SAML.SLO.Issuer").And.Contain("LogoutResponse issuer mismatch");

        // 5. Missing Status / StatusCode and non-success Status with StatusMessage
        var missingStatusRes = await service.ProcessLogoutResponseAsync(BuildLogoutResponseXml(includeStatus: false), "_req1");
        missingStatusRes.IsFailure.Should().BeTrue();
        missingStatusRes.Error.Code.Should().Be("Security.InvalidToken");
        missingStatusRes.Error.Description.Should().Contain("statusCode");

        var responderStatusXml =
            $"<samlp:LogoutResponse xmlns:samlp=\"{Saml2ProtocolNs}\" xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_lresp_err\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\" InResponseTo=\"_req1\" Destination=\"https://sp.example.com/saml/slo\">" +
            "<saml:Issuer>https://idp.example.com</saml:Issuer>" +
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Responder\" /><samlp:StatusMessage>SloDenied</samlp:StatusMessage></samlp:Status>" +
            "</samlp:LogoutResponse>";
        (await service.ProcessLogoutResponseAsync(responderStatusXml, "_req1"))
            .Error.Description.Should().Contain("SAML.SLO.Status").And.Contain("SloDenied");

        // 6. Replay TTL window: maxAge > 0 (+15m + 5m skew = +20m) vs maxAge <= 0 (fallback 5m + 5m skew = +10m)
        (await service.ProcessLogoutResponseAsync(BuildLogoutResponseXml(id: "_lresp_15m"), "_req1")).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(20));

        var zeroMaxAgeSvc = CreateService(timeProvider: time, replayCache: mockCache, maxAge: TimeSpan.Zero);
        (await zeroMaxAgeSvc.ProcessLogoutResponseAsync(BuildLogoutResponseXml(id: "_lresp_zero"), "_req1")).IsSuccess.Should().BeTrue();
        capturedExpiries[^1].Should().Be(FixedNow.AddMinutes(10));

        // 7. Replay failure
        mockCache.TryAddAsync("_lresp_dup", Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult(false));
        (await service.ProcessLogoutResponseAsync(BuildLogoutResponseXml(id: "_lresp_dup"), "_req1"))
            .Error.Description.Should().Contain("SAML.SLO.ReplayAttack").And.Contain("LogoutResponse '_lresp_dup' has already been processed");
    }

    private Saml2Service CreateService(
        TimeProvider? timeProvider = null,
        ISaml2ReplayCache? replayCache = null,
        X509Certificate2? idpCert = null,
        bool useExplicitIdpCert = false,
        string idpEntityId = "https://idp.example.com",
        string? spSingleLogoutUrl = "https://sp.example.com/saml/slo",
        bool requireSigned = false,
        bool requireExpiration = false,
        TimeSpan? maxAge = null)
    {
        var opts = new Saml2Options
        {
            SpEntityId = "https://sp.example.com",
            IdpEntityId = idpEntityId,
            IdpSingleSignOnUrl = "https://idp.example.com/sso",
            IdpSingleLogoutUrl = "https://idp.example.com/slo",
            AssertionConsumerServiceUrl = "https://sp.example.com/saml/acs",
            SpSingleLogoutUrl = spSingleLogoutUrl,
            IdpSigningCertificate = useExplicitIdpCert ? idpCert : (requireSigned ? idpCert : _idpCert),
            SpSigningCertificate = _spCert,
            SpDecryptionCertificate = _spDecCert,
            RequireSignedMessages = requireSigned,
            AllowIdpInitiatedSso = true,
            RequireAssertionExpiration = requireExpiration,
            IdpInitiatedSsoMaxAssertionAge = maxAge ?? TimeSpan.FromMinutes(5),
        };

        return new Saml2Service(
            Options.Create(opts),
            new Saml2XswValidator(),
            new Saml2SignatureValidator(),
            new Saml2AssertionDecryptor(),
            new Saml2ClaimsMapper(),
            replayCache,
            logger: null,
            timeProvider: timeProvider ?? new MutableTimeProvider(FixedNow));
    }

    private Saml2Service CreateService(
        TimeProvider timeProvider,
        X509Certificate2? idpCert,
        bool requireSigned) =>
        CreateService(
            timeProvider: timeProvider,
            replayCache: null,
            idpCert: idpCert,
            useExplicitIdpCert: true,
            requireSigned: requireSigned);

    private static string BuildSsoXml(
        string responseId = "_resp1",
        string assertionId = "_asrt1",
        string? inResponseTo = "_req1",
        string destination = "https://sp.example.com/saml/acs",
        string responseIssuerInnerXml = "https://idp.example.com",
        string assertionIssuerInnerXml = "https://idp.example.com",
        string nameIdInnerXml = "user@example.com",
        bool includeSubject = true,
        bool includeConditions = true,
        bool extraConditions = false,
        bool includeAudienceRestriction = true,
        string audienceInnerXml = "https://sp.example.com",
        string? conditionsNotOnOrAfter = null,
        string? assertionIssueInstant = "2026-06-15T12:00:00Z",
        string? customSubjectConfirmationXml = null)
    {
        var inRespAttr = inResponseTo is null ? "" : $" InResponseTo=\"{inResponseTo}\"";
        var assertIdAttr = string.IsNullOrEmpty(assertionId) ? "" : $" ID=\"{assertionId}\"";
        var assertIiAttr = assertionIssueInstant is null ? "" : $" IssueInstant=\"{assertionIssueInstant}\"";
        var notOnOrAfterAttr = conditionsNotOnOrAfter is null ? "" : $" NotOnOrAfter=\"{conditionsNotOnOrAfter}\"";

        var scXml = customSubjectConfirmationXml ??
            $"<saml:SubjectConfirmation Method=\"{BearerMethodUri}\">" +
            $"<saml:SubjectConfirmationData Recipient=\"https://sp.example.com/saml/acs\"" +
            (conditionsNotOnOrAfter is null ? "" : $" NotOnOrAfter=\"{conditionsNotOnOrAfter}\"") +
            (inResponseTo is null ? "" : $" InResponseTo=\"{inResponseTo}\"") +
            " /></saml:SubjectConfirmation>";

        var subjectXml = includeSubject
            ? $"<saml:Subject><saml:NameID>{nameIdInnerXml}</saml:NameID>{scXml}</saml:Subject>"
            : "";

        var audXml = includeAudienceRestriction
            ? $"<saml:AudienceRestriction><saml:Audience>{audienceInnerXml}</saml:Audience></saml:AudienceRestriction>"
            : "";

        var condXml = includeConditions
            ? $"<saml:Conditions{notOnOrAfterAttr}>{audXml}</saml:Conditions>" + (extraConditions ? "<saml:Conditions />" : "")
            : "";

        return $"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" xmlns:saml=\"{Saml2AssertionNs}\" ID=\"{responseId}\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\"{inRespAttr} Destination=\"{destination}\">" +
               $"<saml:Issuer>{responseIssuerInnerXml}</saml:Issuer>" +
               "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\" /></samlp:Status>" +
               $"<saml:Assertion{assertIdAttr} Version=\"2.0\"{assertIiAttr}>" +
               $"<saml:Issuer>{assertionIssuerInnerXml}</saml:Issuer>" +
               subjectXml +
               condXml +
               "</saml:Assertion></samlp:Response>";
    }

    private static string BuildLogoutRequestXml(
        string? id = "_lr1",
        string issuerXml = "<saml:Issuer>{0}</saml:Issuer>",
        string issuerInner = "https://idp.example.com",
        string? destination = "https://sp.example.com/saml/slo",
        string? issueInstant = null,
        string? notOnOrAfter = null,
        string nameIdXml = "<saml:NameID>{0}</saml:NameID>",
        string nameIdInner = "user@example.com",
        string? sessionIndexInner = null)
    {
        var idAttr = id is null ? "" : $" ID=\"{id}\"";
        var destAttr = destination is null ? "" : $" Destination=\"{destination}\"";
        var iiAttr = issueInstant is null ? $" IssueInstant=\"{FixedNow:o}\"" : (issueInstant.Length == 0 ? "" : $" IssueInstant=\"{issueInstant}\"");
        var noaAttr = notOnOrAfter is null ? "" : $" NotOnOrAfter=\"{notOnOrAfter}\"";
        var iss = string.IsNullOrEmpty(issuerXml) ? "" : string.Format(CultureInfo.InvariantCulture, issuerXml, issuerInner);
        var nid = string.IsNullOrEmpty(nameIdXml) ? "" : string.Format(CultureInfo.InvariantCulture, nameIdXml, nameIdInner);
        var si = sessionIndexInner is null ? "" : $"<samlp:SessionIndex>{sessionIndexInner}</samlp:SessionIndex>";

        return $"<samlp:LogoutRequest xmlns:samlp=\"{Saml2ProtocolNs}\" xmlns:saml=\"{Saml2AssertionNs}\"{idAttr} Version=\"2.0\"{iiAttr}{destAttr}{noaAttr}>" +
               iss + nid + si + "</samlp:LogoutRequest>";
    }

    private static string BuildLogoutResponseXml(
        string id = "_lresp1",
        string inResponseTo = "_req1",
        string? destination = "https://sp.example.com/saml/slo",
        string issuerInner = "https://idp.example.com",
        bool includeStatus = true)
    {
        var destAttr = destination is null ? "" : $" Destination=\"{destination}\"";
        var statusXml = includeStatus
            ? "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\" /></samlp:Status>"
            : "";

        return $"<samlp:LogoutResponse xmlns:samlp=\"{Saml2ProtocolNs}\" xmlns:saml=\"{Saml2AssertionNs}\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{FixedNow:o}\" InResponseTo=\"{inResponseTo}\"{destAttr}>" +
               $"<saml:Issuer>{issuerInner}</saml:Issuer>" +
               statusXml +
               "</samlp:LogoutResponse>";
    }

    private static XmlDocument LoadXml(string xml)
    {
        var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        doc.LoadXml(xml);
        return doc;
    }

    private static XmlDocument BuildResponseWithNestedWrapperInAssertion(int totalDepth)
    {
        // Response (1) -> Assertion (2) -> AttributeStatement (3) -> Attribute (4) -> AttributeValue (5) -> nested W elements
        var sb = new StringBuilder();
        sb.Append($"<samlp:Response xmlns:samlp=\"{Saml2ProtocolNs}\" xmlns:saml=\"{Saml2AssertionNs}\" ID=\"_r_depth\">");
        sb.Append("<saml:Assertion ID=\"_a_depth\"><saml:AttributeStatement><saml:Attribute Name=\"x\"><saml:AttributeValue>");
        int nestedCount = totalDepth - 5;
        for (int i = 0; i < nestedCount - 1; i++)
        {
            sb.Append("<W>");
        }
        sb.Append("<W />");
        for (int i = 0; i < nestedCount - 1; i++)
        {
            sb.Append("</W>");
        }
        sb.Append("</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>");
        return LoadXml(sb.ToString());
    }

    private static XmlDocument BuildProtocolWithDepth(int totalDepth, string rootLocalName)
    {
        var sb = new StringBuilder();
        sb.Append($"<samlp:{rootLocalName} xmlns:samlp=\"{Saml2ProtocolNs}\" ID=\"_pd1\">");
        int nestedCount = totalDepth - 1;
        for (int i = 0; i < nestedCount - 1; i++)
        {
            sb.Append("<W>");
        }
        sb.Append("<W />");
        for (int i = 0; i < nestedCount - 1; i++)
        {
            sb.Append("</W>");
        }
        sb.Append($"</samlp:{rootLocalName}>");
        return LoadXml(sb.ToString());
    }

    private static XmlElement BuildEncryptedAssertionElement(
        string plaintextAssertionXml,
        string contentAlgUri,
        int keySizeBytes,
        bool isGcm,
        string keyAlgUri,
        RSAEncryptionPadding oaepPadding,
        string? digestMethodUri,
        string? mgfUri,
        X509Certificate2 cert)
    {
        var key = RandomNumberGenerator.GetBytes(keySizeBytes);
        var plaintext = Encoding.UTF8.GetBytes(plaintextAssertionXml);
        byte[] cipherPayload;

        if (isGcm)
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[16];
            using var aesGcm = new AesGcm(key, 16);
            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
            cipherPayload = new byte[12 + ciphertext.Length + 16];
            Buffer.BlockCopy(nonce, 0, cipherPayload, 0, 12);
            Buffer.BlockCopy(ciphertext, 0, cipherPayload, 12, ciphertext.Length);
            Buffer.BlockCopy(tag, 0, cipherPayload, 12 + ciphertext.Length, 16);
        }
        else
        {
            using var aes = Aes.Create();
            aes.KeySize = keySizeBytes * 8;
            aes.Key = key;
            aes.GenerateIV();
            var encryptedXml = new EncryptedXml();
            var encData = new EncryptedData
            {
                EncryptionMethod = new EncryptionMethod(contentAlgUri),
            };
            var rawCipher = encryptedXml.EncryptData(plaintext, aes);
            cipherPayload = rawCipher;
        }

        using var rsa = cert.GetRSAPublicKey()!;
        var wrappedKey = rsa.Encrypt(key, oaepPadding);

        var digestXml = digestMethodUri is null ? "" : $"<ds:DigestMethod xmlns:ds=\"{XmlDsigNs}\" Algorithm=\"{digestMethodUri}\" />";
        var mgfXml = mgfUri is null ? "" : $"<xenc11:MGF xmlns:xenc11=\"{XmlEnc11Ns}\" Algorithm=\"{mgfUri}\" />";

        var xml =
            $"<saml:EncryptedAssertion xmlns:saml=\"{Saml2AssertionNs}\" xmlns:xenc=\"{XmlEncNs}\">" +
            "<xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\">" +
            $"<xenc:EncryptionMethod Algorithm=\"{contentAlgUri}\" />" +
            "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" +
            "<xenc:EncryptedKey>" +
            $"<xenc:EncryptionMethod Algorithm=\"{keyAlgUri}\">{digestXml}{mgfXml}</xenc:EncryptionMethod>" +
            $"<xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(wrappedKey)}</xenc:CipherValue></xenc:CipherData>" +
            "</xenc:EncryptedKey>" +
            "</ds:KeyInfo>" +
            $"<xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(cipherPayload)}</xenc:CipherValue></xenc:CipherData>" +
            "</xenc:EncryptedData>" +
            "</saml:EncryptedAssertion>";

        return LoadXml(xml).DocumentElement!;
    }

    private sealed class MutableTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public MutableTimeProvider(DateTimeOffset initialUtcNow)
        {
            _utcNow = initialUtcNow;
        }

        public void SetUtcNow(DateTimeOffset utcNow) => _utcNow = utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

        public override DateTimeOffset GetUtcNow() => _utcNow;
    }

    private sealed class DefaultSloServiceStub : ISaml2Service
    {
        public Saml2AuthnRequest CreateAuthnRequest(string? relayState = null) => throw new NotImplementedException();

        public Task<Result<Saml2AuthenticationResult>> ProcessSpInitiatedResponseAsync(
            string samlResponseXml,
            Saml2RequestId expectedInResponseTo,
            CancellationToken cancellationToken = default) => throw new NotImplementedException();

        public Task<Result<Saml2AuthenticationResult>> ProcessIdpInitiatedResponseAsync(
            string samlResponseXml,
            CancellationToken cancellationToken = default) => throw new NotImplementedException();

        public Saml2LogoutRequest CreateLogoutRequest(
            Saml2NameId nameId,
            string? sessionIndex = null,
            string? relayState = null) => throw new NotImplementedException();

        public Task<Result<Saml2LogoutResponse>> ProcessLogoutResponseAsync(
            string samlLogoutResponseXml,
            string expectedInResponseTo,
            CancellationToken cancellationToken = default) => throw new NotImplementedException();

        public Saml2LogoutResponse CreateLogoutResponse(
            string inResponseTo,
            string destination,
            bool success = true) => throw new NotImplementedException();

        public string GenerateSpMetadata() => throw new NotImplementedException();
    }
}
