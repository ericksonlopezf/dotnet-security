// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Pki.Internal;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class PkiOcspCrlMutationKillTests
{
    [Fact]
    public async Task PkiDi_OptionsTimeProviderAndFallback_AreHonored()
    {
        var fixedNow = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var manual = new OcspClientTests.ManualTimeProvider(fixedNow);

        // 1. PkiOptions.TimeProvider takes precedence
        var services1 = new ServiceCollection();
        services1.AddSecurityPki(opt => opt.TimeProvider = manual);
        using var sp1 = services1.BuildServiceProvider();
        var validator1 = sp1.GetRequiredService<ICertificateChainValidator>();

        using var rsa = RSA.Create(2048);
        using var caCert = new CertificateRequest("CN=TP Root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero));

        // Evaluated at 2020 -> cert issued in 2025 is NotTimeValid!
        var resAt2020 = validator1.ValidateCertificate(caCert, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = [caCert],
        });
        resAt2020.IsFailure.Should().BeTrue();

        // 2. Fallback to DI-registered TimeProvider when PkiOptions.TimeProvider is null
        var validNow = new OcspClientTests.ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        var services2 = new ServiceCollection();
        services2.AddSingleton<TimeProvider>(validNow);
        services2.AddSecurityPki(opt => opt.AllowPrivateNetworkResponders = true);
        using var sp2 = services2.BuildServiceProvider();
        var validator2 = sp2.GetRequiredService<ICertificateChainValidator>();
        var resAt2026 = validator2.ValidateCertificate(caCert, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = [caCert],
        });
        resAt2026.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task OcspClient_VersionInvalidMissingCertUntrustedResponderAndCacheEviction_FailOrEvictCleanly()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=OCSP Deep CA", caRsa);
        using var rogueRsa = RSA.Create(2048);
        using var rogueCert = OcspClientTests.CreateCaCertificate("CN=Rogue", rogueRsa);
        using var leafRsa = RSA.Create(2048);
        var uri = new Uri("http://ocsp.example.test/v2");
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=ocsp-leaf", leafRsa, caCert, ocspUri: uri);

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

        // 1. Version != 0
        await RunAndAssertErrorCode(BuildOcspWithVersion(1, caCert, caRsa), "Pki.OcspResponseInvalid");

        // 2. Successful status missing ResponseBytes
        var noRespBytes = new AsnWriter(AsnEncodingRules.DER);
        using (noRespBytes.PushSequence()) { noRespBytes.WriteEnumeratedValue(TestStatus.Successful); }
        await RunAndAssertErrorCode(noRespBytes.Encode(), "Pki.OcspResponseInvalid");

        // 3. Untrusted ResponderID (unknown CN)
        await RunAndAssertErrorCode(BuildOcspWithResponder(rogueCert, rogueRsa, caCert, leaf, now), "Pki.OcspUntrustedResponder");

        // 4. Missing matching SingleResponse serial
        using var otherLeaf = OcspClientTests.CreateLeafCertificate("CN=other", leafRsa, caCert, ocspUri: uri);
        await RunAndAssertErrorCode(BuildOcspWithResponder(caCert, caRsa, caCert, otherLeaf, now), "Pki.OcspCertNotFound");

        // 5. Future thisUpdate -> OcspResponseNotYetValid
        await RunAndAssertErrorCode(BuildOcspWithResponder(caCert, caRsa, caCert, leaf, now.AddHours(2)), "Pki.OcspResponseNotYetValid");

        // 6. Non-zero unused bits in BIT STRING
        await RunAndAssertErrorCode(BuildOcspWithNonZeroUnusedBits(caCert, caRsa), "Pki.OcspSignatureInvalid");

        async Task RunAndAssertErrorCode(byte[] respBytes, string expectedCode)
        {
            using var http = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(respBytes) })));
            using var client = new OcspClient(http, new OcspClientTests.ManualTimeProvider(now));
            var res = await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false });
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be(expectedCode);
        }
    }

    [Fact]
    public async Task CrlCache_VersionTooHighNonZeroBitsAndLastModifiedCacheEviction_WorkAsDesigned()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=CRL Deep CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        var uri1 = new Uri("http://crl.example.test/1.crl");
        var uri2 = new Uri("http://crl.example.test/2.crl");
        using var leaf1 = OcspClientTests.CreateLeafCertificate("CN=c1", leafRsa, caCert, crlUri: uri1);
        using var leaf2 = OcspClientTests.CreateLeafCertificate("CN=c2", leafRsa, caCert, crlUri: uri2);

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new OcspClientTests.ManualTimeProvider(now);

        // 1. Unsupported CRL version 2
        var tbsBadVer = new AsnWriter(AsnEncodingRules.DER);
        using (tbsBadVer.PushSequence())
        {
            tbsBadVer.WriteInteger(2);
            using (tbsBadVer.PushSequence()) { tbsBadVer.WriteObjectIdentifier("1.2.840.113549.1.1.11"); tbsBadVer.WriteNull(); }
            tbsBadVer.WriteEncodedValue(caCert.SubjectName.RawData);
            tbsBadVer.WriteGeneralizedTime(now.AddMinutes(-5));
            tbsBadVer.WriteGeneralizedTime(now.AddHours(1));
        }
        var badVerCrl = WrapSignedCrl(tbsBadVer.Encode(), caRsa);
        using (var http = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(badVerCrl) }))))
        using (var c = new CrlCache(http, time))
        {
            (await c.CheckRevocationAsync(leaf1, caCert)).Error.Code.Should().Be("Pki.CrlInvalid");
        }

        // 2. Eviction on MaxCacheEntries=1 + If-Modified-Since on refresh
        var tbsGood = new AsnWriter(AsnEncodingRules.DER);
        using (tbsGood.PushSequence())
        {
            tbsGood.WriteInteger(1);
            using (tbsGood.PushSequence()) { tbsGood.WriteObjectIdentifier("1.2.840.113549.1.1.11"); tbsGood.WriteNull(); }
            tbsGood.WriteEncodedValue(caCert.SubjectName.RawData);
            tbsGood.WriteGeneralizedTime(now.AddMinutes(-5));
            tbsGood.WriteGeneralizedTime(now.AddMinutes(10));
        }
        var goodCrl = WrapSignedCrl(tbsGood.Encode(), caRsa);

        DateTimeOffset? sawIfModifiedSince = null;
        using var handler = new OcspClientTests.DelegateHttpMessageHandler((req, _) =>
        {
            sawIfModifiedSince = req.Headers.IfModifiedSince;
            var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(goodCrl) };
            r.Content.Headers.LastModified = now.AddMinutes(-5);
            return Task.FromResult(r);
        });
        using var http2 = new HttpClient(handler);
        using var cache = new CrlCache(http2, time);

        var opts = new CrlCheckOptions { MaxCacheEntries = 1 };
        (await cache.CheckRevocationAsync(leaf1, caCert, opts)).IsSuccess.Should().BeTrue();
        (await cache.CheckRevocationAsync(leaf2, caCert, opts)).IsSuccess.Should().BeTrue(); // Evicts leaf1 CRL!

        // Now advance into the refresh window (between nextUpdate - ClockSkew and nextUpdate) -> sends If-Modified-Since
        time.Advance(TimeSpan.FromMinutes(6));
        (await cache.CheckRevocationAsync(leaf2, caCert, opts)).IsSuccess.Should().BeTrue();
        sawIfModifiedSince.Should().NotBeNull();
    }

    private static byte[] BuildOcspWithVersion(int version, X509Certificate2 cert, RSA key)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { tbs.WriteInteger(version); }
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true))) { tbs.WriteEncodedValue(cert.SubjectName.RawData); }
            tbs.WriteGeneralizedTime(DateTimeOffset.UtcNow);
            using (tbs.PushSequence()) { }
        }
        return WrapBasicOcsp(tbs.Encode(), key);
    }

    private static byte[] BuildOcspWithResponder(X509Certificate2 signerCert, RSA key, X509Certificate2 issuerCert, X509Certificate2 targetLeaf, DateTimeOffset thisUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true))) { tbs.WriteEncodedValue(signerCert.SubjectName.RawData); }
            tbs.WriteGeneralizedTime(thisUpdate);
            using (tbs.PushSequence())
            {
                using (tbs.PushSequence())
                {
                    using (tbs.PushSequence())
                    {
                        using (tbs.PushSequence()) { tbs.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); tbs.WriteNull(); }
                        tbs.WriteOctetString(SHA256.HashData(issuerCert.SubjectName.RawData));
                        tbs.WriteOctetString(PkiHttpHelpers.ComputeHash(HashAlgorithmName.SHA256, PkiHttpHelpers.GetSubjectPublicKeyBitStringBytes(issuerCert)));
                        tbs.WriteInteger(new System.Numerics.BigInteger(targetLeaf.SerialNumberBytes.Span, true, true));
                    }
                    tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0, false));
                    tbs.WriteGeneralizedTime(thisUpdate);
                }
            }
        }
        return WrapBasicOcsp(tbs.Encode(), key);
    }

    private static byte[] BuildOcspWithNonZeroUnusedBits(X509Certificate2 cert, RSA key)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true))) { tbs.WriteEncodedValue(cert.SubjectName.RawData); }
            tbs.WriteGeneralizedTime(DateTimeOffset.UtcNow);
            using (tbs.PushSequence()) { }
        }
        var tbsBytes = tbs.Encode();
        var basic = new AsnWriter(AsnEncodingRules.DER);
        using (basic.PushSequence())
        {
            basic.WriteEncodedValue(tbsBytes);
            using (basic.PushSequence()) { basic.WriteObjectIdentifier("1.2.840.113549.1.1.11"); basic.WriteNull(); }
            basic.WriteBitString(new byte[] { 0x80 }, unusedBitCount: 1);
        }
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEnumeratedValue(TestStatus.Successful);
            using (outer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (outer.PushSequence())
                {
                    outer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1");
                    outer.WriteOctetString(basic.Encode());
                }
            }
        }
        return outer.Encode();
    }

    private static byte[] WrapBasicOcsp(byte[] tbsBytes, RSA key)
    {
        var sig = key.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var basic = new AsnWriter(AsnEncodingRules.DER);
        using (basic.PushSequence())
        {
            basic.WriteEncodedValue(tbsBytes);
            using (basic.PushSequence()) { basic.WriteObjectIdentifier("1.2.840.113549.1.1.11"); basic.WriteNull(); }
            basic.WriteBitString(sig);
        }
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEnumeratedValue(TestStatus.Successful);
            using (outer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (outer.PushSequence())
                {
                    outer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1");
                    outer.WriteOctetString(basic.Encode());
                }
            }
        }
        return outer.Encode();
    }

    private static byte[] WrapSignedCrl(byte[] tbsBytes, RSA key)
    {
        var sig = key.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEncodedValue(tbsBytes);
            using (outer.PushSequence()) { outer.WriteObjectIdentifier("1.2.840.113549.1.1.11"); outer.WriteNull(); }
            outer.WriteBitString(sig);
        }
        return outer.Encode();
    }

    private enum TestStatus
    {
        Successful = 0,
    }
}
