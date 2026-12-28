// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Pki.Internal;
using Xunit;

public sealed class PkiDeepBranchTests
{
    [Fact]
    public void SafeClientHolder_PublicPrivateExternalAndDoubleDispose_BehaveDeterministically()
    {
        using var ext = new HttpClient();
        using var hExt = new SafeClientHolder(ext, false);
        hExt.GetClient(false).Should().BeSameAs(ext);
        hExt.GetClient(true).Should().BeSameAs(ext);

        using var hOwned = new SafeClientHolder(null, false);
        var pub1 = hOwned.GetClient(false);
        var pub2 = hOwned.GetClient(false);
        pub1.Should().BeSameAs(pub2);

        var priv1 = hOwned.GetClient(true);
        var priv2 = hOwned.GetClient(true);
        priv1.Should().BeSameAs(priv2);
        priv1.Should().NotBeSameAs(pub1);

        hOwned.Dispose();
        hOwned.Dispose();
    }

    [Fact]
    public async Task OcspClient_ByKeyUnknownNonceDisabledCacheEvictionAndMalformedDer_AreVerified()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=Deep OCSP CA", caRsa);
        using var leaf1Rsa = RSA.Create(2048);
        using var leaf2Rsa = RSA.Create(2048);
        var uri = new Uri("http://ocsp.example.test/deep");
        using var leaf1 = OcspClientTests.CreateLeafCertificate("CN=l1", leaf1Rsa, caCert, ocspUri: uri);
        using var leaf2 = OcspClientTests.CreateLeafCertificate("CN=l2", leaf2Rsa, caCert, ocspUri: uri);

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

        // 1. byKey ResponderID + Unknown status + SHA384 + RequireNonce = false + MaxCacheEntries = 1 eviction
        using var handler1 = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            var r = new AsnReader(await req.Content!.ReadAsByteArrayAsync(ct), AsnEncodingRules.DER);
            var seq = r.ReadSequence().ReadSequence().ReadSequence().ReadSequence().ReadSequence();
            var oid = seq.ReadSequence().ReadObjectIdentifier();
            var nh = seq.ReadOctetString();
            var kh = seq.ReadOctetString();
            var sn = seq.ReadIntegerBytes().ToArray();

            var tbs = new AsnWriter(AsnEncodingRules.DER);
            using (tbs.PushSequence())
            {
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, true)))
                {
                    tbs.WriteOctetString(PkiHttpHelpers.ComputeSpkiSha1KeyHash(caCert));
                }

                tbs.WriteGeneralizedTime(now);
                using (tbs.PushSequence())
                {
                    using (tbs.PushSequence())
                    {
                        using (tbs.PushSequence())
                        {
                            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier(oid); tbs.WriteNull(); }
                            tbs.WriteOctetString(nh);
                            tbs.WriteOctetString(kh);
                            tbs.WriteInteger(new BigInteger(sn, isUnsigned: true, isBigEndian: true));
                        }

                        tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 2, false)); // Unknown
                        tbs.WriteGeneralizedTime(now.AddMinutes(-1));
                        using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        {
                            tbs.WriteGeneralizedTime(now.AddMinutes(30));
                        }
                    }
                }
            }

            var tbsBytes = tbs.Encode();
            var sig = caRsa.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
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

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(outer.Encode()) };
        });

        using var http1 = new HttpClient(handler1);
        using var ocsp1 = new OcspClient(http1, new OcspClientTests.ManualTimeProvider(now));

        var opt = new OcspRequestOptions { HashAlgorithm = HashAlgorithmName.SHA384, RequireNonce = false, MaxCacheEntries = 1 };
        var r1 = await ocsp1.CheckRevocationAsync(leaf1, caCert, opt);
        r1.IsSuccess.Should().BeTrue();
        r1.Value.Status.Should().Be(CertificateRevocationStatus.Unknown);

        // Triggers cache eviction when adding 2nd entry
        var r2 = await ocsp1.CheckRevocationAsync(leaf2, caCert, opt);
        r2.IsSuccess.Should().BeTrue();

        // 2. TryLater (3) status rejection
        using var tryLaterHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
        {
            var w = new AsnWriter(AsnEncodingRules.DER);
            using (w.PushSequence()) { w.WriteEnumeratedValue(TestStatus.TryLater); }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(w.Encode()) });
        }));
        using var ocspTryLater = new OcspClient(tryLaterHttp);
        (await ocspTryLater.CheckRevocationAsync(leaf1, caCert)).Error.Code.Should().Be("Pki.OcspResponseStatusFailed");

        // 3. Unsupported response type OID
        using var badTypeHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
        {
            var w = new AsnWriter(AsnEncodingRules.DER);
            using (w.PushSequence())
            {
                w.WriteEnumeratedValue(TestStatus.Successful);
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier("1.2.3.4.5");
                        w.WriteOctetString([1, 2]);
                    }
                }
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(w.Encode()) });
        }));
        using var ocspBadType = new OcspClient(badTypeHttp);
        (await ocspBadType.CheckRevocationAsync(leaf1, caCert)).Error.Code.Should().Be("Pki.OcspUnsupportedResponseType");

        // 4. Malformed DER
        using var badDerHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([0x01, 0x02, 0x03]) })));
        using var ocspBadDer = new OcspClient(badDerHttp);
        (await ocspBadDer.CheckRevocationAsync(leaf1, caCert)).Error.Code.Should().Be("Pki.OcspResponseInvalid");
    }

    [Fact]
    public async Task CrlCache_IssuerMismatchMissingNextUpdateFutureThisUpdateAnd304Expired_FailClosed()
    {
        using var caRsa = RSA.Create(2048);
        using var otherRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=CRL Main CA", caRsa);
        using var otherCert = OcspClientTests.CreateCaCertificate("CN=Wrong CA", otherRsa);
        using var leafRsa = RSA.Create(2048);
        var uri = new Uri("http://crl.example.test/edge.crl");
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=crl-leaf", leafRsa, caCert, crlUri: uri);

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new OcspClientTests.ManualTimeProvider(now);

        byte[] currentPayload = [];
        HttpStatusCode statusCode = HttpStatusCode.OK;
        DateTimeOffset? lastMod = now.AddMinutes(-30);
        string? etag = "\"e1\"";

        using var http = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
        {
            var resp = new HttpResponseMessage(statusCode)
            {
                Content = statusCode == HttpStatusCode.OK ? new ByteArrayContent(currentPayload) : new ByteArrayContent([]),
            };
            if (statusCode == HttpStatusCode.OK)
            {
                resp.Headers.ETag = etag is null ? null : new EntityTagHeaderValue(etag);
                resp.Content.Headers.LastModified = lastMod;
            }
            return Task.FromResult(resp);
        }));

        // 1. Issuer mismatch
        currentPayload = BuildRawCrl(otherCert.SubjectName.RawData, caRsa, now.AddMinutes(-5), now.AddHours(1));
        using (var c1 = new CrlCache(http, time))
        {
            (await c1.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.CrlIssuerMismatch");
        }

        // 2. Missing nextUpdate -> rejected by default, allowed when AllowMissingNextUpdate = true
        currentPayload = BuildRawCrl(caCert.SubjectName.RawData, caRsa, now.AddMinutes(-5), nextUpdate: null);
        using (var c2 = new CrlCache(http, time))
        {
            (await c2.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.CrlMissingNextUpdate");
            var allowed = await c2.CheckRevocationAsync(leaf, caCert, new CrlCheckOptions { AllowMissingNextUpdate = true });
            allowed.IsSuccess.Should().BeTrue();
        }

        // 3. Future thisUpdate -> CrlNotYetValid
        currentPayload = BuildRawCrl(caCert.SubjectName.RawData, caRsa, now.AddHours(2), now.AddHours(3));
        using (var c3 = new CrlCache(http, time))
        {
            (await c3.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.CrlNotYetValid");
        }

        // 4. Malformed DER -> CrlInvalid
        currentPayload = [0x04, 0x01, 0x00];
        using (var c4 = new CrlCache(http, time))
        {
            (await c4.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.CrlInvalid");
        }

        // 5. 304 Not Modified on expired cached CRL -> CrlStale
        currentPayload = BuildRawCrl(caCert.SubjectName.RawData, caRsa, now.AddMinutes(-10), now.AddMinutes(10));
        using (var c5 = new CrlCache(http, time))
        {
            (await c5.CheckRevocationAsync(leaf, caCert)).IsSuccess.Should().BeTrue();
            time.Advance(TimeSpan.FromMinutes(30)); // Past nextUpdate + ClockSkew
            statusCode = HttpStatusCode.NotModified;
            (await c5.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.CrlStale");
        }
    }

    [Fact]
    public async Task TimeStampClient_Sha384Sha512EkuMissingAndUntrustedRoot_FailOrSucceedAsExpected()
    {
        using var rootRsa = RSA.Create(2048);
        using var rootCert = OcspClientTests.CreateCaCertificate("CN=TSA Root Deep", rootRsa);
        using var tsaRsa = RSA.Create(2048);
        using var tsaNoEku = CreateCertWithEku(tsaRsa, rootCert, includeTimeStampingEku: false);
        using var tsaValid = CreateCertWithEku(tsaRsa, rootCert, includeTimeStampingEku: true);
        var activeSigner = tsaValid;

        using var handler = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            Rfc3161TimestampRequest.TryDecode(await req.Content!.ReadAsByteArrayAsync(ct), out var tsReq, out _).Should().BeTrue();
            var tst = new AsnWriter(AsnEncodingRules.DER);
            using (tst.PushSequence())
            {
                tst.WriteInteger(1);
                tst.WriteObjectIdentifier("1.3.6.1.4.1.99999.2");
                using (tst.PushSequence())
                {
                    using (tst.PushSequence()) { tst.WriteObjectIdentifier(tsReq!.HashAlgorithmId.Value!); tst.WriteNull(); }
                    tst.WriteOctetString(tsReq.GetMessageHash().Span);
                }
                tst.WriteInteger(99);
                tst.WriteGeneralizedTime(DateTimeOffset.UtcNow);
                tst.WriteInteger(new BigInteger(tsReq.GetNonce()!.Value.Span, isUnsigned: true, isBigEndian: true));
            }
            var cms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), tst.Encode()));
            var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, activeSigner)
            {
                DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
                IncludeOption = X509IncludeOption.EndCertOnly,
            };
            var scv2 = new AsnWriter(AsnEncodingRules.DER);
            using (scv2.PushSequence()) { using (scv2.PushSequence()) { using (scv2.PushSequence()) { scv2.WriteOctetString(SHA256.HashData(activeSigner.RawData)); } } }
            signer.SignedAttributes.Add(new Pkcs9AttributeObject("1.2.840.113549.1.9.16.2.47", scv2.Encode()));
            cms.ComputeSignature(signer);

            var resp = new AsnWriter(AsnEncodingRules.DER);
            using (resp.PushSequence()) { using (resp.PushSequence()) { resp.WriteInteger(0); } resp.WriteEncodedValue(cms.Encode()); }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(resp.Encode()) };
        });

        using var http = new HttpClient(handler);
        using var client = new TimeStampClient(http);

        var h384 = SHA384.HashData("data"u8);
        var ok384 = await client.RequestTimestampAsync(
            h384,
            new Uri("https://tsa.example.test/384"),
            new TimeStampRequestOptions
            {
                HashAlgorithm = HashAlgorithmName.SHA384,
                PolicyOid = "1.3.6.1.4.1.99999.2",
                CustomTrustAnchors = [rootCert],
                ValidateSignerChain = true,
            });
        ok384.IsSuccess.Should().BeTrue();

        var h512 = SHA512.HashData("data"u8);
        var ok512 = await client.RequestTimestampAsync(
            h512,
            new Uri("https://tsa.example.test/512"),
            new TimeStampRequestOptions { HashAlgorithm = HashAlgorithmName.SHA512, ValidateSignerChain = false });
        ok512.IsSuccess.Should().BeTrue();

        activeSigner = tsaNoEku;
        var noEku = await client.RequestTimestampAsync(
            h384,
            new Uri("https://tsa.example.test/no-eku"),
            new TimeStampRequestOptions { HashAlgorithm = HashAlgorithmName.SHA384, ValidateSignerChain = false });
        noEku.IsFailure.Should().BeTrue();
        noEku.Error.Code.Should().BeOneOf("Pki.TimeStampRejected", "Pki.TimeStampEkuMissing");

        var wrongLen512 = await client.RequestTimestampAsync(
            new byte[32],
            new Uri("https://tsa.example.test/badlen"),
            new TimeStampRequestOptions { HashAlgorithm = HashAlgorithmName.SHA512 });
        wrongLen512.Error.Code.Should().Be("Pki.InvalidHashLength");
    }

    private static X509Certificate2 CreateCertWithEku(RSA rsa, X509Certificate2 issuer, bool includeTimeStampingEku)
    {
        var req = new CertificateRequest("CN=TSA Deep", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));
        if (includeTimeStampingEku)
        {
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.8") }, true));
        }

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var pub = req.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
        return pub.CopyWithPrivateKey(rsa);
    }

    private static byte[] BuildRawCrl(byte[] issuerRaw, RSA key, DateTimeOffset thisUpdate, DateTimeOffset? nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            tbs.WriteInteger(1);
            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier("1.2.840.113549.1.1.11"); tbs.WriteNull(); }
            tbs.WriteEncodedValue(issuerRaw);
            tbs.WriteGeneralizedTime(thisUpdate);
            if (nextUpdate.HasValue)
            {
                tbs.WriteGeneralizedTime(nextUpdate.Value);
            }
        }
        var tbsBytes = tbs.Encode();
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
        TryLater = 3,
    }
}
