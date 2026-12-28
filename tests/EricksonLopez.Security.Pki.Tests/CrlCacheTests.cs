// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

public sealed class CrlCacheTests
{
    [Fact]
    public async Task CheckRevocationAsync_ValidAndRevokedEntries_VerifiesSignatureAndCachesWithETag304()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=CRL Root CA", caRsa);
        using var goodRsa = RSA.Create(2048);
        using var revokedRsa = RSA.Create(2048);
        var crlUri = new Uri("http://crl.example.test/root.crl");

        using var goodLeaf = OcspClientTests.CreateLeafCertificate("CN=good.example.test", goodRsa, caCert, crlUri: crlUri);
        using var revokedLeaf = OcspClientTests.CreateLeafCertificate("CN=revoked.example.test", revokedRsa, caCert, crlUri: crlUri);

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var timeProvider = new OcspClientTests.ManualTimeProvider(now);
        var revDate = now.AddHours(-3);
        var crlDer = BuildSignedCrl(
            caCert,
            caRsa,
            thisUpdate: now.AddMinutes(-10),
            nextUpdate: now.AddHours(2),
            revokedSerials: [(revokedLeaf.SerialNumberBytes.ToArray(), revDate)]);

        var fetchCount = 0;
        string? sawIfNoneMatch = null;
        using var handler = new OcspClientTests.DelegateHttpMessageHandler((req, _) =>
        {
            fetchCount++;
            sawIfNoneMatch = req.Headers.IfNoneMatch.ToString();
            if (!string.IsNullOrEmpty(sawIfNoneMatch))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotModified));
            }

            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(crlDer),
            };
            resp.Headers.ETag = new EntityTagHeaderValue("\"crl-v1\"");
            return Task.FromResult(resp);
        });

        using var httpClient = new HttpClient(handler);
        using var cache = new CrlCache(httpClient, timeProvider);

        var goodResult = await cache.CheckRevocationAsync(goodLeaf, caCert);
        goodResult.IsSuccess.Should().BeTrue();
        goodResult.Value.Status.Should().Be(CertificateRevocationStatus.Valid);
        goodResult.Value.FromCache.Should().BeFalse();
        goodResult.Value.ETag.Should().Be("\"crl-v1\"");
        fetchCount.Should().Be(1);

        // Revoked lookup hits in-memory cache without network roundtrip
        var revokedResult = await cache.CheckRevocationAsync(revokedLeaf, caCert);
        revokedResult.IsSuccess.Should().BeTrue();
        revokedResult.Value.Status.Should().Be(CertificateRevocationStatus.Revoked);
        revokedResult.Value.FromCache.Should().BeTrue();
        revokedResult.Value.RevocationDate.Should().NotBeNull();
        fetchCount.Should().Be(1);

        // Inside ClockSkew window near nextUpdate -> triggers conditional If-None-Match -> 304 Not Modified
        timeProvider.Advance(TimeSpan.FromHours(1).Add(TimeSpan.FromMinutes(58)));
        var revalidated = await cache.CheckRevocationAsync(goodLeaf, caCert);
        revalidated.IsSuccess.Should().BeTrue();
        revalidated.Value.Status.Should().Be(CertificateRevocationStatus.Valid);
        revalidated.Value.FromCache.Should().BeTrue();
        sawIfNoneMatch.Should().Be("\"crl-v1\"");
        fetchCount.Should().Be(2);
    }

    [Fact]
    public async Task CheckRevocationAsync_ForgedCrlSignature_ReturnsCrlSignatureInvalid()
    {
        using var caRsa = RSA.Create(2048);
        using var rogueRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=CRL Signer CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        var crlUri = new Uri("https://crl.example.test/forged.crl");
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=leaf.example.test", leafRsa, caCert, crlUri: crlUri);

        var now = DateTimeOffset.UtcNow;
        var badCrl = BuildSignedCrl(caCert, rogueRsa, now.AddMinutes(-5), now.AddHours(1), []);

        using var handler = new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(badCrl) }));

        using var httpClient = new HttpClient(handler);
        using var cache = new CrlCache(httpClient);

        var result = await cache.CheckRevocationAsync(leaf, caCert);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CrlSignatureInvalid");
    }

    [Fact]
    public async Task CheckRevocationAsync_ExpiredCrl_ReturnsCrlStale()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=Expired CRL CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        var crlUri = new Uri("http://crl.example.test/expired.crl");
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=leaf.example.test", leafRsa, caCert, crlUri: crlUri);

        var now = DateTimeOffset.UtcNow;
        var staleCrl = BuildSignedCrl(caCert, caRsa, now.AddHours(-5), now.AddHours(-1), []);

        using var handler = new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(staleCrl) }));

        using var httpClient = new HttpClient(handler);
        using var cache = new CrlCache(httpClient);

        var result = await cache.CheckRevocationAsync(leaf, caCert);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.CrlStale");
    }

    private static byte[] BuildSignedCrl(
        X509Certificate2 issuerCert,
        RSA signingKey,
        DateTimeOffset thisUpdate,
        DateTimeOffset nextUpdate,
        (byte[] Serial, DateTimeOffset RevDate)[] revokedSerials)
    {
        var tbsWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tbsWriter.PushSequence())
        {
            tbsWriter.WriteInteger(1); // v2
            using (tbsWriter.PushSequence())
            {
                tbsWriter.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                tbsWriter.WriteNull();
            }

            tbsWriter.WriteEncodedValue(issuerCert.SubjectName.RawData);
            tbsWriter.WriteGeneralizedTime(thisUpdate);
            tbsWriter.WriteGeneralizedTime(nextUpdate);

            if (revokedSerials.Length > 0)
            {
                using (tbsWriter.PushSequence())
                {
                    foreach (var (serial, revDate) in revokedSerials)
                    {
                        using (tbsWriter.PushSequence())
                        {
                            tbsWriter.WriteInteger(new BigInteger(serial, isUnsigned: true, isBigEndian: true));
                            tbsWriter.WriteGeneralizedTime(revDate);
                        }
                    }
                }
            }
        }

        var tbsBytes = tbsWriter.Encode();
        var sigBytes = signingKey.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEncodedValue(tbsBytes);
            using (outer.PushSequence())
            {
                outer.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                outer.WriteNull();
            }

            outer.WriteBitString(sigBytes);
        }

        return outer.Encode();
    }
}
