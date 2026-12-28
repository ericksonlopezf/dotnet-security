// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Numerics;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Pki.Internal;
using Xunit;

public sealed class PkiGapClosureMutationTests
{
    private const string OidRsaPss = "1.2.840.113549.1.1.10";
    private const string OidEcdsaSha256 = "1.2.840.10045.4.3.2";
    private const string OidCrlDistributionPoints = "2.5.29.31";
    private const string OidOcspBasic = "1.3.6.1.5.5.7.48.1.1";
    private const string OidOcspNonce = "1.3.6.1.5.5.7.48.1.2";

    [Fact]
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Testing RFC 6960 SHA-1 CertID helper path.")]
    public async Task PkiHttpHelpers_BoundariesAndCryptoVerification_KillMutants()
    {
        using var okResp = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent([1, 2, 3]),
        };

        var zeroLimit = await PkiHttpHelpers.ReadBoundedContentAsync(okResp, 0, "Pki.TooLarge", CancellationToken.None);
        zeroLimit.IsFailure.Should().BeTrue();
        zeroLimit.Error.Code.Should().Be("Pki.TooLarge");

        var negLimit = await PkiHttpHelpers.ReadBoundedContentAsync(okResp, -5, "Pki.TooLarge", CancellationToken.None);
        negLimit.IsFailure.Should().BeTrue();

        // Empty body with maxBytes == 0 MUST still fail (kills maxBytes <= 0 -> maxBytes < 0)
        using var emptyResp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([]) };
        var zeroEmpty = await PkiHttpHelpers.ReadBoundedContentAsync(emptyResp, 0, "Pki.TooLarge", CancellationToken.None);
        zeroEmpty.IsFailure.Should().BeTrue();
        zeroEmpty.Error.Code.Should().Be("Pki.TooLarge");

        var oidEx = Assert.Throws<CryptographicException>(() => PkiHttpHelpers.GetDigestAlgorithmOid(HashAlgorithmName.MD5));
        oidEx.Message.Should().Contain("Unsupported hash algorithm");

        var hashEx = Assert.Throws<CryptographicException>(() => PkiHttpHelpers.ComputeHash(HashAlgorithmName.MD5, [1, 2]));
        hashEx.Message.Should().Contain("Unsupported hash algorithm");

        PkiHttpHelpers.ComputeHash(HashAlgorithmName.SHA1, [1, 2, 3])
            .Should().Equal(SHA1.HashData([1, 2, 3]));

        PkiHttpHelpers.NormalizeSerialHex([0x00]).Should().Be("00");
        PkiHttpHelpers.NormalizeSerialHex([0x00, 0x00]).Should().Be("00");
        PkiHttpHelpers.NormalizeSerialHex([0x00, 0x0A]).Should().Be("0A");
        PkiHttpHelpers.NormalizeSerialHex([]).Should().Be("00");

        PkiHttpHelpers.ToPositiveBigInteger([0x80]).Should().Be(new BigInteger(128));

        var asnInt = new AsnWriter(AsnEncodingRules.DER);
        asnInt.WriteInteger(42);
        var asnEx = Assert.Throws<AsnContentException>(() =>
        {
            var r = new AsnReader(asnInt.Encode(), AsnEncodingRules.DER);
            PkiHttpHelpers.ReadAsnTime(r);
        });
        asnEx.Message.Should().Contain("Expected UTCTime or GeneralizedTime");

        using var rsa = RSA.Create(2048);
        using var rsaCert = OcspClientTests.CreateCaCertificate("CN=RsaNotEcdsa", rsa);
        PkiHttpHelpers.VerifySignedPayload(rsaCert, OidEcdsaSha256, ReadOnlyMemory<byte>.Empty, [1, 2], [3, 4])
            .Should().BeFalse();

        byte[] tbs = [10, 20, 30];
        using var smallEcdsa = ECDsa.Create(ECCurve.CreateFromValue("1.3.132.0.33")); // secp224r1 (< 256 bits)
        using var smallEcdsaCert = new CertificateRequest(new X500DistinguishedName("CN=SmallEcdsa"), smallEcdsa, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var smallSig = smallEcdsa.SignData(tbs, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        PkiHttpHelpers.VerifySignedPayload(smallEcdsaCert, OidEcdsaSha256, ReadOnlyMemory<byte>.Empty, tbs, smallSig)
            .Should().BeFalse();

        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var p256Cert = new CertificateRequest(new X500DistinguishedName("CN=P256"), p256, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var p256Sig = p256.SignData(tbs, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        PkiHttpHelpers.VerifySignedPayload(p256Cert, OidEcdsaSha256, ReadOnlyMemory<byte>.Empty, tbs, p256Sig)
            .Should().BeTrue();

        var validPssSig = rsa.SignData(tbs, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        var pssOmitted = new AsnWriter(AsnEncodingRules.DER);
        using (pssOmitted.PushSequence())
        {
            pssOmitted.WriteObjectIdentifier(OidRsaPss);
        }
        PkiHttpHelpers.VerifySignedPayload(rsaCert, OidRsaPss, pssOmitted.Encode(), tbs, validPssSig).Should().BeFalse();

        var pssEmptySeq = new AsnWriter(AsnEncodingRules.DER);
        using (pssEmptySeq.PushSequence())
        {
            pssEmptySeq.WriteObjectIdentifier(OidRsaPss);
            using (pssEmptySeq.PushSequence()) { }
        }
        PkiHttpHelpers.VerifySignedPayload(rsaCert, OidRsaPss, pssEmptySeq.Encode(), tbs, validPssSig).Should().BeFalse();

        var pssNonTag0 = new AsnWriter(AsnEncodingRules.DER);
        using (pssNonTag0.PushSequence())
        {
            pssNonTag0.WriteObjectIdentifier(OidRsaPss);
            using (pssNonTag0.PushSequence())
            {
                using (pssNonTag0.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true)))
                {
                    pssNonTag0.WriteInteger(20);
                }
            }
        }
        PkiHttpHelpers.VerifySignedPayload(rsaCert, OidRsaPss, pssNonTag0.Encode(), tbs, validPssSig).Should().BeFalse();

        var pssPrimitiveTag0 = new AsnWriter(AsnEncodingRules.DER);
        using (pssPrimitiveTag0.PushSequence())
        {
            pssPrimitiveTag0.WriteObjectIdentifier(OidRsaPss);
            using (pssPrimitiveTag0.PushSequence())
            {
                pssPrimitiveTag0.WriteOctetString([0x01], new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: false));
            }
        }
        PkiHttpHelpers.VerifySignedPayload(rsaCert, OidRsaPss, pssPrimitiveTag0.Encode(), tbs, validPssSig).Should().BeFalse();

        PkiHttpHelpers.VerifySignedPayload(rsaCert, OidRsaPss, new byte[] { 0x30, 0xFF }, tbs, validPssSig).Should().BeFalse();
    }

    [Fact]
    public async Task CrlCache_CancellationNonUriCdpAndMaxCacheEntriesZero_KillMutants()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=CrlGap CA", caRsa);
        using var leafRsa = RSA.Create(2048);

        var crlUri = new Uri("http://crl.gap.test/list.crl");
        var leafReq = new CertificateRequest("CN=leaf.gap.test", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));

        var cdpWriter = new AsnWriter(AsnEncodingRules.DER);
        using (cdpWriter.PushSequence())
        {
            using (cdpWriter.PushSequence())
            {
                using (cdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true)))
                {
                    cdpWriter.WriteOctetString([0x01]);
                }
            }

            using (cdpWriter.PushSequence())
            {
                using (cdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    using (cdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
                    {
                        cdpWriter.WriteInteger(1);
                    }
                }
            }

            using (cdpWriter.PushSequence())
            {
                using (cdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    using (cdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                    {
                        using (cdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true)))
                        {
                            cdpWriter.WriteOctetString([0x02]);
                        }

                        cdpWriter.WriteCharacterString(
                            UniversalTagNumber.IA5String,
                            crlUri.AbsoluteUri,
                            new Asn1Tag(TagClass.ContextSpecific, 6, isConstructed: false));
                    }
                }
            }
        }

        leafReq.CertificateExtensions.Add(new X509Extension(OidCrlDistributionPoints, cdpWriter.Encode(), false));

        // Add a non-CDP extension whose RawData IS valid CDP DER pointing to a decoy URL (kills CrlCache L203 continue;)
        var decoyCdpWriter = new AsnWriter(AsnEncodingRules.DER);
        using (decoyCdpWriter.PushSequence())
        using (decoyCdpWriter.PushSequence())
        using (decoyCdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
        using (decoyCdpWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
        {
            decoyCdpWriter.WriteCharacterString(UniversalTagNumber.IA5String, "http://decoy.crl.test/bad.crl", new Asn1Tag(TagClass.ContextSpecific, 6, false));
        }
        leafReq.CertificateExtensions.Add(new X509Extension("1.2.3.4.5.99", decoyCdpWriter.Encode(), false));

        using var leaf = leafReq.Create(
            caCert,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            [1, 2, 3, 4, 5]);

        var extracted = CrlCache.ExtractCrlDistributionPointUris(leaf);
        extracted.Should().ContainSingle().Which.Should().Be(crlUri);

        // MaxCacheEntries == 0 disables caching completely:
        // 1) Call with MaxCacheEntries=0 then MaxCacheEntries=10 -> must NOT have cached on call 1 (kills L179)
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var tp = new OcspClientTests.ManualTimeProvider(now);
        var crlDer = BuildSignedCrlLocal(caCert, caRsa, now.AddMinutes(-5), now.AddHours(2));
        var hits = 0;
        using var handler = new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
        {
            hits++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(crlDer),
            });
        });
        using var httpClient = new HttpClient(handler);
        using var cache = new CrlCache(httpClient, tp);
        var noCacheOpts = new CrlCheckOptions { MaxCacheEntries = 0 };
        var cacheOpts = new CrlCheckOptions { MaxCacheEntries = 10 };

        var r1 = await cache.CheckRevocationAsync(leaf, caCert, noCacheOpts);
        r1.IsSuccess.Should().BeTrue();
        r1.Value.FromCache.Should().BeFalse();

        var r2 = await cache.CheckRevocationAsync(leaf, caCert, cacheOpts);
        r2.IsSuccess.Should().BeTrue();
        r2.Value.FromCache.Should().BeFalse();
        hits.Should().Be(2);

        // 2) Now _cache IS populated (r2 stored it); calling with MaxCacheEntries=0 must STILL bypass cache (kills L103)
        var r3 = await cache.CheckRevocationAsync(leaf, caCert, noCacheOpts);
        r3.IsSuccess.Should().BeTrue();
        r3.Value.FromCache.Should().BeFalse();
        hits.Should().Be(3);

        // 3) Calling again with MaxCacheEntries=10 hits cache
        var r4 = await cache.CheckRevocationAsync(leaf, caCert, cacheOpts);
        r4.IsSuccess.Should().BeTrue();
        r4.Value.FromCache.Should().BeTrue();
        hits.Should().Be(3);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await cache.CheckRevocationAsync(leaf, caCert, noCacheOpts, cts.Token));
    }

    [Fact]
    public async Task OcspClient_CacheBoundariesAndEviction_KillMutants()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=OcspCache CA", caRsa);
        var responderUri = new Uri("http://ocsp.cache.test/status");

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var tp = new OcspClientTests.ManualTimeProvider(now);

        DateTimeOffset nextUpdateToReturn = now.AddMinutes(30);
        int callCount = 0;
        using var handler = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            callCount++;
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequestLocal(reqBytes);
            var respBytes = BuildBasicOcspResponseLocal(
                signerCert: caCert,
                signerKey: caRsa,
                digestOid: parsedReq.DigestOid,
                issuerNameHash: parsedReq.IssuerNameHash,
                issuerKeyHash: parsedReq.IssuerKeyHash,
                serialBytes: parsedReq.SerialBytes,
                thisUpdate: now.AddMinutes(-1),
                nextUpdate: nextUpdateToReturn,
                nonce: parsedReq.Nonce);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(respBytes),
            };
        });

        using var httpClient = new HttpClient(handler);
        var pkiOpts = new PkiOptions { TimeProvider = tp };
        using var clientFromOptsTp = new OcspClient(httpClient, timeProvider: null, pkiOptions: pkiOpts);

        using var rsa1 = RSA.Create(2048);
        using var cert1 = OcspClientTests.CreateLeafCertificate("CN=c1", rsa1, caCert, ocspUri: responderUri);
        using var rsa2 = RSA.Create(2048);
        using var cert2 = OcspClientTests.CreateLeafCertificate("CN=c2", rsa2, caCert, ocspUri: responderUri);
        using var rsa3 = RSA.Create(2048);
        using var cert3 = OcspClientTests.CreateLeafCertificate("CN=c3", rsa3, caCert, ocspUri: responderUri);

        var zeroDur = new OcspRequestOptions { MaxCacheDuration = TimeSpan.Zero, MaxCacheEntries = 10 };
        (await clientFromOptsTp.CheckRevocationAsync(cert1, caCert, zeroDur)).Value.FromCache.Should().BeFalse();
        (await clientFromOptsTp.CheckRevocationAsync(cert1, caCert, zeroDur)).Value.FromCache.Should().BeFalse();
        callCount.Should().Be(2);

        var zeroEnt = new OcspRequestOptions { MaxCacheDuration = TimeSpan.FromMinutes(10), MaxCacheEntries = 0 };
        (await clientFromOptsTp.CheckRevocationAsync(cert1, caCert, zeroEnt)).Value.FromCache.Should().BeFalse();
        // Calling with MaxCacheEntries=10 after MaxCacheEntries=0 proves zeroEnt did NOT cache (kills L723)
        (await clientFromOptsTp.CheckRevocationAsync(cert1, caCert, new OcspRequestOptions { MaxCacheDuration = TimeSpan.FromMinutes(10), MaxCacheEntries = 10 })).Value.FromCache.Should().BeFalse();
        callCount.Should().Be(4);

        nextUpdateToReturn = now;
        var validOpts = new OcspRequestOptions { MaxCacheDuration = TimeSpan.FromMinutes(10), MaxCacheEntries = 10 };
        (await clientFromOptsTp.CheckRevocationAsync(cert2, caCert, validOpts)).Value.FromCache.Should().BeFalse();
        (await clientFromOptsTp.CheckRevocationAsync(cert2, caCert, validOpts)).Value.FromCache.Should().BeFalse();
        callCount.Should().Be(6);

        // MaxCacheEntries == 2: inserting cert1, cert2 (both valid), then cert3 -> toRemove = 2 - 2 + 1 = 1!
        // Exactly one of {cert1, cert2} MUST remain cached (kills L755, L758 x2, L760)!
        using var clientEvict = new OcspClient(httpClient, tp);
        nextUpdateToReturn = now.AddMinutes(30);
        var cap2ValidOpts = new OcspRequestOptions { MaxCacheDuration = TimeSpan.FromMinutes(10), MaxCacheEntries = 2 };
        (await clientEvict.CheckRevocationAsync(cert1, caCert, cap2ValidOpts)).Value.FromCache.Should().BeFalse();
        (await clientEvict.CheckRevocationAsync(cert2, caCert, cap2ValidOpts)).Value.FromCache.Should().BeFalse();
        (await clientEvict.CheckRevocationAsync(cert3, caCert, cap2ValidOpts)).Value.FromCache.Should().BeFalse();
        (await clientEvict.CheckRevocationAsync(cert3, caCert, cap2ValidOpts)).Value.FromCache.Should().BeTrue();
        var probeNoEvictOpts = new OcspRequestOptions { MaxCacheDuration = TimeSpan.FromMinutes(10), MaxCacheEntries = 10 };
        var c1Hit = (await clientEvict.CheckRevocationAsync(cert1, caCert, probeNoEvictOpts)).Value.FromCache;
        var c2Hit = (await clientEvict.CheckRevocationAsync(cert2, caCert, probeNoEvictOpts)).Value.FromCache;
        (c1Hit ^ c2Hit).Should().BeTrue();

        using var client2 = new OcspClient(httpClient, tp);
        var cap2Opts = new OcspRequestOptions { MaxCacheDuration = TimeSpan.FromMinutes(20), MaxCacheEntries = 2 };
        nextUpdateToReturn = now.AddMinutes(2);
        (await client2.CheckRevocationAsync(cert1, caCert, cap2Opts)).IsSuccess.Should().BeTrue();
        nextUpdateToReturn = now.AddMinutes(15);
        (await client2.CheckRevocationAsync(cert2, caCert, cap2Opts)).IsSuccess.Should().BeTrue();

        // Advance EXACTLY 2 minutes so cert1.ExpiresAt == now (tests <= now vs < now in EvictEntries L747)
        tp.Advance(TimeSpan.FromMinutes(2));
        nextUpdateToReturn = now.AddMinutes(20);
        (await client2.CheckRevocationAsync(cert3, caCert, cap2Opts)).Value.FromCache.Should().BeFalse();
        (await client2.CheckRevocationAsync(cert2, caCert, cap2Opts)).Value.FromCache.Should().BeTrue();
        (await client2.CheckRevocationAsync(cert3, caCert, cap2Opts)).Value.FromCache.Should().BeTrue();

        // Deterministic L747 test: fill capacity 2 with TWO entries both expiring at exact 'now', then add cert3 -> BOTH expired entries must be purged so cert2 (not yet) or cert3+cert1_new remain!
        using var clientExactExp = new OcspClient(httpClient, tp);
        var expNow = tp.GetUtcNow();
        nextUpdateToReturn = expNow.AddMinutes(1);
        (await clientExactExp.CheckRevocationAsync(cert1, caCert, cap2Opts)).IsSuccess.Should().BeTrue();
        (await clientExactExp.CheckRevocationAsync(cert2, caCert, cap2Opts)).IsSuccess.Should().BeTrue();
        tp.Advance(TimeSpan.FromMinutes(1)); // now == cert1.ExpiresAt == cert2.ExpiresAt
        nextUpdateToReturn = tp.GetUtcNow().AddMinutes(20);
        (await clientExactExp.CheckRevocationAsync(cert3, caCert, cap2Opts)).Value.FromCache.Should().BeFalse();
        // Because both cert1 & cert2 were purged at ExpiresAt <= now, _cache has 1 entry (cert3). Adding cert1 back keeps cert3 cached!
        (await clientExactExp.CheckRevocationAsync(cert1, caCert, cap2Opts)).Value.FromCache.Should().BeFalse();
        (await clientExactExp.CheckRevocationAsync(cert3, caCert, cap2Opts)).Value.FromCache.Should().BeTrue();
    }

    [Fact]
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Testing rejection of weak SHA-1 delegated OCSP responder certificate.")]
    public async Task OcspClient_AiaCaIssuersCriticalNonceResponderAndStatusLength_KillMutants()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=OcspEdge CA", caRsa);
        using var leafRsa = RSA.Create(2048);

        // 1. Cert with non-AIA BasicConstraints + AIA containing ONLY caIssuers (1.3.6.1.5.5.7.48.2), no OCSP -> must return NotFound (kills L213, L226)
        var aiaCaIssuersReq = new CertificateRequest("CN=caissuers-only", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        aiaCaIssuersReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        var aiaWriter = new AsnWriter(AsnEncodingRules.DER);
        using (aiaWriter.PushSequence())
        {
            using (aiaWriter.PushSequence())
            {
                aiaWriter.WriteObjectIdentifier("1.3.6.1.5.5.7.48.2"); // caIssuers, NOT OCSP
                aiaWriter.WriteCharacterString(UniversalTagNumber.IA5String, "http://ca.test/ca.cer", new Asn1Tag(TagClass.ContextSpecific, 6, false));
            }
        }
        aiaCaIssuersReq.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.1", aiaWriter.Encode(), false));
        using var caIssuersLeaf = aiaCaIssuersReq.Create(caCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), [9, 8, 7]);
        using var emptyOcsp = new OcspClient();
        var notFoundRes = await emptyOcsp.CheckRevocationAsync(caIssuersLeaf, caCert);
        notFoundRes.IsFailure.Should().BeTrue();
        notFoundRes.Error.Code.Should().Be("Pki.OcspResponderNotFound");

        // 2. OCSP response with 2-byte ENUMERATED status -> status == -1 (kills L336 '+1')
        var responderUri = new Uri("http://ocsp.edge.test/status");
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=edge.test", leafRsa, caCert, ocspUri: responderUri);
        var badEnumWriter = new AsnWriter(AsnEncodingRules.DER);
        using (badEnumWriter.PushSequence())
        {
            badEnumWriter.WriteEncodedValue([0x0A, 0x02, 0x01, 0x01]); // valid 2-byte DER ENUMERATED (257)
        }
        using var badStatusHandler = new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(badEnumWriter.Encode()) }));
        using var badStatusHttp = new HttpClient(badStatusHandler);
        using var badStatusClient = new OcspClient(badStatusHttp);
        var badStatusRes = await badStatusClient.CheckRevocationAsync(leaf, caCert);
        badStatusRes.IsFailure.Should().BeTrue();
        badStatusRes.Error.Description.Should().Contain("-1");

        // 3. OCSP response with critical=true on nonce extension + delegated responder at historical time + decoy embedded cert (kills L509, L588, L593, L606)
        var pastTime = new DateTimeOffset(2020, 5, 10, 12, 0, 0, TimeSpan.Zero);
        var pastTp = new OcspClientTests.ManualTimeProvider(pastTime);

        using var pastCaRsa = RSA.Create(2048);
        var pastCaReq = new CertificateRequest("CN=Past CA", pastCaRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        pastCaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        pastCaReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, true));
        using var pastCaCert = pastCaReq.CreateSelfSigned(pastTime.AddDays(-10), pastTime.AddDays(30));

        using var decoyRsa = RSA.Create(2048);
        var decoyReq = new CertificateRequest("CN=Decoy Responder", decoyRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        decoyReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        decoyReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.9")], false));
        using var decoyCert = decoyReq.Create(pastCaCert, pastTime.AddDays(-5), pastTime.AddDays(20), [0x01, 0x02]);

        using var pastRespRsa = RSA.Create(2048);
        var pastRespReq = new CertificateRequest("CN=Past OCSP Responder", pastRespRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        pastRespReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        pastRespReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        pastRespReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.9")], false));
        using var pastRespCert = pastRespReq.Create(pastCaCert, pastTime.AddDays(-5), pastTime.AddDays(20), [0x11, 0x22]);

        var pastLeafReq = new CertificateRequest("CN=past-leaf", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        pastLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var pastLeaf = pastLeafReq.Create(pastCaCert, pastTime.AddDays(-5), pastTime.AddDays(20), [0x55, 0x66]);

        using var edgeHandler = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequestLocal(reqBytes);
            var respBytes = BuildBasicOcspResponseWithCriticalNonceAndCerts(
                signerCert: pastRespCert,
                signerKey: pastRespRsa,
                embeddedCerts: [decoyCert, pastRespCert],
                digestOid: parsedReq.DigestOid,
                issuerNameHash: parsedReq.IssuerNameHash,
                issuerKeyHash: parsedReq.IssuerKeyHash,
                serialBytes: parsedReq.SerialBytes,
                thisUpdate: pastTime.AddMinutes(-1),
                nextUpdate: pastTime.AddMinutes(20),
                nonce: parsedReq.Nonce!);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(respBytes) };
        });

        using var edgeHttp = new HttpClient(edgeHandler);
        using var edgeClient = new OcspClient(edgeHttp, pastTp);
        var edgeRes = await edgeClient.CheckRevocationAsync(pastLeaf, pastCaCert, new OcspRequestOptions { ResponderUri = responderUri });
        edgeRes.IsSuccess.Should().BeTrue();
        edgeRes.Value.Status.Should().Be(CertificateRevocationStatus.Valid);
    }

    [Fact]
    public async Task PkiClientsAndValidator_DisposeAndLeafPreservation_KillMutants()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=LeafPreserve CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=leaf.preserve.test", leafRsa, caCert);

        // Leaf without EKU tested with empty requiredEkus vs NotValidForUsage:
        // Also validate leaf is NOT disposed after ValidateCertificate by exercising GetRSAPublicKey()
        var validator = new CertificateChainValidator();
        var valRes = validator.ValidateCertificate(leaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = [caCert],
        });
        valRes.IsSuccess.Should().BeTrue();
        using var pubKeyAfter = leaf.GetRSAPublicKey();
        pubKeyAfter.Should().NotBeNull();
        pubKeyAfter!.KeySize.Should().Be(2048);

        // Leaf with CodeSigning EKU checked against ServerAuth EKU vs empty requiredEkus (kills L78 when NotValidForUsage happens)
        var csReq = new CertificateRequest("CN=codesign-only", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        csReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        csReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using var csLeaf = csReq.Create(caCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), [0x55, 0x66]);
        var csRes = validator.ValidateCertificate(csLeaf, new CertificateValidationOptions
        {
            RevocationMode = X509RevocationMode.NoCheck,
            CustomTrustAnchors = [caCert],
            RequiredExtendedKeyUsages = ["1.3.6.1.5.5.7.3.1"],
        });
        csRes.IsFailure.Should().BeTrue();
        csRes.Error.Code.Should().Be("Pki.CertificateEkuMismatch");

        var ocsp = new OcspClient();
        var cacheMethod = typeof(OcspClient).GetMethod("CacheResult", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var cacheField = typeof(OcspClient).GetField("_cache", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var eqNow = new DateTimeOffset(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);
        cacheMethod.Invoke(ocsp,
        [
            "eq-key",
            new OcspCheckResult(CertificateRevocationStatus.Valid, new Uri("http://ocsp.test/"), eqNow.AddMinutes(-1), eqNow, null, null, false),
            eqNow,
            new OcspRequestOptions { MaxCacheDuration = TimeSpan.FromMinutes(10), MaxCacheEntries = 10 },
        ]);
        ((System.Collections.ICollection)cacheField.GetValue(ocsp)!).Count.Should().Be(0);

        ocsp.Dispose();
        ocsp.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await ocsp.CheckRevocationAsync(leaf, caCert));

        var crl = new CrlCache();
        crl.Dispose();
        crl.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await crl.CheckRevocationAsync(leaf, caCert));

        var tsa = new TimeStampClient();
        tsa.Dispose();
        tsa.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await tsa.RequestTimestampAsync(new byte[32], new Uri("http://tsa.test/")));
    }

    [Fact]
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Testing rejection of weak SHA-1 delegated OCSP responder certificate.")]
    public async Task PkiGapClosure_ConfigureAwaitDisposalsWeakSha1AndEkuChain_KillRemainingMutants()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=ExtraEdge CA", caRsa);
        using var leafRsa = RSA.Create(2048);

        // 1. Non-AIA extension containing valid AIA DER pointing to decoy OCSP URI must be ignored (kills OcspClient L213 continue;)
        var decoyAiaReq = new CertificateRequest("CN=decoy-aia", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var aiaDecoyWriter = new AsnWriter(AsnEncodingRules.DER);
        using (aiaDecoyWriter.PushSequence())
        using (aiaDecoyWriter.PushSequence())
        {
            aiaDecoyWriter.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1");
            aiaDecoyWriter.WriteCharacterString(UniversalTagNumber.IA5String, "http://decoy.ocsp.test/", new Asn1Tag(TagClass.ContextSpecific, 6, false));
        }
        decoyAiaReq.CertificateExtensions.Add(new X509Extension("1.2.3.4.5.98", aiaDecoyWriter.Encode(), false));
        using var decoyAiaLeaf = decoyAiaReq.Create(caCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), [0x71, 0x72]);
        OcspClient.ExtractOcspResponderUris(decoyAiaLeaf).Should().BeEmpty();

        // 2. Successful OCSPResponse with missing responseBytes -> exact message contains "responseBytes" (kills OcspClient L345)
        var missingRespBytesWriter = new AsnWriter(AsnEncodingRules.DER);
        using (missingRespBytesWriter.PushSequence())
        {
            missingRespBytesWriter.WriteEnumeratedValue(OcspRespStatusLocal.Successful);
        }
        using var missingRespHandler = new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(missingRespBytesWriter.Encode()) }));
        using var missingRespHttp = new HttpClient(missingRespHandler);
        using var missingRespClient = new OcspClient(missingRespHttp);
        var missingRespRes = await missingRespClient.CheckRevocationAsync(
            decoyAiaLeaf,
            caCert,
            new OcspRequestOptions { ResponderUri = new Uri("http://ocsp.missing.test/") });
        missingRespRes.IsFailure.Should().BeTrue();
        missingRespRes.Error.Description.Should().Contain("ResponseBytes");

        // 3. Owned-client disposal actually disposes inner _publicClient inside _clients (kills OcspClient L258, CrlCache L265, TimeStampClient L248)
        using var loopbackLeaf = OcspClientTests.CreateLeafCertificate("CN=loopback", leafRsa, caCert, new Uri("http://127.0.0.1:1/ocsp"), new Uri("http://127.0.0.1:1/crl"));
        var ownedOcsp = new OcspClient();
        _ = await ownedOcsp.CheckRevocationAsync(loopbackLeaf, caCert);
        var ocspPublicClient = GetInnerPublicClient(ownedOcsp);
        ownedOcsp.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ocspPublicClient.GetAsync("http://127.0.0.1:1/"));

        var ownedCrl = new CrlCache();
        _ = await ownedCrl.CheckRevocationAsync(loopbackLeaf, caCert);
        var crlPublicClient = GetInnerPublicClient(ownedCrl);
        ownedCrl.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => crlPublicClient.GetAsync("http://127.0.0.1:1/"));

        var ownedTsa = new TimeStampClient();
        _ = await ownedTsa.RequestTimestampAsync(new byte[32], new Uri("http://127.0.0.1:1/tsa"));
        var tsaPublicClient = GetInnerPublicClient(ownedTsa);
        ownedTsa.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => tsaPublicClient.GetAsync("http://127.0.0.1:1/"));

        // 4. Delegated OCSP responder with SHA-1 weak signature rejected (kills OcspClient L593 NoCoverage)
        using var weakRespRsa = RSA.Create(2048);
        var weakRespReq = new CertificateRequest("CN=Weak SHA1 OCSP", weakRespRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        weakRespReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        weakRespReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.9")], false));
        using var weakSha1RespCert = weakRespReq.Create(
            caCert.SubjectName,
            new Sha1RsaSignatureGenerator(caRsa),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            [0x21, 0x22]);

        var responderUri = new Uri("http://ocsp.weak.test/status");
        using var weakTargetLeaf = OcspClientTests.CreateLeafCertificate("CN=weak-target", leafRsa, caCert, ocspUri: responderUri);
        using var weakRespHandler = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequestLocal(reqBytes);
            var respBytes = BuildBasicOcspResponseWithCriticalNonceAndCerts(
                signerCert: weakSha1RespCert,
                signerKey: weakRespRsa,
                embeddedCerts: [weakSha1RespCert],
                digestOid: parsedReq.DigestOid,
                issuerNameHash: parsedReq.IssuerNameHash,
                issuerKeyHash: parsedReq.IssuerKeyHash,
                serialBytes: parsedReq.SerialBytes,
                thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-1),
                nextUpdate: DateTimeOffset.UtcNow.AddMinutes(10),
                nonce: parsedReq.Nonce!);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(respBytes) };
        });
        using var weakRespHttp = new HttpClient(weakRespHandler);
        using var weakRespClient = new OcspClient(weakRespHttp);
        var weakRespRes = await weakRespClient.CheckRevocationAsync(weakTargetLeaf, caCert);
        weakRespRes.IsFailure.Should().BeTrue();
        weakRespRes.Error.Code.Should().Be("Pki.OcspUntrustedResponder");

        // 5. Intermediate CA restricted to CodeSigning EKU signing ServerAuth leaf -> CertificateChainValidator with EMPTY requiredEkus returns CertificateChainInvalid (kills L78 >= 0)
        using var interRsa = RSA.Create(2048);
        var interReq = new CertificateRequest("CN=CodeSign Restricted CA", interRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        interReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using var interCert = interReq.Create(caCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), [0x31, 0x32]);
        using var interCertWithKey = interCert.CopyWithPrivateKey(interRsa);

        // 5b. Delegated OCSP responder issued by CodeSigning-restricted intermediate CA must be rejected by ApplicationPolicy (kills OcspClient L607)
        var badDelOcspReq = new CertificateRequest("CN=BadChain OCSP", weakRespRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        badDelOcspReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        badDelOcspReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        badDelOcspReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.9")], false));
        using var badDelOcspCert = badDelOcspReq.Create(interCertWithKey, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), [0x43, 0x44]);

        using var badDelHandler = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequestLocal(reqBytes);
            var respBytes = BuildBasicOcspResponseWithCriticalNonceAndCerts(
                signerCert: badDelOcspCert,
                signerKey: weakRespRsa,
                embeddedCerts: [badDelOcspCert, interCert],
                digestOid: parsedReq.DigestOid,
                issuerNameHash: parsedReq.IssuerNameHash,
                issuerKeyHash: parsedReq.IssuerKeyHash,
                serialBytes: parsedReq.SerialBytes,
                thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-1),
                nextUpdate: DateTimeOffset.UtcNow.AddMinutes(10),
                nonce: parsedReq.Nonce!);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(respBytes) };
        });
        using var badDelHttp = new HttpClient(badDelHandler);
        using var badDelClient = new OcspClient(badDelHttp);
        var badDelRes = await badDelClient.CheckRevocationAsync(weakTargetLeaf, caCert);
        badDelRes.IsFailure.Should().BeTrue();
        badDelRes.Error.Code.Should().Be("Pki.OcspUntrustedResponder");

        // 6. ConfigureAwait(false) verification using a throwing SynchronizationContext (kills CrlCache L132, L156 + PkiHttpHelpers L85, L92)
        await Task.Run(async () =>
        {
            var prevCtx = SynchronizationContext.Current;
            var recordingCtx = new RecordingSyncContext();
            SynchronizationContext.SetSynchronizationContext(recordingCtx);
            try
            {
                using var yieldResp = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new AsyncYieldingContent([1, 2, 3, 4]),
                };
                var helperRes = await PkiHttpHelpers.ReadBoundedContentAsync(yieldResp, 1024, "Pki.Err", CancellationToken.None).ConfigureAwait(false);
                helperRes.IsSuccess.Should().BeTrue();
                recordingCtx.PostCount.Should().Be(0);

                // L92: ReadAsStreamAsync completes synchronously, stream.ReadAsync yields asynchronously
                SynchronizationContext.SetSynchronizationContext(recordingCtx);
                using var syncStreamResp = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new AsyncYieldingContent([1, 2, 3, 4], syncStream: true),
                };
                var helperRes2 = await PkiHttpHelpers.ReadBoundedContentAsync(syncStreamResp, 1024, "Pki.Err", CancellationToken.None).ConfigureAwait(false);
                helperRes2.IsSuccess.Should().BeTrue();
                recordingCtx.PostCount.Should().Be(0);

                var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
                var crlDer = BuildSignedCrlLocal(caCert, caRsa, now.AddMinutes(-5), now.AddHours(1));
                using var crlLeaf = OcspClientTests.CreateLeafCertificate("CN=crl-sync", leafRsa, caCert, crlUri: new Uri("http://crl.sync.test/a.crl"));

                // L132: SendAsync yields asynchronously
                SynchronizationContext.SetSynchronizationContext(recordingCtx);
                using var asyncHandler = new OcspClientTests.DelegateHttpMessageHandler(async (_, ct) =>
                {
                    await Task.Delay(5, ct).ConfigureAwait(false);
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(crlDer) };
                });
                using var asyncHttp = new HttpClient(asyncHandler);
                using var crl1 = new CrlCache(asyncHttp, new OcspClientTests.ManualTimeProvider(now));
                (await crl1.CheckRevocationAsync(crlLeaf, caCert, new CrlCheckOptions { MaxCacheEntries = 0 }).ConfigureAwait(false)).IsSuccess.Should().BeTrue();
                recordingCtx.PostCount.Should().Be(0);

                // L156: SendAsync completes synchronously, ReadBoundedContentAsync yields asynchronously
                SynchronizationContext.SetSynchronizationContext(recordingCtx);
                using var syncSendAsyncBodyHandler = new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
                    Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new AsyncYieldingContent(crlDer) }));
                using var syncSendHttp = new HttpClient(syncSendAsyncBodyHandler);
                using var crl2 = new CrlCache(syncSendHttp, new OcspClientTests.ManualTimeProvider(now));
                (await crl2.CheckRevocationAsync(crlLeaf, caCert, new CrlCheckOptions { MaxCacheEntries = 0 }).ConfigureAwait(false)).IsSuccess.Should().BeTrue();
                recordingCtx.PostCount.Should().Be(0);
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(prevCtx);
            }
        });
    }

    private static HttpClient GetInnerPublicClient(object owner)
    {
        var holder = owner.GetType().GetField("_clients", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(owner)!;
        return (HttpClient)holder.GetType().GetField("_publicClient", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(holder)!;
    }

    private sealed class RecordingSyncContext : SynchronizationContext
    {
        public int PostCount { get; private set; }

        public override void Post(SendOrPostCallback d, object? state)
        {
            PostCount++;
            ThreadPool.QueueUserWorkItem(static s =>
            {
                var (cb, st) = ((SendOrPostCallback, object?))s!;
                cb(st);
            }, (d, state));
        }
    }

    private sealed class AsyncYieldingContent(byte[] data, bool syncStream = false) : HttpContent
    {
        protected override Task<Stream> CreateContentReadStreamAsync() =>
            syncStream
                ? Task.FromResult<Stream>(new AsyncYieldingStream(data))
                : Task.Run<Stream>(async () =>
                {
                    await Task.Delay(5).ConfigureAwait(false);
                    return new AsyncYieldingStream(data);
                });

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(data, 0, data.Length);

        protected override bool TryComputeLength(out long length)
        {
            length = data.Length;
            return true;
        }
    }

    private sealed class AsyncYieldingStream(byte[] data) : Stream
    {
        private int _pos;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
            if (_pos >= data.Length)
            {
                return 0;
            }

            int toCopy = Math.Min(buffer.Length, data.Length - _pos);
            data.AsSpan(_pos, toCopy).CopyTo(buffer.Span);
            _pos += toCopy;
            return toCopy;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class Sha1RsaSignatureGenerator(RSA key) : X509SignatureGenerator
    {
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.113549.1.1.5"); // sha1WithRSAEncryption
                writer.WriteNull();
            }
            return writer.Encode();
        }

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) =>
            key.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);

        protected override PublicKey BuildPublicKey() => throw new NotSupportedException();
    }

    private static byte[] BuildSignedCrlLocal(
        X509Certificate2 issuerCert,
        RSA signingKey,
        DateTimeOffset thisUpdate,
        DateTimeOffset nextUpdate)
    {
        var tbsWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tbsWriter.PushSequence())
        {
            tbsWriter.WriteInteger(1);
            using (tbsWriter.PushSequence())
            {
                tbsWriter.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                tbsWriter.WriteNull();
            }

            tbsWriter.WriteEncodedValue(issuerCert.SubjectName.RawData);
            tbsWriter.WriteGeneralizedTime(thisUpdate);
            tbsWriter.WriteGeneralizedTime(nextUpdate);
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

    private static (string DigestOid, byte[] IssuerNameHash, byte[] IssuerKeyHash, byte[] SerialBytes, byte[]? Nonce) ReadOcspRequestLocal(byte[] der)
    {
        var r = new AsnReader(der, AsnEncodingRules.DER);
        var req = r.ReadSequence();
        var tbs = req.ReadSequence();
        var list = tbs.ReadSequence();
        var item = list.ReadSequence();
        var certId = item.ReadSequence();
        var hashAlg = certId.ReadSequence();
        var oid = hashAlg.ReadObjectIdentifier();
        var nameHash = certId.ReadOctetString();
        var keyHash = certId.ReadOctetString();
        var serialBytes = certId.ReadIntegerBytes().ToArray();

        byte[]? nonce = null;
        var extTag = new Asn1Tag(TagClass.ContextSpecific, 2, true);
        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(extTag))
        {
            var w = tbs.ReadSequence(extTag);
            var exts = w.ReadSequence();
            var ext = exts.ReadSequence();
            _ = ext.ReadObjectIdentifier();
            var rawVal = ext.ReadOctetString();
            var inner = new AsnReader(rawVal, AsnEncodingRules.DER);
            nonce = inner.ReadOctetString();
        }

        return (oid, nameHash, keyHash, serialBytes, nonce);
    }

    private static byte[] BuildBasicOcspResponseLocal(
        X509Certificate2 signerCert,
        RSA signerKey,
        string digestOid,
        byte[] issuerNameHash,
        byte[] issuerKeyHash,
        byte[] serialBytes,
        DateTimeOffset thisUpdate,
        DateTimeOffset? nextUpdate,
        byte[]? nonce)
    {
        var tbsWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tbsWriter.PushSequence())
        {
            using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
            {
                tbsWriter.WriteEncodedValue(signerCert.SubjectName.RawData);
            }

            tbsWriter.WriteGeneralizedTime(thisUpdate);
            using (tbsWriter.PushSequence())
            {
                using (tbsWriter.PushSequence())
                {
                    using (tbsWriter.PushSequence())
                    {
                        using (tbsWriter.PushSequence())
                        {
                            tbsWriter.WriteObjectIdentifier(digestOid);
                            tbsWriter.WriteNull();
                        }

                        tbsWriter.WriteOctetString(issuerNameHash);
                        tbsWriter.WriteOctetString(issuerKeyHash);
                        tbsWriter.WriteInteger(new BigInteger(serialBytes, isUnsigned: true, isBigEndian: true));
                    }

                    tbsWriter.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0, false));
                    tbsWriter.WriteGeneralizedTime(thisUpdate);
                    if (nextUpdate.HasValue)
                    {
                        using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        {
                            tbsWriter.WriteGeneralizedTime(nextUpdate.Value);
                        }
                    }
                }
            }

            if (nonce is not null)
            {
                using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
                {
                    using (tbsWriter.PushSequence())
                    {
                        using (tbsWriter.PushSequence())
                        {
                            tbsWriter.WriteObjectIdentifier(OidOcspNonce);
                            var inner = new AsnWriter(AsnEncodingRules.DER);
                            inner.WriteOctetString(nonce);
                            tbsWriter.WriteOctetString(inner.Encode());
                        }
                    }
                }
            }
        }

        var tbsBytes = tbsWriter.Encode();
        var sigBytes = signerKey.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var basicWriter = new AsnWriter(AsnEncodingRules.DER);
        using (basicWriter.PushSequence())
        {
            basicWriter.WriteEncodedValue(tbsBytes);
            using (basicWriter.PushSequence())
            {
                basicWriter.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                basicWriter.WriteNull();
            }

            basicWriter.WriteBitString(sigBytes);
        }

        var respWriter = new AsnWriter(AsnEncodingRules.DER);
        using (respWriter.PushSequence())
        {
            respWriter.WriteEnumeratedValue(OcspRespStatusLocal.Successful);
            using (respWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (respWriter.PushSequence())
                {
                    respWriter.WriteObjectIdentifier(OidOcspBasic);
                    respWriter.WriteOctetString(basicWriter.Encode());
                }
            }
        }

        return respWriter.Encode();
    }

    private static byte[] BuildBasicOcspResponseWithCriticalNonceAndCerts(
        X509Certificate2 signerCert,
        RSA signerKey,
        X509Certificate2[] embeddedCerts,
        string digestOid,
        byte[] issuerNameHash,
        byte[] issuerKeyHash,
        byte[] serialBytes,
        DateTimeOffset thisUpdate,
        DateTimeOffset nextUpdate,
        byte[] nonce)
    {
        var tbsWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tbsWriter.PushSequence())
        {
            using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
            {
                tbsWriter.WriteEncodedValue(signerCert.SubjectName.RawData);
            }

            tbsWriter.WriteGeneralizedTime(thisUpdate);
            using (tbsWriter.PushSequence())
            {
                using (tbsWriter.PushSequence())
                {
                    using (tbsWriter.PushSequence())
                    {
                        using (tbsWriter.PushSequence())
                        {
                            tbsWriter.WriteObjectIdentifier(digestOid);
                            tbsWriter.WriteNull();
                        }

                        tbsWriter.WriteOctetString(issuerNameHash);
                        tbsWriter.WriteOctetString(issuerKeyHash);
                        tbsWriter.WriteInteger(new BigInteger(serialBytes, isUnsigned: true, isBigEndian: true));
                    }

                    tbsWriter.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0, false));
                    tbsWriter.WriteGeneralizedTime(thisUpdate);
                    using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    {
                        tbsWriter.WriteGeneralizedTime(nextUpdate);
                    }
                }
            }

            using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
            {
                using (tbsWriter.PushSequence())
                {
                    using (tbsWriter.PushSequence())
                    {
                        tbsWriter.WriteObjectIdentifier(OidOcspNonce);
                        tbsWriter.WriteBoolean(true); // critical = true -> kills L509!
                        var inner = new AsnWriter(AsnEncodingRules.DER);
                        inner.WriteOctetString(nonce);
                        tbsWriter.WriteOctetString(inner.Encode());
                    }
                }
            }
        }

        var tbsBytes = tbsWriter.Encode();
        var sigBytes = signerKey.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var basicWriter = new AsnWriter(AsnEncodingRules.DER);
        using (basicWriter.PushSequence())
        {
            basicWriter.WriteEncodedValue(tbsBytes);
            using (basicWriter.PushSequence())
            {
                basicWriter.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                basicWriter.WriteNull();
            }

            basicWriter.WriteBitString(sigBytes);
            using (basicWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (basicWriter.PushSequence())
                {
                    foreach (var cert in embeddedCerts)
                    {
                        basicWriter.WriteEncodedValue(cert.RawData);
                    }
                }
            }
        }

        var respWriter = new AsnWriter(AsnEncodingRules.DER);
        using (respWriter.PushSequence())
        {
            respWriter.WriteEnumeratedValue(OcspRespStatusLocal.Successful);
            using (respWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (respWriter.PushSequence())
                {
                    respWriter.WriteObjectIdentifier(OidOcspBasic);
                    respWriter.WriteOctetString(basicWriter.Encode());
                }
            }
        }

        return respWriter.Encode();
    }

    private enum OcspRespStatusLocal
    {
        Successful = 0,
    }
}
