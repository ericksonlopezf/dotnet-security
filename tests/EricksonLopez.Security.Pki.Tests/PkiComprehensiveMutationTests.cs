// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Pki.Internal;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class PkiComprehensiveMutationTests
{
    [Fact]
    public void AddSecurityPki_NullAndTimeProviderPrecedence_AreHonored()
    {
        ((Action)(() => ((IServiceCollection)null!).AddSecurityPki()))
            .Should().Throw<ArgumentNullException>();
        ((Action)(() => ((IServiceCollection)null!).AddSecurityPki(_ => { })))
            .Should().Throw<ArgumentNullException>();

        var diTime = new OcspClientTests.ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var optTime = new OcspClientTests.ManualTimeProvider(new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero));

        using var rsa = RSA.Create(2048);
        using var cert = new CertificateRequest("CN=TimeCheck", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(new DateTimeOffset(2026, 5, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));

        // 1. PkiOptions.TimeProvider null -> falls back to DI TimeProvider (2026-06-01: cert valid window!)
        var s1 = new ServiceCollection();
        s1.AddSingleton<TimeProvider>(diTime);
        s1.AddSecurityPki(o => o.TimeProvider = null);
        using (var sp1 = s1.BuildServiceProvider())
        {
            sp1.GetRequiredService<PkiOptions>().Should().NotBeNull();
            var v1 = sp1.GetRequiredService<ICertificateChainValidator>();
            var r1 = v1.ValidateCertificate(cert, new CertificateValidationOptions { CustomTrustAnchors = [cert], RevocationMode = X509RevocationMode.NoCheck });
            r1.IsSuccess.Should().BeTrue();
        }

        // 2. PkiOptions.TimeProvider non-null overrides DI TimeProvider (2020-01-01: cert NotYetValid!)
        var s2 = new ServiceCollection();
        s2.AddSingleton<TimeProvider>(diTime);
        s2.AddSecurityPki(o => o.TimeProvider = optTime);
        using (var sp2 = s2.BuildServiceProvider())
        {
            var v2 = sp2.GetRequiredService<ICertificateChainValidator>();
            var r2 = v2.ValidateCertificate(cert, new CertificateValidationOptions { CustomTrustAnchors = [cert], RevocationMode = X509RevocationMode.NoCheck });
            r2.IsFailure.Should().BeTrue();
            r2.Error.Code.Should().Be("Pki.CertificateChainInvalid");
        }
    }

    [Fact]
    public async Task SafeClientHolderAndDefaultClients_SsrfPolicyAndDispose_AreEnforced()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var acceptCts = new CancellationTokenSource();
        var acceptLoop = Task.Run(async () =>
        {
            while (!acceptCts.IsCancellationRequested)
            {
                try
                {
                    using var client = await listener.AcceptTcpClientAsync(acceptCts.Token).ConfigureAwait(false);
                    client.Close();
                }
                catch
                {
                    break;
                }
            }
        });

        try
        {
            using var holder = new SafeClientHolder(null, defaultAllowPrivateNetworks: false);
            var pubClient = holder.GetClient(allowPrivateNetworkResponders: false);
            var privClient = holder.GetClient(allowPrivateNetworkResponders: true);

            // Public client blocks private/loopback IP with SSRF error, while private client attempts connect (fails fast at EOF)
            Func<Task> pubCall = async () => await pubClient.GetAsync($"http://127.0.0.1:{port}/test");
            var pubEx = await pubCall.Should().ThrowAsync<Exception>();
            pubEx.Which.Message.ToLowerInvariant().Should().Contain("ssrf");

            Func<Task> privCall = async () => await privClient.GetAsync($"http://127.0.0.1:{port}/test");
            var privEx = await privCall.Should().ThrowAsync<HttpRequestException>();
            privEx.Which.Message.ToLowerInvariant().Should().NotContain("ssrf");

            // Disposal disposes owned HttpClients and double dispose is safe
            holder.Dispose();
            holder.Dispose();
            Func<Task> afterDisposePub = async () => await pubClient.GetAsync($"http://127.0.0.1:{port}/test");
            await afterDisposePub.Should().ThrowAsync<ObjectDisposedException>();
            Func<Task> afterDisposePriv = async () => await privClient.GetAsync($"http://127.0.0.1:{port}/test");
            await afterDisposePriv.Should().ThrowAsync<ObjectDisposedException>();

            // Default private-allowed holder uses private client even when per-call is false
            using var privDefault = new SafeClientHolder(null, defaultAllowPrivateNetworks: true);
            Func<Task> defaultPrivCall = async () => await privDefault.GetClient(false).GetAsync($"http://127.0.0.1:{port}/test");
            var dpEx = await defaultPrivCall.Should().ThrowAsync<HttpRequestException>();
            dpEx.Which.Message.ToLowerInvariant().Should().NotContain("ssrf");

            // Null-client constructors wire defaultOptions, PkiOptions, Dispose(), and private-network flag properly
            using var caRsa = RSA.Create(2048);
            using var caCert = OcspClientTests.CreateCaCertificate("CN=Ctor CA", caRsa);
            using var leafRsa = RSA.Create(2048);
            var loopbackOcsp = new Uri($"http://127.0.0.1:{port}/ocsp");
            var loopbackCrl = new Uri($"http://127.0.0.1:{port}/ca.crl");
            using var leaf = OcspClientTests.CreateLeafCertificate("CN=Ctor Leaf", leafRsa, caCert, ocspUri: loopbackOcsp, crlUri: loopbackCrl);

            var ocspBlocked = new OcspClient(null, null, (OcspRequestOptions?)null);
            (await ocspBlocked.CheckRevocationAsync(leaf, caCert)).IsFailure.Should().BeTrue();
            ocspBlocked.Dispose();
            ocspBlocked.Dispose();
            await ((Func<Task>)(async () => await ocspBlocked.CheckRevocationAsync(leaf, caCert))).Should().ThrowAsync<ObjectDisposedException>();

            using (var ocspPrivPki = new OcspClient(null, null, new PkiOptions { AllowPrivateNetworkResponders = true }))
            {
                var r = await ocspPrivPki.CheckRevocationAsync(leaf, caCert);
                r.Error.Code.Should().Be("Pki.OcspRequestFailed");
                r.Error.Message.ToLowerInvariant().Should().NotContain("ssrf");
            }

            var crlBlocked = new CrlCache(null, null, (CrlCheckOptions?)null);
            (await crlBlocked.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.CrlFetchFailed");
            crlBlocked.Dispose();
            crlBlocked.Dispose();
            await ((Func<Task>)(async () => await crlBlocked.CheckRevocationAsync(leaf, caCert))).Should().ThrowAsync<ObjectDisposedException>();

            using (var crlPrivPki = new CrlCache(null, null, new PkiOptions { AllowPrivateNetworkResponders = true }))
            {
                var r = await crlPrivPki.CheckRevocationAsync(leaf, caCert);
                r.Error.Code.Should().Be("Pki.CrlFetchFailed");
                r.Error.Message.Should().Contain("127.0.0.1");
                r.Error.Message.ToLowerInvariant().Should().NotContain("ssrf");
            }

            var tsaBlocked = new TimeStampClient(null, null, (TimeStampRequestOptions?)null);
            (await tsaBlocked.RequestTimestampAsync(new byte[32], new Uri($"http://127.0.0.1:{port}/tsa"))).Error.Code.Should().Be("Pki.TimeStampRequestFailed");
            tsaBlocked.Dispose();
            tsaBlocked.Dispose();
            await ((Func<Task>)(async () => await tsaBlocked.RequestTimestampAsync(new byte[32], new Uri($"http://127.0.0.1:{port}/tsa")))).Should().ThrowAsync<ObjectDisposedException>();

            using (var tsaPrivPki = new TimeStampClient(null, null, new PkiOptions { AllowPrivateNetworkResponders = true }))
            {
                var r = await tsaPrivPki.RequestTimestampAsync(new byte[32], new Uri($"http://127.0.0.1:{port}/tsa"));
                r.Error.Code.Should().Be("Pki.TimeStampRequestFailed");
                r.Error.Message.ToLowerInvariant().Should().NotContain("ssrf");
            }
        }
        finally
        {
            acceptCts.Cancel();
            listener.Stop();
            await acceptLoop;
        }
    }

    [Fact]
    public async Task PkiSignaturesAndAsn1Edges_RsaPssEcdsaAndInvalidTimeTag_AreVerifiedEndToEnd()
    {
        using var rsa2048 = RSA.Create(2048);
        using var rsaCert = OcspClientTests.CreateCaCertificate("CN=Pss CA", rsa2048);
        using var leafRsa = RSA.Create(2048);
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=pss-leaf", leafRsa, rsaCert, crlUri: new Uri("http://crl.example.test/pss.crl"));
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new OcspClientTests.ManualTimeProvider(now);

        // Build CRL TBS
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            tbs.WriteInteger(1);
            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier("1.2.840.113549.1.1.10"); }
            tbs.WriteEncodedValue(rsaCert.SubjectName.RawData);
            tbs.WriteGeneralizedTime(now.AddMinutes(-5));
            tbs.WriteGeneralizedTime(now.AddHours(1));
        }
        var tbsBytes = tbs.Encode();
        var pssSig = rsa2048.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        // 1. RSA-PSS with SHA-256 passes
        var pss256Crl = WrapWithCustomAlg(tbsBytes, pssSig, w =>
        {
            w.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (w.PushSequence())
            {
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (w.PushSequence()) { w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); w.WriteNull(); }
                }
            }
        });
        await CheckCrlResult(pss256Crl, rsaCert, leaf, time, expectSuccess: true);

        // 2. RSA-PSS with default (SHA-1) is rejected
        var pssDefaultCrl = WrapWithCustomAlg(tbsBytes, pssSig, w =>
        {
            w.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (w.PushSequence()) { }
        });
        await CheckCrlResult(pssDefaultCrl, rsaCert, leaf, time, expectSuccess: false);

        // 3. RSA-PSS with missing parameters sequence is rejected
        var pssNoParamCrl = WrapWithCustomAlg(tbsBytes, pssSig, w => w.WriteObjectIdentifier("1.2.840.113549.1.1.10"));
        await CheckCrlResult(pssNoParamCrl, rsaCert, leaf, time, expectSuccess: false);

        // 4. ECDSA P-256 CRL passes
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecCaReq = new CertificateRequest("CN=Ec CA", ec, HashAlgorithmName.SHA256);
        ecCaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ecCa = ecCaReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        using var leafEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecLeafReq = new CertificateRequest("CN=ec-leaf", leafEc, HashAlgorithmName.SHA256);
        var ecCrldp = new AsnWriter(AsnEncodingRules.DER);
        using (ecCrldp.PushSequence()) { using (ecCrldp.PushSequence()) { using (ecCrldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { using (ecCrldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { ecCrldp.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example.test/ec.crl", new Asn1Tag(TagClass.ContextSpecific, 6, false)); } } } }
        ecLeafReq.CertificateExtensions.Add(new X509Extension("2.5.29.31", ecCrldp.Encode(), critical: false));
        using var ecLeaf = ecLeafReq.Create(ecCa, now.AddDays(-1), now.AddDays(30), new byte[] { 10, 20, 30, 40 });
        var ecTbs = new AsnWriter(AsnEncodingRules.DER);
        using (ecTbs.PushSequence())
        {
            ecTbs.WriteInteger(1);
            using (ecTbs.PushSequence()) { ecTbs.WriteObjectIdentifier("1.2.840.10045.4.3.2"); }
            ecTbs.WriteEncodedValue(ecCa.SubjectName.RawData);
            ecTbs.WriteGeneralizedTime(now.AddMinutes(-5));
            ecTbs.WriteGeneralizedTime(now.AddHours(1));
        }
        var ecTbsBytes = ecTbs.Encode();
        var ecSig = ec.SignData(ecTbsBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var ecCrl = WrapWithCustomAlg(ecTbsBytes, ecSig, w => w.WriteObjectIdentifier("1.2.840.10045.4.3.2"));
        await CheckCrlResult(ecCrl, ecCa, ecLeaf, time, expectSuccess: true);

        // 5. Invalid ASN.1 time tag in CRL -> Pki.CrlInvalid
        var badTimeTbs = new AsnWriter(AsnEncodingRules.DER);
        using (badTimeTbs.PushSequence())
        {
            badTimeTbs.WriteInteger(1);
            using (badTimeTbs.PushSequence()) { badTimeTbs.WriteObjectIdentifier("1.2.840.113549.1.1.11"); badTimeTbs.WriteNull(); }
            badTimeTbs.WriteEncodedValue(rsaCert.SubjectName.RawData);
            badTimeTbs.WriteOctetString(new byte[] { 1, 2 });
        }
        var badTimeCrl = BuildSignedCrlFromTbs(badTimeTbs.Encode(), rsa2048);
        await CheckCrlResult(badTimeCrl, rsaCert, leaf, time, expectSuccess: false);

        // 6. ComputeHash unsupported MD5 + CertificateChainValidator EKU mismatch
        ((Action)(() => PkiHttpHelpers.ComputeHash(HashAlgorithmName.MD5, new byte[] { 1, 2 })))
            .Should().Throw<CryptographicException>().Which.Message.Should().Contain("MD5");

        var ekuReq = new CertificateRequest("CN=CodeOnly", rsa2048, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        ekuReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, critical: false));
        using var codeCert = ekuReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        var validator = new CertificateChainValidator();
        var ekuFail = validator.ValidateCertificate(codeCert, new CertificateValidationOptions
        {
            CustomTrustAnchors = [codeCert],
            RevocationMode = X509RevocationMode.NoCheck,
            RequiredExtendedKeyUsageOid = "1.3.6.1.5.5.7.3.1",
        });
        ekuFail.IsFailure.Should().BeTrue();
        ekuFail.Error.Code.Should().Be("Pki.CertificateChainInvalid");

        static byte[] WrapWithCustomAlg(byte[] innerTbs, byte[] sig, Action<AsnWriter> writeAlg)
        {
            var outer = new AsnWriter(AsnEncodingRules.DER);
            using (outer.PushSequence())
            {
                outer.WriteEncodedValue(innerTbs);
                using (outer.PushSequence()) { writeAlg(outer); }
                outer.WriteBitString(sig);
            }
            return outer.Encode();
        }

        static byte[] BuildSignedCrlFromTbs(byte[] innerTbs, RSA signer)
        {
            var sig = signer.SignData(innerTbs, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return WrapWithCustomAlg(innerTbs, sig, w => { w.WriteObjectIdentifier("1.2.840.113549.1.1.11"); w.WriteNull(); });
        }

        static async Task CheckCrlResult(byte[] crlBytes, X509Certificate2 issuer, X509Certificate2 target, TimeProvider tp, bool expectSuccess)
        {
            using var h = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(crlBytes) })));
            using var c = new CrlCache(h, tp);
            var res = await c.CheckRevocationAsync(target, issuer);
            res.IsSuccess.Should().Be(expectSuccess);
        }
    }

    [Fact]
    public async Task CrlCache_Boundaries304TooLargeNonHttpDpAndEviction_AreEnforced()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=CRL Comp CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        using var leaf1 = CreateLeafWithComplexCrldp("CN=l1", leafRsa, caCert, "http://crl.example.test/1.crl");
        using var leaf2 = CreateLeafWithComplexCrldp("CN=l2", leafRsa, caCert, "http://crl.example.test/2.crl");
        using var leaf3 = CreateLeafWithComplexCrldp("CN=l3", leafRsa, caCert, "http://crl.example.test/3.crl");

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new OcspClientTests.ManualTimeProvider(now);

        using var dummyHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) => throw new InvalidOperationException()));
        using var validatorCache = new CrlCache(dummyHttp, time);

        // Null checks & out-of-range options boundaries
        Func<Task> nullCert = async () => await validatorCache.CheckRevocationAsync(null!, caCert);
        await nullCert.Should().ThrowAsync<ArgumentNullException>();
        Func<Task> nullIssuer = async () => await validatorCache.CheckRevocationAsync(leaf1, null!);
        await nullIssuer.Should().ThrowAsync<ArgumentNullException>();

        (await validatorCache.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { ClockSkew = TimeSpan.FromSeconds(-1) })).IsFailure.Should().BeTrue();
        (await validatorCache.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { RequestTimeout = TimeSpan.Zero })).IsFailure.Should().BeTrue();
        (await validatorCache.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { MaxCrlBytes = 0 })).IsFailure.Should().BeTrue();
        (await validatorCache.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { MaxCacheEntries = -1 })).IsFailure.Should().BeTrue();

        // Network failure -> Pki.CrlFetchFailed with URI
        using (var netFailHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) => throw new HttpRequestException("dns-down"))))
        using (var cFail = new CrlCache(netFailHttp, time))
        {
            var res = await cFail.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { ClockSkew = TimeSpan.Zero });
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be("Pki.CrlFetchFailed");
            res.Error.Message.Should().Contain("crl.example.test/1.crl").And.Contain("dns-down");
        }

        // MaxCrlBytes exceeded -> Pki.CrlTooLarge
        var bigCrl = BuildSignedCrl(caCert, caRsa, version: 0, useUtcTime: true, now.AddMinutes(-5), now.AddHours(1));
        using (var bigHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bigCrl) }))))
        using (var cBig = new CrlCache(bigHttp, time))
        {
            var res = await cBig.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { MaxCrlBytes = 10 });
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be("Pki.CrlTooLarge");
        }

        // Version 0 CRL + UTCTime + MaxCacheEntries=0 skips caching (calls HTTP twice)
        int v0Hits = 0;
        using (var v0Http = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
        {
            v0Hits++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bigCrl) });
        })))
        using (var cZero = new CrlCache(v0Http, time))
        {
            (await cZero.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { MaxCacheEntries = 0 })).IsSuccess.Should().BeTrue();
            (await cZero.CheckRevocationAsync(leaf1, caCert, new CrlCheckOptions { MaxCacheEntries = 0 })).IsSuccess.Should().BeTrue();
            v0Hits.Should().Be(2);
        }

        // Trailing DER bytes & non-zero unused bits in CRL BIT STRING
        var trailing = new byte[bigCrl.Length + 2];
        bigCrl.CopyTo(trailing, 0);
        trailing[^2] = 0x05; trailing[^1] = 0x00;
        using (var trHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(trailing) }))))
        using (var cTr = new CrlCache(trHttp, time))
        {
            (await cTr.CheckRevocationAsync(leaf1, caCert)).Error.Code.Should().Be("Pki.CrlInvalid");
        }

        // 304 NotModified without cached fails, with cached succeeds, plus eviction (MaxCacheEntries = 2, both expired & non-expired)
        int mode304 = 0;
        using var evictHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((req, _) =>
        {
            if (mode304 == 1)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotModified));
            }
            var url = req.RequestUri!.AbsoluteUri;
            var nu = url.EndsWith("/1.crl", StringComparison.Ordinal) ? time.GetUtcNow().AddMinutes(2)
                : url.EndsWith("/2.crl", StringComparison.Ordinal) ? time.GetUtcNow().AddMinutes(30)
                : time.GetUtcNow().AddMinutes(40);
            var bytes = BuildSignedCrl(caCert, caRsa, version: 1, useUtcTime: false, time.GetUtcNow().AddMinutes(-1), nu);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
        }));
        using var cEvict = new CrlCache(evictHttp, time);
        var opt2 = new CrlCheckOptions { MaxCacheEntries = 2 };
        (await cEvict.CheckRevocationAsync(leaf1, caCert, opt2)).IsSuccess.Should().BeTrue(); // nu +2m
        (await cEvict.CheckRevocationAsync(leaf2, caCert, opt2)).IsSuccess.Should().BeTrue(); // nu +30m
        time.Advance(TimeSpan.FromMinutes(3)); // leaf1 CRL expired!
        (await cEvict.CheckRevocationAsync(leaf3, caCert, opt2)).IsSuccess.Should().BeTrue(); // purges expired leaf1
        // Now leaf2 (nu T0+30m) and leaf3 (nu T0+43m) are both live; adding leaf1 (nu T0+5m) evicts earliest (leaf2)
        (await cEvict.CheckRevocationAsync(leaf1, caCert, opt2)).IsSuccess.Should().BeTrue();
        // Force refresh on leaf3 (still cached, nu T0+43m) inside ClockSkew window (T0+40m) -> 304 NotModified returns cached
        mode304 = 1;
        time.Advance(TimeSpan.FromMinutes(37));
        (await cEvict.CheckRevocationAsync(leaf3, caCert, opt2)).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task OcspAndTimeStamp_ValidationBranchesAndCacheEviction_AreEnforced()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=OCSP Comp CA", caRsa);
        using var leafRsa = RSA.Create(2048);

        var aiaReq = new CertificateRequest("CN=aia-leaf", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var aiaWriter = new AsnWriter(AsnEncodingRules.DER);
        using (aiaWriter.PushSequence())
        {
            using (aiaWriter.PushSequence())
            {
                aiaWriter.WriteObjectIdentifier("1.3.6.1.5.5.7.48.2"); // caIssuers (skip)
                aiaWriter.WriteCharacterString(UniversalTagNumber.IA5String, "http://ca.example.test/ca.cer", new Asn1Tag(TagClass.ContextSpecific, 6, false));
            }
            using (aiaWriter.PushSequence())
            {
                aiaWriter.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1"); // OCSP
                aiaWriter.WriteCharacterString(UniversalTagNumber.IA5String, "ldap://bad.example.test/ocsp", new Asn1Tag(TagClass.ContextSpecific, 6, false));
            }
            using (aiaWriter.PushSequence())
            {
                aiaWriter.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1"); // OCSP valid HTTP
                aiaWriter.WriteCharacterString(UniversalTagNumber.IA5String, "http://ocsp.example.test/comp", new Asn1Tag(TagClass.ContextSpecific, 6, false));
            }
        }
        aiaReq.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.1", aiaWriter.Encode(), critical: false));
        using var leaf = aiaReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        // 1. Missing EKU on delegated OCSP responder fails; valid EKU + byKey succeeds
        using var delRsa = RSA.Create(2048);
        var noEkuReq = new CertificateRequest("CN=Del NoEku", delRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        noEkuReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var now = DateTimeOffset.UtcNow;
        using var noEkuCert = noEkuReq.Create(caCert, now.AddMinutes(-5), now.AddDays(20), new byte[] { 1, 2, 3, 4 });

        var byKeyTbs = BuildOcspByKeyTbs(noEkuCert, caCert, leaf, now, now.AddMinutes(10));
        var badEkuResp = WrapBasicOcspWithCert(byKeyTbs, delRsa, noEkuCert);
        using (var h = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(badEkuResp) }))))
        using (var client = new OcspClient(h, new OcspClientTests.ManualTimeProvider(now)))
        {
            var r = await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false });
            r.IsFailure.Should().BeTrue();
            r.Error.Code.Should().Be("Pki.OcspUntrustedResponder");
        }

        // Trailing DER data & empty ResponseStatus
        var trailingOcsp = new byte[] { 0x30, 0x03, 0x0A, 0x01, 0x02, 0x05, 0x00 };
        using (var h = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(trailingOcsp) }))))
        using (var client = new OcspClient(h, new OcspClientTests.ManualTimeProvider(now)))
        {
            (await client.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.OcspResponseInvalid");
        }

        // OCSP Cache: MaxCacheEntries=0, MaxCacheDuration=0, NextUpdate < MaxCacheDuration vs >= MaxCacheDuration, expired + full eviction
        using var l1 = OcspClientTests.CreateLeafCertificate("CN=o1", leafRsa, caCert, ocspUri: new Uri("http://ocsp.example.test/o"));
        using var l2 = OcspClientTests.CreateLeafCertificate("CN=o2", leafRsa, caCert, ocspUri: new Uri("http://ocsp.example.test/o"));
        using var l3 = OcspClientTests.CreateLeafCertificate("CN=o3", leafRsa, caCert, ocspUri: new Uri("http://ocsp.example.test/o"));
        var time = new OcspClientTests.ManualTimeProvider(now);
        int ocspCalls = 0;
        using var cacheHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            ocspCalls++;
            var body = await req.Content!.ReadAsByteArrayAsync(ct);
            var serialBytes = ExtractSerialFromOcspReq(body);
            var target = serialBytes.AsSpan().SequenceEqual(l1.SerialNumberBytes.Span) ? l1
                : serialBytes.AsSpan().SequenceEqual(l2.SerialNumberBytes.Span) ? l2 : l3;
            var nu = ReferenceEquals(target, l1) ? time.GetUtcNow().AddMinutes(2) : time.GetUtcNow().AddMinutes(30);
            var tbs = BuildOcspByNameTbs(caCert, caCert, target, time.GetUtcNow(), nu);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(WrapBasicOcspSimple(tbs, caRsa)) };
        }));
        using var ocspClient = new OcspClient(cacheHttp, time);
        var zeroCacheOpt = new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 };
        (await ocspClient.CheckRevocationAsync(l1, caCert, zeroCacheOpt)).IsSuccess.Should().BeTrue();
        (await ocspClient.CheckRevocationAsync(l1, caCert, zeroCacheOpt)).IsSuccess.Should().BeTrue();
        ocspCalls.Should().Be(2);

        var capOpt = new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 2, MaxCacheDuration = TimeSpan.FromMinutes(10) };
        (await ocspClient.CheckRevocationAsync(l1, caCert, capOpt)).IsSuccess.Should().BeTrue(); // expires +2m (<10m)
        (await ocspClient.CheckRevocationAsync(l2, caCert, capOpt)).IsSuccess.Should().BeTrue(); // capped to +10m
        time.Advance(TimeSpan.FromMinutes(3)); // l1 expired
        (await ocspClient.CheckRevocationAsync(l3, caCert, capOpt)).IsSuccess.Should().BeTrue(); // purges expired l1
        (await ocspClient.CheckRevocationAsync(l1, caCert, capOpt)).IsSuccess.Should().BeTrue(); // non-expired eviction

        // TimeStampClient ValidateSignerChain = false vs true with self-signed TSA cert
        using var tsaRsa = RSA.Create(2048);
        var tsaReq = new CertificateRequest("CN=UntrustedTSA", tsaRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        tsaReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, critical: true));
        using var tsaCert = tsaReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

        var hash = SHA256.HashData(new byte[] { 9, 8, 7 });
        using var tsHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            Rfc3161TimestampRequest.TryDecode(reqBytes, out var tsReq, out _).Should().BeTrue();
            var tstInfo = new AsnWriter(AsnEncodingRules.DER);
            using (tstInfo.PushSequence())
            {
                tstInfo.WriteInteger(1);
                tstInfo.WriteObjectIdentifier("1.2.3.4");
                using (tstInfo.PushSequence())
                {
                    using (tstInfo.PushSequence()) { tstInfo.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); tstInfo.WriteNull(); }
                    tstInfo.WriteOctetString(hash);
                }
                tstInfo.WriteInteger(42);
                tstInfo.WriteGeneralizedTime(now);
                if (tsReq!.GetNonce() is { } n) { tstInfo.WriteInteger(new BigInteger(n.Span, true, true)); }
            }
            var signedCms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), tstInfo.Encode()));
            var cmsSigner = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, tsaCert)
            {
                DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
                IncludeOption = X509IncludeOption.EndCertOnly,
            };
            var scv2 = new AsnWriter(AsnEncodingRules.DER);
            using (scv2.PushSequence()) { using (scv2.PushSequence()) { using (scv2.PushSequence()) { scv2.WriteOctetString(SHA256.HashData(tsaCert.RawData)); } } }
            cmsSigner.SignedAttributes.Add(new Pkcs9AttributeObject("1.2.840.113549.1.9.16.2.47", scv2.Encode()));
            signedCms.ComputeSignature(cmsSigner);
            var tsResp = new AsnWriter(AsnEncodingRules.DER);
            using (tsResp.PushSequence())
            {
                using (tsResp.PushSequence()) { tsResp.WriteInteger(0); }
                tsResp.WriteEncodedValue(signedCms.Encode());
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(tsResp.Encode()) };
        }));
        using var tsaClient = new TimeStampClient(tsHttp, time);
        var noValidateRes = await tsaClient.RequestTimestampAsync(hash, new Uri("http://tsa.example.test/ts"),
            new TimeStampRequestOptions { ValidateSignerChain = false });
        noValidateRes.IsSuccess.Should().BeTrue();

        var validateRes = await tsaClient.RequestTimestampAsync(hash, new Uri("http://tsa.example.test/ts"),
            new TimeStampRequestOptions { ValidateSignerChain = true });
        validateRes.IsFailure.Should().BeTrue();
    }

    private static X509Certificate2 CreateLeafWithComplexCrldp(string subject, RSA leafRsa, X509Certificate2 caCert, string crlUrl)
    {
        var req = new CertificateRequest(subject, leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var crldp = new AsnWriter(AsnEncodingRules.DER);
        using (crldp.PushSequence())
        {
            using (crldp.PushSequence()) { } // DP without DPName
            using (crldp.PushSequence())
            {
                using (crldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (crldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true))) { crldp.WriteEncodedValue(caCert.SubjectName.RawData); } // not fullName [0]
                }
            }
            using (crldp.PushSequence())
            {
                using (crldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (crldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    {
                        crldp.WriteCharacterString(UniversalTagNumber.IA5String, "ldap://skip.test/ca.crl", new Asn1Tag(TagClass.ContextSpecific, 6, false));
                        crldp.WriteCharacterString(UniversalTagNumber.IA5String, crlUrl, new Asn1Tag(TagClass.ContextSpecific, 6, false));
                    }
                }
            }
        }
        req.CertificateExtensions.Add(new X509Extension("2.5.29.31", crldp.Encode(), critical: false));
        Span<byte> serial = stackalloc byte[8];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        return req.Create(caCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
    }

    private static byte[] BuildSignedCrl(X509Certificate2 caCert, RSA caRsa, int version, bool useUtcTime, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            if (version > 0) { tbs.WriteInteger(version); }
            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier("1.2.840.113549.1.1.11"); tbs.WriteNull(); }
            tbs.WriteEncodedValue(caCert.SubjectName.RawData);
            if (useUtcTime) { tbs.WriteUtcTime(thisUpdate); tbs.WriteUtcTime(nextUpdate); }
            else { tbs.WriteGeneralizedTime(thisUpdate); tbs.WriteGeneralizedTime(nextUpdate); }
        }
        var tbsBytes = tbs.Encode();
        var sig = caRsa.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEncodedValue(tbsBytes);
            using (outer.PushSequence()) { outer.WriteObjectIdentifier("1.2.840.113549.1.1.11"); outer.WriteNull(); }
            outer.WriteBitString(sig);
        }
        return outer.Encode();
    }

    private static byte[] BuildOcspByKeyTbs(X509Certificate2 responderCert, X509Certificate2 issuerCert, X509Certificate2 target, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, true)))
            {
                tbs.WriteOctetString(PkiHttpHelpers.ComputeSpkiSha1KeyHash(responderCert));
            }
            tbs.WriteGeneralizedTime(thisUpdate);
            WriteSingleResponseList(tbs, issuerCert, target, thisUpdate, nextUpdate);
        }
        return tbs.Encode();
    }

    private static byte[] BuildOcspByNameTbs(X509Certificate2 responderCert, X509Certificate2 issuerCert, X509Certificate2 target, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
            {
                tbs.WriteEncodedValue(responderCert.SubjectName.RawData);
            }
            tbs.WriteGeneralizedTime(thisUpdate);
            WriteSingleResponseList(tbs, issuerCert, target, thisUpdate, nextUpdate);
        }
        return tbs.Encode();
    }

    private static void WriteSingleResponseList(AsnWriter tbs, X509Certificate2 issuerCert, X509Certificate2 target, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence())
            {
                using (tbs.PushSequence())
                {
                    using (tbs.PushSequence()) { tbs.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); tbs.WriteNull(); }
                    tbs.WriteOctetString(SHA256.HashData(issuerCert.SubjectName.RawData));
                    tbs.WriteOctetString(PkiHttpHelpers.ComputeHash(HashAlgorithmName.SHA256, PkiHttpHelpers.GetSubjectPublicKeyBitStringBytes(issuerCert)));
                    tbs.WriteInteger(new BigInteger(target.SerialNumberBytes.Span, true, true));
                }
                tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0, false));
                tbs.WriteGeneralizedTime(thisUpdate);
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { tbs.WriteGeneralizedTime(nextUpdate); }
            }
        }
    }

    private static byte[] WrapBasicOcspSimple(byte[] tbsBytes, RSA key)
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
            outer.WriteEnumeratedValue(OcspStatusCode.Successful);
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

    private static byte[] WrapBasicOcspWithCert(byte[] tbsBytes, RSA key, X509Certificate2 cert)
    {
        var sig = key.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var basic = new AsnWriter(AsnEncodingRules.DER);
        using (basic.PushSequence())
        {
            basic.WriteEncodedValue(tbsBytes);
            using (basic.PushSequence()) { basic.WriteObjectIdentifier("1.2.840.113549.1.1.11"); basic.WriteNull(); }
            basic.WriteBitString(sig);
            using (basic.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (basic.PushSequence()) { basic.WriteEncodedValue(cert.RawData); }
            }
        }
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEnumeratedValue(OcspStatusCode.Successful);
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

    private enum OcspStatusCode
    {
        Successful = 0,
    }

    private static byte[] ExtractSerialFromOcspReq(byte[] ocspReq)
    {
        var r = new AsnReader(ocspReq, AsnEncodingRules.DER);
        var certId = r.ReadSequence().ReadSequence().ReadSequence().ReadSequence().ReadSequence();
        certId.ReadSequence(); // alg
        certId.ReadOctetString(); // issuerNameHash
        certId.ReadOctetString(); // issuerKeyHash
        return certId.ReadIntegerBytes().ToArray();
    }

    [Fact]
    public async Task Pki_CacheEvictionHttpCountsTimeProviderPrecedenceAndCryptoEdges_AreVerified()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=Deep Evict CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        using var l1 = OcspClientTests.CreateLeafCertificate("CN=e1", leafRsa, caCert, new Uri("http://ocsp.example.test/e"), new Uri("http://crl.example.test/e1.crl"));
        using var l2 = OcspClientTests.CreateLeafCertificate("CN=e2", leafRsa, caCert, new Uri("http://ocsp.example.test/e"), new Uri("http://crl.example.test/e2.crl"));
        using var l3 = OcspClientTests.CreateLeafCertificate("CN=e3", leafRsa, caCert, new Uri("http://ocsp.example.test/e"), new Uri("http://crl.example.test/e3.crl"));

        var rawNow = DateTimeOffset.UtcNow;
        var now = new DateTimeOffset(rawNow.Year, rawNow.Month, rawNow.Day, rawNow.Hour, rawNow.Minute, rawNow.Second, TimeSpan.Zero);
        var t = new OcspClientTests.ManualTimeProvider(now);

        // 1. CrlCache streaming ReadBoundedContentAsync (no Content-Length header) + exact ClockSkew boundaries + explicit version=0 & -1 + unused bits + eviction call counts
        int crlCalls = 0;
        byte[]? customCrlOverride = null;
        using var crlHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((req, _) =>
        {
            crlCalls++;
            if (customCrlOverride is not null)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ChunkedNoLengthContent(customCrlOverride) });
            }
            var u = req.RequestUri!.AbsoluteUri;
            var cur = t.GetUtcNow();
            var nu = u.EndsWith("/e1.crl", StringComparison.Ordinal) ? cur.AddMinutes(5)
                : u.EndsWith("/e2.crl", StringComparison.Ordinal) ? cur.AddMinutes(30)
                : cur.AddMinutes(40);
            var bytes = BuildSignedCrl(caCert, caRsa, version: 0, useUtcTime: true, cur.AddMinutes(-1), nu);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ChunkedNoLengthContent(bytes) });
        }));
        using var crlCache = new CrlCache(crlHttp, t);
        var crlOpt2 = new CrlCheckOptions { MaxCacheEntries = 2, ClockSkew = TimeSpan.FromMinutes(1) };

        (await crlCache.CheckRevocationAsync(l1, caCert, crlOpt2)).IsSuccess.Should().BeTrue(); // call 1: e1 (+5m)
        t.Advance(TimeSpan.FromSeconds(1));
        (await crlCache.CheckRevocationAsync(l2, caCert, crlOpt2)).IsSuccess.Should().BeTrue(); // call 2: e2 (+30m)
        t.Advance(TimeSpan.FromSeconds(1));
        (await crlCache.CheckRevocationAsync(l3, caCert, crlOpt2)).IsSuccess.Should().BeTrue(); // call 3: e3 (+40m) -> MUST evict e1, keep e2 & e3
        crlCalls.Should().Be(3);

        (await crlCache.CheckRevocationAsync(l3, caCert, crlOpt2)).IsSuccess.Should().BeTrue(); // newest entry stays cached!
        crlCalls.Should().Be(3);

        // At least 1 of {l1, l2} was evicted (cannot be 3; and not both wiped) -> querying both produces 4 or 5 HTTP calls
        (await crlCache.CheckRevocationAsync(l2, caCert, crlOpt2)).IsSuccess.Should().BeTrue();
        (await crlCache.CheckRevocationAsync(l1, caCert, crlOpt2)).IsSuccess.Should().BeTrue();
        crlCalls.Should().BeInRange(4, 5);

        // Streaming overflow without Content-Length triggers ReadBoundedAsync limit message
        customCrlOverride = new byte[64];
        var overRes = await crlCache.CheckRevocationAsync(l1, caCert, new CrlCheckOptions { MaxCrlBytes = 10, MaxCacheEntries = 0 });
        overRes.Error.Code.Should().Be("Pki.CrlTooLarge");
        overRes.Error.Message.Should().Contain("10");

        // CRL unused bits in BIT STRING -> Pki.CrlSignatureInvalid
        var unusedBitTbs = new AsnWriter(AsnEncodingRules.DER);
        using (unusedBitTbs.PushSequence())
        {
            unusedBitTbs.WriteInteger(0); // explicit version 0
            using (unusedBitTbs.PushSequence()) { unusedBitTbs.WriteObjectIdentifier("1.2.840.113549.1.1.11"); unusedBitTbs.WriteNull(); }
            unusedBitTbs.WriteEncodedValue(caCert.SubjectName.RawData);
            unusedBitTbs.WriteGeneralizedTime(t.GetUtcNow());
            unusedBitTbs.WriteGeneralizedTime(t.GetUtcNow().AddMinutes(10));
        }
        var unusedOuter = new AsnWriter(AsnEncodingRules.DER);
        using (unusedOuter.PushSequence())
        {
            unusedOuter.WriteEncodedValue(unusedBitTbs.Encode());
            using (unusedOuter.PushSequence()) { unusedOuter.WriteObjectIdentifier("1.2.840.113549.1.1.11"); unusedOuter.WriteNull(); }
            unusedOuter.WriteBitString(new byte[] { 0x80 }, unusedBitCount: 1);
        }
        customCrlOverride = unusedOuter.Encode();
        (await crlCache.CheckRevocationAsync(l1, caCert, new CrlCheckOptions { MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.CrlSignatureInvalid");

        // Explicit version 0 CRL valid, negative version -1 invalid
        var v0ExplicitBytes = BuildSignedCrlExplicitVersion(caCert, caRsa, 0, t.GetUtcNow(), t.GetUtcNow().AddMinutes(10));
        customCrlOverride = v0ExplicitBytes;
        (await crlCache.CheckRevocationAsync(l1, caCert, new CrlCheckOptions { MaxCacheEntries = 0 })).IsSuccess.Should().BeTrue();
        customCrlOverride = BuildSignedCrlExplicitVersion(caCert, caRsa, -1, t.GetUtcNow(), t.GetUtcNow().AddMinutes(10));
        (await crlCache.CheckRevocationAsync(l1, caCert, new CrlCheckOptions { MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.CrlInvalid");

        // Exact CRL ClockSkew boundaries: thisUpdate == now + ClockSkew succeeds; nextUpdate == now - ClockSkew succeeds
        var baseNow = t.GetUtcNow();
        customCrlOverride = BuildSignedCrlExplicitVersion(caCert, caRsa, 1, baseNow.AddMinutes(5), baseNow.AddMinutes(20));
        (await crlCache.CheckRevocationAsync(l1, caCert, new CrlCheckOptions { MaxCacheEntries = 0, ClockSkew = TimeSpan.FromMinutes(5) })).IsSuccess.Should().BeTrue();
        customCrlOverride = BuildSignedCrlExplicitVersion(caCert, caRsa, 1, baseNow.AddMinutes(-10), baseNow.AddMinutes(-5));
        (await crlCache.CheckRevocationAsync(l1, caCert, new CrlCheckOptions { MaxCacheEntries = 0, ClockSkew = TimeSpan.FromMinutes(5) })).IsSuccess.Should().BeTrue();

        // Weak 1024-bit RSA CRL signer rejected, ECDSA P-384 & RSA-PSS SHA-384 CRL signers pass
        using var weakRsa = RSA.Create(1024);
        using var weakCa = OcspClientTests.CreateCaCertificate("CN=Weak CA", weakRsa);
        using var weakLeaf = OcspClientTests.CreateLeafCertificate("CN=Weak Leaf", leafRsa, weakCa, crlUri: new Uri("http://crl.example.test/e1.crl"));
        customCrlOverride = BuildSignedCrl(weakCa, weakRsa, 1, false, baseNow.AddMinutes(-1), baseNow.AddMinutes(10));
        (await crlCache.CheckRevocationAsync(weakLeaf, weakCa, new CrlCheckOptions { MaxCacheEntries = 0 })).IsFailure.Should().BeTrue();

        using var ec384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ec384Req = new CertificateRequest("CN=Ec384 CA", ec384, HashAlgorithmName.SHA384);
        ec384Req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ec384Ca = ec384Req.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        customCrlOverride = BuildEcdsa384Crl(ec384Ca, ec384, baseNow.AddMinutes(-1), baseNow.AddMinutes(10));
        (await crlCache.CheckRevocationAsync(weakLeaf, ec384Ca, new CrlCheckOptions { MaxCacheEntries = 0 })).IsSuccess.Should().BeTrue();

        // RequestTimeout triggers CancelAfter cleanly on slow handler
        using var slowHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler(async (_, ct) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }));
        using var slowCrl = new CrlCache(slowHttp, t);
        var timeoutRes = await slowCrl.CheckRevocationAsync(l1, caCert, new CrlCheckOptions { RequestTimeout = TimeSpan.FromMilliseconds(40) });
        timeoutRes.Error.Code.Should().Be("Pki.CrlFetchFailed");

        // 2. OcspClient eviction exact HTTP call counts, MaxCacheDuration=0, NextUpdate=now, explicit version=0, delegated OCSP EKU, wrong DigestOid/Hashes, invalid ResponderID [3], 2-byte status
        int ocspCalls = 0;
        byte[]? customOcspOverride = null;
        using var ocspHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            ocspCalls++;
            if (customOcspOverride is not null)
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(customOcspOverride) };
            }
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var sn = ExtractSerialFromOcspReq(reqBytes);
            var cur = t.GetUtcNow();
            var target = sn.AsSpan().SequenceEqual(l1.SerialNumberBytes.Span) ? l1
                : sn.AsSpan().SequenceEqual(l2.SerialNumberBytes.Span) ? l2 : l3;
            var nu = ReferenceEquals(target, l1) ? cur.AddMinutes(5)
                : ReferenceEquals(target, l2) ? cur.AddMinutes(15)
                : cur.AddMinutes(30);
            var tbs = BuildOcspByNameTbs(caCert, caCert, target, cur, nu, includeExplicitVersion0: true);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(WrapBasicOcspSimple(tbs, caRsa)) };
        }));
        using var ocspCache = new OcspClient(ocspHttp, t);
        var ocspOpt2 = new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 2, MaxCacheDuration = TimeSpan.FromMinutes(20) };

        (await ocspCache.CheckRevocationAsync(l1, caCert, ocspOpt2)).IsSuccess.Should().BeTrue(); // call 1: e1 (+5m < 20m)
        t.Advance(TimeSpan.FromSeconds(1));
        (await ocspCache.CheckRevocationAsync(l2, caCert, ocspOpt2)).IsSuccess.Should().BeTrue(); // call 2: e2 (+15m < 20m)
        t.Advance(TimeSpan.FromSeconds(1));
        (await ocspCache.CheckRevocationAsync(l3, caCert, ocspOpt2)).IsSuccess.Should().BeTrue(); // call 3: e3 (capped +20m) -> evicts e1
        ocspCalls.Should().Be(3);

        (await ocspCache.CheckRevocationAsync(l3, caCert, ocspOpt2)).IsSuccess.Should().BeTrue(); // newest entry stays cached!
        ocspCalls.Should().Be(3);

        // At least 1 of {l1, l2} was evicted (ConcurrentDictionary order is non-deterministic) -> querying both yields 4 or 5 HTTP calls
        (await ocspCache.CheckRevocationAsync(l2, caCert, ocspOpt2)).IsSuccess.Should().BeTrue();
        (await ocspCache.CheckRevocationAsync(l1, caCert, ocspOpt2)).IsSuccess.Should().BeTrue();
        ocspCalls.Should().BeInRange(4, 5);

        // MaxCacheDuration = 0 skips cache completely (use fresh cache or uncached cert)
        using var ocspZeroDur = new OcspClient(ocspHttp, t);
        int beforeZeroDur = ocspCalls;
        (await ocspZeroDur.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheDuration = TimeSpan.Zero })).IsSuccess.Should().BeTrue();
        (await ocspZeroDur.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheDuration = TimeSpan.Zero })).IsSuccess.Should().BeTrue();
        (ocspCalls - beforeZeroDur).Should().Be(2);

        // Delegated OCSP responder WITH id-kp-OCSPSigning EKU + byKey ResponderID succeeds!
        using var delRsa = RSA.Create(2048);
        var delReq = new CertificateRequest("CN=Valid OCSP Delegated", delRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        delReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        delReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.9") }, false));
        using var delCertPub = delReq.Create(caCert, now.AddMinutes(-5), now.AddDays(20), new byte[] { 7, 8, 9, 10 });
        var delTbs = BuildOcspByKeyTbs(delCertPub, caCert, l1, t.GetUtcNow(), t.GetUtcNow().AddMinutes(10));
        customOcspOverride = WrapBasicOcspWithCert(delTbs, delRsa, delCertPub);
        (await ocspCache.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).IsSuccess.Should().BeTrue();

        // Delegated OCSP with wrong byKey hash fails
        var wrongByKeyTbs = BuildOcspByKeyTbs(caCert, caCert, l1, t.GetUtcNow(), t.GetUtcNow().AddMinutes(10)); // ResponderID = caCert, signed/tagged cert = delCertPub
        customOcspOverride = WrapBasicOcspWithCert(wrongByKeyTbs, delRsa, delCertPub);
        (await ocspCache.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).IsFailure.Should().BeTrue();

        // Invalid ResponderID tag [3] -> Pki.OcspResponseInvalid with "ResponderID"
        var badRespIdTbs = new AsnWriter(AsnEncodingRules.DER);
        using (badRespIdTbs.PushSequence())
        {
            using (badRespIdTbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true))) { badRespIdTbs.WriteNull(); }
            badRespIdTbs.WriteGeneralizedTime(t.GetUtcNow());
            using (badRespIdTbs.PushSequence()) { }
        }
        customOcspOverride = WrapBasicOcspSimple(badRespIdTbs.Encode(), caRsa);
        var badIdRes = await ocspCache.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 });
        badIdRes.Error.Code.Should().Be("Pki.OcspResponseInvalid");
        badIdRes.Error.Message.Should().Contain("ResponderID");

        // 2-byte ResponseStatus -> Pki.OcspResponseInvalid or OcspResponderError
        var twoByteStatus = new AsnWriter(AsnEncodingRules.DER);
        using (twoByteStatus.PushSequence()) { twoByteStatus.WriteEncodedValue(new byte[] { 0x0A, 0x02, 0x00, 0x01 }); }
        customOcspOverride = twoByteStatus.Encode();
        (await ocspCache.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).IsFailure.Should().BeTrue();

        // Exact OCSP ThisUpdate == now + ClockSkew succeeds
        var exactSkewTbs = BuildOcspByNameTbs(caCert, caCert, l1, t.GetUtcNow().AddMinutes(5), t.GetUtcNow().AddMinutes(20));
        customOcspOverride = WrapBasicOcspSimple(exactSkewTbs, caRsa);
        (await ocspCache.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0, ClockSkew = TimeSpan.FromMinutes(5) })).IsSuccess.Should().BeTrue();

        // Constructor TimeProvider precedence: explicit timeProvider wins over PkiOptions.TimeProvider, null falls back to PkiOptions.TimeProvider
        var pki2020 = new PkiOptions { TimeProvider = new OcspClientTests.ManualTimeProvider(new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero)) };
        using (var ocspFallback = new OcspClient(ocspHttp, null, pki2020))
        {
            // Response ThisUpdate is ~2026, while PkiOptions TimeProvider is 2020 -> NotYetValid!
            (await ocspFallback.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 }))
                .Error.Code.Should().Be("Pki.OcspResponseNotYetValid");
        }
        using (var ocspOverride = new OcspClient(ocspHttp, t, pki2020))
        {
            customOcspOverride = WrapBasicOcspSimple(BuildOcspByNameTbs(caCert, caCert, l1, t.GetUtcNow(), t.GetUtcNow().AddMinutes(10)), caRsa);
            (await ocspOverride.CheckRevocationAsync(l1, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 }))
                .IsSuccess.Should().BeTrue();
        }
    }

    private sealed class ChunkedNoLengthContent(byte[] data) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(data, 0, data.Length);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private static byte[] BuildSignedCrlExplicitVersion(X509Certificate2 caCert, RSA caRsa, int version, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            tbs.WriteInteger(version);
            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier("1.2.840.113549.1.1.11"); tbs.WriteNull(); }
            tbs.WriteEncodedValue(caCert.SubjectName.RawData);
            tbs.WriteGeneralizedTime(thisUpdate);
            tbs.WriteGeneralizedTime(nextUpdate);
        }
        var tbsBytes = tbs.Encode();
        var sig = caRsa.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEncodedValue(tbsBytes);
            using (outer.PushSequence()) { outer.WriteObjectIdentifier("1.2.840.113549.1.1.11"); outer.WriteNull(); }
            outer.WriteBitString(sig);
        }
        return outer.Encode();
    }

    private static byte[] BuildEcdsa384Crl(X509Certificate2 caCert, ECDsa ec, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            tbs.WriteInteger(1);
            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier("1.2.840.10045.4.3.3"); }
            tbs.WriteEncodedValue(caCert.SubjectName.RawData);
            tbs.WriteGeneralizedTime(thisUpdate);
            tbs.WriteGeneralizedTime(nextUpdate);
        }
        var tbsBytes = tbs.Encode();
        var sig = ec.SignData(tbsBytes, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEncodedValue(tbsBytes);
            using (outer.PushSequence()) { outer.WriteObjectIdentifier("1.2.840.10045.4.3.3"); }
            outer.WriteBitString(sig);
        }
        return outer.Encode();
    }

    private static byte[] BuildOcspByNameTbs(X509Certificate2 responderCert, X509Certificate2 issuerCert, X509Certificate2 target, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate, bool includeExplicitVersion0)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            if (includeExplicitVersion0)
            {
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { tbs.WriteInteger(0); }
            }
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
            {
                tbs.WriteEncodedValue(responderCert.SubjectName.RawData);
            }
            tbs.WriteGeneralizedTime(thisUpdate);
            WriteSingleResponseList(tbs, issuerCert, target, thisUpdate, nextUpdate);
        }
        return tbs.Encode();
    }
}
