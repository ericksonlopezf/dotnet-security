// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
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
using Xunit;

public sealed class PkiHighYieldMutationTests
{
    [Fact]
    public async Task PkiClients_ConstructorOptionsTimeProviderAndSsrfDefaults_AreAllHonored()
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
                    using var c = await listener.AcceptTcpClientAsync(acceptCts.Token).ConfigureAwait(false);
                    c.Close();
                }
                catch
                {
                    break;
                }
            }
        });

        try
        {
            using var caRsa = RSA.Create(2048);
            using var caCert = OcspClientTests.CreateCaCertificate("CN=HighYield CA", caRsa);
            using var leafRsa = RSA.Create(2048);
            var loopbackOcsp = new Uri($"http://127.0.0.1:{port}/ocsp");
            var loopbackCrl = new Uri($"http://127.0.0.1:{port}/ca.crl");
            var loopbackTsa = new Uri($"http://127.0.0.1:{port}/tsa");
            using var leaf = OcspClientTests.CreateLeafCertificate("CN=HY Leaf", leafRsa, caCert, loopbackOcsp, loopbackCrl);

            // 1. Default constructors block 127.0.0.1 via SSRF guard; defaultOptions.AllowPrivateNetworkResponders=true bypasses SSRF
            using (var c = new OcspClient(null, null, new OcspRequestOptions { AllowPrivateNetworkResponders = false }))
            {
                var r = await c.CheckRevocationAsync(leaf, caCert);
                r.Error.Message.ToLowerInvariant().Should().Contain("ssrf");
            }
            using (var c = new OcspClient(null, null, new OcspRequestOptions { AllowPrivateNetworkResponders = true }))
            {
                var r = await c.CheckRevocationAsync(leaf, caCert);
                r.Error.Code.Should().Be("Pki.OcspRequestFailed");
                r.Error.Message.ToLowerInvariant().Should().NotContain("ssrf");
            }
            using (var c = new CrlCache(null, null, new CrlCheckOptions { AllowPrivateNetworkResponders = false }))
            {
                var r = await c.CheckRevocationAsync(leaf, caCert);
                r.Error.Message.ToLowerInvariant().Should().Contain("ssrf");
            }
            using (var c = new CrlCache(null, null, new CrlCheckOptions { AllowPrivateNetworkResponders = true }))
            {
                var r = await c.CheckRevocationAsync(leaf, caCert);
                r.Error.Code.Should().Be("Pki.CrlFetchFailed");
                r.Error.Message.ToLowerInvariant().Should().NotContain("ssrf");
            }
            using (var c = new TimeStampClient(null, null, new TimeStampRequestOptions { AllowPrivateNetworkResponders = false }))
            {
                var r = await c.RequestTimestampAsync(new byte[32], loopbackTsa);
                r.Error.Message.ToLowerInvariant().Should().Contain("ssrf");
            }
            using (var c = new TimeStampClient(null, null, new TimeStampRequestOptions { AllowPrivateNetworkResponders = true }))
            {
                var r = await c.RequestTimestampAsync(new byte[32], loopbackTsa);
                r.Error.Code.Should().Be("Pki.TimeStampRequestFailed");
                r.Error.Message.ToLowerInvariant().Should().NotContain("ssrf");
            }

            // 2. TimeProvider precedence in CrlCache and TimeStampClient (PkiOptions.TimeProvider fallback vs explicit override)
            var now = DateTimeOffset.UtcNow;
            var old2020 = new OcspClientTests.ManualTimeProvider(new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero));
            var validNow = new OcspClientTests.ManualTimeProvider(now);

            var crlBytes = BuildRsaCrl(caCert, caRsa, "1.2.840.113549.1.1.11", HashAlgorithmName.SHA256, now.AddMinutes(-5), now.AddMinutes(30));
            using var crlMock = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(crlBytes) })));

            using (var crlFallback = new CrlCache(crlMock, null, new PkiOptions { TimeProvider = old2020 }))
            {
                (await crlFallback.CheckRevocationAsync(leaf, caCert)).Error.Code.Should().Be("Pki.CrlNotYetValid");
            }
            using (var crlOverride = new CrlCache(crlMock, validNow, new PkiOptions { TimeProvider = old2020 }))
            {
                (await crlOverride.CheckRevocationAsync(leaf, caCert)).IsSuccess.Should().BeTrue();
            }

            // defaultOptions passed to CrlCache constructor takes effect when per-call options=null (MaxCacheEntries=0)
            int crlDefaultCalls = 0;
            using var crlCountMock = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            {
                crlDefaultCalls++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(crlBytes) });
            }));
            using (var crlNoCache = new CrlCache(crlCountMock, validNow, new CrlCheckOptions { MaxCacheEntries = 0 }))
            {
                (await crlNoCache.CheckRevocationAsync(leaf, caCert)).IsSuccess.Should().BeTrue();
                (await crlNoCache.CheckRevocationAsync(leaf, caCert)).IsSuccess.Should().BeTrue();
                crlDefaultCalls.Should().Be(2);
            }

            // TimeStampClient constructor TimeProvider precedence + defaultOptions.ValidateSignerChain
            using var tsaRsa = RSA.Create(2048);
            var tsaReq = new CertificateRequest("CN=TSA 2026", tsaRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            tsaReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.8") }, true));
            using var tsaCert = tsaReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
            var hash = SHA256.HashData("ts"u8);

            using var tsMock = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
            {
                var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
                Rfc3161TimestampRequest.TryDecode(reqBytes, out var tsReq, out _).Should().BeTrue();
                var tst = new AsnWriter(AsnEncodingRules.DER);
                using (tst.PushSequence())
                {
                    tst.WriteInteger(1);
                    tst.WriteObjectIdentifier("1.2.3.4");
                    using (tst.PushSequence())
                    {
                        using (tst.PushSequence()) { tst.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); tst.WriteNull(); }
                        tst.WriteOctetString(hash);
                    }
                    tst.WriteInteger(7);
                    tst.WriteGeneralizedTime(now);
                    if (tsReq!.GetNonce() is { } n) { tst.WriteInteger(new BigInteger(n.Span, true, true)); }
                }
                var cms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), tst.Encode()));
                var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, tsaCert)
                {
                    DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
                    IncludeOption = X509IncludeOption.EndCertOnly,
                };
                var scv2 = new AsnWriter(AsnEncodingRules.DER);
                using (scv2.PushSequence()) { using (scv2.PushSequence()) { using (scv2.PushSequence()) { scv2.WriteOctetString(SHA256.HashData(tsaCert.RawData)); } } }
                signer.SignedAttributes.Add(new Pkcs9AttributeObject("1.2.840.113549.1.9.16.2.47", scv2.Encode()));
                cms.ComputeSignature(signer);

                var resp = new AsnWriter(AsnEncodingRules.DER);
                using (resp.PushSequence()) { using (resp.PushSequence()) { resp.WriteInteger(0); } resp.WriteEncodedValue(cms.Encode()); }
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(resp.Encode()) };
            }));

            using (var tsDefaultFail = new TimeStampClient(tsMock, validNow))
            {
                // Default TimeStampRequestOptions has ValidateSignerChain = true -> untrusted self-signed TSA fails!
                (await tsDefaultFail.RequestTimestampAsync(hash, new Uri("https://tsa.test/1"))).IsFailure.Should().BeTrue();
            }
            using (var tsDefaultAllow = new TimeStampClient(tsMock, validNow, new TimeStampRequestOptions { ValidateSignerChain = false }))
            {
                (await tsDefaultAllow.RequestTimestampAsync(hash, new Uri("https://tsa.test/2"))).IsSuccess.Should().BeTrue();
            }
            using (var tsFallback2020 = new TimeStampClient(tsMock, null, new PkiOptions { TimeProvider = old2020, TimeStamp = new TimeStampRequestOptions { CustomTrustAnchors = [tsaCert], ValidateSignerChain = true } }))
            {
                (await tsFallback2020.RequestTimestampAsync(hash, new Uri("https://tsa.test/3"))).IsFailure.Should().BeTrue();
            }
            using (var tsOverride2026 = new TimeStampClient(tsMock, validNow, new PkiOptions { TimeProvider = old2020, TimeStamp = new TimeStampRequestOptions { CustomTrustAnchors = [tsaCert], ValidateSignerChain = true } }))
            {
                (await tsOverride2026.RequestTimestampAsync(hash, new Uri("https://tsa.test/4"))).IsSuccess.Should().BeTrue();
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
    public async Task PkiHelpersAndCrl_ExactSizesAlgorithmsSerialsAndPssFailures_AreVerified()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=Alg CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        using var leaf = OcspClientTests.CreateLeafCertificate("CN=alg-leaf", leafRsa, caCert, crlUri: new Uri("http://crl.example.test/alg.crl"));
        var now = DateTimeOffset.UtcNow;
        var time = new OcspClientTests.ManualTimeProvider(now);

        // 1. RSA-384 & RSA-512 CRLs + exact MaxCrlBytes boundary (chunked stream)
        var crl384 = BuildRsaCrl(caCert, caRsa, "1.2.840.113549.1.1.12", HashAlgorithmName.SHA384, now.AddMinutes(-5), now.AddMinutes(30));
        using (var h = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new NoLengthStreamContent(crl384) }))))
        using (var c = new CrlCache(h, time))
        {
            (await c.CheckRevocationAsync(leaf, caCert, new CrlCheckOptions { MaxCrlBytes = crl384.Length })).IsSuccess.Should().BeTrue();
        }

        var crl512 = BuildRsaCrl(caCert, caRsa, "1.2.840.113549.1.1.13", HashAlgorithmName.SHA512, now.AddMinutes(-5), now.AddMinutes(30));
        await AssertCrlAsync(crl512, caCert, leaf, time, expectSuccess: true);

        // 2. ComputeHash SHA384/SHA512 + ECDSA P-521 SHA-512 CRL + revoked serials {0x00} & {0x80, 0x01}
        PkiHttpHelpers.ComputeHash(HashAlgorithmName.SHA384, "abc"u8).Should().Equal(SHA384.HashData("abc"u8));
        PkiHttpHelpers.ComputeHash(HashAlgorithmName.SHA512, "abc"u8).Should().Equal(SHA512.HashData("abc"u8));
        using var ec521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var ecReq = new CertificateRequest("CN=Ec521 CA", ec521, HashAlgorithmName.SHA512);
        ecReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ec521Ca = ecReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        using var ecLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecLeafReq = new CertificateRequest("CN=ec521-leaf", ecLeafKey, HashAlgorithmName.SHA256);
        var crldp = new AsnWriter(AsnEncodingRules.DER);
        using (crldp.PushSequence()) { using (crldp.PushSequence()) { using (crldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { using (crldp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { crldp.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example.test/521.crl", new Asn1Tag(TagClass.ContextSpecific, 6, false)); } } } }
        ecLeafReq.CertificateExtensions.Add(new X509Extension("2.5.29.31", crldp.Encode(), false));
        using var ecLeaf = ecLeafReq.Create(ec521Ca, now.AddDays(-1), now.AddDays(30), new byte[] { 0x80, 0x01 });

        var crlEc512Tbs = BuildCrlTbs(ec521Ca, "1.2.840.10045.4.3.4", now.AddMinutes(-5), now.AddMinutes(30));
        var crlEc512Sig = ec521.SignData(crlEc512Tbs, HashAlgorithmName.SHA512, DSASignatureFormat.Rfc3279DerSequence);
        await AssertCrlAsync(WrapAlgBytes(crlEc512Tbs, crlEc512Sig, w => w.WriteObjectIdentifier("1.2.840.10045.4.3.4")), ec521Ca, ecLeaf, time, expectSuccess: true);

        // 3. RSA-PSS SHA-384 passes; explicit RSA-PSS SHA-1, wrong [1] tag, empty [0] sequence fail
        var pssTbs = BuildCrlTbs(caCert, "1.2.840.113549.1.1.10", now.AddMinutes(-5), now.AddMinutes(30));
        var pss384Sig = caRsa.SignData(pssTbs, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
        var pss384Crl = WrapAlgBytes(pssTbs, pss384Sig, w =>
        {
            w.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (w.PushSequence())
            {
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (w.PushSequence()) { w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.2"); w.WriteNull(); }
                }
            }
        });
        await AssertCrlAsync(pss384Crl, caCert, leaf, time, expectSuccess: true);

        var pssSha1Sig = caRsa.SignData(pssTbs, HashAlgorithmName.SHA1, RSASignaturePadding.Pss);
        var pssSha1Crl = WrapAlgBytes(pssTbs, pssSha1Sig, w =>
        {
            w.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (w.PushSequence())
            {
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (w.PushSequence()) { w.WriteObjectIdentifier("1.3.14.3.2.26"); w.WriteNull(); }
                }
            }
        });
        await AssertCrlFailCodeAsync(pssSha1Crl, caCert, leaf, time, "Pki.CrlSignatureInvalid");

        var pssWrongTagCrl = WrapAlgBytes(pssTbs, pss384Sig, w =>
        {
            w.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (w.PushSequence()) { using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true))) { w.WriteNull(); } }
        });
        await AssertCrlFailCodeAsync(pssWrongTagCrl, caCert, leaf, time, "Pki.CrlSignatureInvalid");

        var pssEmptyTag0Crl = WrapAlgBytes(pssTbs, pss384Sig, w =>
        {
            w.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (w.PushSequence()) { using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { } }
        });
        await AssertCrlFailCodeAsync(pssEmptyTag0Crl, caCert, leaf, time, "Pki.CrlSignatureInvalid");

        // 4. CRL with revoked serials {0x00} and {0x80, 0x05} kills serial trimming & unsigned BigInteger mutants
        var hsReq = new CertificateRequest("CN=high-serial", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var hsDp = new AsnWriter(AsnEncodingRules.DER);
        using (hsDp.PushSequence()) { using (hsDp.PushSequence()) { using (hsDp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { using (hsDp.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { hsDp.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example.test/rev.crl", new Asn1Tag(TagClass.ContextSpecific, 6, false)); } } } }
        hsReq.CertificateExtensions.Add(new X509Extension("2.5.29.31", hsDp.Encode(), false));
        using var highSerialLeaf = hsReq.Create(caCert, now.AddDays(-1), now.AddDays(30), new byte[] { 0x80, 0x05 });
        var revTbs = new AsnWriter(AsnEncodingRules.DER);
        using (revTbs.PushSequence())
        {
            revTbs.WriteInteger(1);
            using (revTbs.PushSequence()) { revTbs.WriteObjectIdentifier("1.2.840.113549.1.1.11"); revTbs.WriteNull(); }
            revTbs.WriteEncodedValue(caCert.SubjectName.RawData);
            revTbs.WriteGeneralizedTime(now.AddMinutes(-5));
            revTbs.WriteGeneralizedTime(now.AddMinutes(30));
            using (revTbs.PushSequence())
            {
                using (revTbs.PushSequence())
                {
                    revTbs.WriteInteger(0);
                    revTbs.WriteGeneralizedTime(now.AddMinutes(-2));
                }
                using (revTbs.PushSequence())
                {
                    revTbs.WriteInteger(new BigInteger(highSerialLeaf.SerialNumberBytes.Span, isUnsigned: true, isBigEndian: true));
                    revTbs.WriteGeneralizedTime(now.AddMinutes(-2));
                }
            }
        }
        var revTbsBytes = revTbs.Encode();
        var revSig = caRsa.SignData(revTbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var revCrl = WrapAlgBytes(revTbsBytes, revSig, w => { w.WriteObjectIdentifier("1.2.840.113549.1.1.11"); w.WriteNull(); });
        using (var revH = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(revCrl) }))))
        using (var revC = new CrlCache(revH, time))
        {
            var revRes = await revC.CheckRevocationAsync(highSerialLeaf, caCert);
            revRes.IsSuccess.Should().BeTrue();
            revRes.Value.Status.Should().Be(CertificateRevocationStatus.Revoked);
        }

        static async Task AssertCrlFailCodeAsync(byte[] bytes, X509Certificate2 issuer, X509Certificate2 target, TimeProvider tp, string code)
        {
            using var h = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) })));
            using var c = new CrlCache(h, tp);
            var res = await c.CheckRevocationAsync(target, issuer);
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be(code);
        }

        static async Task AssertCrlAsync(byte[] bytes, X509Certificate2 issuer, X509Certificate2 target, TimeProvider tp, bool expectSuccess)
        {
            using var h = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) })));
            using var c = new CrlCache(h, tp);
            (await c.CheckRevocationAsync(target, issuer)).IsSuccess.Should().Be(expectSuccess);
        }
    }

    [Fact]
    public async Task OcspClient_RequestFormatNoncesCertIdsDelegatedEkuAndExpiredPurge_KillMutants()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=OCSP HY CA", caRsa);
        using var leafRsa = RSA.Create(2048);

        // AIA containing: 1) OCSP with [2] dNSName tag (skip), 2) invalid URL, 3) valid http://
        var aiaReq = new CertificateRequest("CN=aia-hy", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var aia = new AsnWriter(AsnEncodingRules.DER);
        using (aia.PushSequence())
        {
            using (aia.PushSequence()) { aia.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1"); aia.WriteCharacterString(UniversalTagNumber.IA5String, "ocsp.invalid", new Asn1Tag(TagClass.ContextSpecific, 2, false)); }
            using (aia.PushSequence()) { aia.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1"); aia.WriteCharacterString(UniversalTagNumber.IA5String, ":::bad", new Asn1Tag(TagClass.ContextSpecific, 6, false)); }
            using (aia.PushSequence()) { aia.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1"); aia.WriteCharacterString(UniversalTagNumber.IA5String, "http://ocsp.example.test/hy", new Asn1Tag(TagClass.ContextSpecific, 6, false)); }
        }
        aiaReq.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.1", aia.Encode(), false));
        var now = DateTimeOffset.UtcNow;
        using var leaf = aiaReq.Create(caCert, now.AddDays(-1), now.AddDays(30), new byte[] { 0x80, 0x05 });

        var time = new OcspClientTests.ManualTimeProvider(now);
        byte[]? respOverride = null;
        byte[]? lastReqBytes = null;
        using var http = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            lastReqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(respOverride!) };
        }));
        using var client = new OcspClient(http, time);

        // 1. Inspect outgoing OCSPRequest DER: CertID hashAlg has explicit NULL + requestExtensions [2] present
        var okTbs = BuildSingleTbs(caCert, caCert, leaf, "2.16.840.1.101.3.4.2.1",
            SHA256.HashData(caCert.SubjectName.RawData),
            PkiHttpHelpers.ComputeHash(HashAlgorithmName.SHA256, PkiHttpHelpers.GetSubjectPublicKeyBitStringBytes(caCert)),
            now, now.AddMinutes(10), extraExtOid: null, extraNonce: null);
        respOverride = WrapBasic(okTbs, caRsa, certs: null);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).IsSuccess.Should().BeTrue();

        var reqReader = new AsnReader(lastReqBytes!, AsnEncodingRules.DER);
        var tbsReq = reqReader.ReadSequence().ReadSequence();
        var reqList = tbsReq.ReadSequence();
        var firstCertId = reqList.ReadSequence().ReadSequence();
        var hashAlgSeq = firstCertId.ReadSequence();
        hashAlgSeq.ReadObjectIdentifier().Should().Be("2.16.840.1.101.3.4.2.1");
        hashAlgSeq.ReadNull(); // kills writer.WriteNull() removal

        // Verify RequireNonce = true emits requestExtensions [2] constructed tag
        _ = await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = true, MaxCacheEntries = 0 });
        var nonceTbsReq = new AsnReader(lastReqBytes!, AsnEncodingRules.DER).ReadSequence().ReadSequence();
        nonceTbsReq.ReadSequence();
        nonceTbsReq.PeekTag().Should().Be(new Asn1Tag(TagClass.ContextSpecific, 2, true)); // kills requestExtensions [2] constructed flag

        // 2. 2-byte minimal DER ResponseStatus {0x00, 0x80} WITH valid ResponseBytes -> MUST fail (kills (true ? Span[0] : -1))
        var basicInner = ExtractBasicBytes(respOverride);
        var badStatusOuter = new AsnWriter(AsnEncodingRules.DER);
        using (badStatusOuter.PushSequence())
        {
            badStatusOuter.WriteEncodedValue(new byte[] { 0x0A, 0x02, 0x00, 0x80 });
            using (badStatusOuter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (badStatusOuter.PushSequence()) { badStatusOuter.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1"); badStatusOuter.WriteOctetString(basicInner); }
            }
        }
        respOverride = badStatusOuter.Encode();
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).IsFailure.Should().BeTrue();

        // Status=0 with [1] context tag instead of [0] ResponseBytes
        var badTagOuter = new AsnWriter(AsnEncodingRules.DER);
        using (badTagOuter.PushSequence())
        {
            badTagOuter.WriteEnumeratedValue(OcspStat.Successful);
            using (badTagOuter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true))) { badTagOuter.WriteNull(); }
        }
        respOverride = badTagOuter.Encode();
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.OcspResponseInvalid");

        // 3. CertID individual mismatch tests: DigestOid, IssuerNameHash, IssuerKeyHash
        var realNameHash = SHA256.HashData(caCert.SubjectName.RawData);
        var realKeyHash = PkiHttpHelpers.ComputeHash(HashAlgorithmName.SHA256, PkiHttpHelpers.GetSubjectPublicKeyBitStringBytes(caCert));
        respOverride = WrapBasic(BuildSingleTbs(caCert, caCert, leaf, "1.3.14.3.2.26", realNameHash, realKeyHash, now, now.AddMinutes(10), null, null), caRsa, null);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.OcspCertNotFound");

        var wrongName = (byte[])realNameHash.Clone(); wrongName[0] ^= 0xFF;
        respOverride = WrapBasic(BuildSingleTbs(caCert, caCert, leaf, "2.16.840.1.101.3.4.2.1", wrongName, realKeyHash, now, now.AddMinutes(10), null, null), caRsa, null);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.OcspCertNotFound");

        var wrongKey = (byte[])realKeyHash.Clone(); wrongKey[0] ^= 0xFF;
        respOverride = WrapBasic(BuildSingleTbs(caCert, caCert, leaf, "2.16.840.1.101.3.4.2.1", realNameHash, wrongKey, now, now.AddMinutes(10), null, null), caRsa, null);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.OcspCertNotFound");

        // 4. Nonce checks with RequireNonce=true: response with non-nonce ext, wrong-length nonce ext
        respOverride = WrapBasic(BuildSingleTbs(caCert, caCert, leaf, "2.16.840.1.101.3.4.2.1", realNameHash, realKeyHash, now, now.AddMinutes(10), "1.2.3.4", new byte[] { 1, 2 }), caRsa, null);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = true, MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.OcspNonceMismatch");

        respOverride = WrapBasic(BuildSingleTbs(caCert, caCert, leaf, "2.16.840.1.101.3.4.2.1", realNameHash, realKeyHash, now, now.AddMinutes(10), null, new byte[] { 1, 2, 3, 4 }), caRsa, null);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = true, MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.OcspNonceMismatch");

        // 5. Delegated OCSP responder EKU: ServerAuth-only fails (kills ApplicationPolicy.Add(OCSPSigning)); multiple certs [leaf, validDel] skips unrelated first cert and succeeds!
        using var delRsa = RSA.Create(2048);
        var srvReq = new CertificateRequest("CN=ServerAuth Only", delRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        srvReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        srvReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var srvCert = srvReq.Create(caCert, now.AddMinutes(-5), now.AddDays(20), new byte[] { 11, 22 });
        var srvTbs = BuildSingleTbs(srvCert, caCert, leaf, "2.16.840.1.101.3.4.2.1", realNameHash, realKeyHash, now, now.AddMinutes(10), null, null);
        respOverride = WrapBasic(srvTbs, delRsa, [leaf, srvCert]);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).Error.Code.Should().Be("Pki.OcspUntrustedResponder");

        var validDelReq = new CertificateRequest("CN=Valid OCSP Del", delRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        validDelReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        validDelReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.9") }, false));
        using var validDel = validDelReq.Create(caCert, now.AddMinutes(-5), now.AddDays(20), new byte[] { 11, 23 });
        var validDelTbs = BuildSingleTbs(validDel, caCert, leaf, "2.16.840.1.101.3.4.2.1", realNameHash, realKeyHash, now, now.AddMinutes(10), null, null);
        respOverride = WrapBasic(validDelTbs, delRsa, [leaf, validDel]);
        (await client.CheckRevocationAsync(leaf, caCert, new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 0 })).IsSuccess.Should().BeTrue();

        // 6. OcspClient NextUpdate == now not cached; expired entry purged without evicting live entries
        using var l1 = OcspClientTests.CreateLeafCertificate("CN=c1", leafRsa, caCert, new Uri("http://ocsp.example.test/c"));
        using var l2 = OcspClientTests.CreateLeafCertificate("CN=c2", leafRsa, caCert, new Uri("http://ocsp.example.test/c"));
        using var l3 = OcspClientTests.CreateLeafCertificate("CN=c3", leafRsa, caCert, new Uri("http://ocsp.example.test/c"));
        using var l4 = OcspClientTests.CreateLeafCertificate("CN=c4", leafRsa, caCert, new Uri("http://ocsp.example.test/c"));
        using var l5 = OcspClientTests.CreateLeafCertificate("CN=c5", leafRsa, caCert, new Uri("http://ocsp.example.test/c"));

        int cacheHits = 0;
        using var cacheHttp = new HttpClient(new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            cacheHits++;
            var b = await req.Content!.ReadAsByteArrayAsync(ct);
            var r = new AsnReader(b, AsnEncodingRules.DER);
            var cid = r.ReadSequence().ReadSequence().ReadSequence().ReadSequence().ReadSequence();
            cid.ReadSequence(); cid.ReadOctetString(); cid.ReadOctetString();
            var sn = cid.ReadIntegerBytes().ToArray();
            var tgt = sn.AsSpan().SequenceEqual(l1.SerialNumberBytes.Span) ? l1
                : sn.AsSpan().SequenceEqual(l2.SerialNumberBytes.Span) ? l2
                : sn.AsSpan().SequenceEqual(l3.SerialNumberBytes.Span) ? l3
                : sn.AsSpan().SequenceEqual(l4.SerialNumberBytes.Span) ? l4 : l5;
            var cur = time.GetUtcNow();
            var nu = ReferenceEquals(tgt, l1) ? cur : ReferenceEquals(tgt, l2) ? cur.AddMinutes(2) : cur.AddMinutes(30);
            var t = BuildSingleTbs(caCert, caCert, tgt, "2.16.840.1.101.3.4.2.1", realNameHash, realKeyHash, cur, nu, null, null);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(WrapBasic(t, caRsa, null)) };
        }));
        using var oc = new OcspClient(cacheHttp, time);
        var opt3 = new OcspRequestOptions { RequireNonce = false, MaxCacheEntries = 3, MaxCacheDuration = TimeSpan.FromMinutes(60) };

        // NextUpdate == now (l1) is NOT cached -> calling twice does 2 HTTP calls
        (await oc.CheckRevocationAsync(l1, caCert, opt3)).IsSuccess.Should().BeTrue();
        (await oc.CheckRevocationAsync(l1, caCert, opt3)).IsSuccess.Should().BeTrue();
        cacheHits.Should().Be(2);

        // Expired entry purge test with MaxCacheEntries=3: insert l2 (+2m), l3 (+30m), l5 (+40m) -> advance +3m (l2 expired!) -> insert l4 -> l3 & l5 BOTH remain cached!
        (await oc.CheckRevocationAsync(l2, caCert, opt3)).IsSuccess.Should().BeTrue(); // 3
        (await oc.CheckRevocationAsync(l3, caCert, opt3)).IsSuccess.Should().BeTrue(); // 4
        (await oc.CheckRevocationAsync(l5, caCert, opt3)).IsSuccess.Should().BeTrue(); // 5 (cache count = 3)
        time.Advance(TimeSpan.FromMinutes(3)); // l2 expired, l3 (+27m) & l5 (+37m) live
        (await oc.CheckRevocationAsync(l4, caCert, opt3)).IsSuccess.Should().BeTrue(); // 6 (count >= 3 -> purges ONLY expired l2!)
        (await oc.CheckRevocationAsync(l3, caCert, opt3)).IsSuccess.Should().BeTrue(); // cached hit
        (await oc.CheckRevocationAsync(l5, caCert, opt3)).IsSuccess.Should().BeTrue(); // cached hit
        cacheHits.Should().Be(6);
    }

    private sealed class NoLengthStreamContent(byte[] data) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(data, 0, data.Length);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private static byte[] BuildCrlTbs(X509Certificate2 caCert, string algOid, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            tbs.WriteInteger(1);
            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier(algOid); }
            tbs.WriteEncodedValue(caCert.SubjectName.RawData);
            tbs.WriteGeneralizedTime(thisUpdate);
            tbs.WriteGeneralizedTime(nextUpdate);
        }
        return tbs.Encode();
    }

    private static byte[] BuildRsaCrl(X509Certificate2 caCert, RSA key, string oid, HashAlgorithmName hashAlg, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            tbs.WriteInteger(1);
            using (tbs.PushSequence()) { tbs.WriteObjectIdentifier(oid); tbs.WriteNull(); }
            tbs.WriteEncodedValue(caCert.SubjectName.RawData);
            tbs.WriteGeneralizedTime(thisUpdate);
            tbs.WriteGeneralizedTime(nextUpdate);
        }
        var tbsBytes = tbs.Encode();
        var sig = key.SignData(tbsBytes, hashAlg, RSASignaturePadding.Pkcs1);
        return WrapAlgBytes(tbsBytes, sig, w => { w.WriteObjectIdentifier(oid); w.WriteNull(); });
    }

    private static byte[] WrapAlgBytes(byte[] tbsBytes, byte[] sig, Action<AsnWriter> writeAlg)
    {
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEncodedValue(tbsBytes);
            using (outer.PushSequence()) { writeAlg(outer); }
            outer.WriteBitString(sig);
        }
        return outer.Encode();
    }

    private static byte[] BuildSingleTbs(
        X509Certificate2 responder, X509Certificate2 target, X509Certificate2 leaf,
        string digestOid, byte[] issuerNameHash, byte[] issuerKeyHash,
        DateTimeOffset thisUpdate, DateTimeOffset nextUpdate, string? extraExtOid, byte[]? extraNonce)
    {
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true))) { tbs.WriteEncodedValue(responder.SubjectName.RawData); }
            tbs.WriteGeneralizedTime(thisUpdate);
            using (tbs.PushSequence())
            {
                using (tbs.PushSequence())
                {
                    using (tbs.PushSequence())
                    {
                        using (tbs.PushSequence()) { tbs.WriteObjectIdentifier(digestOid); tbs.WriteNull(); }
                        tbs.WriteOctetString(issuerNameHash);
                        tbs.WriteOctetString(issuerKeyHash);
                        tbs.WriteInteger(new BigInteger(leaf.SerialNumberBytes.Span, true, true));
                    }
                    tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0, false));
                    tbs.WriteGeneralizedTime(thisUpdate);
                    using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) { tbs.WriteGeneralizedTime(nextUpdate); }
                }
            }
            if (extraExtOid is not null || extraNonce is not null)
            {
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
                {
                    using (tbs.PushSequence())
                    {
                        using (tbs.PushSequence())
                        {
                            tbs.WriteObjectIdentifier(extraExtOid ?? "1.3.6.1.5.5.7.48.1.2");
                            var extVal = new AsnWriter(AsnEncodingRules.DER);
                            extVal.WriteOctetString(extraNonce ?? []);
                            tbs.WriteOctetString(extVal.Encode());
                        }
                    }
                }
            }
        }
        return tbs.Encode();
    }

    private static byte[] WrapBasic(byte[] tbsBytes, RSA key, X509Certificate2[]? certs)
    {
        var sig = key.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var basic = new AsnWriter(AsnEncodingRules.DER);
        using (basic.PushSequence())
        {
            basic.WriteEncodedValue(tbsBytes);
            using (basic.PushSequence()) { basic.WriteObjectIdentifier("1.2.840.113549.1.1.11"); basic.WriteNull(); }
            basic.WriteBitString(sig);
            if (certs is not null)
            {
                using (basic.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (basic.PushSequence())
                    {
                        foreach (var c in certs) { basic.WriteEncodedValue(c.RawData); }
                    }
                }
            }
        }
        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEnumeratedValue(OcspStat.Successful);
            using (outer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (outer.PushSequence()) { outer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1"); outer.WriteOctetString(basic.Encode()); }
            }
        }
        return outer.Encode();
    }

    private static byte[] ExtractBasicBytes(byte[] ocspResp)
    {
        var r = new AsnReader(ocspResp, AsnEncodingRules.DER);
        var s = r.ReadSequence();
        s.ReadEnumeratedValue<OcspStat>();
        var rb = s.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)).ReadSequence();
        rb.ReadObjectIdentifier();
        return rb.ReadOctetString();
    }

    private enum OcspStat { Successful = 0 }
}
