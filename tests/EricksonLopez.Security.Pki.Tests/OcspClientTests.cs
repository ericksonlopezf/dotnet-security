// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class OcspClientTests
{
    private const string OidOcspBasic = "1.3.6.1.5.5.7.48.1.1";
    private const string OidOcspNonce = "1.3.6.1.5.5.7.48.1.2";
    private const string OidEkuOcspSigning = "1.3.6.1.5.5.7.3.9";
    private const string OidAia = "1.3.6.1.5.5.7.1.1";
    private const string OidOcspAccess = "1.3.6.1.5.5.7.48.1";

    [Fact]
    public async Task CheckRevocationAsync_ValidCaSignedResponse_ReturnsValidAndCaches()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = CreateCaCertificate("CN=Test Root CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        var responderUri = new Uri("http://ocsp.example.test/status");
        using var leafCert = CreateLeafCertificate("CN=leaf.example.test", leafRsa, caCert, ocspUri: responderUri);

        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var timeProvider = new ManualTimeProvider(now);

        var callCount = 0;
        using var handler = new DelegateHttpMessageHandler(async (req, ct) =>
        {
            callCount++;
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequest(reqBytes);
            var respBytes = BuildBasicOcspResponse(
                issuerCert: caCert,
                signerCert: caCert,
                signerKey: caRsa,
                embeddedSignerCert: null,
                digestOid: parsedReq.DigestOid,
                issuerNameHash: parsedReq.IssuerNameHash,
                issuerKeyHash: parsedReq.IssuerKeyHash,
                serialBytes: parsedReq.SerialBytes,
                status: CertificateRevocationStatus.Valid,
                thisUpdate: now.AddMinutes(-1),
                nextUpdate: now.AddMinutes(30),
                nonce: parsedReq.Nonce);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(respBytes),
            };
        });

        using var httpClient = new HttpClient(handler);
        using var client = new OcspClient(httpClient, timeProvider);

        var first = await client.CheckRevocationAsync(leafCert, caCert);
        first.IsSuccess.Should().BeTrue();
        first.Value.Status.Should().Be(CertificateRevocationStatus.Valid);
        first.Value.FromCache.Should().BeFalse();
        first.Value.ResponderUri.Should().Be(responderUri);
        callCount.Should().Be(1);

        // Cached hit within validity
        var second = await client.CheckRevocationAsync(leafCert, caCert);
        second.IsSuccess.Should().BeTrue();
        second.Value.Status.Should().Be(CertificateRevocationStatus.Valid);
        second.Value.FromCache.Should().BeTrue();
        callCount.Should().Be(1);

        // Expires after nextUpdate -> hits responder again
        timeProvider.Advance(TimeSpan.FromMinutes(35));
        var third = await client.CheckRevocationAsync(leafCert, caCert);
        third.IsSuccess.Should().BeTrue();
        third.Value.FromCache.Should().BeFalse();
        callCount.Should().Be(2);
    }

    [Fact]
    public async Task CheckRevocationAsync_DelegatedResponderWithEku_ReturnsRevokedStatus()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = CreateCaCertificate("CN=Delegated CA", caRsa);
        using var ocspRsa = RSA.Create(2048);
        using var ocspCert = CreateDelegatedOcspCertificate("CN=Delegated OCSP", ocspRsa, caCert);
        using var leafRsa = RSA.Create(2048);
        var responderUri = new Uri("https://ocsp.example.test/check");
        using var leafCert = CreateLeafCertificate("CN=revoked.example.test", leafRsa, caCert, ocspUri: responderUri);

        var now = DateTimeOffset.UtcNow;
        var revTime = now.AddHours(-2);

        using var handler = new DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequest(reqBytes);
            var respBytes = BuildBasicOcspResponse(
                issuerCert: caCert,
                signerCert: ocspCert,
                signerKey: ocspRsa,
                embeddedSignerCert: ocspCert,
                digestOid: parsedReq.DigestOid,
                issuerNameHash: parsedReq.IssuerNameHash,
                issuerKeyHash: parsedReq.IssuerKeyHash,
                serialBytes: parsedReq.SerialBytes,
                status: CertificateRevocationStatus.Revoked,
                thisUpdate: now.AddMinutes(-1),
                nextUpdate: now.AddMinutes(10),
                nonce: parsedReq.Nonce,
                revocationTime: revTime,
                revocationReason: 1);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(respBytes),
            };
        });

        using var httpClient = new HttpClient(handler);
        using var client = new OcspClient(httpClient);

        var result = await client.CheckRevocationAsync(leafCert, caCert);
        result.IsSuccess.Should().BeTrue();
        result.Value.Status.Should().Be(CertificateRevocationStatus.Revoked);
        result.Value.RevocationReason.Should().Be(1);
    }

    [Fact]
    public async Task CheckRevocationAsync_NonceMismatch_ReturnsUnauthorizedError()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = CreateCaCertificate("CN=Nonce CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        var responderUri = new Uri("http://ocsp.example.test/replay");
        using var leafCert = CreateLeafCertificate("CN=leaf.example.test", leafRsa, caCert, ocspUri: responderUri);

        var now = DateTimeOffset.UtcNow;
        using var handler = new DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequest(reqBytes);
            var replayedNonce = new byte[16];
            var respBytes = BuildBasicOcspResponse(
                caCert,
                caCert,
                caRsa,
                null,
                parsedReq.DigestOid,
                parsedReq.IssuerNameHash,
                parsedReq.IssuerKeyHash,
                parsedReq.SerialBytes,
                CertificateRevocationStatus.Valid,
                now.AddMinutes(-1),
                now.AddMinutes(10),
                replayedNonce);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(respBytes),
            };
        });

        using var httpClient = new HttpClient(handler);
        using var client = new OcspClient(httpClient);

        var result = await client.CheckRevocationAsync(leafCert, caCert);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.OcspNonceMismatch");
    }

    [Fact]
    public async Task CheckRevocationAsync_ForgedSignature_ReturnsSignatureInvalidError()
    {
        using var caRsa = RSA.Create(2048);
        using var rogueRsa = RSA.Create(2048);
        using var caCert = CreateCaCertificate("CN=Real CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        var responderUri = new Uri("http://ocsp.example.test/forged");
        using var leafCert = CreateLeafCertificate("CN=leaf.example.test", leafRsa, caCert, ocspUri: responderUri);

        var now = DateTimeOffset.UtcNow;
        using var handler = new DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequest(reqBytes);
            var respBytes = BuildBasicOcspResponse(
                caCert,
                caCert,
                rogueRsa, // Signed with rogue private key!
                null,
                parsedReq.DigestOid,
                parsedReq.IssuerNameHash,
                parsedReq.IssuerKeyHash,
                parsedReq.SerialBytes,
                CertificateRevocationStatus.Valid,
                now.AddMinutes(-1),
                now.AddMinutes(10),
                parsedReq.Nonce);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(respBytes),
            };
        });

        using var httpClient = new HttpClient(handler);
        using var client = new OcspClient(httpClient);

        var result = await client.CheckRevocationAsync(leafCert, caCert);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.OcspSignatureInvalid");
    }

    [Fact]
    public async Task CheckRevocationAsync_StaleResponse_ReturnsStaleError()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = CreateCaCertificate("CN=Stale CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        var responderUri = new Uri("http://ocsp.example.test/stale");
        using var leafCert = CreateLeafCertificate("CN=leaf.example.test", leafRsa, caCert, ocspUri: responderUri);

        var now = DateTimeOffset.UtcNow;
        using var handler = new DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            var parsedReq = ReadOcspRequest(reqBytes);
            var respBytes = BuildBasicOcspResponse(
                caCert,
                caCert,
                caRsa,
                null,
                parsedReq.DigestOid,
                parsedReq.IssuerNameHash,
                parsedReq.IssuerKeyHash,
                parsedReq.SerialBytes,
                CertificateRevocationStatus.Valid,
                now.AddHours(-3),
                now.AddHours(-1),
                parsedReq.Nonce);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(respBytes),
            };
        });

        using var httpClient = new HttpClient(handler);
        using var client = new OcspClient(httpClient);

        var result = await client.CheckRevocationAsync(leafCert, caCert);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.OcspResponseStale");
    }

    [Fact]
    public async Task CheckRevocationAsync_NonHttpUri_ReturnsInvalidResponderUriError()
    {
        using var caRsa = RSA.Create(2048);
        using var caCert = CreateCaCertificate("CN=URI CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        using var leafCert = CreateLeafCertificate("CN=leaf.example.test", leafRsa, caCert);

        using var client = new OcspClient();
        var result = await client.CheckRevocationAsync(
            leafCert,
            caCert,
            new OcspRequestOptions { ResponderUri = new Uri("file:///etc/passwd") });

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Pki.InvalidResponderUri");
    }

    [Fact]
    public void AddSecurityPki_ConfigureCallback_RegistersAllPkiServices()
    {
        var services = new ServiceCollection();
        services.AddSecurityPki(opt =>
        {
            opt.AllowPrivateNetworkResponders = false;
            opt.Ocsp.RequireNonce = true;
        });

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<ICertificateChainValidator>().Should().NotBeNull();
        provider.GetRequiredService<IOcspClient>().Should().NotBeNull();
        provider.GetRequiredService<ICrlCache>().Should().NotBeNull();
        provider.GetRequiredService<ITimeStampClient>().Should().NotBeNull();
    }

    internal static X509Certificate2 CreateCaCertificate(string subject, RSA rsa)
    {
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
    }

    internal static X509Certificate2 CreateDelegatedOcspCertificate(string subject, RSA rsa, X509Certificate2 issuer)
    {
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(OidEkuOcspSigning) }, false));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        return req.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), serial);
    }

    internal static X509Certificate2 CreateLeafCertificate(string subject, RSA rsa, X509Certificate2 issuer, Uri? ocspUri = null, Uri? crlUri = null)
    {
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));

        if (ocspUri is not null)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(OidOcspAccess);
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, ocspUri.AbsoluteUri, new Asn1Tag(TagClass.ContextSpecific, 6, false));
                }
            }

            req.CertificateExtensions.Add(new X509Extension(OidAia, writer.Encode(), false));
        }

        if (crlUri is not null)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    {
                        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        {
                            writer.WriteCharacterString(UniversalTagNumber.IA5String, crlUri.AbsoluteUri, new Asn1Tag(TagClass.ContextSpecific, 6, false));
                        }
                    }
                }
            }

            req.CertificateExtensions.Add(new X509Extension("2.5.29.31", writer.Encode(), false));
        }

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        return req.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
    }

    private static (string DigestOid, byte[] IssuerNameHash, byte[] IssuerKeyHash, byte[] SerialBytes, byte[]? Nonce) ReadOcspRequest(byte[] der)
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

    private static byte[] BuildBasicOcspResponse(
        X509Certificate2 issuerCert,
        X509Certificate2 signerCert,
        RSA signerKey,
        X509Certificate2? embeddedSignerCert,
        string digestOid,
        byte[] issuerNameHash,
        byte[] issuerKeyHash,
        byte[] serialBytes,
        CertificateRevocationStatus status,
        DateTimeOffset thisUpdate,
        DateTimeOffset? nextUpdate,
        byte[]? nonce,
        DateTimeOffset? revocationTime = null,
        int? revocationReason = null)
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

                    if (status == CertificateRevocationStatus.Valid)
                    {
                        tbsWriter.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0, false));
                    }
                    else if (status == CertificateRevocationStatus.Revoked)
                    {
                        using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
                        {
                            tbsWriter.WriteGeneralizedTime(revocationTime ?? thisUpdate);
                            if (revocationReason.HasValue)
                            {
                                using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                                {
                                    tbsWriter.WriteEnumeratedValue((TestCrlReason)revocationReason.Value);
                                }
                            }
                        }
                    }
                    else
                    {
                        tbsWriter.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 2, false));
                    }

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
            if (embeddedSignerCert is not null)
            {
                using (basicWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (basicWriter.PushSequence())
                    {
                        basicWriter.WriteEncodedValue(embeddedSignerCert.RawData);
                    }
                }
            }
        }

        var outer = new AsnWriter(AsnEncodingRules.DER);
        using (outer.PushSequence())
        {
            outer.WriteEnumeratedValue(TestOcspResponseStatus.Successful);
            using (outer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (outer.PushSequence())
                {
                    outer.WriteObjectIdentifier(OidOcspBasic);
                    outer.WriteOctetString(basicWriter.Encode());
                }
            }
        }

        return outer.Encode();
    }

    internal sealed class DelegateHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }

    private enum TestOcspResponseStatus
    {
        Successful = 0,
    }

    private enum TestCrlReason
    {
        Unspecified = 0,
        KeyCompromise = 1,
    }

    internal sealed class ManualTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
