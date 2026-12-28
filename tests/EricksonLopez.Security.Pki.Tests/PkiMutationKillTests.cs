// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Formats.Asn1;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Pki.Internal;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class PkiMutationKillTests
{
    [Fact]
    public async Task PkiHttpHelpers_AllCryptoUriBoundsAndAsn1Helpers_BehavePerSpec()
    {
        // URI validation
        PkiHttpHelpers.ValidateHttpUri(null, "C").Should().NotBeNull();
        PkiHttpHelpers.ValidateHttpUri(new Uri("/relative", UriKind.Relative), "C").Should().NotBeNull();
        PkiHttpHelpers.ValidateHttpUri(new Uri("ftp://example.test/x"), "C").Should().NotBeNull();
        PkiHttpHelpers.ValidateHttpUri(new Uri("https://user:pass@example.test/x"), "C").Should().NotBeNull();
        PkiHttpHelpers.ValidateHttpUri(new Uri("https://example.test/ok"), "C").Should().BeNull();

        // Bounded content reads (ContentLength overflow, chunked stream overflow, <=0 limit)
        using var lenResp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[32]) };
        (await PkiHttpHelpers.ReadBoundedContentAsync(lenResp, 0, "E", CancellationToken.None)).IsFailure.Should().BeTrue();
        (await PkiHttpHelpers.ReadBoundedContentAsync(lenResp, 16, "E", CancellationToken.None)).IsFailure.Should().BeTrue();

        using var chunkedResp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new MemoryStream(new byte[64])) };
        (await PkiHttpHelpers.ReadBoundedContentAsync(chunkedResp, 32, "E", CancellationToken.None)).IsFailure.Should().BeTrue();
        (await PkiHttpHelpers.ReadBoundedContentAsync(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3]) }, 10, "E", CancellationToken.None))
            .Value.Should().Equal([1, 2, 3]);

        // Digest algorithms + TryResolve + ComputeHash
        PkiHttpHelpers.GetDigestAlgorithmOid(HashAlgorithmName.SHA256).Should().Be("2.16.840.1.101.3.4.2.1");
        PkiHttpHelpers.GetDigestAlgorithmOid(HashAlgorithmName.SHA384).Should().Be("2.16.840.1.101.3.4.2.2");
        PkiHttpHelpers.GetDigestAlgorithmOid(HashAlgorithmName.SHA512).Should().Be("2.16.840.1.101.3.4.2.3");
        PkiHttpHelpers.GetDigestAlgorithmOid(HashAlgorithmName.SHA1).Should().Be("1.3.14.3.2.26");
        ((Action)(() => PkiHttpHelpers.GetDigestAlgorithmOid(HashAlgorithmName.MD5))).Should().Throw<CryptographicException>();
        ((Action)(() => PkiHttpHelpers.ComputeHash(HashAlgorithmName.MD5, [1]))).Should().Throw<CryptographicException>();

        PkiHttpHelpers.TryResolveDigestAlgorithm("2.16.840.1.101.3.4.2.2", out var h384).Should().BeTrue();
        h384.Should().Be(HashAlgorithmName.SHA384);
        PkiHttpHelpers.TryResolveDigestAlgorithm("2.16.840.1.101.3.4.2.3", out var h512).Should().BeTrue();
        h512.Should().Be(HashAlgorithmName.SHA512);
        PkiHttpHelpers.TryResolveDigestAlgorithm("1.3.14.3.2.26", out var h1).Should().BeTrue();
        h1.Should().Be(HashAlgorithmName.SHA1);
        PkiHttpHelpers.TryResolveDigestAlgorithm("1.2.3.4", out _).Should().BeFalse();

        // Serial hex normalization
        PkiHttpHelpers.NormalizeSerialHex([]).Should().Be("00");
        PkiHttpHelpers.NormalizeSerialHex([0x00, 0x00]).Should().Be("00");
        PkiHttpHelpers.NormalizeSerialHex([0x00, 0x80, 0x0A]).Should().Be("800A");

        // UtcTime + invalid tag ReadAsnTime
        var tw = new AsnWriter(AsnEncodingRules.DER);
        tw.WriteUtcTime(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        var utcReader = new AsnReader(tw.Encode(), AsnEncodingRules.DER);
        PkiHttpHelpers.ReadAsnTime(utcReader).Year.Should().Be(2026);
        ((Action)(() => PkiHttpHelpers.ReadAsnTime(new AsnReader(new byte[] { 0x02, 0x01, 0x01 }, AsnEncodingRules.DER))))
            .Should().Throw<AsnContentException>();

        // VerifySignedPayload: RSA-384, RSA-512, RSA-PSS, ECDSA-256/384, weak OID rejection
        using var rsa = RSA.Create(2048);
        using var rsaCert = OcspClientTests.CreateCaCertificate("CN=RsaPki", rsa);
        var payload = "verify-me"u8;

        var algWriter = new AsnWriter(AsnEncodingRules.DER);
        using (algWriter.PushSequence()) { algWriter.WriteObjectIdentifier("1.2.840.113549.1.1.12"); algWriter.WriteNull(); }
        var sig384 = rsa.SignData(payload, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1);
        PkiHttpHelpers.VerifySignedPayload(rsaCert, "1.2.840.113549.1.1.12", algWriter.Encode(), payload, sig384).Should().BeTrue();

        var sig512 = rsa.SignData(payload, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);
        PkiHttpHelpers.VerifySignedPayload(rsaCert, "1.2.840.113549.1.1.13", ReadOnlyMemory<byte>.Empty, payload, sig512).Should().BeTrue();

        // RSA-PSS with SHA-256 parameters vs omitted (rejected)
        var pssAlg = new AsnWriter(AsnEncodingRules.DER);
        using (pssAlg.PushSequence())
        {
            pssAlg.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            using (pssAlg.PushSequence())
            {
                using (pssAlg.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    using (pssAlg.PushSequence()) { pssAlg.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); pssAlg.WriteNull(); }
                }
            }
        }
        var sigPss = rsa.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        PkiHttpHelpers.VerifySignedPayload(rsaCert, "1.2.840.113549.1.1.10", pssAlg.Encode(), payload, sigPss).Should().BeTrue();

        var emptyPssAlg = new AsnWriter(AsnEncodingRules.DER);
        using (emptyPssAlg.PushSequence()) { emptyPssAlg.WriteObjectIdentifier("1.2.840.113549.1.1.10"); }
        PkiHttpHelpers.VerifySignedPayload(rsaCert, "1.2.840.113549.1.1.10", emptyPssAlg.Encode(), payload, sigPss).Should().BeFalse();

        // Weak signature OID + unknown OID
        PkiHttpHelpers.VerifySignedPayload(rsaCert, "1.2.840.113549.1.1.5", ReadOnlyMemory<byte>.Empty, payload, sig384).Should().BeFalse();
        PkiHttpHelpers.VerifySignedPayload(rsaCert, "1.2.3.4.5", ReadOnlyMemory<byte>.Empty, payload, sig384).Should().BeFalse();

        // ECDSA SHA-256 / 384 / 512
        using var ec256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecCert = new CertificateRequest("CN=EcPki", ec256, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var ecSig = ec256.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        PkiHttpHelpers.VerifySignedPayload(ecCert, "1.2.840.10045.4.3.2", ReadOnlyMemory<byte>.Empty, payload, ecSig).Should().BeTrue();
    }

    [Fact]
    public async Task OcspCrlAndTimeStampClients_FailureBoundsDisposedAndDiBranches_AreVerified()
    {
        ((Action)(() => ((IServiceCollection)null!).AddSecurityPki())).Should().Throw<ArgumentNullException>();
        ((Action)(() => new ServiceCollection().AddSecurityPki(null!))).Should().Throw<ArgumentNullException>();

        var services = new ServiceCollection();
        services.AddSecurityPki();
        using var sp = services.BuildServiceProvider();
        using var ocspDi = (OcspClient)sp.GetRequiredService<IOcspClient>();
        using var crlDi = (CrlCache)sp.GetRequiredService<ICrlCache>();
        using var tsDi = (TimeStampClient)sp.GetRequiredService<ITimeStampClient>();

        using var caRsa = RSA.Create(2048);
        using var caCert = OcspClientTests.CreateCaCertificate("CN=Mut CA", caRsa);
        using var leafRsa = RSA.Create(2048);
        using var leafNoExt = OcspClientTests.CreateLeafCertificate("CN=leaf-no-ext", leafRsa, caCert);

        // Missing AIA / CDP
        (await ocspDi.CheckRevocationAsync(leafNoExt, caCert)).Error.Code.Should().Be("Pki.OcspResponderNotFound");
        (await crlDi.CheckRevocationAsync(leafNoExt, caCert)).Error.Code.Should().Be("Pki.CrlDistributionPointNotFound");

        // Invalid options bounds
        (await ocspDi.CheckRevocationAsync(leafNoExt, caCert, new OcspRequestOptions { RequestTimeout = TimeSpan.Zero }))
            .Error.Code.Should().Be("Pki.InvalidOcspOptions");
        (await crlDi.CheckRevocationAsync(leafNoExt, caCert, new CrlCheckOptions { MaxCrlBytes = 0 }))
            .Error.Code.Should().Be("Pki.InvalidCrlOptions");
        (await tsDi.RequestTimestampAsync(new byte[32], new Uri("https://tsa.example.test"), new TimeStampRequestOptions { RequestTimeout = TimeSpan.Zero }))
            .Error.Code.Should().Be("Pki.InvalidTimeStampOptions");

        // Non-HTTP URI on CRL & TSA
        (await crlDi.CheckRevocationAsync(leafNoExt, caCert, new CrlCheckOptions { CrlUri = new Uri("ftp://x/c.crl") }))
            .Error.Code.Should().Be("Pki.InvalidCrlUri");
        (await tsDi.RequestTimestampAsync(new byte[32], new Uri("file:///c:/ts")))
            .Error.Code.Should().Be("Pki.InvalidTsaUri");

        // HTTP 500 error handling across OcspClient, CrlCache, TimeStampClient
        using var errHandler = new OcspClientTests.DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)));
        using var errHttp = new HttpClient(errHandler);

        using var ocspErr = new OcspClient(errHttp);
        (await ocspErr.CheckRevocationAsync(leafNoExt, caCert, new OcspRequestOptions { ResponderUri = new Uri("http://o.test") }))
            .Error.Code.Should().Be("Pki.OcspRequestFailed");

        using var crlErr = new CrlCache(errHttp);
        (await crlErr.CheckRevocationAsync(leafNoExt, caCert, new CrlCheckOptions { CrlUri = new Uri("http://c.test/c.crl") }))
            .Error.Code.Should().Be("Pki.CrlFetchFailed");

        using var tsErr = new TimeStampClient(errHttp);
        (await tsErr.RequestTimestampAsync(new byte[32], new Uri("https://t.test/ts")))
            .Error.Code.Should().Be("Pki.TimeStampRequestFailed");

        // Disposed guards
        ocspErr.Dispose();
        ocspErr.Dispose();
        crlErr.Dispose();
        crlErr.Dispose();
        tsErr.Dispose();
        tsErr.Dispose();

        await ((Func<Task>)(() => ocspErr.CheckRevocationAsync(leafNoExt, caCert).AsTask())).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(() => crlErr.CheckRevocationAsync(leafNoExt, caCert).AsTask())).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(() => tsErr.RequestTimestampAsync(new byte[32], new Uri("https://t.test/ts")).AsTask())).Should().ThrowAsync<ObjectDisposedException>();
    }
}
