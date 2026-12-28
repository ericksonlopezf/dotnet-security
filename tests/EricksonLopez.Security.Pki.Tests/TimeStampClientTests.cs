// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Tests;

using System;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

public sealed class TimeStampClientTests
{
    private const string OidTstInfo = "1.2.840.113549.1.9.16.1.4";
    private const string OidTimeStampingEku = "1.3.6.1.5.5.7.3.8";
    private const string OidDefaultTsaPolicy = "1.3.6.1.4.1.99999.1.1";

    [Fact]
    public async Task RequestTimestampAsync_ValidSignedTokenWithCustomRoot_SucceedsAndVerifiesImprint()
    {
        using var rootRsa = RSA.Create(2048);
        using var rootCert = OcspClientTests.CreateCaCertificate("CN=TSA Root CA", rootRsa);
        using var tsaRsa = RSA.Create(2048);
        using var tsaCert = CreateTsaCertificate("CN=TSA Signer", tsaRsa, rootCert);

        var hash = SHA256.HashData("contract-payload-v1"u8);
        var tsaUri = new Uri("https://tsa.example.test/rfc3161");

        using var handler = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            Rfc3161TimestampRequest.TryDecode(reqBytes, out var tsReq, out _).Should().BeTrue();
            var reply = BuildTimeStampResponse(
                tsReq!,
                tsaCert,
                OidDefaultTsaPolicy,
                DateTimeOffset.UtcNow,
                tamperNonce: false);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(reply),
            };
        });

        using var httpClient = new HttpClient(handler);
        using var client = new TimeStampClient(httpClient);

        var result = await client.RequestTimestampAsync(
            hash,
            tsaUri,
            new TimeStampRequestOptions
            {
                HashAlgorithm = HashAlgorithmName.SHA256,
                CustomTrustAnchors = [rootCert],
                ValidateSignerChain = true,
            });

        result.IsSuccess.Should().BeTrue(result.IsFailure ? $"{result.Error.Code}: {result.Error.Message}" : string.Empty);
        result.Value.HashAlgorithm.Should().Be(HashAlgorithmName.SHA256);
        result.Value.PolicyOid.Should().Be(OidDefaultTsaPolicy);
        result.Value.SignerSubject.Should().Contain("CN=TSA Signer");
        result.Value.EncodedToken.Should().NotBeEmpty();
    }

    [Fact]
    public async Task RequestTimestampAsync_TamperedNonce_FailsClosed()
    {
        using var rootRsa = RSA.Create(2048);
        using var rootCert = OcspClientTests.CreateCaCertificate("CN=TSA Root CA", rootRsa);
        using var tsaRsa = RSA.Create(2048);
        using var tsaCert = CreateTsaCertificate("CN=TSA Signer", tsaRsa, rootCert);

        var hash = SHA256.HashData("payload"u8);
        var tsaUri = new Uri("https://tsa.example.test/replay");

        using var handler = new OcspClientTests.DelegateHttpMessageHandler(async (req, ct) =>
        {
            var reqBytes = await req.Content!.ReadAsByteArrayAsync(ct);
            Rfc3161TimestampRequest.TryDecode(reqBytes, out var tsReq, out _).Should().BeTrue();
            var reply = BuildTimeStampResponse(tsReq!, tsaCert, OidDefaultTsaPolicy, DateTimeOffset.UtcNow, tamperNonce: true);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(reply) };
        });

        using var httpClient = new HttpClient(handler);
        using var client = new TimeStampClient(httpClient);

        var result = await client.RequestTimestampAsync(
            hash,
            tsaUri,
            new TimeStampRequestOptions { ValidateSignerChain = false });

        result.IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task RequestTimestampAsync_InvalidHashLengthOrSha1_ReturnsValidationError()
    {
        using var client = new TimeStampClient();
        var tsaUri = new Uri("https://tsa.example.test/ts");

        var wrongLength = await client.RequestTimestampAsync(
            new byte[16],
            tsaUri,
            new TimeStampRequestOptions { HashAlgorithm = HashAlgorithmName.SHA256 });
        wrongLength.IsFailure.Should().BeTrue();
        wrongLength.Error.Code.Should().Be("Pki.InvalidHashLength");

        var weakAlg = await client.RequestTimestampAsync(
            new byte[20],
            tsaUri,
            new TimeStampRequestOptions { HashAlgorithm = HashAlgorithmName.SHA1 });
        weakAlg.IsFailure.Should().BeTrue();
        weakAlg.Error.Code.Should().Be("Pki.UnsupportedHashAlgorithm");
    }

    private static X509Certificate2 CreateTsaCertificate(string subject, RSA rsa, X509Certificate2 issuer)
    {
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(OidTimeStampingEku) }, true));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var publicCert = req.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
        return publicCert.CopyWithPrivateKey(rsa);
    }

    private static byte[] BuildTimeStampResponse(
        Rfc3161TimestampRequest tsReq,
        X509Certificate2 tsaCert,
        string policyOid,
        DateTimeOffset genTime,
        bool tamperNonce)
    {
        var tstWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tstWriter.PushSequence())
        {
            tstWriter.WriteInteger(1); // version
            tstWriter.WriteObjectIdentifier(policyOid);
            using (tstWriter.PushSequence()) // messageImprint
            {
                using (tstWriter.PushSequence())
                {
                    tstWriter.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); // SHA-256
                    tstWriter.WriteNull();
                }

                tstWriter.WriteOctetString(tsReq.GetMessageHash().Span);
            }

            var serialBytes = RandomNumberGenerator.GetBytes(8);
            serialBytes[0] &= 0x7F;
            tstWriter.WriteInteger(new BigInteger(serialBytes, isUnsigned: true, isBigEndian: true));
            tstWriter.WriteGeneralizedTime(genTime);

            var nonce = tsReq.GetNonce();
            if (nonce.HasValue)
            {
                var n = nonce.Value.ToArray();
                if (tamperNonce && n.Length > 0)
                {
                    n[0] ^= 0xFF;
                }

                tstWriter.WriteInteger(new BigInteger(n, isUnsigned: true, isBigEndian: true));
            }
        }

        var tstInfoBytes = tstWriter.Encode();
        var contentInfo = new ContentInfo(new Oid(OidTstInfo), tstInfoBytes);
        var cms = new SignedCms(contentInfo);
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, tsaCert)
        {
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
            IncludeOption = X509IncludeOption.EndCertOnly,
        };

        var scv2Writer = new AsnWriter(AsnEncodingRules.DER);
        using (scv2Writer.PushSequence())
        {
            using (scv2Writer.PushSequence())
            {
                using (scv2Writer.PushSequence())
                {
                    scv2Writer.WriteOctetString(SHA256.HashData(tsaCert.RawData));
                }
            }
        }

        signer.SignedAttributes.Add(new Pkcs9AttributeObject("1.2.840.113549.1.9.16.2.47", scv2Writer.Encode()));
        cms.ComputeSignature(signer);
        var tokenDer = cms.Encode();

        var respWriter = new AsnWriter(AsnEncodingRules.DER);
        using (respWriter.PushSequence())
        {
            using (respWriter.PushSequence()) // PKIStatusInfo
            {
                respWriter.WriteInteger(0); // granted
            }

            respWriter.WriteEncodedValue(tokenDer);
        }

        return respWriter.Encode();
    }
}
