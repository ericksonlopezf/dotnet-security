// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests;

using System;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using EricksonLopez.Security.Testing.Http;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

public sealed class Mds3AttestationTrustStoreTests : IDisposable
{
    private static readonly DateTimeOffset FixedNow = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly RSA _mdsRootRsa = RSA.Create(2048);
    private readonly X509Certificate2 _mdsRootCert;
    private readonly RSA _mdsSignerRsa = RSA.Create(2048);
    private readonly X509Certificate2 _mdsSignerCert;
    private readonly RSA _vendorRootRsa = RSA.Create(2048);
    private readonly X509Certificate2 _vendorAttestationRootCert;

    public Mds3AttestationTrustStoreTests()
    {
        var rootReq = new CertificateRequest("CN=MDS3 Test Root CA", _mdsRootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        _mdsRootCert = rootReq.CreateSelfSigned(FixedNow.AddYears(-2), FixedNow.AddYears(10));

        var signerReq = new CertificateRequest("CN=MDS3 Test Leaf Signer", _mdsSignerRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        signerReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        signerReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        _mdsSignerCert = signerReq.Create(_mdsRootCert, FixedNow.AddYears(-1), FixedNow.AddYears(5), [10, 20, 30, 40]);

        var vendorReq = new CertificateRequest("CN=Authenticator Vendor Root CA", _vendorRootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        vendorReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        _vendorAttestationRootCert = vendorReq.CreateSelfSigned(FixedNow.AddYears(-2), FixedNow.AddYears(10));
    }

    public void Dispose()
    {
        _vendorAttestationRootCert.Dispose();
        _vendorRootRsa.Dispose();
        _mdsSignerCert.Dispose();
        _mdsSignerRsa.Dispose();
        _mdsRootCert.Dispose();
        _mdsRootRsa.Dispose();
    }

    [Theory]
    [InlineData("REVOKED")]
    [InlineData("ATTESTATION_KEY_COMPROMISE")]
    [InlineData("USER_VERIFICATION_BYPASS")]
    [InlineData("USER_KEY_REMOTE_COMPROMISE")]
    [InlineData("USER_KEY_PHYSICAL_COMPROMISE")]
    public void GetTrustAnchors_CompromisedOrRevokedStatus_ReturnsEmptyTrustAnchors_SEC076(string compromisedStatus)
    {
        var aaguid = Guid.NewGuid();
        var (mdsService, options) = CreateMdsService(new
        {
            no = 10,
            nextUpdate = "2026-08-01",
            entries = new[]
            {
                new
                {
                    aaguid = aaguid.ToString(),
                    metadataStatement = new
                    {
                        description = "Compromised Security Key",
                        attestationRootCertificates = new[] { Convert.ToBase64String(_vendorAttestationRootCert.RawData) }
                    },
                    statusReports = new[]
                    {
                        // Even when a prior FIDO_CERTIFIED report exists AND appears after the revocation in JSON array order,
                        // chronological effectiveDate ordering ensures the newer compromise status wins!
                        new { status = compromisedStatus, effectiveDate = "2026-05-01" },
                        new { status = "FIDO_CERTIFIED_L2", effectiveDate = "2025-01-01" }
                    }
                }
            }
        });

        using (mdsService)
        using (var trustStore = new Mds3AttestationTrustStore(mdsService, Options.Create(new EricksonLopez.Security.WebAuthn.Fido2.Models.WebAuthnOptions()), Options.Create(options)))
        {
            var anchors = trustStore.GetTrustAnchors("packed", aaguid);
            anchors.Should().BeEmpty($"status '{compromisedStatus}' must fail closed and return zero attestation root certificates");
        }
    }

    [Fact]
    public void GetTrustAnchors_CertifiedAuthenticator_ReturnsVendorRootAndRespectsRequireFidoCertified_SEC076()
    {
        var certifiedAaguid = Guid.NewGuid();
        var uncertifiedAaguid = Guid.NewGuid();

        var payload = new
        {
            no = 11,
            nextUpdate = "2026-08-01",
            entries = new object[]
            {
                new
                {
                    aaguid = certifiedAaguid.ToString(),
                    metadataStatement = new
                    {
                        description = "Certified Enterprise Key",
                        attestationRootCertificates = new[] { Convert.ToBase64String(_vendorAttestationRootCert.RawData) }
                    },
                    statusReports = new[]
                    {
                        new { status = "NOT_FIDO_CERTIFIED", effectiveDate = "2024-01-01" },
                        new { status = "FIDO_CERTIFIED_L1", effectiveDate = "2025-06-01" }
                    }
                },
                new
                {
                    aaguid = uncertifiedAaguid.ToString(),
                    metadataStatement = new
                    {
                        description = "Self Asserted Key",
                        attestationRootCertificates = new[] { Convert.ToBase64String(_vendorAttestationRootCert.RawData) }
                    },
                    statusReports = new[]
                    {
                        new { status = "SELF_ASSERTION_SUBMITTED", effectiveDate = "2025-06-01" }
                    }
                }
            }
        };

        var (mdsService, options) = CreateMdsService(payload, opts => opts.RequireFidoCertified = true);
        using (mdsService)
        using (var trustStore = new Mds3AttestationTrustStore(mdsService, Options.Create(new EricksonLopez.Security.WebAuthn.Fido2.Models.WebAuthnOptions()), Options.Create(options)))
        {
            var certifiedAnchors = trustStore.GetTrustAnchors("packed", certifiedAaguid);
            certifiedAnchors.Should().ContainSingle();
            certifiedAnchors[0].Thumbprint.Should().Be(_vendorAttestationRootCert.Thumbprint);

            var uncertifiedAnchors = trustStore.GetTrustAnchors("packed", uncertifiedAaguid);
            uncertifiedAnchors.Should().BeEmpty("SELF_ASSERTION_SUBMITTED must be rejected when RequireFidoCertified is true");

            trustStore.GetTrustAnchors("packed", null).Should().BeEmpty();
            trustStore.GetTrustAnchors("packed", Guid.Empty).Should().BeEmpty();
        }
    }

    private (HttpMds3MetadataService Service, Mds3Options Options) CreateMdsService(
        object payloadObj,
        Action<Mds3Options>? configure = null)
    {
        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(_mdsSignerCert.RawData), Convert.ToBase64String(_mdsRootCert.RawData) }
        });
        string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        var h = Base64Url(Encoding.UTF8.GetBytes(headerJson));
        var p = Base64Url(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payloadObj)));
        var sig = Base64Url(_mdsSignerRsa.SignData(Encoding.ASCII.GetBytes($"{h}.{p}"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var jwt = $"{h}.{p}.{sig}";

        var handler = new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(jwt, Encoding.UTF8, "application/jwt")
        });

        var options = new Mds3Options
        {
            RevocationMode = X509RevocationMode.NoCheck,
            EnforceFreshness = true
        };
        options.TrustedRootCertificates.Add(_mdsRootCert);
        configure?.Invoke(options);

        var service = new HttpMds3MetadataService(
            new HttpClient(handler),
            Options.Create(options),
            NullLogger<HttpMds3MetadataService>.Instance,
            new FakeTimeProvider(FixedNow));

        return (service, options);
    }
}
