// Copyright © Erickson Lopez. MIT License.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Testing.Http;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests;

public sealed class Wave2CoverageCompletionTests : IDisposable
{
    private static readonly DateTimeOffset FixedNow = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly RSA _rootRsa = RSA.Create(2048);
    private readonly X509Certificate2 _rootCert;
    private readonly RSA _leafRsa = RSA.Create(2048);
    private readonly X509Certificate2 _leafRsaCert;
    private readonly RSA _weakRsa = RSA.Create(1024);
    private readonly X509Certificate2 _weakLeafRsaCert;
    private readonly ECDsa _leafEcP256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X509Certificate2 _leafEcP256Cert;

    public Wave2CoverageCompletionTests()
    {
        var rootReq = new CertificateRequest("CN=Wave2 MDS3 Root CA", _rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        _rootCert = rootReq.CreateSelfSigned(FixedNow.AddYears(-2), FixedNow.AddYears(10));

        var rsaLeafReq = new CertificateRequest("CN=Wave2 MDS3 RSA Signer", _leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rsaLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        rsaLeafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        _leafRsaCert = rsaLeafReq.Create(_rootCert, FixedNow.AddYears(-1), FixedNow.AddYears(2), [1, 1, 1, 1]);

        var weakLeafReq = new CertificateRequest("CN=Wave2 MDS3 Weak RSA Signer", _weakRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        weakLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        weakLeafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        _weakLeafRsaCert = weakLeafReq.Create(_rootCert, FixedNow.AddYears(-1), FixedNow.AddYears(2), [2, 2, 2, 2]);

        var ecLeafReq = new CertificateRequest("CN=Wave2 MDS3 EC Signer", _leafEcP256, HashAlgorithmName.SHA256);
        ecLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        ecLeafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var rootGen = X509SignatureGenerator.CreateForRSA(_rootRsa, RSASignaturePadding.Pkcs1);
        _leafEcP256Cert = ecLeafReq.Create(_rootCert.SubjectName, rootGen, FixedNow.AddYears(-1), FixedNow.AddYears(2), [3, 3, 3, 3]);
    }

    public void Dispose()
    {
        _leafEcP256Cert.Dispose();
        _leafEcP256.Dispose();
        _weakLeafRsaCert.Dispose();
        _weakRsa.Dispose();
        _leafRsaCert.Dispose();
        _leafRsa.Dispose();
        _rootCert.Dispose();
        _rootRsa.Dispose();
    }

    [Fact]
    public void Mds3AttestationTrustStore_GuardsGlobalRootsFallbackCachingAndExceptions()
    {
        var stub = new StubMds3Service();
        var webAuthnOpts = Options.Create(new WebAuthnOptions());

        Assert.Throws<ArgumentNullException>(() => new Mds3AttestationTrustStore(null!, webAuthnOpts));
        Assert.Throws<ArgumentNullException>(() => new Mds3AttestationTrustStore(stub, null!));

        using (var storeRequireCertOnly = new Mds3AttestationTrustStore(
            stub,
            webAuthnOpts,
            Options.Create(new Mds3Options { AllowUnknownAuthenticators = true, RequireFidoCertified = true })))
        {
            storeRequireCertOnly.GetTrustAnchors("packed", null).Should().BeEmpty();
        }

        // 1. Null/empty AAGUID when AllowUnknownAuthenticators=true & RequireFidoCertified=false:
        //    both without and with global AttestationRootCertificates
        var permissiveMdsOpts = Options.Create(new Mds3Options
        {
            AllowUnknownAuthenticators = true,
            RequireFidoCertified = false,
        });

        using (var storeNoGlobals = new Mds3AttestationTrustStore(stub, Options.Create(new WebAuthnOptions()), permissiveMdsOpts))
        {
            storeNoGlobals.GetTrustAnchors("packed", null).Should().BeEmpty();
            storeNoGlobals.GetTrustAnchors("packed", Guid.Empty).Should().BeEmpty();
        }

        var webAuthnWithGlobals = Options.Create(new WebAuthnOptions
        {
            AttestationRootCertificates = [_rootCert],
        });
        using (var storeWithGlobals = new Mds3AttestationTrustStore(stub, webAuthnWithGlobals, permissiveMdsOpts))
        {
            storeWithGlobals.GetTrustAnchors("packed", null).Should().ContainSingle().Which.Should().BeSameAs(_rootCert);
            storeWithGlobals.GetTrustAnchors("packed", Guid.Empty).Should().ContainSingle().Which.Should().BeSameAs(_rootCert);
        }

        // 2. Metadata found, EvaluateAuthenticatorStatus succeeds, but service.ValidateAuthenticatorStatusAsync fails
        var aaguid = Guid.NewGuid();
        stub.OnGetMetadata = _ => Result<AuthenticatorMetadata>.Success(new AuthenticatorMetadata(
            "Test Key",
            [new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertified, "2026-01-01", null, null, null)],
            [_rootCert.RawData],
            FixedNow,
            aaguid));
        stub.OnValidateStatus = _ => EricksonLopez.Result.Result.Failure(SecurityError.InvalidToken("Rejected by custom policy."));

        using (var store = new Mds3AttestationTrustStore(stub, webAuthnWithGlobals))
        {
            store.GetTrustAnchors("packed", aaguid).Should().BeEmpty();
        }

        // 3. Metadata found with null, empty, corrupt, and duplicate root certs + global roots + second cached lookup
        stub.OnGetMetadata = _ => Result<AuthenticatorMetadata>.Success(new AuthenticatorMetadata(
            "Test Key",
            [],
            [null!, Array.Empty<byte>(), new byte[] { 0xFF, 0x01, 0x02 }, _leafRsaCert.RawData, _leafRsaCert.RawData],
            FixedNow,
            aaguid));
        stub.OnValidateStatus = _ => EricksonLopez.Result.Result.Success();

        using (var store = new Mds3AttestationTrustStore(stub, webAuthnWithGlobals, permissiveMdsOpts))
        {
            var first = store.GetTrustAnchors("packed", aaguid);
            first.Should().HaveCount(3); // 2 cached leaf certs + 1 global root
            var second = store.GetTrustAnchors("packed", aaguid);
            second.Should().HaveCount(3);
            second[0].Should().BeSameAs(first[0]);
        }

        // 4. Unknown AAGUID (GetMetadataAsync fails): exercise all 4 fallback branches
        stub.OnGetMetadata = _ => Result<AuthenticatorMetadata>.Failure(SecurityError.InvalidToken("Unknown AAGUID"));

        // 4a: fallbackStatus fails
        stub.OnValidateStatus = _ => EricksonLopez.Result.Result.Failure(SecurityError.InvalidToken("Blocked"));
        using (var store = new Mds3AttestationTrustStore(stub, webAuthnWithGlobals, permissiveMdsOpts))
        {
            store.GetTrustAnchors("packed", aaguid).Should().BeEmpty();
        }

        // 4b: fallbackStatus succeeds, AllowUnknownAuthenticators = false
        stub.OnValidateStatus = _ => EricksonLopez.Result.Result.Success();
        using (var store = new Mds3AttestationTrustStore(
            stub,
            webAuthnWithGlobals,
            Options.Create(new Mds3Options { AllowUnknownAuthenticators = false, RequireFidoCertified = false })))
        {
            store.GetTrustAnchors("packed", aaguid).Should().BeEmpty();
        }

        // 4c: fallbackStatus succeeds, AllowUnknownAuthenticators = true, RequireFidoCertified = true
        using (var store = new Mds3AttestationTrustStore(
            stub,
            webAuthnWithGlobals,
            Options.Create(new Mds3Options { AllowUnknownAuthenticators = true, RequireFidoCertified = true })))
        {
            store.GetTrustAnchors("packed", aaguid).Should().BeEmpty();
        }

        // 4d: fallbackStatus succeeds, AllowUnknownAuthenticators = true, RequireFidoCertified = false -> returns global roots
        using (var store = new Mds3AttestationTrustStore(stub, webAuthnWithGlobals, permissiveMdsOpts))
        {
            store.GetTrustAnchors("packed", aaguid).Should().ContainSingle().Which.Should().BeSameAs(_rootCert);
        }

        // 5. Unexpected exception fails closed; Dispose + ObjectDisposedException
        stub.OnGetMetadata = _ => throw new InvalidOperationException("MDS3 explosion");
        var disposableStore = new Mds3AttestationTrustStore(stub, webAuthnWithGlobals, permissiveMdsOpts);
        disposableStore.GetTrustAnchors("packed", aaguid).Should().BeEmpty();
        disposableStore.Dispose();
        disposableStore.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposableStore.GetTrustAnchors("packed", aaguid));
    }

    [Fact]
    public void EvaluateAuthenticatorStatus_EmptyReportsInvalidDatesTieBreakingAndCertificationLevels()
    {
        var aaguid = Guid.NewGuid();
        var emptyReportsMeta = new AuthenticatorMetadata("Empty Reports Key", [], [], FixedNow, aaguid);

        var uncertified = HttpMds3MetadataService.EvaluateAuthenticatorStatus(
            emptyReportsMeta,
            new Mds3Options { RequireFidoCertified = true, DisallowedStatuses = null! });
        uncertified.IsFailure.Should().BeTrue();

        var allowed = HttpMds3MetadataService.EvaluateAuthenticatorStatus(
            emptyReportsMeta,
            new Mds3Options { RequireFidoCertified = false });
        allowed.IsSuccess.Should().BeTrue();

        // Unparseable/whitespace effective dates exercise TryParseIsoDate whitespace branch, MinValue fallback, and arrival-index tie-breaker
        var tieReportsMeta = new AuthenticatorMetadata(
            "Tie Reports Key",
            [
                new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertifiedL3Plus, "   ", null, null, null),
                new AuthenticatorStatusReport(AuthenticatorStatus.UpdateAvailable, "not-a-date", null, null, null),
            ],
            [],
            FixedNow,
            aaguid);

        var tieResult = HttpMds3MetadataService.EvaluateAuthenticatorStatus(
            tieReportsMeta,
            new Mds3Options { RequireFidoCertified = true });
        tieResult.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task HttpMds3MetadataService_DownloadFactoryStreamLimitAndMaxBlobSizeGuards()
    {
        // 1. MaxBlobSizeBytes <= 0
        using (var zeroMaxService = new HttpMds3MetadataService(
            new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK))),
            Options.Create(new Mds3Options { MaxBlobSizeBytes = 0 }),
            NullLogger<HttpMds3MetadataService>.Instance,
            new FakeTimeProvider(FixedNow)))
        {
            var res = await zeroMaxService.GetMetadataAsync(Guid.NewGuid());
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be("Security.PolicyViolation");
            res.Error.Message.Should().Contain("MaxBlobSizeBytes");
        }

        // 2. IHttpClientFactory constructor null guards + chunked/unknown-ContentLength stream exceeding MaxBlobSizeBytes
        var factory = new DelegateHttpClientFactory(() => new HttpClient(new TestHttpMessageHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new UnknownLengthStreamContent(new byte[128]),
            };
            response.Content.Headers.ContentLength = null;
            return response;
        })));

        Assert.Throws<ArgumentNullException>(() => new HttpMds3MetadataService(factory, null!, NullLogger<HttpMds3MetadataService>.Instance));
        Assert.Throws<ArgumentNullException>(() => new HttpMds3MetadataService(factory, Options.Create(new Mds3Options()), null!));

        using (var streamOverflowService = new HttpMds3MetadataService(
            factory,
            Options.Create(new Mds3Options { MaxBlobSizeBytes = 32 }),
            NullLogger<HttpMds3MetadataService>.Instance,
            new FakeTimeProvider(FixedNow)))
        {
            var res = await streamOverflowService.GetMetadataAsync(Guid.NewGuid());
            res.IsFailure.Should().BeTrue();
            res.Error.Message.Should().Contain("stream exceeds maximum allowed limit");
        }
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    [InlineData("PS256")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    public async Task HttpMds3MetadataService_RsaPkcs1AndPssJwsAlgorithms_VerifySuccessfully(string alg)
    {
        var aaguid = Guid.NewGuid();
        var payloadJson = JsonSerializer.Serialize(new
        {
            no = 5,
            nextUpdate = "2026-12-01",
            entries = new[]
            {
                new
                {
                    aaguid = aaguid.ToString(),
                    metadataStatement = new { description = $"Key {alg}" },
                    statusReports = new[]
                    {
                        new { status = "FIDO_CERTIFIED_L1+", effectiveDate = "2025-01-01" },
                        new { status = "FIDO_CERTIFIED_L2+", effectiveDate = "2025-02-01" },
                        new { status = "FIDO_CERTIFIED_L3", effectiveDate = "2025-03-01" },
                        new { status = "FIDO_CERTIFIED_L3+", effectiveDate = "2025-04-01" },
                    },
                },
            },
        });

        var jwt = BuildSignedJwt(alg, _leafRsaCert, payloadJson, signingInput =>
        {
            var hashAlg = alg[^3..] switch
            {
                "384" => HashAlgorithmName.SHA384,
                "512" => HashAlgorithmName.SHA512,
                _ => HashAlgorithmName.SHA256,
            };
            var padding = alg.StartsWith("PS", StringComparison.Ordinal)
                ? RSASignaturePadding.Pss
                : RSASignaturePadding.Pkcs1;
            return _leafRsa.SignData(signingInput, hashAlg, padding);
        });

        using var service = CreateServiceForRawBlob(jwt);
        var result = await service.GetMetadataAsync(aaguid);
        result.IsSuccess.Should().BeTrue();
        result.Value.Description.Should().Be($"Key {alg}");
    }

    [Fact]
    public async Task HttpMds3MetadataService_JwtHeaderX5cKeyMismatchAndPayloadEdgeCases()
    {
        // 1. ValidateJwtSignature = false with metadata validation failure (no = 0)
        var unverifiedBadNo = $"{Base64Url("{}"u8)}.{Base64Url("{\"no\":0,\"nextUpdate\":\"2026-12-01\"}"u8)}.sig";
        using (var svc = CreateServiceForRawBlob(unverifiedBadNo, opts => opts.ValidateJwtSignature = false))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 2. Malformed Base64Url in header
        using (var svc = CreateServiceForRawBlob("%%%badheader%%%.e30.c2ln"))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 3. Invalid JSON in header
        using (var svc = CreateServiceForRawBlob($"{Base64Url("{not-json"u8)}.e30.c2ln"))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 4. Unsupported asymmetric algorithm (EdDSA)
        using (var svc = CreateServiceForRawBlob($"{Base64Url("{\"alg\":\"EdDSA\"}"u8)}.e30.c2ln"))
        {
            var res = await svc.GetMetadataAsync(Guid.NewGuid());
            res.IsFailure.Should().BeTrue();
            res.Error.Message.Should().Contain("EdDSA");
        }

        // 5. Corrupt certificate bytes in x5c
        var corruptCertEntry = string.Concat("%%%not-", "base64%%%");
        var corruptX5cHeader = JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", x5c = new[] { corruptCertEntry } });
        using (var svc = CreateServiceForRawBlob($"{Base64Url(corruptX5cHeader)}.e30.c2ln"))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 6. CA certificate used as JWS leaf signing certificate
        var caLeafHeader = JsonSerializer.SerializeToUtf8Bytes(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(_rootCert.RawData) },
        });
        using (var svc = CreateServiceForRawBlob($"{Base64Url(caLeafHeader)}.e30.c2ln"))
        {
            var res = await svc.GetMetadataAsync(Guid.NewGuid());
            res.IsFailure.Should().BeTrue();
            res.Error.Code.Should().Be("Security.PolicyViolation");
            res.Error.Message.Should().Contain("CA certificate");
        }

        // 7. Leaf certificate expired (now > notAfter + MaxClockSkew) and not-yet-valid (now < notBefore - MaxClockSkew)
        var validJwt = BuildRsa256Jwt("{\"no\":1,\"nextUpdate\":\"2099-01-01\",\"entries\":[]}");
        using (var expiredSvc = CreateServiceForRawBlob(validJwt, timeProvider: new FakeTimeProvider(FixedNow.AddYears(5))))
        {
            (await expiredSvc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        using (var futureSvc = CreateServiceForRawBlob(validJwt, timeProvider: new FakeTimeProvider(FixedNow.AddYears(-5))))
        {
            (await futureSvc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 8. Malformed Base64Url in JWS signature segment after valid x5c chain
        var validHeaderB64 = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(_leafRsaCert.RawData), Convert.ToBase64String(_rootCert.RawData) },
        }));
        using (var svc = CreateServiceForRawBlob($"{validHeaderB64}.e30.%%%badsig%%%"))
        {
            var res = await svc.GetMetadataAsync(Guid.NewGuid());
            res.IsFailure.Should().BeTrue();
            res.Error.Message.Should().Contain("decode MDS3 JWT signature");
        }

        // 9. Key type / key size mismatches across RS*, PS*, and ES* branches
        // 9a: RS256 with ECDSA leaf cert (rsa is null) and with 1024-bit RSA leaf cert (rsa.KeySize < 2048)
        var rsOnEcJwt = BuildSignedJwt("RS256", _leafEcP256Cert, "{}", _ => new byte[64]);
        using (var svc = CreateServiceForRawBlob(rsOnEcJwt))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        var rsOnWeakJwt = BuildSignedJwt("RS256", _weakLeafRsaCert, "{}", d => _weakRsa.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        using (var svc = CreateServiceForRawBlob(rsOnWeakJwt))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 9b: PS256 with ECDSA leaf cert (rsa is null) and with 1024-bit RSA leaf cert (rsa.KeySize < 2048)
        var psOnEcJwt = BuildSignedJwt("PS256", _leafEcP256Cert, "{}", _ => new byte[64]);
        using (var svc = CreateServiceForRawBlob(psOnEcJwt))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        var psOnWeakJwt = BuildSignedJwt("PS256", _weakLeafRsaCert, "{}", d => _weakRsa.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        using (var svc = CreateServiceForRawBlob(psOnWeakJwt))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 9c: ES256 with RSA leaf cert (ecdsa is null)
        var esOnRsaJwt = BuildSignedJwt("ES256", _leafRsaCert, "{}", _ => new byte[64]);
        using (var svc = CreateServiceForRawBlob(esOnRsaJwt))
        {
            var res = await svc.GetMetadataAsync(Guid.NewGuid());
            res.IsFailure.Should().BeTrue();
            res.Error.Message.Should().Contain("ECDSA public key");
        }

        // 9d: ES384 header with 96-byte signature but P-256 leaf cert (curve OID mismatch)
        var esCurveMismatchJwt = BuildSignedJwt("ES384", _leafEcP256Cert, "{}", _ => new byte[96]);
        using (var svc = CreateServiceForRawBlob(esCurveMismatchJwt))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 9e: ParseEntry branches for missing aaguid, invalid aaguid, and non-object metadataStatement
        var parseEdgePayload = "{\"no\":2,\"nextUpdate\":\"2099-01-01\",\"entries\":[{},{\"aaguid\":\"not-a-guid\"},{\"aaguid\":\"" + Guid.NewGuid() + "\",\"metadataStatement\":\"not-an-object\"}]}";
        using (var svc = CreateServiceForRawBlob(BuildRsa256Jwt(parseEdgePayload)))
        {
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }

        // 10. Valid RSA signature over un-decodable Base64Url payload segment (hits step 7 Base64UrlDecode catch)
        const string badPayloadSegment = "%%%invalid-payload-b64%%%";
        var sigOverBadPayload = Base64Url(_leafRsa.SignData(
            Encoding.ASCII.GetBytes($"{validHeaderB64}.{badPayloadSegment}"),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1));
        using (var svc = CreateServiceForRawBlob($"{validHeaderB64}.{badPayloadSegment}.{sigOverBadPayload}"))
        {
            var res = await svc.GetMetadataAsync(Guid.NewGuid());
            res.IsFailure.Should().BeTrue();
            res.Error.Message.Should().Contain("decode MDS3 JWT payload");
        }

        // 11. Valid RSA signature over non-JSON payload, JSON array root, missing 'no', and non-array 'entries'
        foreach (var rawPayload in new[]
        {
            "{not-valid-json",
            "[1,2,3]",
            "{\"nextUpdate\":\"2026-12-01\"}",
            "{\"no\":\"str\",\"nextUpdate\":\"2026-12-01\"}",
            "{\"no\":1.5,\"nextUpdate\":\"2026-12-01\"}",
            "{\"no\":1,\"nextUpdate\":\"2026-12-01\",\"entries\":\"not-an-array\"}",
        })
        {
            using var svc = CreateServiceForRawBlob(BuildRsa256Jwt(rawPayload));
            (await svc.GetMetadataAsync(Guid.NewGuid())).IsFailure.Should().BeTrue();
        }
    }

    private string BuildRsa256Jwt(string rawPayload) =>
        BuildSignedJwt(
            "RS256",
            _leafRsaCert,
            rawPayload,
            signingInput => _leafRsa.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

    private string BuildSignedJwt(string alg, X509Certificate2 leafCert, string rawPayload, Func<byte[], byte[]> signer)
    {
        var headerBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            alg,
            x5c = new[]
            {
                Convert.ToBase64String(leafCert.RawData),
                Convert.ToBase64String(_rootCert.RawData),
            },
        });
        var h = Base64Url(headerBytes);
        var p = Base64Url(Encoding.UTF8.GetBytes(rawPayload));
        var s = Base64Url(signer(Encoding.ASCII.GetBytes($"{h}.{p}")));
        return $"{h}.{p}.{s}";
    }

    private HttpMds3MetadataService CreateServiceForRawBlob(
        string blob,
        Action<Mds3Options>? configure = null,
        TimeProvider? timeProvider = null)
    {
        var handler = new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(blob, Encoding.UTF8, "application/jwt"),
        });

        var options = new Mds3Options
        {
            RevocationMode = X509RevocationMode.NoCheck,
            EnforceFreshness = true,
        };
        options.TrustedRootCertificates.Add(_rootCert);
        configure?.Invoke(options);

        return new HttpMds3MetadataService(
            new HttpClient(handler),
            Options.Create(options),
            NullLogger<HttpMds3MetadataService>.Instance,
            timeProvider ?? new FakeTimeProvider(FixedNow));
    }

    private static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed class StubMds3Service : IMds3MetadataService
    {
        public Func<Guid, Result<AuthenticatorMetadata>> OnGetMetadata { get; set; } =
            _ => Result<AuthenticatorMetadata>.Failure(SecurityError.InvalidToken("Not configured"));

        public Func<Guid, EricksonLopez.Result.Result> OnValidateStatus { get; set; } =
            _ => EricksonLopez.Result.Result.Success();

        public Task<Result<AuthenticatorMetadata>> GetMetadataAsync(Guid aaguid, CancellationToken cancellationToken = default) =>
            Task.FromResult(OnGetMetadata(aaguid));

        public Task<EricksonLopez.Result.Result> ValidateAuthenticatorStatusAsync(Guid aaguid, CancellationToken cancellationToken = default) =>
            Task.FromResult(OnValidateStatus(aaguid));

        public Task RefreshAsync(CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
    }

    private sealed class DelegateHttpClientFactory(Func<HttpClient> factory) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => factory();
    }

    private sealed class UnknownLengthStreamContent(byte[] data) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(data, 0, data.Length);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
