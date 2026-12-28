// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests;

using System;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Testing.Http;
using EricksonLopez.Security.Testing.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

public sealed class Mds3AdversarialChallengeTests : IDisposable
{
    private static readonly RSA TrustedRootRsa = RSA.Create(2048);
    private static readonly X509Certificate2 TrustedRootCert;
    private static readonly RSA TrustedLeafRsa = RSA.Create(2048);
    private static readonly X509Certificate2 TrustedLeafCert;

    private readonly RSA _attackerRootRsa = RSA.Create(2048);
    private readonly X509Certificate2 _attackerRootCert;
    private readonly RSA _attackerLeafRsa = RSA.Create(2048);
    private readonly X509Certificate2 _attackerLeafCert;

    private readonly FakeTimeProvider _timeProvider;
    private readonly DateTimeOffset _referenceTime = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    static Mds3AdversarialChallengeTests()
    {
        var rootReq = new CertificateRequest("CN=Adversarial Trusted Root", TrustedRootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        TrustedRootCert = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-5), DateTimeOffset.UtcNow.AddYears(15));

        var leafReq = new CertificateRequest("CN=Adversarial Trusted Leaf", TrustedLeafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var generator = X509SignatureGenerator.CreateForRSA(TrustedRootRsa, RSASignaturePadding.Pkcs1);
        TrustedLeafCert = leafReq.Create(TrustedRootCert.SubjectName, generator, DateTimeOffset.UtcNow.AddYears(-5), DateTimeOffset.UtcNow.AddYears(15), new byte[] { 10, 20, 30 });
    }

    public Mds3AdversarialChallengeTests()
    {
        _timeProvider = new FakeTimeProvider(_referenceTime);

        var rootReq = new CertificateRequest("CN=Attacker Untrusted Root", _attackerRootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        _attackerRootCert = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-2), DateTimeOffset.UtcNow.AddYears(10));

        var leafReq = new CertificateRequest("CN=Attacker Untrusted Leaf", _attackerLeafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var gen = X509SignatureGenerator.CreateForRSA(_attackerRootRsa, RSASignaturePadding.Pkcs1);
        _attackerLeafCert = leafReq.Create(_attackerRootCert.SubjectName, gen, DateTimeOffset.UtcNow.AddYears(-2), DateTimeOffset.UtcNow.AddYears(10), new byte[] { 99, 88, 77 });
    }

    public void Dispose()
    {
        _attackerRootRsa.Dispose();
        _attackerRootCert.Dispose();
        _attackerLeafRsa.Dispose();
        _attackerLeafCert.Dispose();
    }

    private static string Base64Url(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string BuildJwt(string headerJson, string payloadJson, Func<byte[], byte[]>? signer = null)
    {
        var hB64 = Base64Url(Encoding.UTF8.GetBytes(headerJson));
        var pB64 = Base64Url(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = Encoding.ASCII.GetBytes($"{hB64}.{pB64}");
        var sB64 = signer is not null ? Base64Url(signer(signingInput)) : "";
        return $"{hB64}.{pB64}.{sB64}";
    }

    private static string BuildValidPayload(string nextUpdate, Guid aaguid)
    {
        return JsonSerializer.Serialize(new
        {
            legalHeader = "FIDO MDS3 Adversarial Challenge",
            no = 42,
            nextUpdate,
            entries = new[]
            {
                new
                {
                    aaguid = aaguid.ToString(),
                    metadataStatement = new
                    {
                        description = "Tested Authenticator"
                    },
                    statusReports = new[]
                    {
                        new { status = "FIDO_CERTIFIED" }
                    }
                }
            }
        });
    }

    private (HttpMds3MetadataService Service, Mds3Options Options) CreateService(string blobJwt, Action<Mds3Options>? configure = null)
    {
        var handler = new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(blobJwt, Encoding.UTF8, "application/jwt")
        });
        var httpClient = new HttpClient(handler);
        var options = new Mds3Options
        {
            ValidateJwtSignature = true,
            EnforceFreshness = true,
            RevocationMode = X509RevocationMode.NoCheck,
            MaxClockSkew = TimeSpan.FromMinutes(5)
        };
        options.TrustedRootCertificates.Add(TrustedRootCert);
        configure?.Invoke(options);

        var service = new HttpMds3MetadataService(
            httpClient,
            Options.Create(options),
            new FakeLogger<HttpMds3MetadataService>(),
            timeProvider: _timeProvider);

        return (service, options);
    }

    [Fact]
    public async Task AlgNone_WithEmptySignature_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);
        var jwt = BuildJwt("""{"alg":"none","typ":"JWT"}""", payload, signer: null);

        var (service, _) = CreateService(jwt);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Contain("MDS3.Jwt.Algorithm");
        result.Error.Description.Should().Contain("none");
    }

    [Fact]
    public async Task AlgNone_WithForgedSignatureBytes_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);
        var jwt = BuildJwt("""{"alg":"none"}""", payload, _ => new byte[] { 1, 2, 3, 4, 5 });

        var (service, _) = CreateService(jwt);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Contain("MDS3.Jwt.Algorithm");
    }

    [Fact]
    public async Task SymmetricAlgorithm_Hs256_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes("super-secret-symmetric-key-12345"));
        var jwt = BuildJwt("""{"alg":"HS256","typ":"JWT"}""", payload, data => hmac.ComputeHash(data));

        var (service, _) = CreateService(jwt);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Contain("MDS3.Jwt.Algorithm");
        result.Error.Description.Should().Contain("Symmetric algorithm 'HS256' is prohibited");
    }

    [Fact]
    public async Task SymmetricAlgorithm_Hs384AndHs512_FailClosed()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);

        using var hmac384 = new HMACSHA384(Encoding.UTF8.GetBytes("key384"));
        var jwt384 = BuildJwt("""{"alg":"HS384"}""", payload, data => hmac384.ComputeHash(data));
        var (s384, _) = CreateService(jwt384);
        (await s384.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();

        using var hmac512 = new HMACSHA512(Encoding.UTF8.GetBytes("key512"));
        var jwt512 = BuildJwt("""{"alg":"HS512"}""", payload, data => hmac512.ComputeHash(data));
        var (s512, _) = CreateService(jwt512);
        (await s512.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task MissingOrEmptyAlgHeader_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);

        var jwtMissing = BuildJwt("""{"typ":"JWT"}""", payload, _ => [1, 2]);
        var (s1, _) = CreateService(jwtMissing);
        (await s1.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();

        var jwtEmpty = BuildJwt("""{"alg":""}""", payload, _ => [1, 2]);
        var (s2, _) = CreateService(jwtEmpty);
        (await s2.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task UntrustedSelfSignedRootCertificate_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);

        // Signed by attacker leaf chained to attacker root (which is NOT in TrustedRootCertificates)
        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(_attackerLeafCert.RawData), Convert.ToBase64String(_attackerRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data => _attackerLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var (service, _) = CreateService(jwt);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PolicyViolation");
        result.Error.Description.Should().Contain("MDS3.Jwt.UntrustedCertificate");
        result.Error.Description.Should().Contain("certificate chain validation failed");
    }

    [Fact]
    public async Task MissingOrEmptyX5c_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);

        var jwtNoX5c = BuildJwt("""{"alg":"RS256"}""", payload, _ => [1, 2, 3]);
        var (s1, _) = CreateService(jwtNoX5c);
        (await s1.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();

        var jwtEmptyX5c = BuildJwt("""{"alg":"RS256","x5c":[]}""", payload, _ => [1, 2, 3]);
        var (s2, _) = CreateService(jwtEmptyX5c);
        (await s2.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task TamperedSignatureBits_FailsVerification()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);

        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data =>
        {
            var sig = TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            sig[0] ^= 0xFF; // Flip bits in signature!
            return sig;
        });

        var (service, _) = CreateService(jwt);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("failed cryptographic verification");
    }

    [Fact]
    public async Task TamperedPayloadBytes_FailsVerification()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);

        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });

        var hB64 = Base64Url(Encoding.UTF8.GetBytes(headerJson));
        var pB64 = Base64Url(Encoding.UTF8.GetBytes(payload));
        var validSig = TrustedLeafRsa.SignData(Encoding.ASCII.GetBytes($"{hB64}.{pB64}"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        // Tamper payload after signing
        var tamperedPayload = payload.Replace("Tested Authenticator", "Malicious Injected Authenticator");
        var tamperedPB64 = Base64Url(Encoding.UTF8.GetBytes(tamperedPayload));

        var tamperedJwt = $"{hB64}.{tamperedPB64}.{Base64Url(validSig)}";

        var (service, _) = CreateService(tamperedJwt);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Contain("failed cryptographic verification");
    }

    [Fact]
    public async Task ValidTrustedSignature_Succeeds()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);

        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var (service, _) = CreateService(jwt);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();
        result.Value!.Aaguid.Should().Be(aaguid);
    }

    [Fact]
    public async Task ExpiredNextUpdate_WhenFreshnessEnforced_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        // nextUpdate is in the past relative to reference time (2026-06-01)
        var payload = BuildValidPayload("2026-01-01", aaguid);

        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var (service, _) = CreateService(jwt, opts => opts.EnforceFreshness = true);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.TokenExpired");
        result.Error.Description.Should().Contain("stale");
    }

    [Fact]
    public async Task ExpiredNextUpdate_WhenFreshnessDisabled_Succeeds()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-01-01", aaguid);

        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var (service, _) = CreateService(jwt, opts => opts.EnforceFreshness = false);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsSuccess.Should().BeTrue();
        result.Value!.Aaguid.Should().Be(aaguid);
    }

    [Fact]
    public async Task NextUpdate_WithinClockSkew_Succeeds()
    {
        var aaguid = Guid.NewGuid();
        // Reference time is 2026-06-01 12:00:00.
        // nextUpdate is 2026-06-01 11:58:00 (2 minutes ago).
        // MaxClockSkew is 5 minutes -> within skew tolerance.
        var nextUpdate = _referenceTime.AddMinutes(-2).ToString("yyyy-MM-ddTHH:mm:ssZ");
        var payload = BuildValidPayload(nextUpdate, aaguid);

        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var (service, _) = CreateService(jwt, opts =>
        {
            opts.EnforceFreshness = true;
            opts.MaxClockSkew = TimeSpan.FromMinutes(5);
        });

        var result = await service.GetMetadataAsync(aaguid);
        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task NextUpdate_ExceedingClockSkew_FailsClosed()
    {
        var aaguid = Guid.NewGuid();
        // Reference time is 2026-06-01 12:00:00.
        // nextUpdate is 2026-06-01 11:50:00 (10 minutes ago).
        // MaxClockSkew is 5 minutes -> exceeds skew tolerance.
        var nextUpdate = _referenceTime.AddMinutes(-10).ToString("yyyy-MM-ddTHH:mm:ssZ");
        var payload = BuildValidPayload(nextUpdate, aaguid);

        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var (service, _) = CreateService(jwt, opts =>
        {
            opts.EnforceFreshness = true;
            opts.MaxClockSkew = TimeSpan.FromMinutes(5);
        });

        var result = await service.GetMetadataAsync(aaguid);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.TokenExpired");
    }

    // ── SEC-077 & SEC-078: Monotonic Rollback, Mandatory nextUpdate, Stream Bound & ECDSA JWS ─

    [Fact]
    public async Task MissingOrMalformedNextUpdate_EvenWhenFreshnessDisabled_FailsClosed_SEC078()
    {
        var aaguid = Guid.NewGuid();
        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });

        var missingNextPayload = JsonSerializer.Serialize(new
        {
            no = 10,
            entries = new[] { new { aaguid = aaguid.ToString(), metadataStatement = new { description = "No nextUpdate" } } }
        });
        var missingJwt = BuildJwt(headerJson, missingNextPayload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var (s1, _) = CreateService(missingJwt, opts => opts.EnforceFreshness = false);
        var r1 = await s1.GetMetadataAsync(aaguid);
        r1.IsFailure.Should().BeTrue();
        r1.Error.Code.Should().Be("Security.InvalidToken");

        var malformedNextPayload = BuildValidPayload("not-an-iso-date", aaguid);
        var malformedJwt = BuildJwt(headerJson, malformedNextPayload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var (s2, _) = CreateService(malformedJwt, opts => opts.EnforceFreshness = false);
        var r2 = await s2.GetMetadataAsync(aaguid);
        r2.IsFailure.Should().BeTrue();
        r2.Error.Code.Should().Be("Security.InvalidToken");
    }

    [Fact]
    public async Task BlobNumberRollback_OlderSignedBlobServedOnRefresh_FailsClosed_SEC078()
    {
        var aaguid = Guid.NewGuid();
        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });

        var blobV42 = BuildJwt(
            headerJson,
            JsonSerializer.Serialize(new
            {
                no = 42,
                nextUpdate = "2026-08-01",
                entries = new[] { new { aaguid = aaguid.ToString(), metadataStatement = new { description = "v42" } } }
            }),
            data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var blobV41Rollback = BuildJwt(
            headerJson,
            JsonSerializer.Serialize(new
            {
                no = 41,
                nextUpdate = "2026-08-01",
                entries = new[] { new { aaguid = aaguid.ToString(), metadataStatement = new { description = "v41-rollback" } } }
            }),
            data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        int call = 0;
        var handler = new TestHttpMessageHandler(_ =>
        {
            var body = System.Threading.Interlocked.Increment(ref call) == 1 ? blobV42 : blobV41Rollback;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/jwt")
            };
        });

        var opts = new Mds3Options
        {
            CacheDuration = TimeSpan.FromMinutes(30),
            RevocationMode = X509RevocationMode.NoCheck
        };
        opts.TrustedRootCertificates.Add(TrustedRootCert);

        using var service = new HttpMds3MetadataService(
            new HttpClient(handler),
            Options.Create(opts),
            new FakeLogger<HttpMds3MetadataService>(),
            _timeProvider);

        var first = await service.GetMetadataAsync(aaguid);
        first.IsSuccess.Should().BeTrue();
        first.Value.Description.Should().Be("v42");

        _timeProvider.Advance(TimeSpan.FromHours(1));
        var second = await service.GetMetadataAsync(aaguid);
        second.IsFailure.Should().BeTrue();
        second.Error.Description.Should().Contain("MDS3.BlobRollback");
    }

    [Fact]
    public async Task OversizedBlobStream_ExceedingMaxBlobSizeBytes_FailsClosedBeforeDecoding_SEC077()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);
        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "RS256",
            x5c = new[] { Convert.ToBase64String(TrustedLeafCert.RawData), Convert.ToBase64String(TrustedRootCert.RawData) }
        });
        var jwt = BuildJwt(headerJson, payload, data => TrustedLeafRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var (service, _) = CreateService(jwt, opts => opts.MaxBlobSizeBytes = 256);
        var result = await service.GetMetadataAsync(aaguid);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PayloadTooLarge");
    }

    [Fact]
    public async Task EcdsaEs256Es384Es512_ValidIeeeP1363Succeeds_AndDerSignatureFails_SEC078()
    {
        var cases = new (ECCurve Curve, string JwsAlg, HashAlgorithmName Hash)[]
        {
            (ECCurve.NamedCurves.nistP256, "ES256", HashAlgorithmName.SHA256),
            (ECCurve.NamedCurves.nistP384, "ES384", HashAlgorithmName.SHA384),
            (ECCurve.NamedCurves.nistP521, "ES512", HashAlgorithmName.SHA512),
        };

        foreach (var (curve, jwsAlg, hash) in cases)
        {
            using var rootEc = ECDsa.Create(curve);
            var rootReq = new CertificateRequest($"CN=FIDO EC Root {jwsAlg}", rootEc, hash);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            using var rootCert = rootReq.CreateSelfSigned(_referenceTime.AddYears(-1), _referenceTime.AddYears(5));

            using var leafEc = ECDsa.Create(curve);
            var leafReq = new CertificateRequest($"CN=FIDO EC Signer {jwsAlg}", leafEc, hash);
            leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            using var leafCert = leafReq.Create(rootCert, _referenceTime.AddMonths(-6), _referenceTime.AddYears(2), [1, 2, 3, 4]);

            var aaguid = Guid.NewGuid();
            var payload = BuildValidPayload("2026-07-01", aaguid);
            var headerJson = JsonSerializer.Serialize(new
            {
                alg = jwsAlg,
                x5c = new[] { Convert.ToBase64String(leafCert.RawData), Convert.ToBase64String(rootCert.RawData) }
            });

            // 1. IEEE P1363 fixed-field JWS signature -> valid
            var p1363Jwt = BuildJwt(headerJson, payload, data => leafEc.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            var (validSvc, _) = CreateService(p1363Jwt, opts =>
            {
                opts.TrustedRootCertificates.Clear();
                opts.TrustedRootCertificates.Add(rootCert);
            });
            (await validSvc.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();

            // 2. ASN.1 DER signature in JWS -> rejected
            var derJwt = BuildJwt(headerJson, payload, data => leafEc.SignData(data, hash, DSASignatureFormat.Rfc3279DerSequence));
            var (derSvc, _) = CreateService(derJwt, opts =>
            {
                opts.TrustedRootCertificates.Clear();
                opts.TrustedRootCertificates.Add(rootCert);
            });
            (await derSvc.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
        }
    }

    [Fact]
    public async Task ValidateAuthenticatorStatusAsync_WhenBlobVerificationFails_FailsClosedEvenIfAllowUnknownTrue()
    {
        var aaguid = Guid.NewGuid();
        var payload = BuildValidPayload("2026-07-01", aaguid);
        var forgedJwt = BuildJwt("""{"alg":"none"}""", payload, null);

        var (service, _) = CreateService(forgedJwt, opts => opts.AllowUnknownAuthenticators = true);
        var statusResult = await service.ValidateAuthenticatorStatusAsync(aaguid);
        statusResult.IsFailure.Should().BeTrue();
    }
}
