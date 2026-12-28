// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests;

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
using EricksonLopez.Security.Testing.Logging;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

public sealed class Mds3GapClosureMutationTests
{
    [Fact]
    public async Task AddFidoMds3_NullParameterlessDisposedObjectNameAndDateTieOrder_KillMutants()
    {
        var nullEx = Assert.Throws<ArgumentNullException>(() => ((IServiceCollection)null!).AddFidoMds3());
        nullEx.StackTrace.Should().Contain(nameof(Mds3ServiceCollectionExtensions.AddFidoMds3))
            .And.NotContain("OptionsServiceCollectionExtensions");

        // Parameterless AddFidoMds3 explicitly registers IConfigureOptions<Mds3Options>
        var services = new ServiceCollection();
        services.AddFidoMds3();
        services.Should().Contain(static sd => sd.ServiceType == typeof(IConfigureOptions<Mds3Options>));

        services.AddLogging();
        services.AddSingleton<IAttestationTrustStore, DummyTrustStore>();
        services.AddFidoMds3();

        using var sp = services.BuildServiceProvider();
        var opts = sp.GetRequiredService<IOptions<Mds3Options>>().Value;
        opts.MetadataBlobUrl.Should().Be("https://mds3.fidoalliance.org/");
        sp.GetRequiredService<IAttestationTrustStore>().Should().BeOfType<Mds3AttestationTrustStore>();

        // Disposed RefreshAsync must throw ObjectDisposedException attributed to HttpMds3MetadataService (not SemaphoreSlim)
        var httpSvc = (HttpMds3MetadataService)sp.GetRequiredService<IMds3MetadataService>();
        httpSvc.Dispose();
        var ode = await Assert.ThrowsAsync<ObjectDisposedException>(() => httpSvc.RefreshAsync());
        ode.ObjectName.Should().Contain(nameof(HttpMds3MetadataService));
    }

    [Fact]
    public async Task Mds3AttestationTrustStore_NullAaguidCertCachingAndConfigureAwait_KillMutants()
    {
        using var rsa = RSA.Create(2048);
        using var globalRoot = new CertificateRequest("CN=GlobalRoot", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var entryRoot = new CertificateRequest("CN=EntryRoot", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        var aaguid = Guid.NewGuid();
        var validMeta = new AuthenticatorMetadata(
            "Certified",
            [new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertified, "2026-01-01")],
            [entryRoot.RawData, [], null!],
            DateTimeOffset.UtcNow,
            aaguid);
        var revokedMeta = new AuthenticatorMetadata(
            "Revoked",
            [new AuthenticatorStatusReport(AuthenticatorStatus.Revoked, "2026-01-01")],
            [entryRoot.RawData],
            DateTimeOffset.UtcNow,
            aaguid);

        var stubSvc = new StubMds3MetadataService
        {
            MetadataResult = Result<AuthenticatorMetadata>.Success(validMeta),
            StatusResult = Result.Success(),
        };

        var webAuthnOpts = Options.Create(new WebAuthnOptions { AttestationRootCertificates = [globalRoot] });

        // 1. Null/Empty AAGUID matrix
        using (var storeRequireCert = new Mds3AttestationTrustStore(stubSvc, webAuthnOpts, Options.Create(new Mds3Options { AllowUnknownAuthenticators = true, RequireFidoCertified = true })))
        {
            storeRequireCert.GetTrustAnchors("packed", null).Should().BeEmpty();
            storeRequireCert.GetTrustAnchors("packed", Guid.Empty).Should().BeEmpty();
        }

        using (var storeDisallowUnknown = new Mds3AttestationTrustStore(stubSvc, webAuthnOpts, Options.Create(new Mds3Options { AllowUnknownAuthenticators = false, RequireFidoCertified = false })))
        {
            storeDisallowUnknown.GetTrustAnchors("packed", null).Should().BeEmpty();
        }

        using (var storeAllowUnknown = new Mds3AttestationTrustStore(stubSvc, webAuthnOpts, Options.Create(new Mds3Options { AllowUnknownAuthenticators = true, RequireFidoCertified = false })))
        {
            storeAllowUnknown.GetTrustAnchors("packed", null).Should().ContainSingle().Which.Thumbprint.Should().Be(globalRoot.Thumbprint);
            stubSvc.MetadataResult = Result<AuthenticatorMetadata>.Failure(SecurityError.InvalidToken("unknown"));
            storeAllowUnknown.GetTrustAnchors("packed", Guid.NewGuid()).Should().ContainSingle().Which.Thumbprint.Should().Be(globalRoot.Thumbprint);
            stubSvc.MetadataResult = Result<AuthenticatorMetadata>.Success(validMeta);
        }

        using (var storeAllowUnknownEmptyRoots = new Mds3AttestationTrustStore(stubSvc, Options.Create(new WebAuthnOptions { AttestationRootCertificates = [] }), Options.Create(new Mds3Options { AllowUnknownAuthenticators = true, RequireFidoCertified = false })))
        {
            storeAllowUnknownEmptyRoots.GetTrustAnchors("packed", null).Should().BeEmpty();
        }

        // 2. EvaluateAuthenticatorStatus rejects Revoked even if ValidateAuthenticatorStatusAsync returns Success (kills L70)
        using (var storeRevoked = new Mds3AttestationTrustStore(stubSvc, webAuthnOpts, Options.Create(new Mds3Options())))
        {
            stubSvc.MetadataResult = Result<AuthenticatorMetadata>.Success(revokedMeta);
            storeRevoked.GetTrustAnchors("packed", aaguid).Should().BeEmpty();
        }

        // 3. Certificate cache hit returns same instance (ReferenceEquals) and Dispose disposes cached cert
        stubSvc.MetadataResult = Result<AuthenticatorMetadata>.Success(validMeta);
        var storeCaching = new Mds3AttestationTrustStore(stubSvc, Options.Create(new WebAuthnOptions()), Options.Create(new Mds3Options()));
        var r1 = storeCaching.GetTrustAnchors("packed", aaguid);
        var r2 = storeCaching.GetTrustAnchors("packed", aaguid);
        r1.Should().ContainSingle();
        r2.Should().ContainSingle();
        ReferenceEquals(r1[0], r2[0]).Should().BeTrue();
        var cachedCertRef = r1[0];
        storeCaching.Dispose();
        Assert.ThrowsAny<Exception>(() => cachedCertRef.GetRSAPublicKey());

        // 4. Malformed cert bytes are safely ignored without throwing
        var badCertMeta = new AuthenticatorMetadata(
            "BadCert",
            [new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertified, "2026-01-01")],
            [[0x01, 0x02, 0x03]],
            DateTimeOffset.UtcNow,
            aaguid);
        stubSvc.MetadataResult = Result<AuthenticatorMetadata>.Success(badCertMeta);
        using var storeBadCert = new Mds3AttestationTrustStore(stubSvc, Options.Create(new WebAuthnOptions()), Options.Create(new Mds3Options()));
        storeBadCert.GetTrustAnchors("packed", aaguid).Should().BeEmpty();

        // 5. ConfigureAwait(false) verification on GetTrustAnchors (L62, L75, L108)
        stubSvc.MetadataResult = Result<AuthenticatorMetadata>.Success(validMeta);
        stubSvc.YieldBeforeReturn = true;
        await Task.Run(() =>
        {
            var prev = SynchronizationContext.Current;
            var ctx = new RecordingSyncContext();
            SynchronizationContext.SetSynchronizationContext(ctx);
            try
            {
                using var storeAsync = new Mds3AttestationTrustStore(stubSvc, webAuthnOpts, Options.Create(new Mds3Options()));
                storeAsync.GetTrustAnchors("packed", aaguid).Should().NotBeEmpty();
                stubSvc.MetadataResult = Result<AuthenticatorMetadata>.Failure(SecurityError.InvalidToken("missing"));
                storeAsync.GetTrustAnchors("packed", aaguid).Should().NotBeEmpty();
                ctx.PostCount.Should().Be(0);
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(prev);
            }
        });
    }

    [Fact]
    public void EvaluateAuthenticatorStatus_OrderingTiesInvalidDatesAndMessages_KillMutants()
    {
        var aaguid = Guid.NewGuid();

        // Report with FidoCertified + DisallowedStatuses=null! must NOT throw NullReferenceException (kills L159)
        var metaCertified = new AuthenticatorMetadata(
            "CertifiedWithNullDisallowed",
            [new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertified, "2026-01-01")],
            [],
            DateTimeOffset.UtcNow,
            aaguid);
        HttpMds3MetadataService.EvaluateAuthenticatorStatus(
            metaCertified,
            new Mds3Options { DisallowedStatuses = null!, RequireFidoCertified = true }).IsSuccess.Should().BeTrue();

        // Null DisallowedStatuses with empty reports
        var metaEmpty = new AuthenticatorMetadata("DescA", [], [], DateTimeOffset.UtcNow, aaguid);
        var resNoReports = HttpMds3MetadataService.EvaluateAuthenticatorStatus(
            metaEmpty,
            new Mds3Options { DisallowedStatuses = null!, RequireFidoCertified = true });
        resNoReports.IsFailure.Should().BeTrue();
        resNoReports.Error.Code.Should().Be("Security.PolicyViolation");
        resNoReports.Error.Description.Should().Contain("MDS3.Status.Uncertified").And.Contain(aaguid.ToString()).And.Contain("DescA");

        // Invalid date maps to MinValue so later valid date wins regardless of array position (kills L179, L180, L187, L823)
        var badDateCertified = new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertified, "not-a-date");
        var wsDateCertified = new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertified, "   ");
        var laterNotCertified = new AuthenticatorStatusReport(AuthenticatorStatus.NotFidoCertified, "2026-01-01");
        var metaInvalidDate = new AuthenticatorMetadata(
            "InvalidDateDesc",
            [laterNotCertified, badDateCertified, wsDateCertified],
            [],
            DateTimeOffset.UtcNow,
            aaguid);
        var resInvalidDate = HttpMds3MetadataService.EvaluateAuthenticatorStatus(metaInvalidDate, new Mds3Options { RequireFidoCertified = true });
        resInvalidDate.IsFailure.Should().BeTrue();
        resInvalidDate.Error.Code.Should().Be("Security.PolicyViolation");
        resInvalidDate.Error.Description.Should().Contain("MDS3.Status.Uncertified").And.Contain("NotFidoCertified").And.Contain("InvalidDateDesc");

        // Equal dates preserve original index order across 100 elements so IntroSort would reorder without tie-breaker (kills L186)
        var sameDateCert = new AuthenticatorStatusReport(AuthenticatorStatus.FidoCertified, "2026-02-01");
        var sameDateUncert = new AuthenticatorStatusReport(AuthenticatorStatus.NotFidoCertified, "2026-02-01");
        var tieReports1 = new List<AuthenticatorStatusReport>(100);
        for (int i = 0; i < 99; i++)
        {
            tieReports1.Add(sameDateCert);
        }
        tieReports1.Add(sameDateUncert);
        var metaTie1 = new AuthenticatorMetadata("Tie1", tieReports1, [], DateTimeOffset.UtcNow, aaguid);
        HttpMds3MetadataService.EvaluateAuthenticatorStatus(metaTie1, new Mds3Options { RequireFidoCertified = true }).IsFailure.Should().BeTrue();

        var tieReports2 = new List<AuthenticatorStatusReport>(100);
        for (int i = 0; i < 99; i++)
        {
            tieReports2.Add(sameDateUncert);
        }
        tieReports2.Add(sameDateCert);
        var metaTie2 = new AuthenticatorMetadata("Tie2", tieReports2, [], DateTimeOffset.UtcNow, aaguid);
        HttpMds3MetadataService.EvaluateAuthenticatorStatus(metaTie2, new Mds3Options { RequireFidoCertified = true }).IsSuccess.Should().BeTrue();

        // UpdateAvailable alone does NOT grant active FIDO certification (kills L193)
        var metaUpdateOnly = new AuthenticatorMetadata(
            "UpdateOnly",
            [new AuthenticatorStatusReport(AuthenticatorStatus.UpdateAvailable, "2026-03-01")],
            [],
            DateTimeOffset.UtcNow,
            aaguid);
        var resUpdateOnly = HttpMds3MetadataService.EvaluateAuthenticatorStatus(metaUpdateOnly, new Mds3Options { RequireFidoCertified = true });
        resUpdateOnly.IsFailure.Should().BeTrue();
        resUpdateOnly.Error.Code.Should().Be("Security.PolicyViolation");
        resUpdateOnly.Error.Description.Should().Contain("MDS3.Status.Uncertified").And.Contain("UpdateAvailable");
    }

    [Fact]
    public async Task HttpMds3MetadataService_ValidationChainLimitsDisposeAndConfigureAwait_KillMutants()
    {
        var now = new DateTimeOffset(2020, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var fakeTime = new FakeTimeProvider(now);
        var aaguid = Guid.NewGuid();

        // Build 3-tier RSA chain valid ONLY in 2020 (already expired in 2026 -> proves TimeProvider + VerificationTimeIgnored=false!)
        using var rootRsa = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=MDS3 2020 Root", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var rootCert = rootReq.CreateSelfSigned(now.AddDays(-30), now.AddDays(30));

        using var interRsa = RSA.Create(2048);
        var interReq = new CertificateRequest("CN=MDS3 2020 Inter", interRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var interCert = interReq.Create(rootCert, now.AddDays(-20), now.AddDays(20), [0x10, 0x11]);

        using var leafRsa = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=MDS3 2020 Leaf", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var interWithKey = interCert.CopyWithPrivateKey(interRsa);
        using var leafCert = leafReq.Create(interWithKey, now.AddDays(-10), now.AddDays(10), [0x20, 0x21]);

        string BuildMds3Jwt(long blobNo, string nextUpdateStr, string alg = "RS256", X509Certificate2[]? chain = null, RSA? rsaSigner = null, ECDsa? ecdsaSigner = null, string? overridePayload = null)
        {
            chain ??= [leafCert, interCert];
            var x5c = new string[chain.Length];
            for (int i = 0; i < chain.Length; i++)
            {
                x5c[i] = Convert.ToBase64String(chain[i].RawData);
            }

            var headerJson = JsonSerializer.Serialize(new { alg, typ = "JWT", x5c });
            var payloadJson = overridePayload ?? JsonSerializer.Serialize(new
            {
                no = blobNo,
                nextUpdate = nextUpdateStr,
                entries = new[]
                {
                    new
                    {
                        aaguid = aaguid.ToString(),
                        metadataStatement = new { description = "TestAuth" },
                        statusReports = new[] { new { status = "FIDO_CERTIFIED", effectiveDate = "2020-05-01" } },
                    },
                },
            });
            var h = Base64Url(Encoding.UTF8.GetBytes(headerJson));
            var p = Base64Url(Encoding.UTF8.GetBytes(payloadJson));
            var signingInput = Encoding.ASCII.GetBytes($"{h}.{p}");
            byte[] sig;
            if (ecdsaSigner is not null)
            {
                sig = ecdsaSigner.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            else
            {
                var r = rsaSigner ?? leafRsa;
                var padding = alg.StartsWith("PS", StringComparison.OrdinalIgnoreCase) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
                sig = r.SignData(signingInput, HashAlgorithmName.SHA256, padding);
            }

            return $"{h}.{p}.{Base64Url(sig)}";
        }

        new Mds3Options().EnforceFreshness.Should().BeTrue(); // kills Mds3Options L65

        // 1. IHttpClientFactory constructor + TimeProvider precedence + 3-tier ExtraStore + PS256 with 2048-bit RSA + exact MaxClockSkew boundary + cache hit before nextUpdate & expiration via nextUpdate < defaultExpiry
        int factoryFetches = 0;
        var factory = new TrackingHttpClientFactory(_ =>
        {
            factoryFetches++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes(BuildMds3Jwt(5, now.AddMinutes(10).ToString("O"), alg: "PS256"))),
            };
        });
        var opts1 = Options.Create(new Mds3Options
        {
            TrustedRootCertificates = [rootCert],
            RevocationMode = X509RevocationMode.NoCheck,
            CacheDuration = TimeSpan.FromHours(24),
        });
        var mdsLogger = new FakeLogger<HttpMds3MetadataService>();
        using (var svcFactory = new HttpMds3MetadataService(factory, opts1, mdsLogger, fakeTime))
        {
            var metaRes = await svcFactory.GetMetadataAsync(aaguid);
            metaRes.IsSuccess.Should().BeTrue();
            mdsLogger.Entries.Should().Contain(static e => e.Message.Contains("FIDO MDS3 BLOB #5 loaded", StringComparison.Ordinal));
            factory.DisposedCount.Should().Be(1);
            factoryFetches.Should().Be(1);

            // Advance 5m: STILL before nextUpdate (10m) -> MUST use cache (kills L325 {})
            fakeTime.Advance(TimeSpan.FromMinutes(5));
            (await svcFactory.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
            factoryFetches.Should().Be(1);

            // Advance 10m more (total 15m): past nextUpdate (10m) but before CacheDuration (24h) -> MUST refresh (kills L324/else)
            fakeTime.Advance(TimeSpan.FromMinutes(10));
            factory.ResponseFactory = _ =>
            {
                factoryFetches++;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(Encoding.UTF8.GetBytes(BuildMds3Jwt(4, fakeTime.GetUtcNow().AddMinutes(10).ToString("O"), alg: "PS256"))),
                };
            };
            var rollbackRes = await svcFactory.ValidateAuthenticatorStatusAsync(aaguid);
            rollbackRes.IsFailure.Should().BeTrue();
            rollbackRes.Error.Code.Should().Be("Security.PolicyViolation");
            rollbackRes.Error.Description.Should().Contain("MDS3.BlobRollback").And.Contain("no=4").And.Contain("no=5");
            factoryFetches.Should().Be(2);
        }

        // 2. RefreshAsync + Dispose + ObjectDisposedException + SemaphoreSlim release + RefreshAsync replaces cached entries (kills L149 statement)
        var aaguidRefreshed = Guid.NewGuid();
        var jwtValid = BuildMds3Jwt(10, now.AddDays(5).ToString("O"), alg: "RS256");
        var jwtRefreshed = BuildMds3Jwt(11, now.AddDays(5).ToString("O"), alg: "RS256", overridePayload: JsonSerializer.Serialize(new
        {
            no = 11,
            nextUpdate = now.AddDays(5).ToString("O"),
            entries = new[]
            {
                new
                {
                    aaguid = aaguidRefreshed.ToString(),
                    metadataStatement = new { description = "RefreshedAuth" },
                    statusReports = new[] { new { status = "FIDO_CERTIFIED", effectiveDate = "2020-05-01" } },
                },
            },
        }));
        bool serveRefreshed = false;
        using (var http = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(serveRefreshed ? jwtRefreshed : jwtValid, Encoding.UTF8, "application/jwt"),
        })))
        {
            var svcRefresh = new HttpMds3MetadataService(http, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            (await svcRefresh.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
            serveRefreshed = true;
            await svcRefresh.RefreshAsync();
            await svcRefresh.RefreshAsync(); // proves _refreshLock.Release() ran (kills L153)
            (await svcRefresh.GetMetadataAsync(aaguidRefreshed)).IsSuccess.Should().BeTrue(); // proves RefreshAsync actually reloaded cache!
            (await svcRefresh.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
            svcRefresh.Dispose();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => svcRefresh.RefreshAsync());
        }

        // 3. Unknown AAGUID with AllowUnknownAuthenticators = false -> ValidateAuthenticatorStatusAsync message (kills L136)
        using (var http = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(jwtValid, Encoding.UTF8, "application/jwt") })))
        {
            using var svcStrict = new HttpMds3MetadataService(
                http,
                Options.Create(new Mds3Options { TrustedRootCertificates = [rootCert], RevocationMode = X509RevocationMode.NoCheck, AllowUnknownAuthenticators = false }),
                new FakeLogger<HttpMds3MetadataService>(),
                fakeTime);
            var unknownGuid = Guid.NewGuid();
            var unkRes = await svcStrict.ValidateAuthenticatorStatusAsync(unknownGuid);
            unkRes.IsFailure.Should().BeTrue();
            unkRes.Error.Description.Should().Contain("strict MDS3 policy");
        }

        // 4. MaxBlobSizeBytes = 0 -> MDS3.MaxBlobSizeBytes + exact MaxBlobSizeBytes boundary (Content-Length == max and stream == max succeed!)
        using (var http = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes(jwtValid)) })))
        {
            using var svcZeroMax = new HttpMds3MetadataService(
                http,
                Options.Create(new Mds3Options { MaxBlobSizeBytes = 0 }),
                new FakeLogger<HttpMds3MetadataService>(),
                fakeTime);
            var zeroMaxRes = await svcZeroMax.GetMetadataAsync(aaguid);
            zeroMaxRes.IsFailure.Should().BeTrue();
            zeroMaxRes.Error.Code.Should().Be("Security.PolicyViolation");
            zeroMaxRes.Error.Description.Should().Contain("MDS3.MaxBlobSizeBytes").And.Contain("positive byte limit");

            using var svcExactMax = new HttpMds3MetadataService(
                http,
                Options.Create(new Mds3Options { TrustedRootCertificates = [rootCert], RevocationMode = X509RevocationMode.NoCheck, MaxBlobSizeBytes = Encoding.UTF8.GetByteCount(jwtValid) }),
                new FakeLogger<HttpMds3MetadataService>(),
                fakeTime);
            (await svcExactMax.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
        }

        // 5. HTTP 500 error WITH valid JWT body triggers EnsureSuccessStatusCode -> Failure (kills L360)
        using (var http500 = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent(jwtValid, Encoding.UTF8, "application/jwt") })))
        {
            using var svc500 = new HttpMds3MetadataService(http500, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            (await svc500.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
        }

        // 6. ValidateJwtSignature=false with VALID payload succeeds (kills L434) and with invalid JSON payload fails JSON parse; ValidateJwtSignature=true with invalid JSON payload fails in header fields
        var validUnverifiedPayload = JsonSerializer.Serialize(new
        {
            no = 1,
            nextUpdate = now.AddDays(1).ToString("O"),
            entries = new[]
            {
                new
                {
                    aaguid = aaguid.ToString(),
                    metadataStatement = new { description = "UnverifiedValid" },
                    statusReports = new[] { new { status = "FIDO_CERTIFIED", effectiveDate = "2020-05-01" } },
                },
            },
        });
        var hUnverified = Base64Url(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\"}"));
        var goodUnverifiedJwt = $"{hUnverified}.{Base64Url(Encoding.UTF8.GetBytes(validUnverifiedPayload))}.{Base64Url([1, 2])}";
        using (var httpGoodUnverified = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(goodUnverifiedJwt) })))
        {
            using var svcNoSigOk = new HttpMds3MetadataService(
                httpGoodUnverified,
                Options.Create(new Mds3Options { ValidateJwtSignature = false }),
                new FakeLogger<HttpMds3MetadataService>(),
                fakeTime);
            var rOk = await svcNoSigOk.GetMetadataAsync(aaguid);
            rOk.IsSuccess.Should().BeTrue();
            rOk.Value.Description.Should().Be("UnverifiedValid");
        }

        var badJsonJwt = $"{hUnverified}.{Base64Url(Encoding.UTF8.GetBytes("{not-json"))}.{Base64Url([1, 2])}";
        using (var httpBadJson = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(badJsonJwt) })))
        {
            using var svcNoSig = new HttpMds3MetadataService(
                httpBadJson,
                Options.Create(new Mds3Options { ValidateJwtSignature = false }),
                new FakeLogger<HttpMds3MetadataService>(),
                fakeTime);
            var rBadJson = await svcNoSig.GetMetadataAsync(aaguid);
            rBadJson.IsFailure.Should().BeTrue();
            rBadJson.Error.Description.Should().Contain("Failed to parse FIDO MDS3 BLOB JSON payload");
        }

        var signedBadJsonJwt = BuildMds3Jwt(11, now.AddDays(1).ToString("O"), overridePayload: "{not-json");
        using (var httpSignedBadJson = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(signedBadJsonJwt) })))
        {
            using var svcSig = new HttpMds3MetadataService(httpSignedBadJson, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            (await svcSig.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
        }

        // 7. Leaf certificate with CA=true -> MDS3.Jwt.LeafCertificate
        var caLeafJwt = BuildMds3Jwt(12, now.AddDays(1).ToString("O"), chain: [interCert], rsaSigner: interRsa);
        using (var httpCaLeaf = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(caLeafJwt) })))
        {
            using var svcCaLeaf = new HttpMds3MetadataService(httpCaLeaf, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            var rCaLeaf = await svcCaLeaf.GetMetadataAsync(aaguid);
            rCaLeaf.IsFailure.Should().BeTrue();
            rCaLeaf.Error.Code.Should().Be("Security.PolicyViolation");
            rCaLeaf.Error.Description.Should().Contain("MDS3.Jwt.LeafCertificate");
        }

        // 8. Leaf certificate exact NotBefore & NotAfter boundaries (kills L546 < -> <=, - -> +, > -> >=)
        var notBeforeTime = new FakeTimeProvider(leafCert.NotBefore.ToUniversalTime());
        var jwtAtNotBefore = BuildMds3Jwt(13, leafCert.NotAfter.ToUniversalTime().AddDays(1).ToString("O"));
        using (var httpNb = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(jwtAtNotBefore) })))
        {
            using var svcNbSkew = new HttpMds3MetadataService(httpNb, opts1, new FakeLogger<HttpMds3MetadataService>(), notBeforeTime);
            (await svcNbSkew.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();

            var zeroSkewOptsNb = Options.Create(new Mds3Options
            {
                TrustedRootCertificates = [rootCert],
                RevocationMode = X509RevocationMode.NoCheck,
                MaxClockSkew = TimeSpan.Zero,
            });
            using var svcNbZero = new HttpMds3MetadataService(httpNb, zeroSkewOptsNb, new FakeLogger<HttpMds3MetadataService>(), notBeforeTime);
            (await svcNbZero.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
        }

        var skewTime = new FakeTimeProvider(leafCert.NotAfter.ToUniversalTime());
        var jwtAtNotAfter = BuildMds3Jwt(13, leafCert.NotAfter.ToUniversalTime().AddDays(1).ToString("O"));
        using (var httpSkew = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(jwtAtNotAfter) })))
        {
            using var svcSkew1 = new HttpMds3MetadataService(httpSkew, opts1, new FakeLogger<HttpMds3MetadataService>(), skewTime);
            (await svcSkew1.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();

            var positiveSkewTime = new FakeTimeProvider(leafCert.NotAfter.ToUniversalTime().AddMinutes(2));
            using var svcSkewPositive = new HttpMds3MetadataService(httpSkew, opts1, new FakeLogger<HttpMds3MetadataService>(), positiveSkewTime);
            (await svcSkewPositive.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();

            var zeroSkewOpts = Options.Create(new Mds3Options
            {
                TrustedRootCertificates = [rootCert],
                RevocationMode = X509RevocationMode.NoCheck,
                MaxClockSkew = TimeSpan.Zero,
            });
            using var svcSkew2 = new HttpMds3MetadataService(httpSkew, zeroSkewOpts, new FakeLogger<HttpMds3MetadataService>(), skewTime);
            (await svcSkew2.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
        }

        // 8b. 4096-bit RSA key for RS256 and PS256 kills rsa.KeySize < 2048 -> > 2048 (L632, L648)
        using var rsa4096 = RSA.Create(4096);
        var leaf4096Req = new CertificateRequest("CN=MDS3 4096 Leaf", rsa4096, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leaf4096Req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leaf4096Req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var leaf4096 = leaf4096Req.Create(interWithKey, now.AddDays(-10), now.AddDays(10), [0x22, 0x23]);

        foreach (var alg4096 in new[] { "RS256", "PS256" })
        {
            var jwt4096 = BuildMds3Jwt(14, now.AddDays(1).ToString("O"), alg: alg4096, chain: [leaf4096, interCert], rsaSigner: rsa4096);
            using var http4096 = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(jwt4096) }));
            using var svc4096 = new HttpMds3MetadataService(http4096, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            (await svc4096.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
        }

        // 9. ES256 signature succeeds + wrong curve (P-384 cert with ES256 alg) fails
        using var ecdsa256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecRootReq = new CertificateRequest("CN=EC256 Root", ecdsa256, HashAlgorithmName.SHA256);
        ecRootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ecRoot = ecRootReq.CreateSelfSigned(now.AddDays(-30), now.AddDays(30));
        using var ecdsaLeaf256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecLeafReq = new CertificateRequest("CN=EC256 Leaf", ecdsaLeaf256, HashAlgorithmName.SHA256);
        ecLeafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var ecLeaf = ecLeafReq.Create(ecRoot, now.AddDays(-10), now.AddDays(10), [0x30, 0x31]);

        var es256Jwt = BuildMds3Jwt(14, now.AddDays(1).ToString("O"), alg: "ES256", chain: [ecLeaf], ecdsaSigner: ecdsaLeaf256);
        using (var httpEs256 = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(es256Jwt) })))
        {
            var ecOpts = Options.Create(new Mds3Options { TrustedRootCertificates = [ecRoot], RevocationMode = X509RevocationMode.NoCheck });
            using var svcEs256 = new HttpMds3MetadataService(httpEs256, ecOpts, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            (await svcEs256.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
        }

        // 10. Untrusted chain status message includes "; " (kills L598) + exact nextUpdate + MaxClockSkew freshness boundary (kills L797) + whitespace nextUpdate (kills L812)
        using (var httpUntrusted = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(es256Jwt) })))
        {
            using var svcUntrusted = new HttpMds3MetadataService(httpUntrusted, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            var rUntrusted = await svcUntrusted.GetMetadataAsync(aaguid);
            rUntrusted.IsFailure.Should().BeTrue();
            rUntrusted.Error.Description.Should().EndWith(";").And.Contain("MDS3 certificate chain validation failed: ");
            rUntrusted.Error.Description.Length.Should().BeGreaterThan(95);
        }

        var exactFreshTime = new FakeTimeProvider(now.AddMinutes(5));
        var jwtExactNextUpdate = BuildMds3Jwt(15, now.ToString("O"));
        using (var httpFresh = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(jwtExactNextUpdate) })))
        {
            using var svcFresh = new HttpMds3MetadataService(httpFresh, opts1, new FakeLogger<HttpMds3MetadataService>(), exactFreshTime);
            (await svcFresh.GetMetadataAsync(aaguid)).IsSuccess.Should().BeTrue();
        }

        var jwtWhitespaceNext = BuildMds3Jwt(16, "   ");
        using (var httpWsNext = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(jwtWhitespaceNext) })))
        {
            using var svcWsNext = new HttpMds3MetadataService(httpWsNext, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
            (await svcWsNext.GetMetadataAsync(aaguid)).IsFailure.Should().BeTrue();
        }

        // 10b. DateTimeStyles.AssumeUniversal | AdjustToUniversal: nextUpdate without timezone suffix assumes UTC (kills L818 &)
        var tzNow = new DateTimeOffset(2020, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var jwtNoTz = BuildMds3Jwt(17, "2020-06-01T12:00:00");
        using (var httpNoTz = new HttpClient(new TestHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(jwtNoTz) })))
        {
            var tzOpts = Options.Create(new Mds3Options
            {
                TrustedRootCertificates = [rootCert],
                RevocationMode = X509RevocationMode.NoCheck,
                MaxClockSkew = TimeSpan.Zero,
            });
            using var svcNoTz = new HttpMds3MetadataService(httpNoTz, tzOpts, new FakeLogger<HttpMds3MetadataService>(), new FakeTimeProvider(tzNow.AddMinutes(1)));
            var tzRes = await svcNoTz.GetMetadataAsync(aaguid);
            tzRes.IsFailure.Should().BeTrue();
            tzRes.Error.Code.Should().Be("Security.TokenExpired");
        }

        // 11. ConfigureAwait(false) across GetMetadataAsync / ValidateAuthenticatorStatusAsync / RefreshAsync / DownloadBoundedBlobAsync (kills 10 ConfigureAwait mutants)
        await Task.Run(async () =>
        {
            var prevCtx = SynchronizationContext.Current;
            var ctx = new RecordingSyncContext();
            SynchronizationContext.SetSynchronizationContext(ctx);
            try
            {
                using var asyncHttp = new HttpClient(new AsyncYieldingHandler(Encoding.UTF8.GetBytes(jwtValid)));
                using var svcAsync = new HttpMds3MetadataService(asyncHttp, opts1, new FakeLogger<HttpMds3MetadataService>(), fakeTime);
                (await svcAsync.GetMetadataAsync(aaguid).ConfigureAwait(false)).IsSuccess.Should().BeTrue();
                await svcAsync.RefreshAsync().ConfigureAwait(false);
                (await svcAsync.ValidateAuthenticatorStatusAsync(aaguid).ConfigureAwait(false)).IsSuccess.Should().BeTrue();
                ctx.PostCount.Should().Be(0);
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(prevCtx);
            }
        });
    }

    private static string Base64Url(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed class DummyTrustStore : IAttestationTrustStore
    {
        public IReadOnlyList<X509Certificate2> GetTrustAnchors(string format, Guid? aaguid) => [];
    }

    private sealed class StubMds3MetadataService : IMds3MetadataService
    {
        public Result<AuthenticatorMetadata> MetadataResult { get; set; } = Result<AuthenticatorMetadata>.Failure(SecurityError.InvalidToken("none"));
        public Result StatusResult { get; set; } = Result.Success();
        public bool YieldBeforeReturn { get; set; }

        public async Task<Result<AuthenticatorMetadata>> GetMetadataAsync(Guid aaguid, CancellationToken cancellationToken = default)
        {
            if (YieldBeforeReturn)
            {
                await Task.Delay(5, cancellationToken).ConfigureAwait(false);
            }

            return MetadataResult;
        }

        public async Task<Result> ValidateAuthenticatorStatusAsync(Guid aaguid, CancellationToken cancellationToken = default)
        {
            if (YieldBeforeReturn)
            {
                await Task.Delay(5, cancellationToken).ConfigureAwait(false);
            }

            return StatusResult;
        }

        public Task RefreshAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class TrackingHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> responseFactory) : IHttpClientFactory
    {
        public Func<HttpRequestMessage, HttpResponseMessage> ResponseFactory { get; set; } = responseFactory;
        public int DisposedCount { get; private set; }

        public HttpClient CreateClient(string name) =>
            new TrackedHttpClient(new TestHttpMessageHandler(ResponseFactory), () => DisposedCount++);

        private sealed class TrackedHttpClient(HttpMessageHandler handler, Action onDispose) : HttpClient(handler)
        {
            protected override void Dispose(bool disposing)
            {
                onDispose();
                base.Dispose(disposing);
            }
        }
    }

    private sealed class AsyncYieldingHandler(byte[] body) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new AsyncYieldingContent(body),
            };
        }

        private sealed class AsyncYieldingContent(byte[] data) : HttpContent
        {
            protected override Task<Stream> CreateContentReadStreamAsync() =>
                Task.Run<Stream>(async () =>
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

                int n = Math.Min(buffer.Length, data.Length - _pos);
                data.AsSpan(_pos, n).CopyTo(buffer.Span);
                _pos += n;
                return n;
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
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
}
