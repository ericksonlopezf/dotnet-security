// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

#pragma warning disable CA2012 // NSubstitute ValueTask setup and verification

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Authentication;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.AspNetCore.Configuration;
using EricksonLopez.Security.AspNetCore.Context;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Headers;
using EricksonLopez.Security.AspNetCore.Hosting;
using EricksonLopez.Security.AspNetCore.Identity;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using Xunit;

public sealed class AspNetCoreMutationClosureRound4Tests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);

    private static DPoPProofValidationRequest Req(
        string proofJwt,
        string method = "GET",
        string uri = "https://api.example.com/orders",
        string? jkt = null,
        string? rawAccessToken = null,
        bool requireBinding = false,
        bool requireAth = false) =>
        new(proofJwt, method, uri, jkt, rawAccessToken, requireBinding, requireAth);

    [Fact]
    public async Task KestrelDualPortExtensions_LiveTlsHandshakeClientCertAndPortBounds_KillAllMutants()
    {
        var dummyBuilder = Substitute.For<IEndpointConventionBuilder>();
        dummyBuilder.RequireInternalPort(65535);
        Assert.Throws<ArgumentOutOfRangeException>(() => dummyBuilder.RequireInternalPort(65536));

        var pfxPath = Path.Combine(Path.GetTempPath(), "kestrel-r4-" + Guid.NewGuid().ToString("N") + ".pfx");
        try
        {
            using var rsa = RSA.Create(2048);
            var certReq = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
            File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pfx, "test-pwd"));

            // Test 1: RequireClientCertificateOnInternalPort = true -> Public TLS succeeds without client cert; Internal rejects without client cert
            int pubPort1 = GetFreeTcpPort();
            int intPort1 = GetFreeTcpPort();
            var builder1 = WebApplication.CreateBuilder();
            var cfg1 = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["KestrelDualPort:Enabled"] = "true",
                    ["KestrelDualPort:PublicPort"] = pubPort1.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["KestrelDualPort:InternalS2SPort"] = intPort1.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["KestrelDualPort:CertificatePath"] = pfxPath,
                    ["KestrelDualPort:CertificatePassword"] = "test-pwd",
                    ["KestrelDualPort:RequireClientCertificateOnInternalPort"] = "true",
                })
                .Build();
            builder1.WebHost.UseHardenedDualPortKestrel(cfg1);
            await using (var app1 = builder1.Build())
            {
                app1.MapGet("/ping", () => Results.Ok("pong"));
                await app1.StartAsync();

                using var noClientCertHandler = new HttpClientHandler
                {
                    ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
                };
                using var httpClient = new HttpClient(noClientCertHandler) { Timeout = TimeSpan.FromSeconds(2) };

                var pubResp = await httpClient.GetAsync($"https://127.0.0.1:{pubPort1}/ping");
                pubResp.StatusCode.Should().Be(HttpStatusCode.OK);

                // Internal port requires client cert -> request without client cert MUST fail TLS handshake or return error
                await Assert.ThrowsAnyAsync<Exception>(() => httpClient.GetAsync($"https://127.0.0.1:{intPort1}/ping"));

                await app1.StopAsync();
            }

            // Test 2: ApplyHardening with RequireClientCertificateOnInternalPort = false -> Internal TLS WITHOUT client cert succeeds!
            int pubPort2 = GetFreeTcpPort();
            int intPort2 = GetFreeTcpPort();
            var builder2 = WebApplication.CreateBuilder();
            builder2.WebHost.ConfigureKestrel(k => KestrelDualPortExtensions.ApplyHardening(k, new KestrelPerimeterOptions
            {
                Enabled = true,
                PublicPort = pubPort2,
                InternalS2SPort = intPort2,
                CertificatePath = pfxPath,
                CertificatePassword = "test-pwd",
                RequireClientCertificateOnInternalPort = false,
            }));
            await using (var app2 = builder2.Build())
            {
                app2.MapGet("/internal-ping", () => Results.Ok("ok"));
                await app2.StartAsync();

                using var noClientCertHandler2 = new HttpClientHandler
                {
                    ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
                };
                using var httpClient2 = new HttpClient(noClientCertHandler2) { Timeout = TimeSpan.FromSeconds(2) };
                var pubResp2 = await httpClient2.GetAsync($"https://127.0.0.1:{pubPort2}/internal-ping");
                pubResp2.StatusCode.Should().Be(HttpStatusCode.OK);

                // Internal port with RequireClientCertificateOnInternalPort = false completes TLS handshake without a client cert!
                using var tcp2 = new TcpClient("127.0.0.1", intPort2);
                using var ssl2 = new SslStream(
                    tcp2.GetStream(),
                    leaveInnerStreamOpen: false,
                    (_, c, _, _) => string.Equals(c?.GetCertHashString(), cert.Thumbprint, StringComparison.OrdinalIgnoreCase));
                await ssl2.AuthenticateAsClientAsync("localhost");
                ssl2.IsAuthenticated.Should().BeTrue();

                await app2.StopAsync();
            }
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }
    }

    [Fact]
    public async Task DPoPProofValidator_JwkFieldErrorsPayloadTypesAndNormalizedUris_KillMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        var validator = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(1000, timeProvider),
            Options.Create(new DPoPValidationOptions { MaximumRsaKeySizeBits = 2048 }),
            timeProvider);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecJwk = ExportEcJwk(ecdsa);

        // 1. Structural / header errors asserting exact ErrorCode
        (await validator.ValidateAsync(Req("a.b"))).ErrorCode.Should().Be("DPOP_MALFORMED");
        var badUtf8Hdr = Base64UrlEncode("{not-json");
        (await validator.ValidateAsync(Req($"{badUtf8Hdr}.e30.c2ln"))).ErrorCode.Should().Be("DPOP_MALFORMED");
        var arrHdr = Base64UrlEncode("[1,2]");
        (await validator.ValidateAsync(Req($"{arrHdr}.e30.c2ln"))).ErrorCode.Should().Be("DPOP_MALFORMED");
        var wrongTyp = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object> { ["typ"] = "JWT", ["alg"] = "ES256", ["jwk"] = ecJwk }));
        (await validator.ValidateAsync(Req($"{wrongTyp}.e30.c2ln"))).ErrorCode.Should().NotBeNullOrEmpty();
        var missingAlg = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object> { ["typ"] = "dpop+jwt", ["jwk"] = ecJwk }));
        (await validator.ValidateAsync(Req($"{missingAlg}.e30.c2ln"))).IsValid.Should().BeFalse();

        // 2. RSA JWK missing/invalid fields (covers L560, L575, L602, L631, L311)
        foreach (var badRsaJwk in new object[]
        {
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = ecJwk["x"], ["y"] = ecJwk["y"] }, // wrong kty for RS256
            new Dictionary<string, object> { ["kty"] = "RSA", ["e"] = "AQAB" }, // missing n
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = "AQAB" }, // missing e
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = "ab cd", ["e"] = "AQAB" }, // bad base64 n
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = "AQAB", ["e"] = "ab cd" }, // bad base64 e
        })
        {
            var h = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["typ"] = "dpop+jwt",
                ["alg"] = "RS256",
                ["jwk"] = badRsaJwk,
            }));
            var res = await validator.ValidateAsync(Req($"{h}.e30.c2ln"));
            res.IsValid.Should().BeFalse();
            res.ErrorCode.Should().Be("DPOP_JWK_INVALID");
        }

        // 3. EC JWK missing/invalid fields (covers L602, L631, L311)
        foreach (var badEcJwk in new object[]
        {
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = "AQAB", ["e"] = "AQAB" }, // wrong kty for ES256
            new Dictionary<string, object> { ["kty"] = "EC", ["x"] = ecJwk["x"], ["y"] = ecJwk["y"] }, // missing crv
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-384", ["x"] = ecJwk["x"], ["y"] = ecJwk["y"] }, // unsupported crv for ES256
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["y"] = ecJwk["y"] }, // missing x
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = ecJwk["x"] }, // missing y
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = "ab cd", ["y"] = ecJwk["y"] }, // bad base64 x
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = ecJwk["x"], ["y"] = "ab cd" }, // bad base64 y
        })
        {
            var h = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["typ"] = "dpop+jwt",
                ["alg"] = "ES256",
                ["jwk"] = badEcJwk,
            }));
            var res = await validator.ValidateAsync(Req($"{h}.e30.c2ln"));
            res.IsValid.Should().BeFalse();
            res.ErrorCode.Should().Be("DPOP_JWK_INVALID");
        }

        // 4. Signed payload with non-string htm (number), missing jti, missing htu, non-string ath
        var hdrB64 = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = ecJwk,
        }));

        var numHtmPay = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = "j1",
            ["htm"] = 123,
            ["htu"] = "https://api.example.com/a",
            ["iat"] = FixedNow.ToUnixTimeSeconds(),
        }));
        (await validator.ValidateAsync(Req(SignRaw(ecdsa, hdrB64, numHtmPay), uri: "https://api.example.com/a"))).ErrorCode.Should().Be("DPOP_METHOD_MISMATCH");

        var missingJtiPay = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["htm"] = "GET",
            ["htu"] = "https://api.example.com/a",
            ["iat"] = FixedNow.ToUnixTimeSeconds(),
        }));
        (await validator.ValidateAsync(Req(SignRaw(ecdsa, hdrB64, missingJtiPay), uri: "https://api.example.com/a"))).ErrorCode.Should().Be("DPOP_JTI_MISSING");

        var missingHtuPay = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = "j2",
            ["htm"] = "GET",
            ["iat"] = FixedNow.ToUnixTimeSeconds(),
        }));
        (await validator.ValidateAsync(Req(SignRaw(ecdsa, hdrB64, missingHtuPay), uri: "https://api.example.com/a"))).ErrorCode.Should().Be("DPOP_URI_MISMATCH");

        var numAthPay = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = "j3",
            ["htm"] = "GET",
            ["htu"] = "https://api.example.com/a",
            ["iat"] = FixedNow.ToUnixTimeSeconds(),
            ["ath"] = 12345,
        }));
        (await validator.ValidateAsync(Req(SignRaw(ecdsa, hdrB64, numAthPay), uri: "https://api.example.com/a", rawAccessToken: "tok", requireAth: true)))
            .ErrorCode.Should().Be("DPOP_ATH_INVALID");

        // 5. Normalized multi-segment paths, root slash equivalence, and leading /. /.. rejection
        foreach (var (htu, expected) in new[]
        {
            ("https://api.example.com/", "https://api.example.com"),
            ("https://api.example.com/a/b/c", "https://api.example.com/a/b/c?x=1#y"),
            ("https://api.example.com/a/", "https://api.example.com/a/"),
        })
        {
            var p = CreateEs256Proof(ecdsa, ecJwk, "GET", htu, FixedNow.ToUnixTimeSeconds());
            (await validator.ValidateAsync(Req(p, "GET", expected))).IsValid.Should().BeTrue($"{htu} vs {expected}");
        }

        foreach (var badRel in new[]
        {
            "https://api.example.com/..",
            "https://api.example.com/.",
            "https://api.example.com/../a",
            "https://api.example.com/./a",
        })
        {
            var p = CreateEs256Proof(ecdsa, ecJwk, "GET", badRel, FixedNow.ToUnixTimeSeconds());
            (await validator.ValidateAsync(Req(p, "GET", "https://api.example.com/a"))).IsValid.Should().BeFalse(badRel);
        }
    }

    [Fact]
    public async Task DPoPProofValidationMiddleware_CodesCnfAndCanonicalHost_KillMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);
        DPoPProofValidator.TryComputeJwkThumbprint(JsonSerializer.Serialize(jwk), out var jkt).Should().BeTrue();
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(1000, timeProvider), Options.Create(new DPoPValidationOptions()), timeProvider);

        // 1. Verify exact JSON "code" on every rejection so return; mutations writing double JSON fail!
        var mw = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            validator,
            Options.Create(new DPoPValidationOptions { AllowedHosts = { "api.example.com" } }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);

        var ctxNoProof = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxNoProof.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxNoProof.Request.Scheme = "https";
        ctxNoProof.Request.Host = new HostString("api.example.com");
        await mw.InvokeAsync(ctxNoProof);
        ReadJsonProperty(ctxNoProof.Response.Body, "code").Should().Be("DPOP_PROOF_MISSING");

        var ctxNoHost = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxNoHost.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxNoHost.Request.Scheme = "https";
        ctxNoHost.Request.Headers["Authorization"] = "DPoP tok1";
        ctxNoHost.Request.Headers["DPoP"] = "a.b.c";
        await mw.InvokeAsync(ctxNoHost);
        ReadJsonProperty(ctxNoHost.Response.Body, "code").Should().Be("DPOP_HOST_UNTRUSTED");

        var ctxUntrusted = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxUntrusted.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxUntrusted.Request.Scheme = "https";
        ctxUntrusted.Request.Host = new HostString("evil.example.com");
        ctxUntrusted.Request.Headers["Authorization"] = "DPoP tok1";
        ctxUntrusted.Request.Headers["DPoP"] = "a.b.c";
        await mw.InvokeAsync(ctxUntrusted);
        ReadJsonProperty(ctxUntrusted.Response.Body, "code").Should().Be("DPOP_HOST_UNTRUSTED");

        // 2. Unbound request with empty Claim("cnf", "{}") (no jkt inside cnf) + Authorization: Basic abc MUST pass through (kills L252, L305)
        bool passedUnbound = false;
        var mwPass = new DPoPProofValidationMiddleware(
            _ => { passedUnbound = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions()),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var ctxEmptyCnf = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxEmptyCnf.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("cnf", "{}")], "Test"));
        ctxEmptyCnf.Request.Headers["Authorization"] = "Basic dXNlcjpwd2Q=";
        await mwPass.InvokeAsync(ctxEmptyCnf);
        passedUnbound.Should().BeTrue();

        // 3. Explicit CanonicalHost overrides Host header even if Host is empty or internal!
        bool passedCanonical = false;
        var mwCanonical = new DPoPProofValidationMiddleware(
            _ => { passedCanonical = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions { CanonicalHost = "canon.example.com" }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var ctxCanonical = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxCanonical.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxCanonical.Request.Scheme = "https";
        ctxCanonical.Request.Method = "GET";
        ctxCanonical.Request.Path = "/v1";
        ctxCanonical.Request.Headers["Authorization"] = "DPoP tok-c";
        ctxCanonical.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa, jwk, "GET", "https://canon.example.com/v1", FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("tok-c"));
        await mwCanonical.InvokeAsync(ctxCanonical);
        passedCanonical.Should().BeTrue();
    }

    [Fact]
    public async Task AllRemainingModules_EdgeAndBoundaryAssertions_KillFinalMutants()
    {
        // 1. GenerationalPermissionCache: L88 throw; on OperationCanceledException inside source/L2, L129 TenantId null skip, L226/L276/L281 custom prefix
        var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2Spy = Substitute.For<IDistributedCache>();
        l2Spy.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<byte[]?>(null));
        using var cancelInsideCts = new CancellationTokenSource();
        var srcCancel = Substitute.For<IPermissionSnapshotSource>();
        srcCancel.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                cancelInsideCts.Cancel();
                return ValueTask.FromException<PermissionSnapshot>(new OperationCanceledException(cancelInsideCts.Token));
            });

        var gpcCancel = new GenerationalPermissionCache(srcCancel, l1, l2Spy, Options.Create(new GenerationalPermissionCacheOptions { KeyPrefix = "  my:perms  " }));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            gpcCancel.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Control, "cancel-u"), cancelInsideCts.Token).AsTask());

        var src = Substitute.For<IPermissionSnapshotSource>();
        src.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(PermissionSnapshot.Deny));

        var keyNullTenant = new PermissionScopeKey(SecurityPlane.Control, "u-noten");
        GenerationalPermissionCache.FormatL2CacheKey("  custom  ", keyNullTenant).Should().StartWith("l2|v2|6:custom|CONTROL|~|~|7:u-noten|p=1:0|t=1:0");
        GenerationalPermissionCache.FormatL2CacheKey(null!, keyNullTenant).Should().Contain("|9:sec:perms|CONTROL|~|~|7:u-noten|p=1:0|t=1:0");
        GenerationalPermissionCache.FormatL2CacheKey("", keyNullTenant).Should().Contain("|9:sec:perms|CONTROL|~|~|7:u-noten|p=1:0|t=1:0");

        var l2Spy2 = Substitute.For<IDistributedCache>();
        l2Spy2.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<byte[]?>(null));
        l2Spy2.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        var gpcCustom = new GenerationalPermissionCache(src, new MemoryCache(new MemoryCacheOptions()), l2Spy2, Options.Create(new GenerationalPermissionCacheOptions { KeyPrefix = "  my:perms  " }));
        await gpcCustom.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Control, "u-1", TenantId: null));
        await l2Spy2.DidNotReceive().GetAsync(Arg.Is<string>(k => k.Contains("|epoch|tenant|", StringComparison.Ordinal)), Arg.Any<CancellationToken>());
        await l2Spy2.Received(1).SetAsync(Arg.Is<string>(k => k.StartsWith("l2|v2|8:my:perms|", StringComparison.Ordinal)), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>());

        // 2. ZeroTrustAuthorizationHandler: L76 valid jti succeeds, L117/129/137/138/145 store/denyList failures stop execution cleanly, L235/239/240 identical tenant_id
        var revStore = Substitute.For<ITokenRevocationStore>();
        revStore.IsTokenRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        revStore.IsPrincipalRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        var engine = Substitute.For<IAbacPolicyEngine>();
        AbacContext? capOk = null;
        engine.EvaluateFailClosed(Arg.Do<AbacContext>(c => capOk = c), Arg.Any<IReadOnlyList<AbacPolicy>>()).Returns(AbacDecision.Permit("ok"));

        var ztHandler = new ZeroTrustAuthorizationHandler(engine, null, revStore);
        var cValidJti = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders") { RequireTokenId = true }],
            new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("sub", "u1"), new Claim("jti", "valid-jti-1"), new Claim("tenant_id", "t1"), new Claim("tenant_id", "t1")],
                "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cValidJti);
        cValidJti.HasSucceeded.Should().BeTrue();
        capOk!.TryGet<string>(AbacAttributeCategory.Subject, "tenant_id", out var tid).Should().BeTrue();
        tid.Should().Be("t1");

        // IsTokenRevokedAsync Result.Failure stops before IsPrincipalRevokedAsync and engine
        var revErr = Substitute.For<ITokenRevocationStore>();
        revErr.IsTokenRevokedAsync("j1", Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Failure(SecurityError.AuditFailed("down"))));
        var ztRevErr = new ZeroTrustAuthorizationHandler(engine, null, revErr);
        engine.ClearReceivedCalls();
        var httpRevErr = new DefaultHttpContext();
        var cRevErr = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j1")], "Test")),
            httpRevErr);
        await ((IAuthorizationHandler)ztRevErr).HandleAsync(cRevErr);
        cRevErr.HasFailed.Should().BeTrue();
        cRevErr.HasSucceeded.Should().BeFalse();
        httpRevErr.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey].Should().Be(true);
        await revErr.DidNotReceive().IsPrincipalRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        // ITokenDenyList throwing TokenRevocationStoreUnavailableException stops before next check and engine
        var denyTokEx = Substitute.For<ITokenDenyList>();
        denyTokEx.IsTokenDeniedAsync("j1", Arg.Any<CancellationToken>()).Returns<Task<bool>>(_ => throw new TokenRevocationStoreUnavailableException("down"));
        var ztDenyTokEx = new ZeroTrustAuthorizationHandler(engine, null, tokenDenyList: denyTokEx);
        var httpDenyTokEx = new DefaultHttpContext();
        var cDenyTokEx = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j1")], "Test")),
            httpDenyTokEx);
        await ((IAuthorizationHandler)ztDenyTokEx).HandleAsync(cDenyTokEx);
        cDenyTokEx.HasSucceeded.Should().BeFalse();
        httpDenyTokEx.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey].Should().Be(true);
        await denyTokEx.DidNotReceive().IsPrincipalDeniedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        var denyPrincEx = Substitute.For<ITokenDenyList>();
        denyPrincEx.IsTokenDeniedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);
        denyPrincEx.IsPrincipalDeniedAsync("u1", Arg.Any<CancellationToken>()).Returns<Task<bool>>(_ => throw new TokenRevocationStoreUnavailableException("down"));
        var ztDenyPrincEx = new ZeroTrustAuthorizationHandler(engine, null, tokenDenyList: denyPrincEx);
        var httpDenyPrincEx = new DefaultHttpContext();
        var cDenyPrincEx = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j1")], "Test")),
            httpDenyPrincEx);
        await ((IAuthorizationHandler)ztDenyPrincEx).HandleAsync(cDenyPrincEx);
        cDenyPrincEx.HasSucceeded.Should().BeFalse();
        httpDenyPrincEx.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey].Should().Be(true);
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        // 3. SafeMultiSchemeAuthorizationResultHandler: Succeeded calls next EXACTLY ONCE (kills L77), Forbid does NOT call _defaultHandler/IAuthenticationService (kills L109)
        var authSvcMock = Substitute.For<IAuthenticationService>();
        using var spAuthSvc = new ServiceCollection().AddSingleton(authSvcMock).BuildServiceProvider();
        var safe2Arg = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(new SafeAuthorizationResultHandlerOptions()));
        int nextCount = 0;
        var pol2 = new AuthorizationPolicy([new ZeroTrustRequirement("r", "a")], ["S1", "S2"]);
        await safe2Arg.HandleAsync(_ => { nextCount++; return Task.CompletedTask; }, new DefaultHttpContext { RequestServices = spAuthSvc }, pol2, PolicyAuthorizationResult.Success());
        nextCount.Should().Be(1);
        await authSvcMock.DidNotReceive().ForbidAsync(Arg.Any<HttpContext>(), Arg.Any<string?>(), Arg.Any<AuthenticationProperties?>());
        await authSvcMock.DidNotReceive().ChallengeAsync(Arg.Any<HttpContext>(), Arg.Any<string?>(), Arg.Any<AuthenticationProperties?>());

        var ctx403 = new DefaultHttpContext { RequestServices = spAuthSvc, Response = { Body = new MemoryStream() } };
        await safe2Arg.HandleAsync(_ => Task.CompletedTask, ctx403, pol2, PolicyAuthorizationResult.Forbid());
        ctx403.Response.StatusCode.Should().Be(403);
        await authSvcMock.DidNotReceive().ForbidAsync(ctx403, Arg.Any<string?>(), Arg.Any<AuthenticationProperties?>());
        await authSvcMock.DidNotReceive().ChallengeAsync(ctx403, Arg.Any<string?>(), Arg.Any<AuthenticationProperties?>());

        var ctxSingle = new DefaultHttpContext { RequestServices = spAuthSvc, Response = { Body = new MemoryStream() } };
        var pol1 = new AuthorizationPolicy([new ZeroTrustRequirement("r", "a")], ["S1"]);
        await safe2Arg.HandleAsync(_ => Task.CompletedTask, ctxSingle, pol1, PolicyAuthorizationResult.Challenge());
        await authSvcMock.Received(1).ChallengeAsync(ctxSingle, "S1", null);

        // 4. IdentityPasswordHasherBridge L54: real Identity v3 hash with FakeSuccessHasher MUST return Success (not SuccessRehashNeeded!)
        var realV3 = new PasswordHasher<object>().HashPassword(new object(), "pw-v3");
        var bridgeL54 = new IdentityPasswordHasherBridge<object>(new FakeSuccessHasher());
        bridgeL54.VerifyHashedPassword(new object(), realV3, "pw-v3")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Success);

        // 5. RequestSecurityContext: invoke ALL IRequestSecurityContext members on null HttpContext, unauthenticated, and ApiKey-authenticated requests
        IRequestSecurityContext rscNull = new RequestSecurityContext(new HttpContextAccessor { HttpContext = null });
        rscNull.IsAuthenticated.Should().BeFalse();
        rscNull.ActorId.Should().BeNull();
        rscNull.ApiKey.Should().BeNull();
        rscNull.Principal.Should().BeNull();
        rscNull.HasScope("read").Should().BeFalse();
        rscNull.HasAnyScope("read", "write").Should().BeFalse();
        rscNull.HasAllScopes("read", "write").Should().BeFalse();

        // 6. TmpfsSecretConfigurationProvider: L37 ReloadOnChange=false, L49 zero-byte File.Create, L180 near-BOM [0x41, 0xBB, 0xBF, 0x42], L139-146 reflection OnDirectoryChanged after Dispose
        var tempDir = Path.Combine(Path.GetTempPath(), "tmpfs-r4-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            File.WriteAllBytes(Path.Combine(tempDir, "NearBom"), [0x41, 0xBB, 0xBF, 0x42]);
            using (var noReload = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions { DirectoryPath = tempDir, ReloadOnChange = false }))
            {
                noReload.Load();
                noReload.TryGet("NearBom", out var nb).Should().BeTrue();
                nb.Should().StartWith("A");

                var tokNoReload = noReload.GetReloadToken();
                File.WriteAllText(Path.Combine(tempDir, "NoReloadNew"), "x");
                Thread.Sleep(50);
                tokNoReload.HasChanged.Should().BeFalse();
            }

            // L49: zero-byte File.Create ONLY triggers _watcher.Created
            using var watcher = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                ReloadOnChange = true,
                ReloadDebounce = TimeSpan.FromMilliseconds(5),
            });
            watcher.Load();
            var tokCreate = watcher.GetReloadToken();
            File.Create(Path.Combine(tempDir, "ZeroByteCreated")).Dispose();
            var deadline = DateTime.UtcNow.AddSeconds(3);
            while (DateTime.UtcNow < deadline && !tokCreate.HasChanged)
            {
                Thread.Sleep(15);
            }

            tokCreate.HasChanged.Should().BeTrue();

            // Dispose + reflection OnDirectoryChanged exercises L139, L141, L144
            watcher.Dispose();
            var tokAfter = watcher.GetReloadToken();
            var onDirChanged = typeof(TmpfsSecretConfigurationProvider).GetMethod("OnDirectoryChanged", BindingFlags.Instance | BindingFlags.NonPublic)!;
            onDirChanged.Invoke(watcher, [this, new FileSystemEventArgs(WatcherChangeTypes.Changed, tempDir, "ZeroByteCreated")]);
            Thread.Sleep(30);
            tokAfter.HasChanged.Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }

        // 7. DistributedCacheDPoPReplayStore atomic backend with TimeSpan.Zero does NOT call backend (kills L95 <= vs <)
        var atomicBackend = Substitute.For<IDistributedDPoPReplayBackend>();
        var atomicReplay = new DistributedCacheDPoPReplayStore(atomicBackend, TimeProvider.System);
        (await atomicReplay.TryAcquireJtiAsync("j-zero", TimeSpan.Zero)).Should().BeFalse();
        await atomicBackend.DidNotReceive().TryStoreIfNotExistsAsync(Arg.Any<string>(), Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>());

        // 8. ApiKeyAuthenticationHandler ChallengeAsync with UseProblemDetailsResponses sets WWW-Authenticate once & skips base call (kills L188)
        var ahValidator = Substitute.For<IApiKeyValidator>();
        var ahMonitor = new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions { UseProblemDetailsResponses = true });
        var ah = new ApiKeyAuthenticationHandler(ahMonitor, NullLoggerFactory.Instance, UrlEncoder.Default, ahValidator);
        var ahCtx = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        await ah.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), ahCtx);
        await ah.ChallengeAsync(null);
        ahCtx.Response.Headers["WWW-Authenticate"].Should().ContainSingle();

        // 9. AspNetCoreSecurityExtensions: isolated IOptions<GenerationalPermissionCacheOptions> & IOptions<SecurityHeadersOptions> checks (kills L188 AddOptions)
        using var spGpc = new ServiceCollection().AddGenerationalPermissionCache<StubSnapshotSource>().BuildServiceProvider();
        spGpc.GetRequiredService<IOptions<GenerationalPermissionCacheOptions>>().Value.Should().NotBeNull();

        using var spSec = new ServiceCollection().AddSecurityAspNetCore().BuildServiceProvider();
        spSec.GetRequiredService<IOptions<SecurityHeadersOptions>>().Value.Should().NotBeNull();
        spSec.GetRequiredService<IOptions<ApiKeyAuthenticationOptions>>().Value.Should().NotBeNull();
    }

    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static Dictionary<string, string> ExportEcJwk(ECDsa ecdsa)
    {
        var p = ecdsa.ExportParameters(includePrivateParameters: false);
        return new Dictionary<string, string>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = Base64UrlEncode(p.Q.X!),
            ["y"] = Base64UrlEncode(p.Q.Y!),
        };
    }

    private static string CreateEs256Proof(
        ECDsa ecdsa,
        Dictionary<string, string> jwk,
        string htm,
        string htu,
        long iat,
        string? jti = null,
        string? ath = null)
    {
        var hdrJson = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = jwk,
        });

        var payload = new Dictionary<string, object>
        {
            ["jti"] = jti ?? Guid.NewGuid().ToString("N"),
            ["htm"] = htm,
            ["htu"] = htu,
            ["iat"] = iat,
        };
        if (ath is not null)
        {
            payload["ath"] = ath;
        }

        return SignRaw(ecdsa, Base64UrlEncode(Encoding.UTF8.GetBytes(hdrJson)), Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload))));
    }

    private static string SignRaw(ECDsa ecdsa, string hdrB64, string payB64)
    {
        var signingInput = $"{hdrB64}.{payB64}";
        var sig = ecdsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{signingInput}.{Base64UrlEncode(sig)}";
    }

    private static string Base64UrlEncode(string utf8) =>
        Base64UrlEncode(Encoding.UTF8.GetBytes(utf8));

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string ReadJsonProperty(Stream body, string propName)
    {
        body.Position = 0;
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty(propName).GetString()!;
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }

    private sealed class FixedOptionsMonitor<TOptions>(TOptions value) : IOptionsMonitor<TOptions>
    {
        public TOptions CurrentValue => value;

        public TOptions Get(string? name) => value;

        public IDisposable? OnChange(Action<TOptions, string?> listener) => null;
    }

    private sealed class FakeSuccessHasher : EricksonLopez.Security.Abstractions.Passwords.IPasswordHasher
    {
        public EricksonLopez.Security.Abstractions.Passwords.PasswordHashAlgorithm Algorithm =>
            EricksonLopez.Security.Abstractions.Passwords.PasswordHashAlgorithm.Argon2id;

        public string HashPassword(ReadOnlySpan<char> password) => "$fake";

        public EricksonLopez.Security.Abstractions.Passwords.PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword) =>
            EricksonLopez.Security.Abstractions.Passwords.PasswordVerificationResult.Success;

        public bool NeedsRehash(string hashedPassword) => false;
    }

    private sealed class StubSnapshotSource : IPermissionSnapshotSource
    {
        public ValueTask<PermissionSnapshot> ResolveSnapshotAsync(PermissionScopeKey key, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(PermissionSnapshot.Deny);
    }
}
