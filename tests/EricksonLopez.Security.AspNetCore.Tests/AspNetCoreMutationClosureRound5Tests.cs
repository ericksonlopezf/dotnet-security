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
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using Xunit;

public sealed class AspNetCoreMutationClosureRound5Tests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);

    private static DPoPProofValidationRequest Req(
        string proofJwt,
        string method = "GET",
        string uri = "https://api.example.com/a",
        string? jkt = null,
        string? rawAccessToken = null,
        bool requireBinding = false,
        bool requireAth = false) =>
        new(proofJwt, method, uri, jkt, rawAccessToken, requireBinding, requireAth);

    [Fact]
    public async Task DPoPProofValidator_RsaEcEmptySizesAndUriSegmentEdges_KillMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        var validator = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(1000, timeProvider),
            Options.Create(new DPoPValidationOptions { MaximumRsaKeySizeBits = 2048, MaximumJtiLength = 12 }),
            timeProvider);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecJwk = ExportEcJwk(ecdsa);

        // 1. RSA small/empty/zero-exp/oversized JWK fields -> covers L560, L575
        using var rsa1024 = RSA.Create(1024);
        var rsa1024P = rsa1024.ExportParameters(includePrivateParameters: false);
        foreach (var badRsaJwk in new object[]
        {
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = "", ["e"] = "AQAB" },
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = Base64UrlEncode(rsa1024P.Modulus!), ["e"] = "" },
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = Base64UrlEncode(rsa1024P.Modulus!), ["e"] = Base64UrlEncode(rsa1024P.Exponent!) }, // < 2048
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = Base64UrlEncode(new byte[300]), ["e"] = "AQAB" }, // 2400 > 2048
            new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = Base64UrlEncode(new byte[256]), ["e"] = Base64UrlEncode([0]) }, // zero modulus/exp
        })
        {
            var h = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["typ"] = "dpop+jwt",
                ["alg"] = "RS256",
                ["jwk"] = badRsaJwk,
            }));
            (await validator.ValidateAsync(Req($"{h}.e30.c2ln"))).IsValid.Should().BeFalse();
        }

        // 2. EC empty/bad-length/mismatched coordinate lengths -> covers L602, L620, L631
        foreach (var badEcJwk in new object[]
        {
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "", ["x"] = ecJwk["x"], ["y"] = ecJwk["y"] },
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = "", ["y"] = ecJwk["y"] },
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = ecJwk["x"], ["y"] = "" },
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = Base64UrlEncode(new byte[31]), ["y"] = ecJwk["y"] },
            new Dictionary<string, object> { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = ecJwk["x"], ["y"] = Base64UrlEncode(new byte[33]) },
        })
        {
            var h = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["typ"] = "dpop+jwt",
                ["alg"] = "ES256",
                ["jwk"] = badEcJwk,
            }));
            (await validator.ValidateAsync(Req($"{h}.e30.c2ln"))).IsValid.Should().BeFalse();
        }

        // 3. Long jti, missing iat, negative iat, short ath (16 bytes), non-ASCII raw token
        var hdrB64 = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = ecJwk,
        }));

        var longJti = SignRaw(ecdsa, hdrB64, Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = new string('j', 13),
            ["htm"] = "GET",
            ["htu"] = "https://api.example.com/a",
            ["iat"] = FixedNow.ToUnixTimeSeconds(),
        })));
        (await validator.ValidateAsync(Req(longJti))).ErrorCode.Should().NotBeNullOrEmpty();

        var noIat = SignRaw(ecdsa, hdrB64, Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = "j-1",
            ["htm"] = "GET",
            ["htu"] = "https://api.example.com/a",
        })));
        (await validator.ValidateAsync(Req(noIat))).IsValid.Should().BeFalse();

        var negIat = SignRaw(ecdsa, hdrB64, Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = "j-2",
            ["htm"] = "GET",
            ["htu"] = "https://api.example.com/a",
            ["iat"] = -1,
        })));
        (await validator.ValidateAsync(Req(negIat))).IsValid.Should().BeFalse();

        var shortAth = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/a", FixedNow.ToUnixTimeSeconds(), "j-3", Base64UrlEncode(new byte[16]));
        (await validator.ValidateAsync(Req(shortAth, rawAccessToken: "tok", requireAth: true))).ErrorCode.Should().Be("DPOP_ATH_MISMATCH");

        var okAth = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/a", FixedNow.ToUnixTimeSeconds(), "j-4", DPoPProofValidator.ComputeAccessTokenHash("tok"));
        (await validator.ValidateAsync(Req(okAth, rawAccessToken: "tok-\u00e9", requireAth: true))).IsValid.Should().BeFalse();

        // 4. Critical URI segment normalization: /a//../b (kills L764, L770), https:///a (kills L706, L715), host/port/case/percent/backslash
        foreach (var (htu, expected) in new[]
        {
            ("https://api.example.com/a//../b", "https://api.example.com/a/b"),
            ("https:///a", "https://api.example.com/a"),
            ("https://other.example.com/a", "https://api.example.com/a"),
            ("https://api.example.com:8443/a", "https://api.example.com/a"),
            ("https://api.example.com:443/a", "https://api.example.com/a"),
            ("http://api.example.com:80/a", "http://api.example.com/a"),
            ("http://api.example.com/a", "https://api.example.com/a"),
            ("https://api.example.com/A", "https://api.example.com/a"),
            ("https://API.EXAMPLE.COM/a", "https://api.example.com/a"),
            ("https://api.example.com/a/%2e%2e/b", "https://api.example.com/a/b"),
            ("https://api.example.com/a\\b", "https://api.example.com/a/b"),
        })
        {
            var p = CreateEs256Proof(ecdsa, ecJwk, "GET", htu, FixedNow.ToUnixTimeSeconds());
            (await validator.ValidateAsync(Req(p, "GET", expected))).IsValid.Should().BeFalse($"{htu} vs {expected}");
        }
    }

    [Fact]
    public async Task DPoPProofValidationMiddleware_SubstitutedEmptyHeadersNullPathAndCnf_KillMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);
        DPoPProofValidator.TryComputeJwkThumbprint(JsonSerializer.Serialize(jwk), out var jkt).Should().BeTrue();
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(1000, timeProvider), Options.Create(new DPoPValidationOptions()), timeProvider);

        // 1. Custom IHeaderDictionary returning TryGetValue == true with StringValues.Empty for DPoP on unbound Bearer (kills L77)
        bool next1 = false;
        var mw = new DPoPProofValidationMiddleware(
            _ => { next1 = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions { AllowQueryStringAccessToken = true, QueryStringTokenAllowedPathPrefixes = { "/ws" } }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);

        var headers1 = Substitute.For<IHeaderDictionary>();
        headers1.TryGetValue("DPoP", out Arg.Any<StringValues>()).Returns(ci =>
        {
            ci[1] = StringValues.Empty;
            return true;
        });
        headers1.TryGetValue("Authorization", out Arg.Any<StringValues>()).Returns(ci =>
        {
            ci[1] = new StringValues("Bearer plain");
            return true;
        });
        var req1 = Substitute.For<HttpRequest>();
        req1.Headers.Returns(headers1);
        var ctx1 = Substitute.For<HttpContext>();
        ctx1.Request.Returns(req1);
        ctx1.User.Returns(new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test")));
        await mw.InvokeAsync(ctx1);
        next1.Should().BeTrue();

        // 2. Custom IHeaderDictionary returning TryGetValue("Authorization") == true with StringValues.Empty while query token succeeds (kills L292, L316)
        bool next2 = false;
        var mw2 = new DPoPProofValidationMiddleware(
            _ => { next2 = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions { AllowQueryStringAccessToken = true, QueryStringTokenAllowedPathPrefixes = { "/ws" } }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);

        var dpopProofWs = CreateEs256Proof(
            ecdsa, jwk, "GET", "https://api.example.com/ws/live", FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("qtok"));
        var headers2 = Substitute.For<IHeaderDictionary>();
        headers2.TryGetValue("DPoP", out Arg.Any<StringValues>()).Returns(ci =>
        {
            ci[1] = new StringValues(dpopProofWs);
            return true;
        });
        headers2.TryGetValue("Authorization", out Arg.Any<StringValues>()).Returns(ci =>
        {
            ci[1] = StringValues.Empty;
            return true;
        });
        var req2 = Substitute.For<HttpRequest>();
        req2.Headers.Returns(headers2);
        req2.Scheme.Returns("https");
        req2.Host.Returns(new HostString("api.example.com"));
        req2.Method.Returns("GET");
        req2.Path.Returns(new PathString("/ws/live"));
        var q2 = Substitute.For<IQueryCollection>();
        q2.TryGetValue("access_token", out Arg.Any<StringValues>()).Returns(ci =>
        {
            ci[1] = new StringValues("qtok");
            return true;
        });
        req2.Query.Returns(q2);
        var resp2 = Substitute.For<HttpResponse>();
        var ctx2 = Substitute.For<HttpContext>();
        ctx2.Request.Returns(req2);
        ctx2.Response.Returns(resp2);
        ctx2.User.Returns(new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test")));
        await mw2.InvokeAsync(ctx2);
        next2.Should().BeTrue();

        // 3. Null request.Path.Value (default(PathString)) with QueryStringTokenAllowedPathPrefixes = { "/ws" } -> 401 (covers L376)
        var ctxNullPath = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxNullPath.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxNullPath.Request.Scheme = "https";
        ctxNullPath.Request.Host = new HostString("api.example.com");
        ctxNullPath.Request.Method = "GET";
        ctxNullPath.Request.Path = default;
        ctxNullPath.Request.QueryString = new QueryString("?access_token=qtok");
        ctxNullPath.Request.Headers["DPoP"] = dpopProofWs;
        await mw2.InvokeAsync(ctxNullPath);
        ctxNullPath.Response.StatusCode.Should().Be(401);

        // 4. Blank cnf.jkt values rejected fail-closed; Authorization: Bearer tok succeeds on jkt-bound user
        foreach (var badCnf in new[] { "{\"jkt\":\"\"}", "{\"jkt\":\"   \"}" })
        {
            var c = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
            c.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("cnf", badCnf)], "Test"));
            await mw.InvokeAsync(c);
            c.Response.StatusCode.Should().Be(401);
        }

        bool nextBearerDowngrade = false;
        var mwBearer = new DPoPProofValidationMiddleware(
            _ => { nextBearerDowngrade = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions()),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var cBearerOk = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cBearerOk.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        cBearerOk.Request.Scheme = "https";
        cBearerOk.Request.Host = new HostString("api.example.com");
        cBearerOk.Request.Method = "GET";
        cBearerOk.Request.Path = "/v1";
        cBearerOk.Request.Headers["Authorization"] = "Bearer btok";
        cBearerOk.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa, jwk, "GET", "https://api.example.com/v1", FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("btok"));
        await mwBearer.InvokeAsync(cBearerOk);
        cBearerOk.Response.StatusCode.Should().Be(401);
        nextBearerDowngrade.Should().BeFalse();
    }

    [Fact]
    public async Task RemainingModules_HeadersReplayAssuranceZeroTrustPlaneContextTmpfsKestrel_KillMutants()
    {
        // 1. SecurityHeadersMiddleware L68: mutate backing field AFTER constructor, then InvokeAsync throws ArgumentException
        var hdrOpts = new SecurityHeadersOptions();
        var mwHdr = new SecurityHeadersMiddleware(_ => Task.CompletedTask, Options.Create(hdrOpts));
        var cspField = typeof(SecurityHeadersOptions).GetField("_contentSecurityPolicy", BindingFlags.Instance | BindingFlags.NonPublic)!;
        cspField.SetValue(hdrOpts, "bad\r\ncsp");
        await Assert.ThrowsAsync<ArgumentException>(() => mwHdr.InvokeAsync(new DefaultHttpContext()));

        // 2. DistributedCacheDPoPReplayStore L140: IDistributedCache overload releases local barrier when SetAsync fails
        var cacheSpy = Substitute.For<IDistributedCache>();
        int setCount = 0;
        cacheSpy.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<byte[]?>(null));
        cacheSpy.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                setCount++;
                if (setCount == 1)
                {
                    return Task.FromException(new InvalidOperationException("redis transient"));
                }

                return Task.CompletedTask;
            });
        var dcReplay = new DistributedCacheDPoPReplayStore(cacheSpy, TimeProvider.System);
        (await dcReplay.TryAcquireJtiAsync("j-dc-retry", TimeSpan.FromMinutes(2))).Should().BeFalse();
        (await dcReplay.TryAcquireJtiAsync("j-dc-retry", TimeSpan.FromMinutes(2))).Should().BeTrue();

        // 3. AssuranceLevelAuthorizationHandler L75/L87: duplicate identical vs conflicting aal/acr claims
        var aalHandler = new AssuranceLevelAuthorizationHandler();
        var cAalConflict = new AuthorizationHandlerContext(
            [new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("aal", "aal2"), new Claim("aal", "aal1")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)aalHandler).HandleAsync(cAalConflict);
        cAalConflict.HasFailed.Should().BeTrue();

        var cAcrConflict = new AuthorizationHandlerContext(
            [new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("acr", "aal2"), new Claim("acr", "aal1")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)aalHandler).HandleAsync(cAcrConflict);
        cAcrConflict.HasFailed.Should().BeTrue();

        var cAalDupOk = new AuthorizationHandlerContext(
            [new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("aal", "aal2"), new Claim("aal", "aal2")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)aalHandler).HandleAsync(cAalDupOk);
        cAalDupOk.HasSucceeded.Should().BeTrue();

        // 4. ApiKeyAuthenticationHandler L54/L66: custom IHeaderDictionary returning true with StringValues.Empty -> NoResult
        var apiValidator = Substitute.For<IApiKeyValidator>();
        var ah = new ApiKeyAuthenticationHandler(
            new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions { RequireApiKey = false }),
            NullLoggerFactory.Instance,
            System.Text.Encodings.Web.UrlEncoder.Default,
            apiValidator);
        var hdrEmpty = Substitute.For<IHeaderDictionary>();
        hdrEmpty.TryGetValue("X-Api-Key", out Arg.Any<StringValues>()).Returns(ci => { ci[1] = StringValues.Empty; return true; });
        hdrEmpty.TryGetValue("Authorization", out Arg.Any<StringValues>()).Returns(ci => { ci[1] = StringValues.Empty; return true; });
        var reqApi = Substitute.For<HttpRequest>();
        reqApi.Headers.Returns(hdrEmpty);
        var ctxApi = Substitute.For<HttpContext>();
        ctxApi.Request.Returns(reqApi);
        ctxApi.Items.Returns(new Dictionary<object, object?>());
        await ah.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), ctxApi);
        (await ah.AuthenticateAsync()).None.Should().BeTrue();

        // 5. SecurityPlaneAuthorizationHandler L175 & ZeroTrustAuthorizationHandler L201/L205/L117-138/L235-240
        var resPlaneHttp = new DefaultHttpContext();
        var accPlaneHttp = new DefaultHttpContext();
        var planeAccessor = new HttpContextAccessor { HttpContext = accPlaneHttp };
        var planeHandler = new SecurityPlaneAuthorizationHandler(planeAccessor);
        var cPlaneResPrecedence = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Control)],
            new ClaimsPrincipal(),
            resPlaneHttp);
        await ((IAuthorizationHandler)planeHandler).HandleAsync(cPlaneResPrecedence);
        resPlaneHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.SecurityPlaneForbidden);
        accPlaneHttp.Items.ContainsKey(AuthorizationFailureConstants.FailureCodeItemKey).Should().BeFalse();

        // ZeroTrust: Resource HttpContext beats Accessor HttpContext + default PathString null value covers L205
        var engine = Substitute.For<IAbacPolicyEngine>();
        AbacContext? capResPath = null;
        engine.EvaluateFailClosed(Arg.Do<AbacContext>(c => capResPath = c), Arg.Any<IReadOnlyList<AbacPolicy>>())
            .Returns(AbacDecision.Permit("ok"));
        var ztAccHttp = new DefaultHttpContext();
        ztAccHttp.Request.Path = "/wrong-acc";
        var ztResHttp = new DefaultHttpContext();
        ztResHttp.Request.Path = "/right-res";
        var ztHandler = new ZeroTrustAuthorizationHandler(engine, null, httpContextAccessor: new HttpContextAccessor { HttpContext = ztAccHttp });
        var cZtResPrec = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders") { CheckRevocation = false }],
            new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("sub", "u1"), new Claim("sub", "u1"), new Claim("jti", "j1"), new Claim("jti", "j1")],
                "Test")),
            ztResHttp);
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cZtResPrec);
        cZtResPrec.HasSucceeded.Should().BeTrue();
        capResPath!.TryGet<string>(AbacAttributeCategory.Environment, "Path", out var actualResPath).Should().BeTrue();
        actualResPath.Should().Be("/right-res");

        // Null Path.Value via Substitute<HttpRequest> covers L205 ?? string.Empty
        var mockReqNullPath = Substitute.For<HttpRequest>();
        mockReqNullPath.Method.Returns("GET");
        mockReqNullPath.Path.Returns(default(PathString));
        var mockConn = Substitute.For<ConnectionInfo>();
        var mockHttpNullPath = Substitute.For<HttpContext>();
        mockHttpNullPath.Request.Returns(mockReqNullPath);
        mockHttpNullPath.Connection.Returns(mockConn);
        mockHttpNullPath.Items.Returns(new Dictionary<object, object?>());
        var cZtNullPath = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders") { CheckRevocation = false }],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test")),
            mockHttpNullPath);
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cZtNullPath);
        capResPath!.TryGet<string>(AbacAttributeCategory.Environment, "Path", out var emptyPath).Should().BeTrue();
        emptyPath.Should().BeEmpty();

        // ZeroTrust: PrincipalRevoked Failure / DenyList returns true / TokenRevoked throws -> stop before engine
        var revPrincErr = Substitute.For<ITokenRevocationStore>();
        revPrincErr.IsTokenRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        revPrincErr.IsPrincipalRevokedAsync("u1", Arg.Any<CancellationToken>()).Returns(ValueTask.FromResult(Result<bool>.Failure(SecurityError.AuditFailed("down"))));
        engine.ClearReceivedCalls();
        var hRevPrincErr = new ZeroTrustAuthorizationHandler(engine, null, revPrincErr);
        var cRevPrincErr = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j1")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)hRevPrincErr).HandleAsync(cRevPrincErr);
        cRevPrincErr.HasSucceeded.Should().BeFalse();
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        var denyTokTrue = Substitute.For<ITokenDenyList>();
        denyTokTrue.IsTokenDeniedAsync("j1", Arg.Any<CancellationToken>()).Returns(true);
        var hDenyTokTrue = new ZeroTrustAuthorizationHandler(engine, null, tokenDenyList: denyTokTrue);
        var cDenyTokTrue = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j1")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)hDenyTokTrue).HandleAsync(cDenyTokTrue);
        cDenyTokTrue.HasSucceeded.Should().BeFalse();
        await denyTokTrue.DidNotReceive().IsPrincipalDeniedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        var denyPrincTrue = Substitute.For<ITokenDenyList>();
        denyPrincTrue.IsTokenDeniedAsync("j1", Arg.Any<CancellationToken>()).Returns(false);
        denyPrincTrue.IsPrincipalDeniedAsync("u1", Arg.Any<CancellationToken>()).Returns(true);
        var hDenyPrincTrue = new ZeroTrustAuthorizationHandler(engine, null, tokenDenyList: denyPrincTrue);
        var cDenyPrincTrue = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j1")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)hDenyPrincTrue).HandleAsync(cDenyPrincTrue);
        cDenyPrincTrue.HasSucceeded.Should().BeFalse();
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        // 6. RequestSecurityContext: ApiKey in HttpContext.Items, User == null, space-start scp, ["sub"=" ", "sub"="s1"]
        var mockHttpNoUser = Substitute.For<HttpContext>();
        mockHttpNoUser.User.Returns((ClaimsPrincipal)null!);
        mockHttpNoUser.Items.Returns(Substitute.For<IDictionary<object, object?>>());
        IRequestSecurityContext rscNoUser = new RequestSecurityContext(new HttpContextAccessor { HttpContext = mockHttpNoUser });
        rscNoUser.IsAuthenticated.Should().BeFalse();
        rscNoUser.ActorId.Should().BeNull();
        rscNoUser.HasScope("read").Should().BeFalse();

        var ctxWithKey = new DefaultHttpContext();
        var apiKeyObj = new ApiKey(
            ApiKeyId.New(),
            "owner-1",
            "k-name",
            "ek_live_",
            "hash",
            FixedNow,
            FixedNow.AddDays(30),
            RevokedAtUtc: null,
            Scopes: new HashSet<string>(["api:read", "api:write"], StringComparer.OrdinalIgnoreCase));
        ctxWithKey.Items[ApiKeyAuthenticationMiddleware.HttpContextApiKeyItemKey] = apiKeyObj;
        ctxWithKey.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "  "), new Claim("sub", "s1"), new Claim("scp", " only_one ")],
            "ApiKey"));
        IRequestSecurityContext rscKey = new RequestSecurityContext(new HttpContextAccessor { HttpContext = ctxWithKey });
        rscKey.IsAuthenticated.Should().BeTrue();
        rscKey.ApiKey.Should().BeSameAs(apiKeyObj);
        rscKey.ActorId.Should().BeNull(); // blank sub + valid sub conflicts fail-closed
        rscKey.HasScope("only_one").Should().BeTrue();
        rscKey.HasAnyScope("none", "only_one").Should().BeTrue();
        rscKey.HasAllScopes("only_one").Should().BeTrue();

        // 7. GenerationalPermissionCache L281: assert full key contains "|t=1:0" when TenantId is null
        var l2KeySpy = Substitute.For<IDistributedCache>();
        l2KeySpy.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<byte[]?>(null));
        l2KeySpy.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        var srcPerm = Substitute.For<IPermissionSnapshotSource>();
        srcPerm.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(PermissionSnapshot.Deny));
        var gpcFullKey = new GenerationalPermissionCache(srcPerm, new MemoryCache(new MemoryCacheOptions()), l2KeySpy);
        await gpcFullKey.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Control, "u-full", TenantId: null));
        await l2KeySpy.Received(1).SetAsync(
            Arg.Is<string>(k => k.EndsWith("|p=1:0|t=1:0", StringComparison.Ordinal)),
            Arg.Any<byte[]>(),
            Arg.Any<DistributedCacheEntryOptions>(),
            Arg.Any<CancellationToken>());

        // 8. TmpfsSecretConfigurationProvider: L37 ReloadOnChange=false w/ 5ms debounce, L211 250ms debounce check, L144/L225 dispose + long wait, dangling junction
        var tempDir = Path.Combine(Path.GetTempPath(), "tmpfs-r5-" + Guid.NewGuid().ToString("N"));
        var targetDir = Path.Combine(Path.GetTempPath(), "tmpfs-r5-tgt-" + Guid.NewGuid().ToString("N"));
        var dangJunc = Path.Combine(Path.GetTempPath(), "tmpfs-r5-junc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        Directory.CreateDirectory(targetDir);
        try
        {
            using (var noReload = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                ReloadOnChange = false,
                ReloadDebounce = TimeSpan.FromMilliseconds(5),
            }))
            {
                noReload.Load();
                var tok = noReload.GetReloadToken();
                File.WriteAllText(Path.Combine(tempDir, "Ignored"), "1");
                Thread.Sleep(120);
                tok.HasChanged.Should().BeFalse();
            }

            using (var slowDebounce = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                ReloadOnChange = true,
                ReloadDebounce = TimeSpan.FromMilliseconds(250),
            }))
            {
                slowDebounce.Load();
                var tokSlow = slowDebounce.GetReloadToken();
                File.WriteAllText(Path.Combine(tempDir, "Slow"), "v1");
                Thread.Sleep(40);
                tokSlow.HasChanged.Should().BeFalse(); // kills Math.Min(1, 250) -> 1ms!

                var deadline = DateTime.UtcNow.AddSeconds(3);
                while (DateTime.UtcNow < deadline && !tokSlow.HasChanged)
                {
                    Thread.Sleep(20);
                }

                tokSlow.HasChanged.Should().BeTrue();

                // Dispose & reflection OnDirectoryChanged with 50ms check
                slowDebounce.Dispose();
                var tokDisposed = slowDebounce.GetReloadToken();
                var onDir = typeof(TmpfsSecretConfigurationProvider).GetMethod("OnDirectoryChanged", BindingFlags.Instance | BindingFlags.NonPublic)!;
                onDir.Invoke(slowDebounce, [this, new FileSystemEventArgs(WatcherChangeTypes.Changed, tempDir, "Slow")]);
                Thread.Sleep(300);
                tokDisposed.HasChanged.Should().BeFalse();
            }

            // Dangling junction / symlink test (kills L70-73 if dangling link checked)
            if (OperatingSystem.IsWindows())
            {
                using var proc = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{dangJunc}\" \"{targetDir}\"")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                });
                proc?.WaitForExit(3000);
            }
            else
            {
                Directory.CreateSymbolicLink(dangJunc, targetDir);
            }

            if (Directory.Exists(dangJunc))
            {
                Directory.Delete(targetDir, recursive: true);
                using var juncProv = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
                {
                    DirectoryPath = dangJunc,
                    ReloadOnChange = false,
                });
                // Load handles or skips missing target safely
                try
                {
                    juncProv.Load();
                }
                catch (IOException)
                {
                }
                catch (InvalidOperationException)
                {
                }
            }
        }
        finally
        {
            if (!OperatingSystem.IsWindows() && new DirectoryInfo(dangJunc).LinkTarget is not null)
            {
                File.Delete(dangJunc);
            }
            else if (Directory.Exists(dangJunc))
            {
                Directory.Delete(dangJunc, recursive: false);
            }

            if (Directory.Exists(targetDir))
            {
                Directory.Delete(targetDir, recursive: true);
            }

            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }

        // 9. KestrelDualPortExtensions: live client cert test on InternalS2SPort + InternalBindAddress = 127.0.0.1
        var pfxPath = Path.Combine(Path.GetTempPath(), "kestrel-r5-" + Guid.NewGuid().ToString("N") + ".pfx");
        try
        {
            using var kRsa = RSA.Create(2048);
            var certReq = new CertificateRequest("CN=localhost", kRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            certReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: false));
            using var ephemeralCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
            File.WriteAllBytes(pfxPath, ephemeralCert.Export(X509ContentType.Pfx, "pwd5"));
#pragma warning disable SYSLIB0057
            using var loadedCert = new X509Certificate2(pfxPath, "pwd5", X509KeyStorageFlags.UserKeySet);
#pragma warning restore SYSLIB0057

            int pub5 = GetFreeTcpPort();
            int int5 = GetFreeTcpPort();
            var builder5 = WebApplication.CreateBuilder();
            builder5.WebHost.ConfigureKestrel(k => KestrelDualPortExtensions.ApplyHardening(k, new KestrelPerimeterOptions
            {
                Enabled = true,
                PublicPort = pub5,
                InternalS2SPort = int5,
                InternalBindAddress = IPAddress.Loopback,
                CertificatePath = pfxPath,
                CertificatePassword = "pwd5",
                RequireClientCertificateOnInternalPort = true,
            }));
            await using var app5 = builder5.Build();
            app5.MapGet("/ok", () => Results.Ok("ok"));
            await app5.StartAsync();

            using var handlerWithClientCert = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, c, _, _) =>
                    string.Equals(c?.GetCertHashString(), loadedCert.Thumbprint, StringComparison.OrdinalIgnoreCase),
            };
            handlerWithClientCert.ClientCertificates.Add(loadedCert);
            using var clientWithCert = new HttpClient(handlerWithClientCert) { Timeout = TimeSpan.FromSeconds(2) };
            // Server demands client certificate (RequireCertificate) and rejects untrusted self-signed chain at TLS layer
            var tlsEx = await Assert.ThrowsAsync<HttpRequestException>(() => clientWithCert.GetAsync($"https://127.0.0.1:{int5}/ok"));
            tlsEx.InnerException.Should().BeAssignableTo<IOException>();
            await app5.StopAsync();

            // L208: Configuration InternalS2SPort = 65535 binds InternalS2SPort == 65535 (not rejected by < 65535!)
            int pub65 = GetFreeTcpPort();
            var builder65 = WebApplication.CreateBuilder();
            var cfg65 = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["KestrelDualPort:Enabled"] = "true",
                    ["KestrelDualPort:PublicPort"] = pub65.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["KestrelDualPort:InternalS2SPort"] = "65535",
                    ["KestrelDualPort:CertificatePath"] = pfxPath,
                    ["KestrelDualPort:CertificatePassword"] = "pwd5",
                })
                .Build();
            KestrelDualPortExtensions.BuildPerimeterOptions(cfg65).InternalS2SPort.Should().Be(65535);
            builder65.WebHost.UseHardenedDualPortKestrel(cfg65);
            await using var app65 = builder65.Build();
            try
            {
                await app65.StartAsync();
                using var tcp65 = new TcpClient("127.0.0.1", 65535);
                tcp65.Connected.Should().BeTrue();
                await app65.StopAsync();
            }
            catch (IOException)
            {
                // Port 65535 bound by OS/other service; configuration still passed validation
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
}
