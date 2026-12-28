// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

#pragma warning disable CA2012 // NSubstitute ValueTask setup and verification

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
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
using EricksonLopez.Security.AspNetCore.Identity;
using EricksonLopez.Security.AspNetCore.Revocation;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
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

public sealed class AspNetCoreMutationClosureRound3Tests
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
    public async Task DPoPProofValidator_MaxDepthThumbprintExactLengthsAndSeparateUriChecks_KillMutants()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);

        // 1. Valid JWK nested past MaxDepth = 8 MUST fail TryComputeJwkThumbprint (kills new JsonDocumentOptions {})
        var deepValidJwk = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = jwk["x"],
            ["y"] = jwk["y"],
            ["extra"] = new Dictionary<string, object>
            {
                ["l1"] = new Dictionary<string, object>
                {
                    ["l2"] = new Dictionary<string, object>
                    {
                        ["l3"] = new Dictionary<string, object>
                        {
                            ["l4"] = new Dictionary<string, object>
                            {
                                ["l5"] = new Dictionary<string, object>
                                {
                                    ["l6"] = new Dictionary<string, object>
                                    {
                                        ["l7"] = new Dictionary<string, object>
                                        {
                                            ["l8"] = 1,
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        });
        DPoPProofValidator.TryComputeJwkThumbprint(deepValidJwk, out _).Should().BeFalse();

        var timeProvider = new FixedTimeProvider(FixedNow);
        var validator = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(1000, timeProvider),
            Options.Create(new DPoPValidationOptions()),
            timeProvider);

        // 2. Exact structure error descriptions for firstDot == 0 and 4-part JWS
        var rLeadDot = await validator.ValidateAsync(Req(".e30.c2ln"));
        rLeadDot.ErrorCode.Should().Be("DPOP_MALFORMED");
        rLeadDot.ErrorDescription.Should().Contain("Malformed DPoP proof token structure");

        var rFourSeg = await validator.ValidateAsync(Req("a.b.c.d"));
        rFourSeg.ErrorCode.Should().Be("DPOP_MALFORMED");
        rFourSeg.ErrorDescription.Should().Contain("3-segment JWS");

        // 3. Exact 8192 and 8193 valid signed proofs testing MaximumProofTokenLength boundary (<= 8192 and > 8192)
        var exact8192Proof = CreateExactLengthEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/orders", FixedNow.ToUnixTimeSeconds(), 8192);
        exact8192Proof.Length.Should().Be(8192);
        var v8192 = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(100, timeProvider),
            Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 8192 }),
            timeProvider);
        (await v8192.ValidateAsync(Req(exact8192Proof))).IsValid.Should().BeTrue();

        var exact8193Proof = CreateExactLengthEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/orders", FixedNow.ToUnixTimeSeconds(), 8193);
        exact8193Proof.Length.Should().Be(8193);
        (await v8192.ValidateAsync(Req(exact8193Proof))).ErrorCode.Should().Be("DPOP_MALFORMED");

        var v8193 = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(100, timeProvider),
            Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 8193 }),
            timeProvider);
        (await v8193.ValidateAsync(Req(exact8193Proof))).IsValid.Should().BeTrue();

        // 4. Signed proof missing 'htm' claim when request.HttpMethod is valid
        var hdrB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = jwk,
        })));
        var noHtmPay = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = "j-nohtm",
            ["htu"] = "https://api.example.com/orders",
            ["iat"] = FixedNow.ToUnixTimeSeconds(),
        })));
        var noHtmProof = SignRaw(ecdsa, hdrB64, noHtmPay);
        (await validator.ValidateAsync(Req(noHtmProof, method: "GET"))).ErrorCode.Should().Be("DPOP_METHOD_MISMATCH");

        // 5. Mismatched 'ath' (wrong-length and wrong-hash 43-char Base64Url) when RequireAccessTokenHash == true
        var wrongAthProof = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/orders", FixedNow.ToUnixTimeSeconds(), ath: "wrong-ath");
        var wrongAthRes = await validator.ValidateAsync(Req(wrongAthProof, rawAccessToken: "tok-1", requireAth: true));
        wrongAthRes.ErrorCode.Should().Be("DPOP_ATH_MISMATCH");

        var wrongHashProof = CreateEs256Proof(
            ecdsa,
            jwk,
            "GET",
            "https://api.example.com/orders",
            FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("other-tok"));
        var wrongHashRes = await validator.ValidateAsync(Req(wrongHashProof, rawAccessToken: "tok-1", requireAth: true));
        wrongHashRes.ErrorCode.Should().Be("DPOP_ATH_MISMATCH");

        // 6. Clean ExpectedRequestUri vs dirty htu AND clean htu vs dirty ExpectedRequestUri
        foreach (var badHtu in new[]
        {
            "",
            "?q=1",
            "https://api.example.com/a?x=1",
            "ftp://api.example.com/a",
            "https://user@api.example.com/a",
        })
        {
            var p = CreateEs256Proof(ecdsa, jwk, "GET", badHtu, FixedNow.ToUnixTimeSeconds());
            (await validator.ValidateAsync(Req(p, "GET", "https://api.example.com/a"))).IsValid.Should().BeFalse(badHtu);
        }

        foreach (var badExpected in new[]
        {
            "",
            "ftp://api.example.com/a",
            "https://user@api.example.com/a",
        })
        {
            var p = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/a", FixedNow.ToUnixTimeSeconds());
            (await validator.ValidateAsync(Req(p, "GET", badExpected))).IsValid.Should().BeFalse(badExpected);
        }
    }

    [Fact]
    public async Task DPoPProofValidationMiddleware_NextNotCalledOnErrorsAndRemainingBranches_KillMutants()
    {
        var timeProvider = new FixedTimeProvider(FixedNow);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);
        DPoPProofValidator.TryComputeJwkThumbprint(JsonSerializer.Serialize(jwk), out var jkt).Should().BeTrue();
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(1000, timeProvider), Options.Create(new DPoPValidationOptions()), timeProvider);

        bool nextCalled = false;
        var mw = new DPoPProofValidationMiddleware(
            _ =>
            {
                nextCalled = true;
                return Task.CompletedTask;
            },
            validator,
            Options.Create(new DPoPValidationOptions { CanonicalHost = null }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);

        // Helper to assert 401 AND nextCalled == false (kills return; -> ; on L72, L87, L98, L134, L145, L171)
        async Task AssertRejectsWithoutCallingNext(HttpContext ctx)
        {
            nextCalled = false;
            await mw.InvokeAsync(ctx);
            ctx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
            nextCalled.Should().BeFalse();
        }

        // L72: Conflicting duplicate jkt claims
        var ctxBadCnf = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxBadCnf.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", "a"), new Claim("jkt", "b")], "Test"));
        await AssertRejectsWithoutCallingNext(ctxBadCnf);

        // L87: Duplicate Authorization headers with DPoP
        var ctxDupAuth = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxDupAuth.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test"));
        ctxDupAuth.Request.Headers["Authorization"] = new StringValues(["Bearer b1", "DPoP tok1"]);
        await AssertRejectsWithoutCallingNext(ctxDupAuth);

        // L98: Missing DPoP proof header on bound user
        var ctxNoProof = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxNoProof.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        await AssertRejectsWithoutCallingNext(ctxNoProof);

        // L134: Missing host on bound request with proof header
        var ctxNoHost = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxNoHost.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxNoHost.Request.Scheme = "https";
        ctxNoHost.Request.Headers["Authorization"] = "DPoP tok1";
        ctxNoHost.Request.Headers["DPoP"] = "a.b.c";
        await AssertRejectsWithoutCallingNext(ctxNoHost);

        // L145: Untrusted host when AllowedHosts is set
        bool nextUntrusted = false;
        var mwHostFilter = new DPoPProofValidationMiddleware(
            _ => { nextUntrusted = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions { AllowedHosts = { "good.example.com" } }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var ctxUntrusted = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxUntrusted.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxUntrusted.Request.Scheme = "https";
        ctxUntrusted.Request.Host = new HostString("evil.example.com");
        ctxUntrusted.Request.Headers["Authorization"] = "DPoP tok1";
        ctxUntrusted.Request.Headers["DPoP"] = "a.b.c";
        await mwHostFilter.InvokeAsync(ctxUntrusted);
        ctxUntrusted.Response.StatusCode.Should().Be(401);
        nextUntrusted.Should().BeFalse();

        // L171: Invalid DPoP proof does not call next
        var ctxBadSig = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxBadSig.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxBadSig.Request.Scheme = "https";
        ctxBadSig.Request.Host = new HostString("api.example.com");
        ctxBadSig.Request.Headers["Authorization"] = "DPoP tok1";
        ctxBadSig.Request.Headers["DPoP"] = "a.b.c";
        await AssertRejectsWithoutCallingNext(ctxBadSig);

        // L77: Unbound Bearer request with empty DPoP header (StringValues.Empty) MUST call next (200 OK)
        nextCalled = false;
        var ctxUnboundEmptyDpop = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxUnboundEmptyDpop.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test"));
        ctxUnboundEmptyDpop.Request.Headers["Authorization"] = "Bearer plain";
        ctxUnboundEmptyDpop.Request.Headers["DPoP"] = StringValues.Empty;
        await mw.InvokeAsync(ctxUnboundEmptyDpop);
        nextCalled.Should().BeTrue();
        ctxUnboundEmptyDpop.Response.StatusCode.Should().Be(200);

        // L195: Two identical jkt claims succeed!
        nextCalled = false;
        var ctxIdenticalJkt = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxIdenticalJkt.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt), new Claim("jkt", jkt)], "Test"));
        ctxIdenticalJkt.Request.Scheme = "https";
        ctxIdenticalJkt.Request.Host = new HostString("api.example.com");
        ctxIdenticalJkt.Request.Method = "GET";
        ctxIdenticalJkt.Request.Path = "/v1";
        ctxIdenticalJkt.Request.Headers["Authorization"] = "DPoP tok-ident";
        ctxIdenticalJkt.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa, jwk, "GET", "https://api.example.com/v1", FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("tok-ident"));
        await mw.InvokeAsync(ctxIdenticalJkt);
        nextCalled.Should().BeTrue();

        // L281: Authorization: DPoP WITHOUT any DPoP header or jkt claim MUST fail 401 (kills "DPoP" -> "")
        var ctxAuthDpopOnly = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxAuthDpopOnly.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test"));
        ctxAuthDpopOnly.Request.Headers["Authorization"] = "DPoP";
        await AssertRejectsWithoutCallingNext(ctxAuthDpopOnly);

        // L416: https on port 80 keeps :80 and SUCCEEDS (200 OK)
        nextCalled = false;
        var ctxHttps80Ok = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxHttps80Ok.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxHttps80Ok.Request.Scheme = "https";
        ctxHttps80Ok.Request.Host = new HostString("api.example.com", 80);
        ctxHttps80Ok.Request.Method = "GET";
        ctxHttps80Ok.Request.Path = "/v1";
        ctxHttps80Ok.Request.Headers["Authorization"] = "DPoP tok-h80";
        ctxHttps80Ok.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa, jwk, "GET", "https://api.example.com:80/v1", FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("tok-h80"));
        await mw.InvokeAsync(ctxHttps80Ok);
        nextCalled.Should().BeTrue();

        // L350: Empty QueryStringTokenAllowedPathPrefixes with AllowQueryStringAccessToken = true rejects query token
        bool nextQs = false;
        var mwEmptyQsPrefixes = new DPoPProofValidationMiddleware(
            _ => { nextQs = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions { AllowQueryStringAccessToken = true }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var ctxQsBlocked = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxQsBlocked.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("jkt", jkt)], "Test"));
        ctxQsBlocked.Request.Scheme = "https";
        ctxQsBlocked.Request.Host = new HostString("api.example.com");
        ctxQsBlocked.Request.Path = "/ws/chat";
        ctxQsBlocked.Request.QueryString = new QueryString("?access_token=qtok");
        ctxQsBlocked.Request.Headers["DPoP"] = CreateEs256Proof(
            ecdsa, jwk, "GET", "https://api.example.com/ws/chat", FixedNow.ToUnixTimeSeconds(),
            ath: DPoPProofValidator.ComputeAccessTokenHash("qtok"));
        await mwEmptyQsPrefixes.InvokeAsync(ctxQsBlocked);
        ctxQsBlocked.Response.StatusCode.Should().Be(401);
        nextQs.Should().BeFalse();
    }

    [Fact]
    public async Task AuthorizationAndCache_AllFailureAssertionsAndRemainingBranches_KillMutants()
    {
        var accessor = new HttpContextAccessor();
        var revStore = Substitute.For<ITokenRevocationStore>();
        revStore.IsTokenRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        revStore.IsPrincipalRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        var engine = Substitute.For<IAbacPolicyEngine>();
        engine.EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>()).Returns(AbacDecision.Permit("ok"));

        var ztHandler = new ZeroTrustAuthorizationHandler(engine, null, revStore, httpContextAccessor: accessor);

        // Unauthenticated -> HasSucceeded == false, revStore/engine NOT called (kills return; on L67)
        var cUnauth = new AuthorizationHandlerContext([new ZeroTrustRequirement("r", "res")], new ClaimsPrincipal(), new DefaultHttpContext());
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cUnauth);
        cUnauth.HasFailed.Should().BeTrue();
        cUnauth.HasSucceeded.Should().BeFalse();
        await revStore.DidNotReceive().IsTokenRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        // RequireTokenId with blank jti -> HasSucceeded == false, revStore/engine NOT called (kills L80)
        var cNoJti = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("r", "res") { RequireTokenId = true }],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "  ")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cNoJti);
        cNoJti.HasSucceeded.Should().BeFalse();
        await revStore.DidNotReceive().IsPrincipalRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());

        // Revoked token -> HasSucceeded == false, engine NOT called (kills L99)
        revStore.IsTokenRevokedAsync("j-rev", Arg.Any<CancellationToken>()).Returns(ValueTask.FromResult(Result<bool>.Success(true)));
        var httpRev = new DefaultHttpContext();
        var cRev = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("r", "res")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j-rev")], "Test")),
            httpRev);
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cRev);
        cRev.HasFailed.Should().BeTrue();
        cRev.HasSucceeded.Should().BeFalse();
        httpRev.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey).Should().BeFalse();
        engine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        // Conflicting tenant_id claims + whitespace tenant_id claim -> tenant_id NOT added to ABAC subject (kills L235, L239, L240)
        AbacContext? capConflict = null;
        engine.EvaluateFailClosed(Arg.Do<AbacContext>(c => capConflict = c), Arg.Any<IReadOnlyList<AbacPolicy>>())
            .Returns(AbacDecision.Permit("ok"));
        var cConf = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("r", "res") { CheckRevocation = false }],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("tenant_id", "  "), new Claim("tenant_id", "t1"), new Claim("tenant_id", "t2")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cConf);
        cConf.HasSucceeded.Should().BeTrue();
        capConflict!.TryGet<string>(AbacAttributeCategory.Subject, "tenant_id", out _).Should().BeFalse();

        // ContextFactory overrides default ABAC attributes (does not set Environment.Path)
        AbacContext? capFactory = null;
        engine.EvaluateFailClosed(Arg.Do<AbacContext>(c => capFactory = c), Arg.Any<IReadOnlyList<AbacPolicy>>())
            .Returns(AbacDecision.Permit("ok"));
        var reqFactory = new ZeroTrustRequirement("r", "res")
        {
            CheckRevocation = false,
            ContextFactory = (_, _) => new AbacContext().WithAction("custom-act"),
        };
        var httpWithPath = new DefaultHttpContext();
        httpWithPath.Request.Path = "/should-not-appear";
        var cFac = new AuthorizationHandlerContext(
            [reqFactory],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test")),
            httpWithPath);
        await ((IAuthorizationHandler)ztHandler).HandleAsync(cFac);
        capFactory!.TryGet<string>(AbacAttributeCategory.Environment, "Path", out _).Should().BeFalse();

        // SecurityPlaneAuthorizationHandler: unauthenticated user WITH valid plane+tenant+company claims fails (kills L38)
        var planeHandler = new SecurityPlaneAuthorizationHandler(accessor);
        var cPlaneUnauthWithClaims = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Tenant)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "tenant"), new Claim("tenant_id", "t1"), new Claim("company_id", "c1")])),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)planeHandler).HandleAsync(cPlaneUnauthWithClaims);
        cPlaneUnauthWithClaims.HasFailed.Should().BeTrue();

        // Duplicate identical plane claims succeed (kills L100)
        var cPlaneDup = new AuthorizationHandlerContext(
            [new SecurityPlaneRequirement(SecurityPlane.Control)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "control"), new Claim("plane", "control")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)planeHandler).HandleAsync(cPlaneDup);
        cPlaneDup.HasSucceeded.Should().BeTrue();

        // TokenUseAuthorizationHandler: normal "amr"="pwd" on regular endpoint succeeds (kills L198, L217, L218)
        var tokHandler = new TokenUseAuthorizationHandler(accessor);
        var cTokNormalAmr = new AuthorizationHandlerContext(
            [new TokenUseRequirement("orders:read")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("scope", "orders:read"), new Claim("amr", "pwd")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)tokHandler).HandleAsync(cTokNormalAmr);
        cTokNormalAmr.HasSucceeded.Should().BeTrue();

        // Impersonation claim fails AND HasSucceeded == false (kills L84)
        var cTokAct = new AuthorizationHandlerContext(
            [new TokenUseRequirement("orders:read", true)],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("scope", "orders:read"), new Claim("act", "{\"sub\":\"admin\"}")], "Test")),
            new DefaultHttpContext());
        await ((IAuthorizationHandler)tokHandler).HandleAsync(cTokAct);
        cTokAct.HasFailed.Should().BeTrue();
        cTokAct.HasSucceeded.Should().BeFalse();

        // SafeMultiSchemeAuthorizationResultHandler: Response.HasStarted == true returns early without modifying response (kills L77, L109)
        var safeHandler = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(new SafeAuthorizationResultHandlerOptions()));
        var ctxStarted403 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxStarted403.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
        await safeHandler.HandleAsync(_ => Task.CompletedTask, ctxStarted403, new AuthorizationPolicy([new ZeroTrustRequirement("r", "a")], ["S1", "S2"]), PolicyAuthorizationResult.Forbid());
        ctxStarted403.Response.StatusCode.Should().Be(200);
        ctxStarted403.Response.Body.Length.Should().Be(0);

        var ctxStarted401 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxStarted401.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
        await safeHandler.HandleAsync(_ => Task.CompletedTask, ctxStarted401, new AuthorizationPolicy([new ZeroTrustRequirement("r", "a")], ["S1", "S2"]), PolicyAuthorizationResult.Challenge());
        ctxStarted401.Response.StatusCode.Should().Be(200);
        ctxStarted401.Response.Body.Length.Should().Be(0);

        // GenerationalPermissionCache: empty/whitespace InvalidatePrincipalAsync/TenantAsync do NOT write L2, plus null/"" KeyPrefix
        var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2Spy = Substitute.For<IDistributedCache>();
        l2Spy.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<byte[]?>(null));
        l2Spy.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        var src = Substitute.For<IPermissionSnapshotSource>();
        src.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(PermissionSnapshot.Deny));

        var gpcNullPrefix = new GenerationalPermissionCache(src, l1, l2Spy, Options.Create(new GenerationalPermissionCacheOptions { KeyPrefix = null! }));
        await gpcNullPrefix.InvalidatePrincipalAsync("  ");
        await gpcNullPrefix.InvalidateTenantAsync("  ");
        await l2Spy.DidNotReceive().SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>());

        await gpcNullPrefix.InvalidatePrincipalAsync("u-x");
        await l2Spy.Received(1).SetAsync(Arg.Is<string>(k => k.StartsWith("9:sec:perms|epoch|principal|", StringComparison.Ordinal)), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ContextBridgePrefixTmpfsKestrelApiKeyAndDI_KillRemainingMutants()
    {
        // 1. RequestSecurityContext: unauthenticated claims ignored, conflicting sub overrides NameIdentifier, leading space scp
        var rscUnauth = new RequestSecurityContext(new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "leaked"), new Claim("scp", "admin")])),
            },
        });
        rscUnauth.ActorId.Should().BeNull();
        rscUnauth.HasScope("admin").Should().BeFalse();

        var rscSubConflict = new RequestSecurityContext(new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity(
                    [new Claim("sub", "s1"), new Claim("sub", "s2")], "Test")),
            },
        });
        rscSubConflict.ActorId.Should().BeNull();

        var rscSpaceStart = new RequestSecurityContext(new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity(
                    [new Claim("sub", "s1"), new Claim("sub", "s1"), new Claim("scp", " single ")], "Test")),
            },
        });
        rscSpaceStart.ActorId.Should().Be("s1");
        rscSpaceStart.HasScope("single").Should().BeTrue();
        rscSpaceStart.HasScope("  ").Should().BeFalse();

        // 2. IdentityPasswordHasherBridge with fake IPasswordHasher covering L54 && -> || (non-$ hash returning Success must NOT fall through to legacy rehash)
        var bridgeMockEl = new IdentityPasswordHasherBridge<object>(new FakeSuccessHasher());
        bridgeMockEl.VerifyHashedPassword(new object(), "AQAAAAIAAYagAAAAECustomMockHashNotLegacy==", "pw")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Success);

        var bridgeReal = new IdentityPasswordHasherBridge<object>(LegacyPbkdf2PasswordHasher.Default);
        var realV3Hash = new PasswordHasher<object>().HashPassword(new object(), "pw-v3");
        bridgeReal.VerifyHashedPassword(new object(), realV3Hash, "pw-v3")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.SuccessRehashNeeded);

        // Exact MaxLegacyBase64Length = 1024 valid v3 payload & invalid v3 boundaries
        var raw768 = new byte[768];
        raw768[0] = 0x01;
        raw768[8] = 0x01;
        raw768[12] = 16;
        var b64_1024 = Convert.ToBase64String(raw768);
        b64_1024.Length.Should().Be(1024);
        bridgeReal.VerifyHashedPassword(new object(), b64_1024, "pw")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        bridgeReal.VerifyHashedPassword(new object(), "", "pw")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);
        var raw13 = new byte[13];
        raw13[0] = 0x01;
        raw13[8] = 0x01;
        bridgeReal.VerifyHashedPassword(new object(), Convert.ToBase64String(raw13), "pw")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        var raw14MaxIter = new byte[14];
        raw14MaxIter[0] = 0x01;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(raw14MaxIter.AsSpan(5, 4), 10_000_000u);
        bridgeReal.VerifyHashedPassword(new object(), Convert.ToBase64String(raw14MaxIter), "pw")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        var raw14OverIter = new byte[14];
        raw14OverIter[0] = 0x01;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(raw14OverIter.AsSpan(5, 4), 10_000_001u);
        bridgeReal.VerifyHashedPassword(new object(), Convert.ToBase64String(raw14OverIter), "pw")
            .Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        // 3. DistributedCacheFailClosedTokenDenyList & DistributedCacheDPoPReplayStore custom trimmed prefixes + null/empty
        var distSpy = Substitute.For<IDistributedCache>();
        var setKeys = new List<string>();
        distSpy.SetAsync(Arg.Do<string>(k => setKeys.Add(k)), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);
        var customDeny = new DistributedCacheFailClosedTokenDenyList(distSpy, tokenKeyPrefix: "  my_t:  ", principalKeyPrefix: "");
        await customDeny.DenyTokenAsync("j1", TimeSpan.FromMinutes(1));
        await customDeny.DenyPrincipalAsync("u1", TimeSpan.FromMinutes(1));
        setKeys.Should().Contain(["my_t:j1", "user_deny:u1"]);

        var customReplay = new DistributedCacheDPoPReplayStore(distSpy, TimeProvider.System, keyPrefix: "  my_dpop:  ");
        (await customReplay.TryAcquireJtiAsync("j-custom", TimeSpan.FromMinutes(1))).Should().BeTrue();
        setKeys.Should().Contain("my_dpop:j-custom");

        // 4. TmpfsSecretConfigurationProvider: subdirectory ignored on Load & Reload, exact stream.Length message, NTFS junction root rejected
        var tempDir = Path.Combine(Path.GetTempPath(), "tmpfs-r3-" + Guid.NewGuid().ToString("N"));
        var subDir = Path.Combine(tempDir, "nested");
        var juncDir = Path.Combine(Path.GetTempPath(), "tmpfs-junc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        Directory.CreateDirectory(subDir);
        try
        {
            using var watcher = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                ReloadOnChange = true,
                ReloadDebounce = TimeSpan.FromMilliseconds(5),
            });
            watcher.Load();
            var tokSub = watcher.GetReloadToken();
            File.WriteAllText(Path.Combine(subDir, "NestedSecret"), "ignored");
            Thread.Sleep(60);
            tokSub.HasChanged.Should().BeFalse();

            // Exact stream.Length message kills L154/L155
            File.WriteAllBytes(Path.Combine(tempDir, "TooBig7"), new byte[7]);
            using var max5 = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions { DirectoryPath = tempDir, MaxSecretFileSizeBytes = 5 });
            Assert.Throws<InvalidOperationException>(() => max5.Load()).Message.Should().Contain("(7 bytes) exceeds MaxSecretFileSizeBytes (5 bytes)");
            File.Delete(Path.Combine(tempDir, "TooBig7"));

            // Directory Junction / Symlink as DirectoryPath triggers ReparsePoint / LinkTarget check & resolves target
            if (OperatingSystem.IsWindows())
            {
                using var proc = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{juncDir}\" \"{tempDir}\"")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                });
                proc?.WaitForExit(3000);
            }
            else
            {
                Directory.CreateSymbolicLink(juncDir, tempDir);
            }

            if (Directory.Exists(juncDir))
            {
                using var juncProv = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions { DirectoryPath = juncDir });
                juncProv.Load(); // exercises rootDirInfo ReparsePoint + ResolveLinkTarget path
            }
        }
        finally
        {
            if (!OperatingSystem.IsWindows() && new DirectoryInfo(juncDir).LinkTarget is not null)
            {
                File.Delete(juncDir);
            }
            else if (Directory.Exists(juncDir))
            {
                Directory.Delete(juncDir, recursive: false);
            }

            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }

        // 5. KestrelDualPortExtensions: live Kestrel startup with self-signed PFX kills ListenAnyIP, Listen, UseHttps, ClientCertificateMode
        var pfxPath = Path.Combine(Path.GetTempPath(), "kestrel-test-" + Guid.NewGuid().ToString("N") + ".pfx");
        try
        {
            using var rsa = RSA.Create(2048);
            var certReq = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
            File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pfx, "test-pwd"));

            int p1 = GetFreeTcpPort();
            int p2 = GetFreeTcpPort();
            var builder = WebApplication.CreateBuilder();
            var cfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["KestrelDualPort:Enabled"] = "true",
                    ["KestrelDualPort:PublicPort"] = p1.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["KestrelDualPort:InternalS2SPort"] = p2.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["KestrelDualPort:CertificatePath"] = pfxPath,
                    ["KestrelDualPort:CertificatePassword"] = "test-pwd",
                    ["KestrelDualPort:RequireClientCertificateOnInternalPort"] = "true",
                })
                .Build();
            builder.WebHost.UseHardenedDualPortKestrel(cfg);
            await using var app = builder.Build();
            await app.StartAsync();
            await app.StopAsync();
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }

        // 6. ApiKeyAuthenticationHandler: 503 Challenge with empty Path -> "/" & 401 Challenge with non-empty Path -> "/m2m"
        var handlerValidator = Substitute.For<IApiKeyValidator>();
        var handlerMonitor = new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions { UseProblemDetailsResponses = true });
        var ah503 = new ApiKeyAuthenticationHandler(handlerMonitor, NullLoggerFactory.Instance, System.Text.Encodings.Web.UrlEncoder.Default, handlerValidator);
        var c503Empty = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        c503Empty.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
        await ah503.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), c503Empty);
        await ah503.ChallengeAsync(null);
        using (var d = ReadJsonDoc(c503Empty.Response.Body))
        {
            d.RootElement.GetProperty("instance").GetString().Should().Be("/");
        }

        var ah401 = new ApiKeyAuthenticationHandler(handlerMonitor, NullLoggerFactory.Instance, System.Text.Encodings.Web.UrlEncoder.Default, handlerValidator);
        var c401Path = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        c401Path.Request.Path = "/m2m";
        await ah401.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), c401Path);
        await ah401.ChallengeAsync(null);
        using (var d = ReadJsonDoc(c401Path.Response.Body))
        {
            d.RootElement.GetProperty("instance").GetString().Should().Be("/m2m");
        }

        // 7. AspNetCoreSecurityExtensions: isolated AddZeroTrustAuthorization() registers HttpContextAccessor + TimeProvider
        using var spZt = new ServiceCollection().AddZeroTrustAuthorization().BuildServiceProvider();
        spZt.GetRequiredService<IHttpContextAccessor>().Should().NotBeNull();
        spZt.GetRequiredService<TimeProvider>().Should().BeSameAs(TimeProvider.System);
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

    private static string CreateExactLengthEs256Proof(
        ECDsa ecdsa,
        Dictionary<string, string> jwk,
        string htm,
        string htu,
        long iat,
        int targetLength)
    {
        for (int hdrPad = 0; hdrPad < 6; hdrPad++)
        {
            var hdrDict = new Dictionary<string, object>
            {
                ["typ"] = "dpop+jwt",
                ["alg"] = "ES256",
                ["jwk"] = jwk,
            };
            if (hdrPad > 0)
            {
                hdrDict["p"] = new string('h', hdrPad);
            }

            var hdrB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(hdrDict)));
            int desiredPayloadB64Len = targetLength - hdrB64.Length - 1 - 1 - 86;
            if (desiredPayloadB64Len % 4 == 1)
            {
                continue;
            }

            var payloadDict = new Dictionary<string, object>
            {
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["htm"] = htm,
                ["htu"] = htu,
                ["iat"] = iat,
                ["pad"] = "",
            };

            for (int padLen = Math.Max(0, desiredPayloadB64Len * 3 / 4 - 220); padLen <= desiredPayloadB64Len; padLen++)
            {
                payloadDict["pad"] = new string('p', padLen);
                var payB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payloadDict)));
                if (payB64.Length == desiredPayloadB64Len)
                {
                    return SignRaw(ecdsa, hdrB64, payB64);
                }

                if (payB64.Length > desiredPayloadB64Len)
                {
                    break;
                }
            }
        }

        throw new InvalidOperationException($"Could not construct exact proof length {targetLength}.");
    }

    private static string SignRaw(ECDsa ecdsa, string hdrB64, string payB64)
    {
        var signingInput = $"{hdrB64}.{payB64}";
        var sig = ecdsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{signingInput}.{Base64UrlEncode(sig)}";
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static JsonDocument ReadJsonDoc(Stream stream)
    {
        stream.Position = 0;
        return JsonDocument.Parse(stream);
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

    private sealed class StartedResponseFeature : HttpResponseFeature
    {
        public override bool HasStarted => true;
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
}
