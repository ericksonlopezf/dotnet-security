// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

#pragma warning disable CA2012 // NSubstitute ValueTask setup and verification

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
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
using EricksonLopez.Security.Abstractions.Passwords;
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
using EricksonLopez.Security.AspNetCore.Serialization;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;
using ElPasswordVerificationResult = EricksonLopez.Security.Abstractions.Passwords.PasswordVerificationResult;
using Result = global::EricksonLopez.Result.Result;

public sealed class AspNetCoreAuthHostingConfigMutationClosureTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task ZeroTrustAuthorizationHandler_RevocationAbacContextAndFailClosed_KillAllBranches()
    {
        var actionEx = Assert.Throws<ArgumentException>(() => new ZeroTrustRequirement("  ", "res"));
        actionEx.Message.Should().Contain("Action cannot be null or whitespace");
        var resEx = Assert.Throws<ArgumentException>(() => new ZeroTrustRequirement("read", "  "));
        resEx.Message.Should().Contain("Resource cannot be null or whitespace");

        var engine = Substitute.For<IAbacPolicyEngine>();
        AbacContext? capturedCtx = null;
        IReadOnlyList<AbacPolicy>? capturedPolicies = null;
        engine.EvaluateFailClosed(
                Arg.Do<AbacContext>(c => capturedCtx = c),
                Arg.Do<IReadOnlyList<AbacPolicy>>(p => capturedPolicies = p))
            .Returns(AbacDecision.Permit("ok"));

        var req = new ZeroTrustRequirement("read", "invoices");
        var diPolicy = new AbacPolicy("di-pol", [AbacRule.PermitIf("p1", _ => true)]);
        var accessor = new HttpContextAccessor();
        var fakeTime = new MutableTimeProvider(FixedNow);

        var revStore = Substitute.For<ITokenRevocationStore>();
        revStore.IsTokenRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        revStore.IsPrincipalRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Success(false)));

        var handler = new ZeroTrustAuthorizationHandler(engine, [diPolicy], revStore, httpContextAccessor: accessor, timeProvider: fakeTime);

        var handleMethod = typeof(ZeroTrustAuthorizationHandler).GetMethod("HandleRequirementAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var ztDel = (Func<AuthorizationHandlerContext, ZeroTrustRequirement, Task>)Delegate.CreateDelegate(typeof(Func<AuthorizationHandlerContext, ZeroTrustRequirement, Task>), handler, handleMethod);
        await Assert.ThrowsAsync<ArgumentNullException>(() => ztDel(null!, req));
        await Assert.ThrowsAsync<ArgumentNullException>(() => ztDel(new AuthorizationHandlerContext([req], new ClaimsPrincipal(), null), null!));

        // 1. Unauthenticated -> PermissionRevoked, NOT unavailable
        var unauthHttp = new DefaultHttpContext();
        var unauthCtx = new AuthorizationHandlerContext([req], new ClaimsPrincipal(), unauthHttp);
        await ((IAuthorizationHandler)handler).HandleAsync(unauthCtx);
        unauthCtx.HasFailed.Should().BeTrue();
        unauthHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.PermissionRevoked);
        unauthHttp.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey).Should().BeFalse();

        // 2. RequireTokenId with missing jti -> InvalidTokenScope, NOT unavailable
        var reqNeedJti = new ZeroTrustRequirement("read", "invoices") { RequireTokenId = true };
        var noJtiHttp = new DefaultHttpContext();
        var noJtiUser = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test"));
        var noJtiCtx = new AuthorizationHandlerContext([reqNeedJti], noJtiUser, noJtiHttp);
        await ((IAuthorizationHandler)handler).HandleAsync(noJtiCtx);
        noJtiCtx.HasFailed.Should().BeTrue();
        noJtiHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.InvalidTokenScope);
        noJtiHttp.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey).Should().BeFalse();

        // 3. Principal revoked in ITokenRevocationStore & Store Failure on Principal check
        revStore.IsPrincipalRevokedAsync("u1", Arg.Any<CancellationToken>())
            .Returns(
                ValueTask.FromResult(Result<bool>.Success(true)),
                ValueTask.FromResult(Result<bool>.Failure(SecurityError.AuditFailed("down"))));

        var revokedPrincHttp = new DefaultHttpContext();
        var revokedPrincCtx = new AuthorizationHandlerContext([req], noJtiUser, revokedPrincHttp);
        await ((IAuthorizationHandler)handler).HandleAsync(revokedPrincCtx);
        revokedPrincCtx.HasFailed.Should().BeTrue();
        revokedPrincHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.MembershipSuspended);
        revokedPrincHttp.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey).Should().BeFalse();

        var errPrincHttp = new DefaultHttpContext();
        var errPrincCtx = new AuthorizationHandlerContext([req], noJtiUser, errPrincHttp);
        await ((IAuthorizationHandler)handler).HandleAsync(errPrincCtx);
        errPrincCtx.HasFailed.Should().BeTrue();
        errPrincHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.ServiceUnavailable);
        errPrincHttp.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey].Should().Be(true);

        // 4. Fallback ITokenDenyList: token denied & principal denied & healthy path inspecting AbacContext
        var denyList = Substitute.For<ITokenDenyList>();
        denyList.IsTokenDeniedAsync("j1", Arg.Any<CancellationToken>()).Returns(Task.FromResult(true), Task.FromResult(false), Task.FromResult(false));
        denyList.IsPrincipalDeniedAsync("u1", Arg.Any<CancellationToken>()).Returns(Task.FromResult(true), Task.FromResult(false));

        var denyHandler = new ZeroTrustAuthorizationHandler(engine, [diPolicy], tokenDenyList: denyList, httpContextAccessor: accessor, timeProvider: fakeTime);
        var denyUser = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("jti", "j1")], "Test"));

        var tokDenyHttp = new DefaultHttpContext();
        await ((IAuthorizationHandler)denyHandler).HandleAsync(new AuthorizationHandlerContext([req], denyUser, tokDenyHttp));
        tokDenyHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.MembershipSuspended);
        tokDenyHttp.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey).Should().BeFalse();

        var princDenyHttp = new DefaultHttpContext();
        await ((IAuthorizationHandler)denyHandler).HandleAsync(new AuthorizationHandlerContext([req], denyUser, princDenyHttp));
        princDenyHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.MembershipSuspended);
        princDenyHttp.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey).Should().BeFalse();

        // 5. Healthy ABAC path with IHttpContextAccessor fallback, NameIdentifier fallback, single/multi claims, RemoteIp, empty Path
        var envHttp = new DefaultHttpContext();
        envHttp.Request.Method = "POST";
        envHttp.Request.Path = default; // Path.Value is null -> string.Empty
        envHttp.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.5");
        accessor.HttpContext = envHttp;

        var richUser = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, "ni-1"),
            new Claim(ClaimTypes.Role, "admin"),
            new Claim(ClaimTypes.Role, "admin"), // duplicate deduplicated -> single string!
            new Claim("dept", "fin"),
            new Claim("dept", "eng"), // multi -> List<string>
        ], "Test"));

        var okCtx = new AuthorizationHandlerContext([req], richUser, resource: null);
        await ((IAuthorizationHandler)denyHandler).HandleAsync(okCtx);
        okCtx.HasSucceeded.Should().BeTrue();
        capturedPolicies.Should().ContainSingle().Which.Should().BeSameAs(diPolicy);
        capturedCtx!.TryGet<string>(AbacAttributeCategory.Resource, "Type", out var resType).Should().BeTrue();
        resType.Should().Be("invoices");
        capturedCtx.TryGet<DateTimeOffset>(AbacAttributeCategory.Environment, "UtcNow", out var utc).Should().BeTrue();
        utc.Should().Be(FixedNow);
        capturedCtx.TryGet<string>(AbacAttributeCategory.Environment, "Method", out var method).Should().BeTrue();
        method.Should().Be("POST");
        capturedCtx.TryGet<string>(AbacAttributeCategory.Environment, "Path", out var path).Should().BeTrue();
        path.Should().BeEmpty();
        capturedCtx.TryGet<string>(AbacAttributeCategory.Environment, "RemoteIp", out var ip).Should().BeTrue();
        ip.Should().Be("10.0.0.5");
        capturedCtx.TryGet<string>(AbacAttributeCategory.Subject, "Id", out var subjId).Should().BeTrue();
        subjId.Should().Be("ni-1");
        capturedCtx.TryGet<string>(AbacAttributeCategory.Subject, "sub", out var subjSub).Should().BeTrue();
        subjSub.Should().Be("ni-1");
        capturedCtx.TryGet<string>(AbacAttributeCategory.Subject, "role", out var singleRole).Should().BeTrue();
        singleRole.Should().Be("admin");
        capturedCtx.TryGet<List<string>>(AbacAttributeCategory.Subject, "dept", out var depts).Should().BeTrue();
        depts.Should().BeEquivalentTo(["fin", "eng"]);

        // 6. Contradictory duplicate sub -> subjectId null; ContextFactory + requirement Policies + Deny result
        var customPol = new AbacPolicy("req-pol", [AbacRule.DenyIf("d1", _ => true)]);
        var customCtxReq = new ZeroTrustRequirement("write", "orders")
        {
            CheckRevocation = false,
            Policies = [customPol],
            ContextFactory = (_, _) => new AbacContext().WithAction("custom"),
        };
        engine.EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>())
            .Returns(AbacDecision.Deny("denied"));
        var dupSubUser = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "a"), new Claim("sub", "b")], "Test"));
        var denyHttp = new DefaultHttpContext();
        var denyCtx = new AuthorizationHandlerContext([customCtxReq], dupSubUser, denyHttp);
        await ((IAuthorizationHandler)denyHandler).HandleAsync(denyCtx);
        denyCtx.HasFailed.Should().BeTrue();
        denyHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.PermissionRevoked);
        denyHttp.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey).Should().BeFalse();
        capturedPolicies.Should().ContainSingle().Which.Should().BeSameAs(customPol);
    }

    [Fact]
    public async Task SafeMultiSchemeAuthorizationResultHandler_AllCodesProblemDetailsAndChallenges_VerifyPayloads()
    {
        new SafeAuthorizationResultHandlerOptions().ProblemTypePrefix.Should().Be("urn:problem-type:security.");

        var handler = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(new SafeAuthorizationResultHandlerOptions
        {
            RetryAfterSeconds = 12,
        }));
        var policy = new AuthorizationPolicyBuilder("S1", "S2").RequireAuthenticatedUser().Build();

        await Assert.ThrowsAsync<ArgumentNullException>(() => handler.HandleAsync(null!, new DefaultHttpContext(), policy, PolicyAuthorizationResult.Success()));
        await Assert.ThrowsAsync<ArgumentNullException>(() => handler.HandleAsync(_ => Task.CompletedTask, null!, policy, PolicyAuthorizationResult.Success()));
        await Assert.ThrowsAsync<ArgumentNullException>(() => handler.HandleAsync(_ => Task.CompletedTask, new DefaultHttpContext(), null!, PolicyAuthorizationResult.Success()));
        await Assert.ThrowsAsync<ArgumentNullException>(() => handler.HandleAsync(_ => Task.CompletedTask, new DefaultHttpContext(), policy, null!));

        // 1. Succeeded calls next
        bool nextCalled = false;
        await handler.HandleAsync(_ => { nextCalled = true; return Task.CompletedTask; }, new DefaultHttpContext(), policy, PolicyAuthorizationResult.Success());
        nextCalled.Should().BeTrue();

        // 2. 503 InfrastructureUnavailableItemKey with empty path -> "/" and non-empty path -> "/api"
        var ctx503Empty = new DefaultHttpContext { TraceIdentifier = "tr-503", Response = { Body = new MemoryStream() } };
        ctx503Empty.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
        await handler.HandleAsync(_ => Task.CompletedTask, ctx503Empty, policy, PolicyAuthorizationResult.Forbid());
        ctx503Empty.Response.StatusCode.Should().Be(503);
        ctx503Empty.Response.ContentType.Should().Be("application/problem+json");
        ctx503Empty.Response.Headers["Retry-After"].ToString().Should().Be("12");
        using (var doc = ReadJsonDoc(ctx503Empty.Response.Body))
        {
            doc.RootElement.GetProperty("type").GetString().Should().Be("urn:problem-type:security.denylist-unavailable");
            doc.RootElement.GetProperty("title").GetString().Should().Be("Service Unavailable");
            doc.RootElement.GetProperty("status").GetInt32().Should().Be(503);
            doc.RootElement.GetProperty("detail").GetString().Should().Contain("temporarily unavailable");
            doc.RootElement.GetProperty("instance").GetString().Should().Be("/");
            doc.RootElement.GetProperty("code").GetString().Should().Be(AuthorizationFailureConstants.ServiceUnavailable);
            doc.RootElement.GetProperty("traceId").GetString().Should().Be("tr-503");
            doc.RootElement.GetProperty("extensions").GetProperty("code").GetString().Should().Be(AuthorizationFailureConstants.ServiceUnavailable);
            doc.RootElement.GetProperty("extensions").GetProperty("traceId").GetString().Should().Be("tr-503");
        }

        var ctx503Path = new DefaultHttpContext { TraceIdentifier = "tr-503p", Response = { Body = new MemoryStream() } };
        ctx503Path.Request.Path = "/v1/pay";
        ctx503Path.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
        await handler.HandleAsync(_ => Task.CompletedTask, ctx503Path, policy, PolicyAuthorizationResult.Forbid());
        using (var doc = ReadJsonDoc(ctx503Path.Response.Body))
        {
            doc.RootElement.GetProperty("instance").GetString().Should().Be("/v1/pay");
        }

        // 3. All 9 403 Forbidden codes + path/empty-path + CustomDetailResolver + Response.HasStarted
        var expectedDetails = new Dictionary<string, string>
        {
            [AuthorizationFailureConstants.StepUpMfaRequired] = "AAL2",
            [AuthorizationFailureConstants.InvalidTokenScope] = "scope is not authorized",
            [AuthorizationFailureConstants.ImpersonationForbidden] = "impersonation",
            [AuthorizationFailureConstants.SecurityPlaneForbidden] = "security plane",
            [AuthorizationFailureConstants.TenantContextMissing] = "tenant or organization context claims",
            [AuthorizationFailureConstants.ControlPlaneContaminated] = "Control-plane",
            [AuthorizationFailureConstants.MembershipSuspended] = "membership is suspended",
            [AuthorizationFailureConstants.TenantSuspended] = "tenant or organization context is suspended",
            [AuthorizationFailureConstants.PermissionRevoked] = "required permissions",
        };
        foreach (var kvp in expectedDetails)
        {
            var ctx403 = new DefaultHttpContext { TraceIdentifier = "tr-403", Response = { Body = new MemoryStream() } };
            ctx403.Request.Path = "/res";
            ctx403.Items[AuthorizationFailureConstants.FailureCodeItemKey] = kvp.Key;
            await handler.HandleAsync(_ => Task.CompletedTask, ctx403, policy, PolicyAuthorizationResult.Forbid());
            ctx403.Response.StatusCode.Should().Be(403);
            ctx403.Response.ContentType.Should().Be("application/problem+json");
            using var doc = ReadJsonDoc(ctx403.Response.Body);
            doc.RootElement.GetProperty("title").GetString().Should().Be("Forbidden");
            doc.RootElement.GetProperty("instance").GetString().Should().Be("/res");
            doc.RootElement.GetProperty("detail").GetString().Should().Contain(kvp.Value);
        }

        // Empty path on 403 -> instance "/"
        var ctx403Empty = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        await handler.HandleAsync(_ => Task.CompletedTask, ctx403Empty, policy, PolicyAuthorizationResult.Forbid());
        using (var doc = ReadJsonDoc(ctx403Empty.Response.Body))
        {
            doc.RootElement.GetProperty("instance").GetString().Should().Be("/");
        }

        // CustomDetailResolver
        var customHandler = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(new SafeAuthorizationResultHandlerOptions
        {
            CustomDetailResolver = code => $"CUSTOM:{code}",
        }));
        var ctxCustom = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        await customHandler.HandleAsync(_ => Task.CompletedTask, ctxCustom, policy, PolicyAuthorizationResult.Forbid());
        using (var doc = ReadJsonDoc(ctxCustom.Response.Body))
        {
            doc.RootElement.GetProperty("detail").GetString().Should().StartWith("CUSTOM:");
        }

        // HasStarted short-circuits Forbidden and Challenged
        var startedCtx = new DefaultHttpContext();
        startedCtx.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
        await handler.HandleAsync(_ => Task.CompletedTask, startedCtx, policy, PolicyAuthorizationResult.Forbid());
        await handler.HandleAsync(_ => Task.CompletedTask, startedCtx, policy, PolicyAuthorizationResult.Challenge());

        // Single scheme challenge delegates to default handler (not multi-scheme loop)
        var authSvc = Substitute.For<IAuthenticationService>();
        var sp = new ServiceCollection().AddSingleton(authSvc).BuildServiceProvider();
        var singlePolicy = new AuthorizationPolicyBuilder("OnlyOne").RequireAuthenticatedUser().Build();
        var singleCtx = new DefaultHttpContext { RequestServices = sp };
        await handler.HandleAsync(_ => Task.CompletedTask, singleCtx, singlePolicy, PolicyAuthorizationResult.Challenge());
        await authSvc.Received(1).ChallengeAsync(singleCtx, "OnlyOne", Arg.Any<AuthenticationProperties?>());
    }

    [Fact]
    public async Task GenerationalPermissionCache_L1L2InvalidationSerializationAndErrors_CoverAllBranches()
    {
        new GenerationalPermissionCacheOptions().KeyPrefix.Should().Be("sec:perms");

        using var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2 = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var source = Substitute.For<IPermissionSnapshotSource>();
        var snap = new PermissionSnapshot(
            IsPrincipalActive: true,
            IsContextActive: true,
            RoleCodes: ["Admin", "Auditor"],
            Permissions: new HashSet<string>(["orders:read"], StringComparer.OrdinalIgnoreCase),
            StepUpPermissions: new HashSet<string>(["orders:approve"], StringComparer.OrdinalIgnoreCase),
            PermissionsHash: "hash-v1");
        source.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(snap));

        var cache = new GenerationalPermissionCache(
            source,
            l1,
            l2,
            Options.Create(new GenerationalPermissionCacheOptions
            {
                KeyPrefix = "  custom:perms  ",
                L1Ttl = TimeSpan.FromMinutes(2),
                L2Ttl = TimeSpan.FromMinutes(10),
                EpochTtl = TimeSpan.FromMinutes(30),
            }));

        await Assert.ThrowsAsync<ArgumentNullException>(() => cache.GetEffectiveSnapshotAsync(null!).AsTask());
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            cache.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1"), cts.Token).AsTask());

        // Live evaluation non-cancel exception -> PermissionSnapshot.Deny
        var failingLiveSource = Substitute.For<IPermissionSnapshotSource>();
        failingLiveSource.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns(_ => ValueTask.FromException<PermissionSnapshot>(new InvalidOperationException("boom")));
        var liveCache = new GenerationalPermissionCache(failingLiveSource, l1, l2);
        var liveDeny = await liveCache.GetEffectiveSnapshotAsync(
            new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1", DelegationSessionId: "del-1"));
        liveDeny.Should().Be(PermissionSnapshot.Deny);

        // L1 miss -> L2 miss -> source -> L1 hit -> InvalidateLocalGeneration -> L2 hit (NOT source!)
        var key = new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1", "c1");
        var res1 = await cache.GetEffectiveSnapshotAsync(key);
        res1.PermissionsHash.Should().Be("hash-v1");
        res1.RoleCodes.Should().BeEquivalentTo(["Admin", "Auditor"]);
        res1.StepUpPermissions.Should().Contain("orders:approve");

        // Second call hits L1
        var res2 = await cache.GetEffectiveSnapshotAsync(key);
        res2.PermissionsHash.Should().Be("hash-v1");
        await source.Received(1).ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>());

        // InvalidateLocalGeneration forces L2 lookup (still 1 source call!)
        cache.InvalidateLocalGeneration();
        var res3 = await cache.GetEffectiveSnapshotAsync(key);
        res3.PermissionsHash.Should().Be("hash-v1");
        await source.Received(1).ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>());

        // InvalidatePrincipalAsync / InvalidatePrincipalsAsync / InvalidateTenantAsync
        await cache.InvalidatePrincipalAsync("  ");
        await cache.InvalidateTenantAsync("  ");
        await cache.InvalidatePrincipalAsync("u1");
        var res4 = await cache.GetEffectiveSnapshotAsync(key);
        res4.PermissionsHash.Should().Be("hash-v1");
        await source.Received(2).ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>());

        await cache.InvalidatePrincipalsAsync(["  ", "u1"]);
        var res5 = await cache.GetEffectiveSnapshotAsync(key);
        await source.Received(3).ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>());

        await cache.InvalidateTenantAsync("t1");
        await cache.GetEffectiveSnapshotAsync(key);
        await source.Received(4).ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>());

        // TenantId null -> L2 key uses "~" and tenant epoch "0"
        var noTenantKey = new PermissionScopeKey(SecurityPlane.Control, "admin1");
        var l2Key = GenerationalPermissionCache.FormatL2CacheKey("   ", noTenantKey);
        l2Key.Should().StartWith("l2|v2|9:sec:perms|CONTROL|~|~|6:admin1|p=1:0|t=1:0");

        // SerializeSnapshot & TryDeserializeSnapshot round-trip and missing hash fallback
        var bytes = GenerationalPermissionCache.SerializeSnapshot(snap);
        GenerationalPermissionCache.TryDeserializeSnapshot(bytes, out var parsed).Should().BeTrue();
        parsed.IsPrincipalActive.Should().BeTrue();
        parsed.IsContextActive.Should().BeTrue();
        parsed.RoleCodes.Should().BeEquivalentTo(["Admin", "Auditor"]);
        parsed.Permissions.Should().Contain("orders:read");
        parsed.StepUpPermissions.Should().Contain("orders:approve");
        parsed.PermissionsHash.Should().Be("hash-v1");

        var noHashBytes = Encoding.UTF8.GetBytes("{\"pa\":false,\"ca\":true,\"roles\":[],\"perms\":[\"a\"],\"stepUp\":[]}");
        GenerationalPermissionCache.TryDeserializeSnapshot(noHashBytes, out var parsedNoHash).Should().BeTrue();
        parsedNoHash.IsPrincipalActive.Should().BeFalse();
        parsedNoHash.PermissionsHash.Should().Be(PermissionSnapshot.ComputePermissionsHash(parsedNoHash.Permissions));
    }

    [Fact]
    public async Task ApiKeyAuthentication_MultipleHeadersProblemDetailsAndSanitizer_VerifyFullOutput()
    {
        var validator = Substitute.For<IApiKeyValidator>();
        var opts = new ApiKeyAuthenticationOptions
        {
            RequireApiKey = true,
            UseProblemDetailsResponses = true,
            RetryAfterSeconds = 9,
        };
        var monitor = new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(opts);

        // Multiple custom headers
        var handler1 = new ApiKeyAuthenticationHandler(monitor, NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        var ctx1 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctx1.Request.Headers["X-Api-Key"] = new StringValues(["k1", "k2"]);
        await handler1.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), ctx1);
        var auth1 = await handler1.AuthenticateAsync();
        auth1.Failure!.Message.Should().Contain("Multiple API key headers are not permitted");

        // Handler Challenge 503 with path & without path
        ctx1.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
        ctx1.Request.Path = "/m2m/items";
        await handler1.ChallengeAsync(null);
        ctx1.Response.StatusCode.Should().Be(503);
        ctx1.Response.ContentType.Should().Be("application/problem+json");
        using (var d = ReadJsonDoc(ctx1.Response.Body))
        {
            d.RootElement.GetProperty("type").GetString().Should().Be("urn:problem-type:security.denylist-unavailable");
            d.RootElement.GetProperty("title").GetString().Should().Be("Service Unavailable");
            d.RootElement.GetProperty("detail").GetString().Should().Contain("temporarily unavailable");
            d.RootElement.GetProperty("instance").GetString().Should().Be("/m2m/items");
        }

        // Handler Challenge 401 ProblemDetails without path -> "/"
        var handler2 = new ApiKeyAuthenticationHandler(monitor, NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        var ctx2 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        await handler2.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), ctx2);
        await handler2.ChallengeAsync(null);
        ctx2.Response.StatusCode.Should().Be(401);
        ctx2.Response.ContentType.Should().Be("application/problem+json");
        using (var d = ReadJsonDoc(ctx2.Response.Body))
        {
            d.RootElement.GetProperty("type").GetString().Should().Be("urn:problem-type:security.invalid-api-key");
            d.RootElement.GetProperty("title").GetString().Should().Be("Unauthorized");
            d.RootElement.GetProperty("detail").GetString().Should().Contain("M2M API credential");
            d.RootElement.GetProperty("instance").GetString().Should().Be("/");
        }

        // Handler Challenge with UseProblemDetailsResponses = false -> delegates to base (no body)
        var noProblemMonitor = new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions { UseProblemDetailsResponses = false });
        var handler3 = new ApiKeyAuthenticationHandler(noProblemMonitor, NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        var ctx3 = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        await handler3.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), ctx3);
        await handler3.ChallengeAsync(null);
        ctx3.Response.StatusCode.Should().Be(401);
        ctx3.Response.Body.Length.Should().Be(0);

        // SanitizeHeaderToken
        ApiKeyAuthenticationHandler.SanitizeHeaderToken(null).Should().BeEmpty();
        ApiKeyAuthenticationHandler.SanitizeHeaderToken("X-\"Api\"\r\n\0Key").Should().Be("X-ApiKey");

        // Middleware ProblemDetails 401 with Path and empty Path
        var mw = new ApiKeyAuthenticationMiddleware(_ => Task.CompletedTask, Options.Create(opts));
        validator.ValidateApiKeyAsync(Arg.Any<string>(), Arg.Any<IPAddress?>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult<Result<ApiKey>>(SecurityError.InvalidToken("bad")));
        var mwCtx = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        mwCtx.Request.Path = "/v2/keys";
        mwCtx.Request.Headers["X-Api-Key"] = "bad";
        await mw.InvokeAsync(mwCtx, validator);
        using (var d = ReadJsonDoc(mwCtx.Response.Body))
        {
            d.RootElement.GetProperty("type").GetString().Should().Be("urn:problem-type:security.invalid-api-key");
            d.RootElement.GetProperty("title").GetString().Should().Be("Unauthorized");
            d.RootElement.GetProperty("detail").GetString().Should().Contain("M2M API credential");
            d.RootElement.GetProperty("instance").GetString().Should().Be("/v2/keys");
        }
    }

    [Fact]
    public async Task AuthorizationHandlers_AssurancePlaneTokenUse_KillGuardsBoundariesAndFallbacks()
    {
        var accessor = new HttpContextAccessor();

        // 1. AssuranceLevelAuthorizationHandler
        var aalHandler = new AssuranceLevelAuthorizationHandler(accessor);
        var aalHandleMethod = typeof(AssuranceLevelAuthorizationHandler).GetMethod("HandleRequirementAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var aalDel = (Func<AuthorizationHandlerContext, AssuranceLevelRequirement, Task>)Delegate.CreateDelegate(typeof(Func<AuthorizationHandlerContext, AssuranceLevelRequirement, Task>), aalHandler, aalHandleMethod);
        await Assert.ThrowsAsync<ArgumentNullException>(() => aalDel(null!, new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2)));
        await Assert.ThrowsAsync<ArgumentNullException>(() => aalDel(new AuthorizationHandlerContext([], new ClaimsPrincipal(), null), null!));
        var aalReq = new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2);
        var aalUnauth = new AuthorizationHandlerContext([aalReq], new ClaimsPrincipal(), null);
        await ((IAuthorizationHandler)aalHandler).HandleAsync(aalUnauth);
        aalUnauth.HasFailed.Should().BeTrue();

        var aalHttp = new DefaultHttpContext();
        accessor.HttpContext = aalHttp;
        var aalLow = new AuthorizationHandlerContext([aalReq], new ClaimsPrincipal(new ClaimsIdentity([new Claim("aal", "aal1")], "Test")), null);
        await ((IAuthorizationHandler)aalHandler).HandleAsync(aalLow);
        aalLow.HasFailed.Should().BeTrue();
        aalHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.StepUpMfaRequired);

        var aalExact = new AuthorizationHandlerContext([aalReq], new ClaimsPrincipal(new ClaimsIdentity([new Claim("aal", "aal2")], "Test")), null);
        await ((IAuthorizationHandler)aalHandler).HandleAsync(aalExact);
        aalExact.HasSucceeded.Should().BeTrue();

        // 2. SecurityPlaneAuthorizationHandler
        var planeHandler = new SecurityPlaneAuthorizationHandler(accessor);
        var planeHandleMethod = typeof(SecurityPlaneAuthorizationHandler).GetMethod("HandleRequirementAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var planeDel = (Func<AuthorizationHandlerContext, SecurityPlaneRequirement, Task>)Delegate.CreateDelegate(typeof(Func<AuthorizationHandlerContext, SecurityPlaneRequirement, Task>), planeHandler, planeHandleMethod);
        await Assert.ThrowsAsync<ArgumentNullException>(() => planeDel(null!, new SecurityPlaneRequirement(SecurityPlane.Control)));
        await Assert.ThrowsAsync<ArgumentNullException>(() => planeDel(new AuthorizationHandlerContext([], new ClaimsPrincipal(), null), null!));
        var badPlaneReq = new SecurityPlaneRequirement(SecurityPlane.None);
        var badPlaneCtx = new AuthorizationHandlerContext([badPlaneReq], new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u")], "Test")), null);
        await ((IAuthorizationHandler)planeHandler).HandleAsync(badPlaneCtx);
        badPlaneCtx.HasFailed.Should().BeTrue();

        var ctrlReq = new SecurityPlaneRequirement(SecurityPlane.Control);
        var ctrlWithCompany = new AuthorizationHandlerContext([ctrlReq], new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "control"), new Claim("company_id", "c1")], "Test")), null);
        await ((IAuthorizationHandler)planeHandler).HandleAsync(ctrlWithCompany);
        ctrlWithCompany.HasFailed.Should().BeTrue();

        var badWirePlane = new AuthorizationHandlerContext([ctrlReq], new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "bogus")], "Test")), null);
        await ((IAuthorizationHandler)planeHandler).HandleAsync(badWirePlane);
        badWirePlane.HasFailed.Should().BeTrue();

        var tenantReq = new SecurityPlaneRequirement(SecurityPlane.Tenant);
        var tid = Guid.NewGuid().ToString();
        var otherTid = Guid.NewGuid().ToString();
        var mismatchTenant = new AuthorizationHandlerContext(
            [tenantReq],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", "tenant"), new Claim("tenant_id", tid), new Claim("organization_id", otherTid)], "Test")),
            null);
        await ((IAuthorizationHandler)planeHandler).HandleAsync(mismatchTenant);
        mismatchTenant.HasFailed.Should().BeTrue();

        // 3. TokenUseAuthorizationHandler
        var tokHandler = new TokenUseAuthorizationHandler(accessor);
        var tokHandleMethod = typeof(TokenUseAuthorizationHandler).GetMethod("HandleRequirementAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var tokDel = (Func<AuthorizationHandlerContext, TokenUseRequirement, Task>)Delegate.CreateDelegate(typeof(Func<AuthorizationHandlerContext, TokenUseRequirement, Task>), tokHandler, tokHandleMethod);
        await Assert.ThrowsAsync<ArgumentNullException>(() => tokDel(null!, new TokenUseRequirement("orders:read")));
        await Assert.ThrowsAsync<ArgumentNullException>(() => tokDel(new AuthorizationHandlerContext([], new ClaimsPrincipal(), null), null!));
        var tokReq = new TokenUseRequirement("orders:read");

        var tokUnauthHttp = new DefaultHttpContext();
        accessor.HttpContext = tokUnauthHttp;
        var tokUnauth = new AuthorizationHandlerContext([tokReq], new ClaimsPrincipal(), null);
        await ((IAuthorizationHandler)tokHandler).HandleAsync(tokUnauth);
        tokUnauth.HasFailed.Should().BeTrue();

        // Authenticated missing required scope sets FailureCodeItemKey = InvalidTokenScope
        var tokMissingScopeHttp = new DefaultHttpContext();
        accessor.HttpContext = tokMissingScopeHttp;
        var tokMissingScope = new AuthorizationHandlerContext(
            [tokReq],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Test")),
            null);
        await ((IAuthorizationHandler)tokHandler).HandleAsync(tokMissingScope);
        tokMissingScope.HasFailed.Should().BeTrue();
        tokMissingScopeHttp.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.InvalidTokenScope);

        // Multi-value token_use mismatch fails
        var tokMismatch = new AuthorizationHandlerContext(
            [tokReq],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("token_use", "access id"), new Claim("scope", "orders:read")], "Test")),
            null);
        await ((IAuthorizationHandler)tokHandler).HandleAsync(tokMismatch);
        tokMismatch.HasFailed.Should().BeTrue();

        // scope claim satisfies ExpectedScope
        var tokScpOk = new AuthorizationHandlerContext(
            [tokReq],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("scope", "orders:read")], "Test")),
            null);
        await ((IAuthorizationHandler)tokHandler).HandleAsync(tokScpOk);
        tokScpOk.HasSucceeded.Should().BeTrue();

        // Pre-auth identifier in scp claim fails even when scope matches
        foreach (var preAuthToken in new[] { "pre_auth:mfa", "pre-auth-otp", "mfa_challenge", "mfa_pending", "pwd_reset" })
        {
            var tokPreAuthScp = new AuthorizationHandlerContext(
                [tokReq],
                new ClaimsPrincipal(new ClaimsIdentity([new Claim("scope", "orders:read"), new Claim("scp", preAuthToken)], "Test")),
                null);
            await ((IAuthorizationHandler)tokHandler).HandleAsync(tokPreAuthScp);
            tokPreAuthScp.HasFailed.Should().BeTrue();
        }

        // Restricted pre-auth AMR tokens rejected when endpoint does not allow pre-auth
        foreach (var restrictedAmr in new[] { "mfa_challenge", "mfa_pending", "pre_auth_step", "pre-auth-flow", "challenge_pending" })
        {
            var preAuthCtx = new AuthorizationHandlerContext(
                [tokReq],
                new ClaimsPrincipal(new ClaimsIdentity([new Claim("scope", "orders:read"), new Claim("amr", $"pwd,{restrictedAmr}")], "Test")),
                null);
            await ((IAuthorizationHandler)tokHandler).HandleAsync(preAuthCtx);
            preAuthCtx.HasFailed.Should().BeTrue();
        }
    }

    [Fact]
    public async Task RequestSecurityContext_IdentityBridge_DenyList_And_JsonConverter_CoverEdges()
    {
        // RequestSecurityContext: sub fallback, duplicate conflicting sub, scp spaces
        var ctxAccessor = new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity(
                [
                    new Claim("sub", "sub-only"),
                    new Claim("scp", "read  write"),
                ], "Test"))
            }
        };
        var secCtx = new RequestSecurityContext(ctxAccessor);
        secCtx.ActorId.Should().Be("sub-only");
        secCtx.HasScope("read").Should().BeTrue();
        secCtx.HasScope("write").Should().BeTrue();

        ctxAccessor.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "a"), new Claim("sub", "b")], "Test"));
        secCtx.ActorId.Should().BeNull();

        // IdentityPasswordHasherBridge legacy v3 boundary cases
        var bridge = new IdentityPasswordHasherBridge<object>(LegacyPbkdf2PasswordHasher.Default);

        // MaxLegacyBase64Length (1024) vs 1025
        bridge.VerifyHashedPassword(new object(), new string('A', 1025), "pw").Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);
        // Invalid base64
        bridge.VerifyHashedPassword(new object(), "!!!not-base64!!!", "pw").Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);
        // bytesWritten < 13 (12 bytes)
        bridge.VerifyHashedPassword(new object(), Convert.ToBase64String(new byte[12]), "pw").Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);
        // v3 payload with iterCount == 0
        var v3ZeroIter = new byte[13 + 16 + 32];
        v3ZeroIter[0] = 0x01;
        bridge.VerifyHashedPassword(new object(), Convert.ToBase64String(v3ZeroIter), "pw").Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed);

        // DistributedCacheFailClosedTokenDenyList
        var distCache = Substitute.For<IDistributedCache>();
        var denyKeys = new List<string>();
        var denyOpts = new List<DistributedCacheEntryOptions>();
        distCache.SetAsync(Arg.Do<string>(k => denyKeys.Add(k)), Arg.Any<byte[]>(), Arg.Do<DistributedCacheEntryOptions>(o => denyOpts.Add(o)), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);
        var denyList = new DistributedCacheFailClosedTokenDenyList(distCache, tokenKeyPrefix: "  ", principalKeyPrefix: "  custom_u: ");
        await denyList.DenyPrincipalAsync("u1", TimeSpan.Zero); // no-op when ttl <= 0
        await denyList.DenyPrincipalAsync("u1", TimeSpan.FromMinutes(3));
        denyKeys[^1].Should().Be("custom_u:u1");
        denyOpts[^1].AbsoluteExpirationRelativeToNow.Should().Be(TimeSpan.FromMinutes(3));

        await denyList.DenyTokenAsync("j1", TimeSpan.FromMinutes(7));
        denyKeys[^1].Should().Be("token_deny:j1");
        denyOpts[^1].AbsoluteExpirationRelativeToNow.Should().Be(TimeSpan.FromMinutes(7));

        distCache.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("redis down"));
        (await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.DenyTokenAsync("j2", TimeSpan.FromMinutes(1))))
            .Message.Should().Contain("Unable to persist token revocation entry");
        (await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.DenyPrincipalAsync("u2", TimeSpan.FromMinutes(1))))
            .Message.Should().Contain("Unable to persist principal revocation entry");

        distCache.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("redis down"));
        (await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.IsTokenDeniedAsync("j2")))
            .Message.Should().Contain("Distributed token revocation verification store is unavailable");
        (await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.IsPrincipalDeniedAsync("u2")))
            .Message.Should().Contain("Distributed principal revocation verification store is unavailable");

        // NullByteSanitizingStringJsonConverter
        Assert.Throws<ArgumentOutOfRangeException>(() => new NullByteSanitizingStringJsonConverter((NullByteHandling)999))
            .Message.Should().Contain("Unsupported NullByteHandling policy");
        var conv = new NullByteSanitizingStringJsonConverter(NullByteHandling.Reject);
        var optsJson = new JsonSerializerOptions { Converters = { conv } };
        var nulEx = Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<string>("\"ab\\u0000cd\"", optsJson));
        nulEx.Message.Should().Contain("prohibited embedded NUL byte");
    }

    [Fact]
    public void TmpfsSecretConfigurationProvider_BomSizeDebounceAndDispose_BehaveStrictly()
    {
        var defaultOpts = new TmpfsSecretOptions();
        defaultOpts.DirectoryPath.Should().Be("/run/secrets");
        defaultOpts.ReloadOnChange.Should().BeTrue();

        Assert.Throws<ArgumentNullException>(() => TmpfsSecretConfigurationExtensions.AddTmpfsSecrets(null!));

        var tempDir = Path.Combine(Path.GetTempPath(), "el-tmpfs-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            // MaxSecretFileSizeBytes <= 0
            using var badSizeProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                MaxSecretFileSizeBytes = 0,
                ReloadOnChange = false,
            });
            Assert.Throws<InvalidOperationException>(() => badSizeProvider.Load())
                .Message.Should().Contain("must be greater than zero");

            // Exact max size succeeds, +1 fails, UTF-8 BOM stripped, non-BOM 3-byte & 2-byte preserved
            File.WriteAllBytes(Path.Combine(tempDir, "Db__Pass"), [0xEF, 0xBB, 0xBF, (byte)'s', (byte)'e', (byte)'c']);
            File.WriteAllBytes(Path.Combine(tempDir, "BomOnly"), [0xEF, 0xBB, 0xBF]);
            File.WriteAllBytes(Path.Combine(tempDir, "TwoByte"), [0x41, 0x42]);
            File.WriteAllBytes(Path.Combine(tempDir, "NearBom"), [0xEF, 0xBB, (byte)'x']);
            File.WriteAllBytes(Path.Combine(tempDir, ".ignored"), [(byte)'h']);

            using var okProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                MaxSecretFileSizeBytes = 6,
                ReloadOnChange = false,
            });
            okProvider.Load();
            okProvider.TryGet("Db:Pass", out var pass).Should().BeTrue();
            pass.Should().Be("sec");
            okProvider.TryGet("BomOnly", out var bomOnly).Should().BeTrue();
            bomOnly.Should().BeEmpty();
            okProvider.TryGet("TwoByte", out var two).Should().BeTrue();
            two.Should().Be("AB");
            okProvider.TryGet("NearBom", out var near).Should().BeTrue();
            near.Should().NotBe("x");

            // Size > maxBytes throws
            File.WriteAllBytes(Path.Combine(tempDir, "TooBig"), new byte[7]);
            Assert.Throws<InvalidOperationException>(() => okProvider.Load())
                .Message.Should().Contain("exceeds MaxSecretFileSizeBytes (6 bytes)");
            File.Delete(Path.Combine(tempDir, "TooBig"));

            // ReloadOnChange = true + FileSystemWatcher + Dispose idempotency
            using var watchProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tempDir,
                ReloadOnChange = true,
                ReloadDebounce = TimeSpan.FromMilliseconds(10),
            });
            watchProvider.Load();
            File.WriteAllText(Path.Combine(tempDir, "WatchedKey"), "v1\n");
            var deadline = DateTime.UtcNow.AddSeconds(3);
            string? watchedVal = null;
            while (DateTime.UtcNow < deadline && !watchProvider.TryGet("WatchedKey", out watchedVal))
            {
                Thread.Sleep(25);
            }

            watchedVal.Should().Be("v1");
            watchProvider.Dispose();
            watchProvider.Dispose();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task SecurityHeadersMiddlewareAndOptions_ValidationAndBoundaries_EnforceStrictSafety()
    {
        new SecurityHeadersOptions().RemoveServerFingerprintingHeaders.Should().BeTrue();

        Assert.Throws<ArgumentException>(() => SecurityHeadersOptions.ValidateHeaderName("  ", "hdr"))
            .Message.Should().Contain("cannot be null, empty, or whitespace");
        Assert.Throws<ArgumentException>(() => SecurityHeadersOptions.ValidateHeaderName("X Test", "hdr"))
            .Message.Should().Contain("prohibited control, whitespace, or delimiter");
        Assert.Throws<ArgumentException>(() => SecurityHeadersOptions.ValidateHeaderName("X:Test", "hdr"))
            .Message.Should().Contain("prohibited control, whitespace, or delimiter");
        Assert.Throws<ArgumentException>(() => SecurityHeadersOptions.ValidateHeaderValue("\rabc", "val"))
            .Message.Should().Contain("cannot contain CR");

        foreach (var propSetter in new Action<SecurityHeadersOptions>[]
        {
            o => o.ContentSecurityPolicy = "a\nb",
            o => o.StrictTransportSecurity = "a\rb",
            o => o.XContentTypeOptions = "a\0b",
            o => o.XFrameOptions = "a\nb",
            o => o.ReferrerPolicy = "a\rb",
            o => o.PermissionsPolicy = "a\0b",
            o => o.XPermittedCrossDomainPolicies = "a\nb",
        })
        {
            var opts = new SecurityHeadersOptions();
            Assert.Throws<ArgumentException>(() => propSetter(opts)).Message.Should().Contain("cannot contain CR");
        }

        var cleanOpts = new SecurityHeadersOptions();
        cleanOpts.NoStorePathPrefixes.Clear();
        var mw = new SecurityHeadersMiddleware(_ => Task.CompletedTask, Options.Create(cleanOpts));
        var ctx = new DefaultHttpContext();
        ctx.Request.Path = "/public";
        await mw.InvokeAsync(ctx);
        ctx.Response.Headers.ContainsKey("Cache-Control").Should().BeFalse();
    }

    [Fact]
    public void KestrelDualPortExtensions_ValidationPfxConfigurationAndPortGuards_EnforceContracts()
    {
        Assert.Throws<ArgumentNullException>(() => KestrelDualPortExtensions.ApplyHardening(null!, new KestrelPerimeterOptions()));
        Assert.Throws<ArgumentNullException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), null!));
        Assert.Throws<ArgumentNullException>(() => KestrelDualPortExtensions.RequireInternalPort<IEndpointConventionBuilder>(null!, 9000));
        Assert.Throws<ArgumentNullException>(() => KestrelDualPortExtensions.IsInternalPortRequest(null!, 9000));

        // Port range checks with exact error messages
        Assert.Throws<ArgumentOutOfRangeException>(() => KestrelDualPortExtensions.IsInternalPortRequest(new DefaultHttpContext(), 0))
            .Message.Should().Contain("between 1 and 65535");
        Assert.Throws<ArgumentOutOfRangeException>(() => KestrelDualPortExtensions.IsInternalPortRequest(new DefaultHttpContext(), 65536))
            .Message.Should().Contain("between 1 and 65535");
        KestrelDualPortExtensions.IsInternalPortRequest(new DefaultHttpContext { Connection = { LocalPort = 65535 } }, 65535).Should().BeTrue();

        var dummyBuilder = Substitute.For<IEndpointConventionBuilder>();
        Assert.Throws<ArgumentOutOfRangeException>(() => dummyBuilder.RequireInternalPort(0))
            .Message.Should().Contain("between 1 and 65535");
        Assert.Throws<ArgumentOutOfRangeException>(() => dummyBuilder.RequireInternalPort(65536))
            .Message.Should().Contain("between 1 and 65535");

        // ApplyHardening validation checks
        Assert.Throws<InvalidOperationException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 0 }))
            .Message.Should().Contain("PublicPort (0)");
        Assert.Throws<InvalidOperationException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 65536 }))
            .Message.Should().Contain("PublicPort (65536)");
        Assert.Throws<InvalidOperationException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 8080, InternalS2SPort = 0 }))
            .Message.Should().Contain("InternalS2SPort (0)");
        Assert.Throws<InvalidOperationException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 8080, InternalS2SPort = 65536 }))
            .Message.Should().Contain("InternalS2SPort (65536)");
        Assert.Throws<InvalidOperationException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 8080, InternalS2SPort = 8080 }))
            .Message.Should().Contain("must be distinct TCP ports");
        Assert.Throws<FileNotFoundException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, CertificatePath = Path.Combine(Path.GetTempPath(), "missing-cert-999.pfx") }))
            .Message.Should().Contain("TLS certificate file was not found");
        Assert.Throws<InvalidOperationException>(() => KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, AllowInsecurePlaintextHttp = false }))
            .Message.Should().Contain("requires a valid TLS PKCS#12 certificate");

        // Valid PFX file via WebApplication builder configures both listeners + RequireClientCertificateOnInternalPort
        var pfxPath = Path.Combine(Path.GetTempPath(), $"el-kestrel-{Guid.NewGuid():N}.pfx");
        try
        {
            using var rsa = RSA.Create(2048);
            var certReq = new CertificateRequest("CN=KestrelTest", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var cert = certReq.CreateSelfSigned(FixedNow.AddDays(-1), FixedNow.AddDays(1));
            File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pkcs12, "pwd123"));

            var pfxConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    [$"{KestrelPerimeterOptions.SectionName}:Enabled"] = "true",
                    [$"{KestrelPerimeterOptions.SectionName}:PublicPort"] = "65535",
                    [$"{KestrelPerimeterOptions.SectionName}:InternalS2SPort"] = "9445",
                    [$"{KestrelPerimeterOptions.SectionName}:CertificatePath"] = pfxPath,
                    [$"{KestrelPerimeterOptions.SectionName}:CertificatePassword"] = "pwd123",
                    [$"{KestrelPerimeterOptions.SectionName}:RequireClientCertificateOnInternalPort"] = "true",
                })
                .Build();

            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseHardenedDualPortKestrel(pfxConfig);
            using var app = builder.Build();
            var kestrel = app.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value;
            kestrel.AddServerHeader.Should().BeFalse();
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }

        // BuildPerimeterOptions boundaries & configure delegate
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{KestrelPerimeterOptions.SectionName}:Enabled"] = "true",
                [$"{KestrelPerimeterOptions.SectionName}:PublicPort"] = "65535",
                [$"{KestrelPerimeterOptions.SectionName}:InternalS2SPort"] = "1",
                [$"{KestrelPerimeterOptions.SectionName}:InternalBindAddress"] = " 127.0.0.2 ",
                [$"{KestrelPerimeterOptions.SectionName}:DefaultMaxRequestBodySize"] = "4096",
                [$"{KestrelPerimeterOptions.SectionName}:AllowInsecurePlaintextHttp"] = "true",
                [$"{KestrelPerimeterOptions.SectionName}:RequireClientCertificateOnInternalPort"] = "false",
            })
            .Build();

        bool configuredCalled = false;
        var built = KestrelDualPortExtensions.BuildPerimeterOptions(config, _ => configuredCalled = true);
        configuredCalled.Should().BeTrue();
        built.Enabled.Should().BeTrue();
        built.PublicPort.Should().Be(65535);
        built.InternalS2SPort.Should().Be(1);
        built.InternalBindAddress.Should().Be(IPAddress.Parse("127.0.0.2"));
        built.DefaultMaxRequestBodySize.Should().Be(4096);
        built.AllowInsecurePlaintextHttp.Should().BeTrue();

        var invalidConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{KestrelPerimeterOptions.SectionName}:PublicPort"] = "65536",
                [$"{KestrelPerimeterOptions.SectionName}:InternalS2SPort"] = "0",
                [$"{KestrelPerimeterOptions.SectionName}:InternalBindAddress"] = "   ",
                [$"{KestrelPerimeterOptions.SectionName}:DefaultMaxRequestBodySize"] = "0",
            })
            .Build();
        var defaults = new KestrelPerimeterOptions();
        var builtInvalid = KestrelDualPortExtensions.BuildPerimeterOptions(invalidConfig);
        builtInvalid.PublicPort.Should().Be(defaults.PublicPort);
        builtInvalid.InternalS2SPort.Should().Be(defaults.InternalS2SPort);
        builtInvalid.DefaultMaxRequestBodySize.Should().Be(defaults.DefaultMaxRequestBodySize);
    }

    [Fact]
    public void AspNetCoreSecurityExtensions_AllRegistrationsAndNullGuards_ResolveServicesCleanly()
    {
        IServiceCollection nullServices = null!;
        IApplicationBuilder nullApp = null!;

        Assert.Throws<ArgumentNullException>(() => nullServices.AddSecurityAspNetCore());
        Assert.Throws<ArgumentNullException>(() => nullApp.UseSecurityHeaders());
        Assert.Throws<ArgumentNullException>(() => nullApp.UseApiKeyAuthentication());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddEricksonLopezIdentityPasswordHasher<object>());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddZeroTrustMultiPlaneAuthorization());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddFailClosedTokenDenyList());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddGenerationalPermissionCache());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddGenerationalPermissionCache<StubSnapshotSource>());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddDPoPValidation());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddDistributedDPoPReplayStore());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddDistributedDPoPReplayStore<StubAtomicReplayBackend>());
        Assert.Throws<ArgumentNullException>(() => nullApp.UseDPoPValidation());
        Assert.Throws<ArgumentNullException>(() => nullServices.AddZeroTrustAuthorization());

        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddLogging();
        services.AddZeroTrustMultiPlaneAuthorization(o => o.RetryAfterSeconds = 22);
        services.AddGenerationalPermissionCache<StubSnapshotSource>(o => o.KeyPrefix = "ext:perms");
        services.AddDPoPValidation(o => o.ProofHeaderName = "X-Ext-DPoP");

        var policy = new AbacPolicy("ext-pol", [AbacRule.PermitIf("r1", _ => true)]);
        services.AddZeroTrustAuthorization([null!, policy]);

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IHttpContextAccessor>().Should().NotBeNull();
        provider.GetRequiredService<TimeProvider>().Should().BeSameAs(TimeProvider.System);
        provider.GetRequiredService<IOptions<SafeAuthorizationResultHandlerOptions>>().Value.RetryAfterSeconds.Should().Be(22);
        provider.GetRequiredService<IOptions<GenerationalPermissionCacheOptions>>().Value.KeyPrefix.Should().Be("ext:perms");
        provider.GetRequiredService<IOptions<DPoPValidationOptions>>().Value.ProofHeaderName.Should().Be("X-Ext-DPoP");
        provider.GetRequiredService<IDPoPReplayStore>().Should().BeOfType<InMemoryDPoPReplayStore>();
        provider.GetServices<AbacPolicy>().Should().ContainSingle().Which.Should().BeSameAs(policy);
    }

    private static JsonDocument ReadJsonDoc(Stream stream)
    {
        stream.Position = 0;
        return JsonDocument.Parse(stream);
    }

    private sealed class FixedOptionsMonitor<TOptions> : IOptionsMonitor<TOptions>
    {
        public FixedOptionsMonitor(TOptions value) => CurrentValue = value;

        public TOptions CurrentValue { get; }

        public TOptions Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<TOptions, string?> listener) => null;
    }

    private sealed class MutableTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public MutableTimeProvider(DateTimeOffset utcNow) => _utcNow = utcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;
    }

    private sealed class StartedResponseFeature : HttpResponseFeature
    {
        public override bool HasStarted => true;
    }

    private sealed class StubSnapshotSource : IPermissionSnapshotSource
    {
        public ValueTask<PermissionSnapshot> ResolveSnapshotAsync(PermissionScopeKey key, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(PermissionSnapshot.Deny);
    }

    private sealed class StubAtomicReplayBackend : IDistributedDPoPReplayBackend
    {
        public Task<bool> TryStoreIfNotExistsAsync(string key, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }
}
