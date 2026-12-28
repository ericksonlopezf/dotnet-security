// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

#pragma warning disable CA2012 // NSubstitute ValueTask setup and verification

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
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
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Authentication;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.AspNetCore.Configuration;
using EricksonLopez.Security.AspNetCore.Context;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Hosting;
using EricksonLopez.Security.AspNetCore.Identity;
using EricksonLopez.Security.AspNetCore.Revocation;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using Xunit;
using ElPasswordVerificationResult = EricksonLopez.Security.Abstractions.Passwords.PasswordVerificationResult;

public sealed class AspNetCoreMutationClosureRound6Tests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task ApiKeyAuthenticationHandler_EmptyAuthorizationValuesAndStartedBodyChallenge_KillMutants()
    {
        // L66: authHeaderValues.Count > 0 -> >= 0 throws ArgumentOutOfRangeException on authHeaderValues[0] when TryGetValue returns true with empty StringValues
        var apiKeyValidator = Substitute.For<IApiKeyValidator>();
        var monitor = new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions { UseProblemDetailsResponses = true, RequireApiKey = false });
        var handler = new ApiKeyAuthenticationHandler(monitor, NullLoggerFactory.Instance, UrlEncoder.Default, apiKeyValidator);

        var ctxEmptyAuth = new DefaultHttpContext();
        var customHeaders = new EmptyStringValuesHeaderDictionary("Authorization");
        ctxEmptyAuth.Features.Set<IHttpRequestFeature>(new CustomRequestHeadersFeature(customHeaders));
        await handler.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), ctxEmptyAuth);
        var authResult = await handler.AuthenticateAsync();
        authResult.Succeeded.Should().BeFalse();
        authResult.None.Should().BeTrue();

        // L188: return; after WriteAsync in ProblemDetails 401 challenge prevents base.HandleChallengeAsync (which sets StatusCode = 401 again after Body.WriteAsync!)
        using var challengeFeature = new ThrowOnStatusCodeAfterWriteResponseFeature();
        var challengeCtx = new DefaultHttpContext();
        challengeCtx.Features.Set<IHttpResponseFeature>(challengeFeature);
        challengeCtx.Features.Set<IHttpResponseBodyFeature>(new StreamResponseBodyFeature(challengeFeature.Body));
        await handler.InitializeAsync(new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)), challengeCtx);
        await handler.ChallengeAsync(null);
        challengeFeature.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        challengeFeature.WrittenBytes.Length.Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task AuthorizationHandlers_AssuranceNonePlaneNoneTokenUseTabZeroTrustAndMultiScheme_KillMutants()
    {
        // 1. AssuranceLevelAuthorizationHandler L75 & L87: MinimumAssuranceLevel == None differentiates TryResolveEffectiveAssuranceLevel == false from true with effectiveAal == None!
        var assuranceHandler = new AssuranceLevelAuthorizationHandler();
        var reqNone = new AssuranceLevelRequirement(AuthenticationAssuranceLevel.None);

        var invalidAalCtx = new AuthorizationHandlerContext(
            [reqNone],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("aal", "invalid-code")], "Bearer")),
            new DefaultHttpContext());
        await assuranceHandler.HandleAsync(invalidAalCtx);
        invalidAalCtx.HasSucceeded.Should().BeFalse();
        invalidAalCtx.HasFailed.Should().BeTrue();

        var contradictoryAalCtx = new AuthorizationHandlerContext(
            [reqNone],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("aal", "aal2"), new Claim("aal", "aal1")], "Bearer")),
            new DefaultHttpContext());
        await assuranceHandler.HandleAsync(contradictoryAalCtx);
        contradictoryAalCtx.HasSucceeded.Should().BeFalse();
        contradictoryAalCtx.HasFailed.Should().BeTrue();

        // 2. SecurityPlaneAuthorizationHandler L90: ["none", "control"] and ["0", "control"] must fail closed
        var planeHandler = new SecurityPlaneAuthorizationHandler();
        foreach (var noneCode in new[] { "none", "0", "NONE" })
        {
            var planeCtx = new AuthorizationHandlerContext(
                [new SecurityPlaneRequirement(SecurityPlane.Control)],
                new ClaimsPrincipal(new ClaimsIdentity([new Claim("plane", noneCode), new Claim("plane", "control")], "Bearer")),
                new DefaultHttpContext());
            await planeHandler.HandleAsync(planeCtx);
            planeCtx.HasSucceeded.Should().BeFalse();
            planeCtx.HasFailed.Should().BeTrue();
        }

        // 3. TokenUseAuthorizationHandler L105: [token_use="api:read", token_use="\t"] skips whitespace-only tab claim cleanly!
        var tokenUseHandler = new TokenUseAuthorizationHandler();
        var tabCtx = new AuthorizationHandlerContext(
            [new TokenUseRequirement("api:read")],
            new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("token_use", "api:read"), new Claim("token_use", "\t"), new Claim("scope", "api:read")],
                "Bearer")),
            new DefaultHttpContext());
        await tokenUseHandler.HandleAsync(tabCtx);
        tabCtx.HasSucceeded.Should().BeTrue();

        // 4. ZeroTrustAuthorizationHandler L117, L129, L137, L235, L239, L240
        var policyAllow = new AbacPolicy("allow-all", [AbacRule.PermitIf("p1", _ => true)]);
        var abacEngine = Substitute.For<IAbacPolicyEngine>();
        abacEngine.EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>())
            .Returns(AbacDecision.Permit("allow-all"));

        // L117: principal revoked via ITokenRevocationStore must return BEFORE evaluating ABAC policy engine!
        var revStore = Substitute.For<ITokenRevocationStore>();
        revStore.IsTokenRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        revStore.IsPrincipalRevokedAsync("sub-revoked", Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Success(true)));
        var ztRevHandler = new ZeroTrustAuthorizationHandler(abacEngine, [policyAllow], revocationStore: revStore);
        var revUser = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "sub-revoked"), new Claim("jti", "j-ok")], "Bearer"));
        var revAuthCtx = new AuthorizationHandlerContext([new ZeroTrustRequirement("read", "orders")], revUser, new DefaultHttpContext());
        await ztRevHandler.HandleAsync(revAuthCtx);
        revAuthCtx.HasFailed.Should().BeTrue();
        revAuthCtx.HasSucceeded.Should().BeFalse();
        abacEngine.DidNotReceive().EvaluateFailClosed(Arg.Any<AbacContext>(), Arg.Any<IReadOnlyList<AbacPolicy>>());

        // L235, L239, L240 in FindSingleNonEmptyClaim:
        // - duplicate identical claims ["sub-dup", "sub-dup"] + ["j-dup", "j-dup"] MUST invoke revocation store (kills L239)!
        // - empty + non-empty ["", "j-second"] MUST fail FindSingleNonEmptyClaim -> NOT call IsTokenRevokedAsync (kills L235)!
        // - contradictory ["j-a", "j-b"] MUST fail FindSingleNonEmptyClaim -> NOT call IsTokenRevokedAsync (kills L240)!
        revStore.ClearReceivedCalls();
        revStore.IsPrincipalRevokedAsync("sub-dup", Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        revStore.IsTokenRevokedAsync("j-dup", Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        var dupUser = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "sub-dup"), new Claim("sub", "sub-dup"), new Claim("jti", "j-dup"), new Claim("jti", "j-dup")],
            "Bearer"));
        var dupCtx = new AuthorizationHandlerContext([new ZeroTrustRequirement("read", "orders") { RequireTokenId = true }], dupUser, new DefaultHttpContext());
        await ztRevHandler.HandleAsync(dupCtx);
        dupCtx.HasSucceeded.Should().BeTrue();
        await revStore.Received(1).IsTokenRevokedAsync("j-dup", Arg.Any<CancellationToken>());
        await revStore.Received(1).IsPrincipalRevokedAsync("sub-dup", Arg.Any<CancellationToken>());

        revStore.ClearReceivedCalls();
        revStore.IsPrincipalRevokedAsync("sub-ok", Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(Result<bool>.Success(false)));
        var emptyThenValidJti = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "sub-ok"), new Claim("jti", ""), new Claim("jti", "j-second")],
            "Bearer"));
        var emptyJtiCtx = new AuthorizationHandlerContext([new ZeroTrustRequirement("read", "orders") { RequireTokenId = false }], emptyThenValidJti, new DefaultHttpContext());
        await ztRevHandler.HandleAsync(emptyJtiCtx);
        await revStore.DidNotReceive().IsTokenRevokedAsync("j-second", Arg.Any<CancellationToken>());

        revStore.ClearReceivedCalls();
        var conflictJti = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "sub-ok"), new Claim("jti", "j-a"), new Claim("jti", "j-b")],
            "Bearer"));
        var conflictCtx = new AuthorizationHandlerContext([new ZeroTrustRequirement("read", "orders") { RequireTokenId = false }], conflictJti, new DefaultHttpContext());
        await ztRevHandler.HandleAsync(conflictCtx);
        await revStore.DidNotReceive().IsTokenRevokedAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());

        // L129 & L137: ITokenDenyList returning true for token or principal MUST call context.Fail() (HasFailed == true!)
        var denyList = Substitute.For<ITokenDenyList>();
        denyList.IsTokenDeniedAsync("j-denied", Arg.Any<CancellationToken>()).Returns(true);
        denyList.IsTokenDeniedAsync("j-clean", Arg.Any<CancellationToken>()).Returns(false);
        denyList.IsPrincipalDeniedAsync("sub-denied", Arg.Any<CancellationToken>()).Returns(true);
        var ztDenyHandler = new ZeroTrustAuthorizationHandler(abacEngine, [policyAllow], tokenDenyList: denyList);

        var tokenDeniedCtx = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "sub-clean"), new Claim("jti", "j-denied")], "Bearer")),
            new DefaultHttpContext());
        await ztDenyHandler.HandleAsync(tokenDeniedCtx);
        tokenDeniedCtx.HasFailed.Should().BeTrue();

        var principalDeniedCtx = new AuthorizationHandlerContext(
            [new ZeroTrustRequirement("read", "orders")],
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "sub-denied"), new Claim("jti", "j-clean")], "Bearer")),
            new DefaultHttpContext());
        await ztDenyHandler.HandleAsync(principalDeniedCtx);
        principalDeniedCtx.HasFailed.Should().BeTrue();

        // 5. SafeMultiSchemeAuthorizationResultHandler L109 & L112
        var resultHandler = new SafeMultiSchemeAuthorizationResultHandler();
        var spyAuthService = Substitute.For<IAuthenticationService>();
        using var sp = new ServiceCollection().AddSingleton(spyAuthService).BuildServiceProvider();

        // L109: HasStarted == true with Challenged and 1 scheme must return early without invoking _defaultHandler/ChallengeAsync
        var startedFeature = new StartedResponseFeature();
        var startedHttp = new DefaultHttpContext { RequestServices = sp };
        startedHttp.Features.Set<IHttpResponseFeature>(startedFeature);
        var singleSchemePolicy = new AuthorizationPolicyBuilder("SchemeA").RequireAuthenticatedUser().Build();
        await resultHandler.HandleAsync(_ => Task.CompletedTask, startedHttp, singleSchemePolicy, PolicyAuthorizationResult.Challenge());
        await spyAuthService.DidNotReceive().ChallengeAsync(Arg.Any<HttpContext>(), Arg.Any<string?>(), Arg.Any<AuthenticationProperties?>());

        // L112 (||): Uninitialized PolicyAuthorizationResult (Succeeded=false, Forbidden=false, Challenged=false) with 2 schemes must NOT enter multi-scheme challenge loop
        var noneResult = (PolicyAuthorizationResult)RuntimeHelpers.GetUninitializedObject(typeof(PolicyAuthorizationResult));
        var multiSchemePolicy = new AuthorizationPolicyBuilder("SchemeA", "SchemeB").RequireAuthenticatedUser().Build();
        var normalHttp = new DefaultHttpContext { RequestServices = sp };
        await resultHandler.HandleAsync(_ => Task.CompletedTask, normalHttp, multiSchemePolicy, noneResult);
        await spyAuthService.DidNotReceive().ChallengeAsync(Arg.Any<HttpContext>(), "SchemeA", Arg.Any<AuthenticationProperties?>());
        await spyAuthService.DidNotReceive().ChallengeAsync(Arg.Any<HttpContext>(), "SchemeB", Arg.Any<AuthenticationProperties?>());
    }

    [Fact]
    public async Task GenerationalPermissionCache_LoggerKeyFormatDoubleCheckNullL1AndCancellation_KillMutants()
    {
        var spyLogger = new RecordingLogger<GenerationalPermissionCache>();
        using var rawMem = new MemoryCache(new MemoryCacheOptions());
        using var spyMemory = new SpyMemoryCache(rawMem);
        var spyDist = new SpyDistributedCache(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var source = Substitute.For<IPermissionSnapshotSource>();
        var expectedSnap = new PermissionSnapshot(
            IsPrincipalActive: true,
            IsContextActive: true,
            RoleCodes: ["User"],
            Permissions: new HashSet<string>(["orders:read"], StringComparer.OrdinalIgnoreCase),
            StepUpPermissions: new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            PermissionsHash: "h1");

        var sut = new GenerationalPermissionCache(
            source,
            spyMemory,
            spyDist,
            Options.Create(new GenerationalPermissionCacheOptions { KeyPrefix = "secp" }),
            spyLogger);

        // 1. L59, L91, L94, L160, L162: RequiresLiveEvaluation AND non-live failures log critical with exact message and return Deny
        source.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, ValueTask<PermissionSnapshot>>)(_ => ValueTask.FromException<PermissionSnapshot>(new InvalidOperationException("live-fail"))));
        var liveKey = new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1", DelegationSessionId: "del-1");
        var liveFailResult = await sut.GetEffectiveSnapshotAsync(liveKey);
        liveFailResult.Should().Be(PermissionSnapshot.Deny);
        spyLogger.Entries.Should().Contain(e => e.Level == LogLevel.Critical && e.Message.Contains("Delegated permission snapshot resolution failed", StringComparison.Ordinal));
        spyMemory.KeysRead.Should().BeEmpty();

        var nonLiveFailKey = new PermissionScopeKey(SecurityPlane.Tenant, "u-nonlive-fail", "t1");
        var nonLiveFailResult = await sut.GetEffectiveSnapshotAsync(nonLiveFailKey);
        nonLiveFailResult.Should().Be(PermissionSnapshot.Deny);
        spyLogger.Entries.Should().Contain(e => e.Level == LogLevel.Critical && e.Message.Contains("Permission snapshot resolution or L2 cache access failed", StringComparison.Ordinal));

        // 2. L88: RequiresLiveEvaluation OCE when cancellationToken is already canceled MUST rethrow OCE
        using var liveCts = new CancellationTokenSource();
        var liveCancelSource = Substitute.For<IPermissionSnapshotSource>();
        liveCancelSource.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, ValueTask<PermissionSnapshot>>)(_ =>
            {
                liveCts.Cancel();
                return ValueTask.FromException<PermissionSnapshot>(new OperationCanceledException(liveCts.Token));
            }));
        var cancelSut = new GenerationalPermissionCache(liveCancelSource, spyMemory, spyDist);
        await Assert.ThrowsAsync<OperationCanceledException>(
            () => cancelSut.GetEffectiveSnapshotAsync(liveKey, liveCts.Token).AsTask());

        // 3. L62, L103, L116, L281: L1 generation key, L1 entry key format (pre-lock + inside lock), and null tenant fallback "0" in L2 key
        source.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, ValueTask<PermissionSnapshot>>)(_ => ValueTask.FromResult(expectedSnap)));
        var noTenantKey = new PermissionScopeKey(SecurityPlane.Control, "u-notenant");
        var r1 = await sut.GetEffectiveSnapshotAsync(noTenantKey);
        r1.Permissions.Contains("orders:read").Should().BeTrue();

        spyMemory.KeysRead.Should().Contain(k => string.Equals(k, "secp:l1:generation", StringComparison.Ordinal));
        spyMemory.KeysRead.Count(k => k.StartsWith("l1|1:0|", StringComparison.Ordinal) && k.Count(c => c == '|') >= 2).Should().BeGreaterThanOrEqualTo(2);

        // 4. L105 & L106: L1 cache hit bypasses stripe lock! Hold the stripe lock via another scope key that hashes to the same stripe
        var heldKey = new PermissionScopeKey(SecurityPlane.Tenant, "u-holder-0", "t-hold");
        var hitKey = FindSameStripeKey(heldKey, "secp");

        var lockEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseLock = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stripeSource = Substitute.For<IPermissionSnapshotSource>();
        stripeSource.ResolveSnapshotAsync(Arg.Is<PermissionScopeKey>(k => k.PrincipalId == hitKey.PrincipalId), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, ValueTask<PermissionSnapshot>>)(_ => ValueTask.FromResult(expectedSnap)));
        stripeSource.ResolveSnapshotAsync(Arg.Is<PermissionScopeKey>(k => k.PrincipalId == heldKey.PrincipalId), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, ValueTask<PermissionSnapshot>>)(async _ =>
            {
                lockEntered.TrySetResult();
                await releaseLock.Task.ConfigureAwait(false);
                return expectedSnap;
            }));

        using var stripeMem = new MemoryCache(new MemoryCacheOptions());
        var stripeDist = new SpyDistributedCache(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var stripeSut = new GenerationalPermissionCache(stripeSource, stripeMem, stripeDist, Options.Create(new GenerationalPermissionCacheOptions { KeyPrefix = "secp" }));

        (await stripeSut.GetEffectiveSnapshotAsync(hitKey)).Permissions.Contains("orders:read").Should().BeTrue();
        var holderTask = stripeSut.GetEffectiveSnapshotAsync(heldKey).AsTask();
        await lockEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        try
        {
            using var fastCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(400));
            var fastHit = await stripeSut.GetEffectiveSnapshotAsync(hitKey, fastCts.Token);
            fastHit.Permissions.Contains("orders:read").Should().BeTrue();
        }
        finally
        {
            releaseLock.TrySetResult();
            await holderTask;
        }

        // 5. L118 & L119: Inside the lock, concurrent caller waiting on same scope key MUST hit L1 inside lock without calling L2 or source again!
        using var concMem = new MemoryCache(new MemoryCacheOptions());
        var concDist = new SpyDistributedCache(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var concFirstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var concReleaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int concSourceCalls = 0;
        var concSource = Substitute.For<IPermissionSnapshotSource>();
        concSource.ResolveSnapshotAsync(Arg.Any<PermissionScopeKey>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, ValueTask<PermissionSnapshot>>)(async _ =>
            {
                Interlocked.Increment(ref concSourceCalls);
                concFirstEntered.TrySetResult();
                await concReleaseFirst.Task.ConfigureAwait(false);
                return expectedSnap;
            }));
        var concSut = new GenerationalPermissionCache(concSource, concMem, concDist, Options.Create(new GenerationalPermissionCacheOptions { KeyPrefix = "secp" }));
        var concKey = new PermissionScopeKey(SecurityPlane.Tenant, "u-conc", "t-conc");
        var t1 = concSut.GetEffectiveSnapshotAsync(concKey).AsTask();
        await concFirstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var t2 = Task.Run(() => concSut.GetEffectiveSnapshotAsync(concKey).AsTask());
        await Task.Delay(50);
        int l2ReadsBeforeRelease = concDist.KeysRead.Count;
        concReleaseFirst.TrySetResult();
        await Task.WhenAll(t1, t2);
        concSourceCalls.Should().Be(1);
        concDist.KeysRead.Count.Should().Be(l2ReadsBeforeRelease);

        // 6. L105 & L118 null-entry safety: IMemoryCache returning TryGetValue==true with null value must NOT return null!
        using var nullMem = new NullValueMemoryCache();
        var nullSut = new GenerationalPermissionCache(source, nullMem, new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var fromNullMem = await nullSut.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Tenant, "u-null", "t-null"));
        fromNullMem.Should().NotBeNull();
        fromNullMem.Permissions.Contains("orders:read").Should().BeTrue();
    }

    [Fact]
    public async Task ReplayStoresAndTokenDenyList_LoggersZeroTtlCancelReleaseAndMultiEviction_KillMutants()
    {
        var logger1 = new RecordingLogger<DistributedCacheDPoPReplayStore>();
        var logger2 = new RecordingLogger<DistributedCacheDPoPReplayStore>();

        var failingCache = Substitute.For<IDistributedCache>();
        failingCache.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, Task<byte[]?>>)(_ => Task.FromException<byte[]?>(new InvalidOperationException("redis-down"))));
        failingCache.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, Task>)(_ => Task.FromException(new InvalidOperationException("redis-write-down"))));
        var storeWithCache = new DistributedCacheDPoPReplayStore(failingCache, logger: logger1);
        (await storeWithCache.TryAcquireJtiAsync("j-zero", TimeSpan.Zero)).Should().BeFalse(); // L95
        (await storeWithCache.TryAcquireJtiAsync("j-err", TimeSpan.FromMinutes(1))).Should().BeFalse();
        logger1.Entries.Should().Contain(e => e.Level == LogLevel.Critical && e.Message.Contains("while acquiring JTI", StringComparison.Ordinal)); // L59 & L148

        var failingBackend = Substitute.For<IDistributedDPoPReplayBackend>();
        failingBackend.TryStoreIfNotExistsAsync(Arg.Any<string>(), Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, Task<bool>>)(_ => Task.FromException<bool>(new InvalidOperationException("backend-down"))));
        var storeWithBackend = new DistributedCacheDPoPReplayStore(failingBackend, logger: logger2);
        (await storeWithBackend.TryAcquireJtiAsync("j-zero-2", TimeSpan.Zero)).Should().BeFalse(); // L95
        (await storeWithBackend.TryAcquireJtiAsync("j-err-2", TimeSpan.FromMinutes(1))).Should().BeFalse();
        logger2.Entries.Should().Contain(e => e.Level == LogLevel.Critical); // L83

        // L140: On OCE while acquiring, _localBarrier.ReleaseJti MUST release so a subsequent retry of the SAME jti succeeds!
        using var cts = new CancellationTokenSource();
        int attempt = 0;
        var cancelThenSucceedBackend = Substitute.For<IDistributedDPoPReplayBackend>();
        cancelThenSucceedBackend.TryStoreIfNotExistsAsync(Arg.Any<string>(), Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .Returns((Func<NSubstitute.Core.CallInfo, Task<bool>>)(_ =>
            {
                if (Interlocked.Increment(ref attempt) == 1)
                {
                    cts.Cancel();
                    throw new OperationCanceledException(cts.Token);
                }

                return Task.FromResult(true);
            }));
        var cancelStore = new DistributedCacheDPoPReplayStore(cancelThenSucceedBackend);
        await Assert.ThrowsAsync<OperationCanceledException>(
            () => cancelStore.TryAcquireJtiAsync("j-oce", TimeSpan.FromMinutes(5), cts.Token).AsTask());
        (await cancelStore.TryAcquireJtiAsync("j-oce", TimeSpan.FromMinutes(5), CancellationToken.None)).Should().BeTrue();

        // 2. InMemoryDPoPReplayStore L126: expiredKeys ??= new List<string>() when >= 2 entries expire simultaneously!
        var tp = new FixedTimeProvider(FixedNow);
        var memReplay = new InMemoryDPoPReplayStore(maxEntries: 3, timeProvider: tp);
        (await memReplay.TryAcquireJtiAsync("e1", TimeSpan.FromSeconds(10))).Should().BeTrue();
        (await memReplay.TryAcquireJtiAsync("e2", TimeSpan.FromSeconds(10))).Should().BeTrue();
        (await memReplay.TryAcquireJtiAsync("e3", TimeSpan.FromSeconds(10))).Should().BeTrue();
        tp.Advance(TimeSpan.FromSeconds(15));
        (await memReplay.TryAcquireJtiAsync("e4", TimeSpan.FromSeconds(10))).Should().BeTrue();
        (await memReplay.TryAcquireJtiAsync("e5", TimeSpan.FromSeconds(10))).Should().BeTrue();
        memReplay.Count.Should().Be(2);

        // 3. DistributedCacheFailClosedTokenDenyList L43, L67x2, L87, L111x2, L131x2
        var denyLogger = new RecordingLogger<DistributedCacheFailClosedTokenDenyList>();
        var denyList = new DistributedCacheFailClosedTokenDenyList(failingCache, denyLogger);
        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(
            () => denyList.DenyTokenAsync("j-fail", TimeSpan.FromMinutes(1)));
        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(
            () => denyList.IsTokenDeniedAsync("j-fail"));
        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(
            () => denyList.DenyPrincipalAsync("u-fail", TimeSpan.FromMinutes(1)));
        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(
            () => denyList.IsPrincipalDeniedAsync("u-fail"));
        denyLogger.Entries.Should().Contain(e => e.Level == LogLevel.Error && e.Message.Contains("Failed to write token JTI", StringComparison.Ordinal));
        denyLogger.Entries.Should().Contain(e => e.Level == LogLevel.Critical && e.Message.Contains("checking revocation status for token JTI", StringComparison.Ordinal));
        denyLogger.Entries.Should().Contain(e => e.Level == LogLevel.Error && e.Message.Contains("Failed to write global revocation for principal", StringComparison.Ordinal));
        denyLogger.Entries.Should().Contain(e => e.Level == LogLevel.Critical && e.Message.Contains("checking revocation status for principal", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DPoPProofValidationMiddleware_LoggerShortCircuitsCnfQueryHostAndPath_KillMutants()
    {
        var tp = new FixedTimeProvider(FixedNow);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ExportEcJwk(ecdsa);
        DPoPProofValidator.TryComputeJwkThumbprint(JsonSerializer.Serialize(jwk), out var jkt).Should().BeTrue();
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(1000, tp), Options.Create(new DPoPValidationOptions()), tp);

        // 1. L45 & L98: authenticated without cnf.jkt + DPoP auth scheme -> logs warning, returns SINGLE JSON DPOP_TOKEN_BINDING_MISSING, never calls next or validator
        var spyMwLogger = new RecordingLogger<DPoPProofValidationMiddleware>();
        var spyValidator = Substitute.For<IDPoPProofValidator>();
        bool nextCalled = false;
        var mwSpy = new DPoPProofValidationMiddleware(
            _ => { nextCalled = true; return Task.CompletedTask; },
            spyValidator,
            Options.Create(new DPoPValidationOptions()),
            spyMwLogger);

        var cNoJkt = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cNoJkt.User = new ClaimsPrincipal(new ClaimsIdentity("DPoP"));
        cNoJkt.Request.Headers.Authorization = "DPoP raw-tok";
        cNoJkt.Request.Headers["DPoP"] = "a.b.c";
        await mwSpy.InvokeAsync(cNoJkt);
        cNoJkt.Response.StatusCode.Should().Be(401);
        nextCalled.Should().BeFalse();
        spyMwLogger.Entries.Should().Contain(e => e.Level == LogLevel.Warning && e.Message.Contains("lacking 'cnf.jkt'", StringComparison.Ordinal));
        using (var d = ReadJsonDoc(cNoJkt.Response.Body))
        {
            d.RootElement.GetProperty("code").GetString().Should().Be("DPOP_TOKEN_BINDING_MISSING");
        }

        // 2. L145 & L139x2: cnf.jkt present + DPoP header present + Host present + NO Authorization header (and AllowQueryStringAccessToken=false) -> SINGLE JSON DPOP_ACCESS_TOKEN_MISSING, never calls validator!
        nextCalled = false;
        var cMissingTok = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cMissingTok.User = UserWithJkt(jkt);
        cMissingTok.Request.Scheme = "https";
        cMissingTok.Request.Host = new HostString("api.example.com");
        cMissingTok.Request.Path = "/orders";
        cMissingTok.Request.Headers["DPoP"] = "a.b.c";
        cMissingTok.Request.QueryString = new QueryString("?access_token=q-tok"); // Kills L347 (AllowQueryStringAccessToken==false)!
        await mwSpy.InvokeAsync(cMissingTok);
        cMissingTok.Response.StatusCode.Should().Be(401);
        nextCalled.Should().BeFalse();
        await spyValidator.DidNotReceive().ValidateAsync(Arg.Any<DPoPProofValidationRequest>(), Arg.Any<CancellationToken>());
        spyMwLogger.Entries.Should().Contain(e => e.Level == LogLevel.Warning && e.Message.Contains("no raw access token could be extracted", StringComparison.Ordinal));
        using (var d = ReadJsonDoc(cMissingTok.Response.Body))
        {
            d.RootElement.GetProperty("code").GetString().Should().Be("DPOP_ACCESS_TOKEN_MISSING");
        }

        // L104x2, L117x2, L128x2, L160, L161: cover all middleware LogWarning statements + message strings via spyMwLogger
        var cBearerDowngrade = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cBearerDowngrade.User = UserWithJkt(jkt);
        cBearerDowngrade.Request.Headers.Authorization = "Bearer tok";
        await mwSpy.InvokeAsync(cBearerDowngrade);
        spyMwLogger.Entries.Should().Contain(e => e.Level == LogLevel.Warning && e.Message.Contains("Bearer or non-DPoP", StringComparison.Ordinal));

        var cNoProofHdr = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cNoProofHdr.User = UserWithJkt(jkt);
        cNoProofHdr.Request.Headers.Authorization = "DPoP tok";
        await mwSpy.InvokeAsync(cNoProofHdr);
        spyMwLogger.Entries.Should().Contain(e => e.Level == LogLevel.Warning && e.Message.Contains("missing or duplicate", StringComparison.Ordinal));

        var cNoHostHdr = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cNoHostHdr.User = UserWithJkt(jkt);
        cNoHostHdr.Request.Scheme = "https";
        cNoHostHdr.Request.Headers.Authorization = "DPoP tok";
        cNoHostHdr.Request.Headers["DPoP"] = "a.b.c";
        await mwSpy.InvokeAsync(cNoHostHdr);
        spyMwLogger.Entries.Should().Contain(e => e.Level == LogLevel.Warning && e.Message.Contains("untrusted or missing HTTP Host", StringComparison.Ordinal));

        spyValidator.ValidateAsync(Arg.Any<DPoPProofValidationRequest>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult(DPoPProofValidationResult.Failure(DPoPFailureReason.InvalidSignature, "DPOP_SIGNATURE_INVALID", "bad sig")));
        var cValFail = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cValFail.User = UserWithJkt(jkt);
        cValFail.Request.Method = "GET";
        cValFail.Request.Scheme = "https";
        cValFail.Request.Host = new HostString("api.example.com");
        cValFail.Request.Path = "/orders";
        cValFail.Request.Headers.Authorization = "DPoP tok";
        cValFail.Request.Headers["DPoP"] = "a.b.c";
        await mwSpy.InvokeAsync(cValFail);
        spyMwLogger.Entries.Should().Contain(e => e.Level == LogLevel.Warning && e.Message.Contains("DPoP proof validation failed", StringComparison.Ordinal));
        spyValidator.ClearReceivedCalls();

        // 3. L252 (x3) & L262: cnf = {"jkt":""}, {"jkt":"   "}, and duplicate {"jkt":"<jkt>","jkt":"<jkt>"} with full valid proof -> must reject with DPOP_CNF_MALFORMED!
        var mwReal = new DPoPProofValidationMiddleware(_ => Task.CompletedTask, validator, Options.Create(new DPoPValidationOptions()), NullLogger<DPoPProofValidationMiddleware>.Instance);
        var dupCnfProof = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/dup-cnf", FixedNow.ToUnixTimeSeconds(), ath: DPoPProofValidator.ComputeAccessTokenHash("dup-cnf-tok"));
        var cDupCnf = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cDupCnf.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("cnf", $"{{\"jkt\":\"{jkt}\",\"jkt\":\"{jkt}\"}}")], "DPoP"));
        cDupCnf.Request.Method = "GET";
        cDupCnf.Request.Scheme = "https";
        cDupCnf.Request.Host = new HostString("api.example.com");
        cDupCnf.Request.Path = "/dup-cnf";
        cDupCnf.Request.Headers.Authorization = "DPoP dup-cnf-tok";
        cDupCnf.Request.Headers["DPoP"] = dupCnfProof;
        await mwReal.InvokeAsync(cDupCnf);
        cDupCnf.Response.StatusCode.Should().Be(401);
        using (var d = ReadJsonDoc(cDupCnf.Response.Body))
        {
            d.RootElement.GetProperty("code").GetString().Should().Be("DPOP_CNF_MALFORMED");
        }

        foreach (var badCnf in new[] { "{\"jkt\":\"\"}", "{\"jkt\":\"   \"}" })
        {
            var cBadCnf = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
            cBadCnf.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("cnf", badCnf)], "DPoP"));
            cBadCnf.Request.Headers["DPoP"] = "a.b.c";
            await mwReal.InvokeAsync(cBadCnf);
            cBadCnf.Response.StatusCode.Should().Be(401);
        }

        // 4. L273: Authenticated user with NO cnf.jkt and NO Authorization header and NO DPoP header MUST pass through!
        bool passed = false;
        var mwPass = new DPoPProofValidationMiddleware(_ => { passed = true; return Task.CompletedTask; }, validator, Options.Create(new DPoPValidationOptions()), NullLogger<DPoPProofValidationMiddleware>.Instance);
        var cUnbound = new DefaultHttpContext();
        cUnbound.User = new ClaimsPrincipal(new ClaimsIdentity("Cookie"));
        await mwPass.InvokeAsync(cUnbound);
        passed.Should().BeTrue();

        // 5. L305: Authorization = "   " (whitespace only) with cnf.jkt -> DPOP_BEARER_DOWNGRADE_FORBIDDEN
        var cWsAuth = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cWsAuth.User = UserWithJkt(jkt);
        cWsAuth.Request.Headers.Authorization = "   ";
        await mwReal.InvokeAsync(cWsAuth);
        using (var d = ReadJsonDoc(cWsAuth.Response.Body))
        {
            d.RootElement.GetProperty("code").GetString().Should().Be("DPOP_BEARER_DOWNGRADE_FORBIDDEN");
        }

        // 6. L350, L361, L376: Query string token options
        bool qPassed = false;
        var mwQueryAnyPath = new DPoPProofValidationMiddleware(
            _ => { qPassed = true; return Task.CompletedTask; },
            validator,
            Options.Create(new DPoPValidationOptions { AllowQueryStringAccessToken = true }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var qProof = CreateEs256Proof(ecdsa, jwk, "GET", "https://api.example.com/ws", FixedNow.ToUnixTimeSeconds(), ath: DPoPProofValidator.ComputeAccessTokenHash("q-tok-1"));
        var cQOk = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cQOk.User = UserWithJkt(jkt);
        cQOk.Request.Method = "GET";
        cQOk.Request.Scheme = "https";
        cQOk.Request.Host = new HostString("api.example.com");
        cQOk.Request.Path = "/ws";
        cQOk.Request.QueryString = new QueryString("?access_token=q-tok-1");
        cQOk.Request.Headers["DPoP"] = qProof;
        await mwQueryAnyPath.InvokeAsync(cQOk);
        qPassed.Should().BeTrue();

        var cQDup = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cQDup.User = UserWithJkt(jkt);
        cQDup.Request.Method = "GET";
        cQDup.Request.Scheme = "https";
        cQDup.Request.Host = new HostString("api.example.com");
        cQDup.Request.Path = "/ws";
        cQDup.Request.QueryString = new QueryString("?access_token=a&access_token=b");
        cQDup.Request.Headers["DPoP"] = qProof;
        var mwSpyQuery = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            spyValidator,
            Options.Create(new DPoPValidationOptions { AllowQueryStringAccessToken = true }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        await mwSpyQuery.InvokeAsync(cQDup);
        cQDup.Response.StatusCode.Should().Be(401);
        await spyValidator.DidNotReceive().ValidateAsync(Arg.Any<DPoPProofValidationRequest>(), Arg.Any<CancellationToken>());
        using (var d = ReadJsonDoc(cQDup.Response.Body))
        {
            d.RootElement.GetProperty("code").GetString().Should().Be("DPOP_ACCESS_TOKEN_MISSING");
        }

        var mwQueryStryker = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            validator,
            Options.Create(new DPoPValidationOptions { AllowQueryStringAccessToken = true, QueryStringTokenAllowedPathPrefixes = { "Stryker" } }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var cNullPath = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cNullPath.Features.Get<IHttpRequestFeature>()!.Path = null!;
        cNullPath.User = UserWithJkt(jkt);
        cNullPath.Request.Method = "GET";
        cNullPath.Request.Scheme = "https";
        cNullPath.Request.Host = new HostString("api.example.com");
        cNullPath.Request.QueryString = new QueryString("?access_token=q-tok-1");
        cNullPath.Request.Headers["DPoP"] = qProof;
        await mwQueryStryker.InvokeAsync(cNullPath);
        cNullPath.Response.StatusCode.Should().Be(401);
        using (var d = ReadJsonDoc(cNullPath.Response.Body))
        {
            d.RootElement.GetProperty("code").GetString().Should().Be("DPOP_ACCESS_TOKEN_MISSING");
        }

        // 7. L409, L416, L434: Host validation edges
        var mwAllowed = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            validator,
            Options.Create(new DPoPValidationOptions { AllowedHosts = { "api.example.com" } }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var cWrongPort = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cWrongPort.User = UserWithJkt(jkt);
        cWrongPort.Request.Scheme = "https";
        cWrongPort.Request.Host = new HostString("api.example.com", 80);
        cWrongPort.Request.Path = "/orders";
        cWrongPort.Request.Headers.Authorization = "DPoP t";
        cWrongPort.Request.Headers["DPoP"] = "a.b.c";
        await mwAllowed.InvokeAsync(cWrongPort);
        cWrongPort.Response.StatusCode.Should().Be(401);
        using (var d = ReadJsonDoc(cWrongPort.Response.Body))
        {
            d.RootElement.GetProperty("code").GetString().Should().Be("DPOP_HOST_UNTRUSTED");
        }

        var mwAllowedWs = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            spyValidator,
            Options.Create(new DPoPValidationOptions { AllowedHosts = { "   " }, CanonicalHost = "api.example.com" }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);
        var cWsHostAllowed = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cWsHostAllowed.User = UserWithJkt(jkt);
        cWsHostAllowed.Request.Scheme = "https";
        cWsHostAllowed.Request.Host = new HostString("   ");
        cWsHostAllowed.Request.Headers.Authorization = "DPoP t";
        cWsHostAllowed.Request.Headers["DPoP"] = "a.b.c";
        await mwAllowedWs.InvokeAsync(cWsHostAllowed);
        cWsHostAllowed.Response.StatusCode.Should().Be(401);
        await spyValidator.DidNotReceive().ValidateAsync(Arg.Any<DPoPProofValidationRequest>(), Arg.Any<CancellationToken>());

        var cWsHostNoAllowed = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        cWsHostNoAllowed.User = UserWithJkt(jkt);
        cWsHostNoAllowed.Request.Scheme = "https";
        cWsHostNoAllowed.Request.Host = new HostString("   ");
        cWsHostNoAllowed.Request.Headers.Authorization = "DPoP t";
        cWsHostNoAllowed.Request.Headers["DPoP"] = "a.b.c";
        await mwSpy.InvokeAsync(cWsHostNoAllowed);
        cWsHostNoAllowed.Response.StatusCode.Should().Be(401);
        await spyValidator.DidNotReceive().ValidateAsync(Arg.Any<DPoPProofValidationRequest>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task DPoPProofValidator_AthNonAsciiCryptoExceptionsUriEdgesAndSigWhitespace_KillMutants()
    {
        var tp = new FixedTimeProvider(FixedNow);
        var validator = new DPoPProofValidator(new InMemoryDPoPReplayStore(1000, tp), Options.Create(new DPoPValidationOptions { MaximumRsaKeySizeBits = 2048 }), tp);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecJwk = ExportEcJwk(ecdsa);

        // 1. L499: Non-ASCII RawAccessToken MUST return exact ErrorCode "DPOP_ATH_MISMATCH"
        var validProofForAth = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/a", FixedNow.ToUnixTimeSeconds(), ath: DPoPProofValidator.ComputeAccessTokenHash("tok"));
        var nonAsciiRes = await validator.ValidateAsync(new DPoPProofValidationRequest(validProofForAth, "GET", "https://api.example.com/a", null, "tok\u00e9", false, true));
        nonAsciiRes.IsValid.Should().BeFalse();
        nonAsciiRes.ErrorCode.Should().Be("DPOP_ATH_MISMATCH");

        // 2. L575: RSA CryptographicException (valid 2048-bit modulus with high bit set, invalid/zero exponent [0] fails ImportParameters -> return false)
        var mod256 = new byte[256];
        mod256[0] = 0x80;
        mod256[255] = 0x01;
        var badExpRsaHdr = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "RS256",
            ["jwk"] = new Dictionary<string, object> { ["kty"] = "RSA", ["n"] = Base64UrlEncode(mod256), ["e"] = Base64UrlEncode([0x00]) },
        }));
        var plB64 = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["jti"] = "rsa-bad-exp",
            ["htm"] = "GET",
            ["htu"] = "https://api.example.com/a",
            ["iat"] = FixedNow.ToUnixTimeSeconds(),
        }));
        var badExpRsaRes = await validator.ValidateAsync(new DPoPProofValidationRequest($"{badExpRsaHdr}.{plB64}.{Base64UrlEncode(new byte[256])}", "GET", "https://api.example.com/a", null, null, false, false));
        badExpRsaRes.IsValid.Should().BeFalse();

        // 3. ECDSA CryptographicException path note: on Windows CNG, ECDsa.Create wraps invalid point errors in PlatformNotSupportedException rather than CryptographicException; see DPoPProofValidator.cs:629.

        // 4. L701 (false): expectedRequestUri has forbidden chars ONLY inside ?query -> MUST SUCCEED!
        var pItems = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/items", FixedNow.ToUnixTimeSeconds());
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pItems, "GET", "https://api.example.com/items?filter=a%2fb\\c&dot=/../", null, null, false, false))).IsValid.Should().BeTrue();

        // 5. L706 (false): htu & expectedRequestUri have '@' in PATH -> MUST SUCCEED!
        var pAtPath = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/users/@alice", FixedNow.ToUnixTimeSeconds());
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pAtPath, "GET", "https://api.example.com/users/@alice", null, null, false, false))).IsValid.Should().BeTrue();

        // 6. L770: /a//../b matched against expected URI /a/b (Uri.TryCreate normalizes /a//../b to /a/b!) -> MUST REJECT!
        var pDoubleSlashDotDot = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/a//../b", FixedNow.ToUnixTimeSeconds());
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pDoubleSlashDotDot, "GET", "https://api.example.com/a/b", null, null, false, false))).IsValid.Should().BeFalse();

        // 7. L802: %3g (valid first hex nibble '3' -> 0x30 ASCII '0', invalid second nibble 'g') -> MUST REJECT!
        var pBadHexLo = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/items/%3g", FixedNow.ToUnixTimeSeconds());
        (await validator.ValidateAsync(new DPoPProofValidationRequest(pBadHexLo, "GET", "https://api.example.com/items/%3g", null, null, false, false))).IsValid.Should().BeFalse();

        // 8. L933, L936 (x2), L938: Valid signed proof with 4 spaces ("    ") inside signature base64 (Convert.FromBase64CharArray ignores 4 spaces while maintaining valid 4-char quantum!)
        var validRawProof = CreateEs256Proof(ecdsa, ecJwk, "GET", "https://api.example.com/ws-sig", FixedNow.ToUnixTimeSeconds());
        int lastDot = validRawProof.LastIndexOf('.');
        var sigWithSpaceProof = validRawProof[..(lastDot + 1)] + "    " + validRawProof[(lastDot + 1)..];
        var spaceRes = await validator.ValidateAsync(new DPoPProofValidationRequest(sigWithSpaceProof, "GET", "https://api.example.com/ws-sig", null, null, false, false));
        spaceRes.IsValid.Should().BeFalse();
        spaceRes.ErrorCode.Should().Be("DPOP_MALFORMED");
    }

    [Fact]
    public async Task ContextIdentityKestrelAndTmpfs_RemainingEdgeCases_KillMutants()
    {
        // 1. RequestSecurityContext L51 (HttpContext null on second read) & L211 (conflicting NameIdentifier + valid sub -> ActorId must be null!)
        var conflictUser = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "a"), new Claim(ClaimTypes.NameIdentifier, "b"), new Claim("sub", "c")],
            "Bearer"));
        var conflictAccessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = conflictUser } };
        new RequestSecurityContext(conflictAccessor).ActorId.Should().BeNull();

        var flipAccessor = new FlippingNullHttpContextAccessor(new DefaultHttpContext { User = conflictUser });
        new RequestSecurityContext(flipAccessor).ActorId.Should().BeNull();

        // 2. IdentityPasswordHasherBridge L83 (Base64 length == 1024 -> 768 raw bytes) & L108:C41 (iterCount == 2_000_000 == MaxLegacyV3Iterations)
        var bridge = new IdentityPasswordHasherBridge<object>(new AlwaysFailHasher());
        var testUser = new object();

        var exactMaxLenHash = BuildLegacyIdentityV3Hash("Secret!Pass1", iterations: 10, saltLength: 16, subkeyLength: 739); // 13 + 16 + 739 = 768 bytes -> 1024 chars Base64!
        exactMaxLenHash.Length.Should().Be(1024);
        bridge.VerifyHashedPassword(testUser, exactMaxLenHash, "Secret!Pass1").Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.SuccessRehashNeeded);

        var maxIterHash = BuildLegacyIdentityV3Hash("Secret!Pass1", iterations: 2_000_000, saltLength: 16, subkeyLength: 32);
        bridge.VerifyHashedPassword(testUser, maxIterHash, "Secret!Pass1").Should().Be(Microsoft.AspNetCore.Identity.PasswordVerificationResult.SuccessRehashNeeded);

        // 3. KestrelDualPortExtensions L107: InternalBindAddress = 127.0.0.2 binds 127.0.0.2 instead of 127.0.0.1!
        var pfxPath = Path.Combine(Path.GetTempPath(), "kestrel-r6-" + Guid.NewGuid().ToString("N") + ".pfx");
        try
        {
            using var rsa = RSA.Create(2048);
            var certReq = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
            File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pfx, "pwd6"));

            int pub6 = GetFreeTcpPort();
            int int6 = GetFreeTcpPort();
            var builder6 = WebApplication.CreateBuilder();
            builder6.WebHost.ConfigureKestrel(k => KestrelDualPortExtensions.ApplyHardening(k, new KestrelPerimeterOptions
            {
                Enabled = true,
                PublicPort = pub6,
                InternalS2SPort = int6,
                InternalBindAddress = IPAddress.Parse("127.0.0.2"),
                CertificatePath = pfxPath,
                CertificatePassword = "pwd6",
                RequireClientCertificateOnInternalPort = false,
            }));
            await using var app6 = builder6.Build();
            await app6.StartAsync();
            var addresses = app6.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses;
            addresses.Should().Contain(a => a.Contains($"127.0.0.2:{int6}", StringComparison.Ordinal));
            await app6.StopAsync();
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }

        // 4. TmpfsSecretConfigurationProvider L124 (locked oversized file throws InvalidOperationException rather than IOException) & L144-146/L225 (hot reload stopped after Dispose)
        var tmpDir = Path.Combine(Path.GetTempPath(), "tmpfs-r6-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            var oversizedFile = Path.Combine(tmpDir, "big_secret");
            File.WriteAllBytes(oversizedFile, new byte[64]);
            using (var exclusiveLock = new FileStream(oversizedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                using var lockProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
                {
                    DirectoryPath = tmpDir,
                    MaxSecretFileSizeBytes = 16,
                    ReloadOnChange = false,
                });
                Assert.Throws<InvalidOperationException>(() => lockProvider.Load());
            }

            File.Delete(oversizedFile);
            File.WriteAllText(Path.Combine(tmpDir, "app__key"), "v1");
            int reloadCount = 0;
            var reloadProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = tmpDir,
                ReloadOnChange = true,
                ReloadDebounce = TimeSpan.FromMilliseconds(30),
            });
            reloadProvider.Load();
            using var _ = reloadProvider.GetReloadToken().RegisterChangeCallback(_ => Interlocked.Increment(ref reloadCount), null);
            reloadProvider.Dispose();
            File.WriteAllText(Path.Combine(tmpDir, "app__key"), "v2");
            await Task.Delay(150);
            reloadCount.Should().Be(0);
        }
        finally
        {
            if (Directory.Exists(tmpDir))
            {
                Directory.Delete(tmpDir, recursive: true);
            }
        }
    }

    private static PermissionScopeKey FindSameStripeKey(PermissionScopeKey target, string prefix)
    {
        var targetIdentity = string.Concat(
            prefix.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), ":", prefix, "|",
            target.Plane.ToWireCode(), "|",
            target.TenantId!.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), ":", target.TenantId, "|~|",
            target.PrincipalId.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), ":", target.PrincipalId);
        int targetStripe = (int)((uint)StringComparer.Ordinal.GetHashCode(targetIdentity) & 127U);
        for (int i = 1; i < 10_000; i++)
        {
            var candidateId = "u-hit-" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
            var candidateIdentity = string.Concat(
                prefix.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), ":", prefix, "|",
                SecurityPlane.Tenant.ToWireCode(), "|5:t-hit|~|",
                candidateId.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), ":", candidateId);
            int stripe = (int)((uint)StringComparer.Ordinal.GetHashCode(candidateIdentity) & 127U);
            if (stripe == targetStripe)
            {
                return new PermissionScopeKey(SecurityPlane.Tenant, candidateId, "t-hit");
            }
        }

        throw new InvalidOperationException("Failed to find colliding lock stripe.");
    }

    private static string BuildLegacyIdentityV3Hash(string password, int iterations, int saltLength, int subkeyLength)
    {
        byte[] salt = new byte[saltLength];
        RandomNumberGenerator.Fill(salt);
        byte[] subkey = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, subkeyLength);

        byte[] output = new byte[13 + saltLength + subkeyLength];
        output[0] = 0x01;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(1, 4), 1); // HMACSHA256
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(5, 4), (uint)iterations);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(9, 4), (uint)saltLength);
        salt.CopyTo(output.AsSpan(13));
        subkey.CopyTo(output.AsSpan(13 + saltLength));
        return Convert.ToBase64String(output);
    }

    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static ClaimsPrincipal UserWithJkt(string jkt) =>
        new(new ClaimsIdentity([new Claim("cnf", $"{{\"jkt\":\"{jkt}\"}}")], "DPoP"));

    private static JsonDocument ReadJsonDoc(Stream body)
    {
        body.Position = 0;
        return JsonDocument.Parse(body);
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
        var hdr = Base64UrlEncode(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = jwk,
        }));
        var plDict = new Dictionary<string, object>
        {
            ["jti"] = jti ?? Guid.NewGuid().ToString("N"),
            ["htm"] = htm,
            ["htu"] = htu,
            ["iat"] = iat,
        };
        if (ath is not null)
        {
            plDict["ath"] = ath;
        }

        var pl = Base64UrlEncode(JsonSerializer.Serialize(plDict));
        var signingInput = Encoding.ASCII.GetBytes($"{hdr}.{pl}");
        var sig = ecdsa.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{hdr}.{pl}.{Base64UrlEncode(sig)}";
    }

    private static string Base64UrlEncode(string utf8) => Base64UrlEncode(Encoding.UTF8.GetBytes(utf8));

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed class AlwaysFailHasher : IPasswordHasher
    {
        public PasswordHashAlgorithm Algorithm => default;
        public string HashPassword(ReadOnlySpan<char> password) => throw new NotSupportedException();
        public ElPasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword) => ElPasswordVerificationResult.Failed;
        public bool NeedsRehash(string hashedPassword) => false;
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }

    private sealed class FixedOptionsMonitor<T>(T current) : IOptionsMonitor<T>
    {
        public T CurrentValue => current;
        public T Get(string? name) => current;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }

    private sealed class SpyMemoryCache(IMemoryCache inner) : IMemoryCache
    {
        public List<string> KeysRead { get; } = [];
        public ICacheEntry CreateEntry(object key) => inner.CreateEntry(key);
        public void Dispose() => inner.Dispose();
        public void Remove(object key) => inner.Remove(key);
        public bool TryGetValue(object key, out object? value)
        {
            if (key is string s)
            {
                lock (KeysRead)
                {
                    KeysRead.Add(s);
                }
            }

            return inner.TryGetValue(key, out value);
        }
    }

    private sealed class NullValueMemoryCache : IMemoryCache
    {
        public ICacheEntry CreateEntry(object key) => new DummyCacheEntry(key);
        public void Dispose() { }
        public void Remove(object key) { }
        public bool TryGetValue(object key, out object? value)
        {
            value = null;
            return key is string s && s.StartsWith("l1|", StringComparison.Ordinal);
        }

        private sealed class DummyCacheEntry(object key) : ICacheEntry
        {
            public object Key => key;
            public object? Value { get; set; }
            public DateTimeOffset? AbsoluteExpiration { get; set; }
            public TimeSpan? AbsoluteExpirationRelativeToNow { get; set; }
            public TimeSpan? SlidingExpiration { get; set; }
            public IList<IChangeToken> ExpirationTokens { get; } = [];
            public IList<PostEvictionCallbackRegistration> PostEvictionCallbacks { get; } = [];
            public CacheItemPriority Priority { get; set; }
            public long? Size { get; set; }
            public void Dispose() { }
        }
    }

    private sealed class SpyDistributedCache(IDistributedCache inner) : IDistributedCache
    {
        public List<string> KeysRead { get; } = [];
        public byte[]? Get(string key) { lock (KeysRead) { KeysRead.Add(key); } return inner.Get(key); }
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) { lock (KeysRead) { KeysRead.Add(key); } return inner.GetAsync(key, token); }
        public void Refresh(string key) => inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);
        public void Remove(string key) => inner.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => inner.Set(key, value, options);
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => inner.SetAsync(key, value, options, token);
    }

    private sealed class FlippingNullHttpContextAccessor(HttpContext firstContext) : IHttpContextAccessor
    {
        private int _reads;
        public HttpContext? HttpContext
        {
            get => Interlocked.Increment(ref _reads) <= 1 ? firstContext : null;
            set { }
        }
    }

    private sealed class EmptyStringValuesHeaderDictionary(string emptyKey) : HeaderDictionary, IHeaderDictionary
    {
        bool IDictionary<string, StringValues>.TryGetValue(string key, out StringValues value)
        {
            if (string.Equals(key, emptyKey, StringComparison.OrdinalIgnoreCase))
            {
                value = new StringValues(Array.Empty<string>());
                return true;
            }

            return base.TryGetValue(key, out value);
        }
    }

    private sealed class CustomRequestHeadersFeature(IHeaderDictionary headers) : IHttpRequestFeature
    {
        public string Protocol { get; set; } = "HTTP/1.1";
        public string Scheme { get; set; } = "https";
        public string Method { get; set; } = "GET";
        public string PathBase { get; set; } = string.Empty;
        public string Path { get; set; } = "/";
        public string QueryString { get; set; } = string.Empty;
        public string RawTarget { get; set; } = "/";
        public IHeaderDictionary Headers { get; set; } = headers;
        public Stream Body { get; set; } = Stream.Null;
    }

    private sealed class StartedResponseFeature : IHttpResponseFeature
    {
        public int StatusCode { get; set; } = 200;
        public string? ReasonPhrase { get; set; }
        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();
        public Stream Body { get; set; } = Stream.Null;
        public bool HasStarted => true;
        public void OnStarting(Func<object, Task> callback, object state) { }
        public void OnCompleted(Func<object, Task> callback, object state) { }
    }

    private sealed class ThrowOnStatusCodeAfterWriteResponseFeature : IHttpResponseFeature, IDisposable
    {
        private readonly MemoryStream _inner = new();
        private int _statusCode = 200;
        public bool HasStarted { get; private set; }
        public byte[] WrittenBytes => _inner.ToArray();
        public Stream Body { get; set; }

        public ThrowOnStatusCodeAfterWriteResponseFeature()
        {
            Body = new TrackingStream(this, _inner);
        }

        public int StatusCode
        {
            get => _statusCode;
            set
            {
                if (HasStarted)
                {
                    throw new InvalidOperationException("StatusCode cannot be set after body has started.");
                }

                _statusCode = value;
            }
        }

        public string? ReasonPhrase { get; set; }
        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();
        public void OnStarting(Func<object, Task> callback, object state) { }
        public void OnCompleted(Func<object, Task> callback, object state) { }

        public void Dispose()
        {
            Body.Dispose();
            _inner.Dispose();
        }

        private sealed class TrackingStream(ThrowOnStatusCodeAfterWriteResponseFeature owner, MemoryStream inner) : Stream
        {
            public override bool CanRead => inner.CanRead;
            public override bool CanSeek => inner.CanSeek;
            public override bool CanWrite => inner.CanWrite;
            public override long Length => inner.Length;
            public override long Position { get => inner.Position; set => inner.Position = value; }
            public override void Flush() => inner.Flush();
            public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
            public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
            public override void SetLength(long value) => inner.SetLength(value);
            public override void Write(byte[] buffer, int offset, int count)
            {
                owner.HasStarted = true;
                inner.Write(buffer, offset, count);
            }
            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                owner.HasStarted = true;
                return inner.WriteAsync(buffer, cancellationToken);
            }
        }
    }
}
