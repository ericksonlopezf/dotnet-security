// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.IO;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Authentication;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.AspNetCore.Headers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class SecurityHeadersAndApiKeyHardeningTests
{
    private sealed class OutageApiKeyValidator : IApiKeyValidator
    {
        public bool ThrowOutage { get; set; }

        public ValueTask<Result<ApiKey>> ValidateApiKeyAsync(string plaintextApiKey, CancellationToken cancellationToken = default)
        {
            if (ThrowOutage)
            {
                throw new TokenRevocationStoreUnavailableException("Revocation Redis cluster offline");
            }

            if (plaintextApiKey == "valid_m2m_key")
            {
                return ValueTask.FromResult<Result<ApiKey>>(new ApiKey(
                    new ApiKeyId("ohk_live_12345678"),
                    "sp-1",
                    "M2M Client",
                    "ohk_live_1234****",
                    new string('a', 64),
                    DateTimeOffset.UtcNow));
            }

            return ValueTask.FromResult<Result<ApiKey>>(EricksonLopez.Security.Abstractions.Errors.SecurityError.InvalidToken());
        }
    }

    private sealed class SimpleOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class StubSnapshotSource : IPermissionSnapshotSource
    {
        public ValueTask<PermissionSnapshot> ResolveSnapshotAsync(PermissionScopeKey key, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(PermissionSnapshot.Deny);
    }

    [Fact]
    public async Task SecurityHeadersMiddleware_NoStorePrefixesForwardedHttpsAndServerStripping_WorkCorrectly()
    {
        var opts = new SecurityHeadersOptions
        {
            TrustXForwardedProtoForHsts = true,
            RemoveServerFingerprintingHeaders = true
        };
        opts.NoStorePathPrefixes.Add("/api/v1/auth");

        var ctx = new DefaultHttpContext();
        ctx.Request.Scheme = "http";
        ctx.Request.Headers["X-Forwarded-Proto"] = "https";
        ctx.Request.Path = "/api/v1/auth/login";
        ctx.Response.Headers["Server"] = "Kestrel";
        ctx.Response.Headers["X-Powered-By"] = "ASP.NET";

        var middleware = new SecurityHeadersMiddleware(_ => Task.CompletedTask, Options.Create(opts));
        await middleware.InvokeAsync(ctx);

        ctx.Response.Headers.ContainsKey("Strict-Transport-Security").Should().BeTrue();
        ctx.Response.Headers["Cache-Control"].ToString().Should().Be("no-store, no-cache, max-age=0");
        ctx.Response.Headers["Pragma"].ToString().Should().Be("no-cache");
        ctx.Response.Headers.ContainsKey("Server").Should().BeFalse();
        ctx.Response.Headers.ContainsKey("X-Powered-By").Should().BeFalse();

        // Non-matching path, empty path, whitespace prefix entry, and RemoveServerFingerprintingHeaders = false
        var optsKeepServer = new SecurityHeadersOptions
        {
            RemoveServerFingerprintingHeaders = false
        };
        optsKeepServer.NoStorePathPrefixes.Add("   ");
        optsKeepServer.NoStorePathPrefixes.Add("/api/v1/auth");
        var mwKeep = new SecurityHeadersMiddleware(_ => Task.CompletedTask, Options.Create(optsKeepServer));

        var catalogCtx = new DefaultHttpContext();
        catalogCtx.Request.Path = "/api/v1/catalog";
        catalogCtx.Response.Headers["Server"] = "Kestrel";
        await mwKeep.InvokeAsync(catalogCtx);
        catalogCtx.Response.Headers.ContainsKey("Cache-Control").Should().BeFalse();
        catalogCtx.Response.Headers["Server"].ToString().Should().Be("Kestrel");

        var emptyPathCtx = new DefaultHttpContext();
        await mwKeep.InvokeAsync(emptyPathCtx);
        emptyPathCtx.Response.Headers.ContainsKey("Cache-Control").Should().BeFalse();
    }

    [Fact]
    public async Task ApiKeyAuthenticationHandler_PathScopedHeaderAndProblemDetails401And503_EnforcedCorrectly()
    {
        var options = new ApiKeyAuthenticationOptions
        {
            HeaderName = "X-Api-Key",
            RequireApiKey = false,
            UseProblemDetailsResponses = true,
            RetryAfterSeconds = 7
        };
        options.AllowedHeaderPathPrefixes.Add("/api/v1/integrations");

        var validator = new OutageApiKeyValidator();
        var scheme = new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler));

        // 1. X-Api-Key on non-allowed path is ignored -> NoResult (when RequireApiKey == false)
        var disallowedPathCtx = new DefaultHttpContext();
        disallowedPathCtx.Request.Path = "/api/v1/sales";
        disallowedPathCtx.Request.Headers["X-Api-Key"] = "valid_m2m_key";
        var handler1 = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(options), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handler1.InitializeAsync(scheme, disallowedPathCtx);
        (await handler1.AuthenticateAsync()).None.Should().BeTrue();

        // 2. Authorization: ApiKey <token> works on ANY path
        disallowedPathCtx.Request.Headers["Authorization"] = "ApiKey valid_m2m_key";
        var handler2 = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(options), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handler2.InitializeAsync(scheme, disallowedPathCtx);
        (await handler2.AuthenticateAsync()).Succeeded.Should().BeTrue();

        // 3. X-Api-Key on allowed path works; Challenge with UseProblemDetailsResponses writes 401 JSON
        var challenge401Ctx = new DefaultHttpContext();
        challenge401Ctx.Response.Body = new MemoryStream();
        challenge401Ctx.Request.Path = "/api/v1/integrations/sync";
        var handler3 = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(options), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handler3.InitializeAsync(scheme, challenge401Ctx);
        await handler3.ChallengeAsync(null);
        challenge401Ctx.Response.StatusCode.Should().Be(401);
        challenge401Ctx.Response.ContentType.Should().Be("application/problem+json");
        challenge401Ctx.Response.Body.Position = 0;
        using (var doc401 = await JsonDocument.ParseAsync(challenge401Ctx.Response.Body))
        {
            doc401.RootElement.GetProperty("code").GetString().Should().Be(AuthorizationFailureConstants.InvalidApiKey);
        }

        // 4. Revocation store outage during authentication sets flag and Challenge writes 503 JSON + Retry-After: 7
        validator.ThrowOutage = true;
        var outageCtx = new DefaultHttpContext();
        outageCtx.Response.Body = new MemoryStream();
        outageCtx.Request.Path = "/api/v1/integrations/sync";
        outageCtx.Request.Headers["X-Api-Key"] = "valid_m2m_key";
        var handler4 = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(options), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handler4.InitializeAsync(scheme, outageCtx);
        var outageAuth = await handler4.AuthenticateAsync();
        outageAuth.Succeeded.Should().BeFalse();

        await handler4.ChallengeAsync(null);
        outageCtx.Response.StatusCode.Should().Be(503);
        outageCtx.Response.Headers["Retry-After"].ToString().Should().Be("7");

        // 5. Challenge when already started, RetryAfterSeconds <= 0 with empty path, UseProblemDetailsResponses = false, and empty path on AllowedHeaderPathPrefixes
        var startedChallengeCtx = new DefaultHttpContext();
        startedChallengeCtx.Features.Set<Microsoft.AspNetCore.Http.Features.IHttpResponseFeature>(
            new SafeMultiSchemeHandledResponseStub { HasStarted = true, StatusCode = 202 });
        var handlerStarted = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(options), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handlerStarted.InitializeAsync(scheme, startedChallengeCtx);
        await handlerStarted.ChallengeAsync(null);
        startedChallengeCtx.Response.StatusCode.Should().Be(202);

        var fallbackOptions = new ApiKeyAuthenticationOptions
        {
            RetryAfterSeconds = 0,
            UseProblemDetailsResponses = false
        };
        fallbackOptions.AllowedHeaderPathPrefixes.Add("   ");
        fallbackOptions.AllowedHeaderPathPrefixes.Add("/api/v1/integrations");

        // Empty path with AllowedHeaderPathPrefixes ignores header -> fails when RequireApiKey=true; Challenge with UseProblemDetailsResponses=false -> plain 401
        validator.ThrowOutage = false;
        var emptyPathApiCtx = new DefaultHttpContext();
        emptyPathApiCtx.Request.Headers["X-Api-Key"] = "valid_m2m_key";
        var handlerFallback = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(fallbackOptions), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handlerFallback.InitializeAsync(scheme, emptyPathApiCtx);
        (await handlerFallback.AuthenticateAsync()).Succeeded.Should().BeFalse();
        await handlerFallback.ChallengeAsync(null);
        emptyPathApiCtx.Response.StatusCode.Should().Be(401);

        // Outage with RetryAfterSeconds=0 and empty path -> 503 with Retry-After=5 and instance="/"
        var outageEmptyPathCtx = new DefaultHttpContext();
        outageEmptyPathCtx.Response.Body = new MemoryStream();
        outageEmptyPathCtx.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
        var handlerFallback503 = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(fallbackOptions), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handlerFallback503.InitializeAsync(scheme, outageEmptyPathCtx);
        await handlerFallback503.ChallengeAsync(null);
        outageEmptyPathCtx.Response.StatusCode.Should().Be(503);
        outageEmptyPathCtx.Response.Headers["Retry-After"].ToString().Should().Be("5");

        // UseProblemDetailsResponses = true with empty path -> 401 with instance="/"
        var problem401EmptyPathCtx = new DefaultHttpContext();
        problem401EmptyPathCtx.Response.Body = new MemoryStream();
        var handlerProblemEmpty = new ApiKeyAuthenticationHandler(new SimpleOptionsMonitor<ApiKeyAuthenticationOptions>(options), NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        await handlerProblemEmpty.InitializeAsync(scheme, problem401EmptyPathCtx);
        await handlerProblemEmpty.ChallengeAsync(null);
        problem401EmptyPathCtx.Response.StatusCode.Should().Be(401);
    }

    private sealed class SafeMultiSchemeHandledResponseStub : Microsoft.AspNetCore.Http.Features.IHttpResponseFeature
    {
        public int StatusCode { get; set; } = 200;
        public string? ReasonPhrase { get; set; }
        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();
        public Stream Body { get; set; } = new MemoryStream();
        public bool HasStarted { get; set; }
        public void OnStarting(Func<object, Task> callback, object state) { }
        public void OnCompleted(Func<object, Task> callback, object state) { }
    }

    [Fact]
    public void AspNetCoreSecurityExtensions_NewZeroTrustRevocationAndCacheRegistrations_ResolveCleanly()
    {
        Assert.Throws<ArgumentNullException>(() => AspNetCoreSecurityExtensions.AddZeroTrustMultiPlaneAuthorization(null!));
        Assert.Throws<ArgumentNullException>(() => AspNetCoreSecurityExtensions.AddFailClosedTokenDenyList(null!));
        Assert.Throws<ArgumentNullException>(() => AspNetCoreSecurityExtensions.AddGenerationalPermissionCache(null!));
        Assert.Throws<ArgumentNullException>(() => AspNetCoreSecurityExtensions.AddGenerationalPermissionCache<StubSnapshotSource>(null!));

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDistributedMemoryCache();
        services.AddZeroTrustMultiPlaneAuthorization(opt => opt.RetryAfterSeconds = 9);
        services.AddFailClosedTokenDenyList();
        services.AddGenerationalPermissionCache<StubSnapshotSource>(opt => opt.L1Ttl = TimeSpan.FromSeconds(10));

        // Also invoke overloads without configuration callbacks (null delegates)
        var minimalServices = new ServiceCollection();
        minimalServices.AddZeroTrustMultiPlaneAuthorization();
        minimalServices.AddGenerationalPermissionCache();

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        scope.ServiceProvider.GetServices<IAuthorizationHandler>().Should().HaveCount(3);
        provider.GetRequiredService<IAuthorizationMiddlewareResultHandler>().Should().BeOfType<SafeMultiSchemeAuthorizationResultHandler>();
        provider.GetRequiredService<ITokenDenyList>().Should().NotBeNull();
        scope.ServiceProvider.GetRequiredService<IGenerationalPermissionCache>().Should().NotBeNull();
    }
}
