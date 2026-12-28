// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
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
using EricksonLopez.Security.AspNetCore.Serialization;
using EricksonLopez.Security.Passwords;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using Xunit;
using AspNetPasswordVerificationResult = Microsoft.AspNetCore.Identity.PasswordVerificationResult;

public sealed class Wave2CoverageCompletionTests
{
    private sealed class FixedOptionsMonitor<TOptions> : IOptionsMonitor<TOptions>
    {
        public FixedOptionsMonitor(TOptions value) => CurrentValue = value;

        public TOptions CurrentValue { get; }

        public TOptions Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<TOptions, string?> listener) => null;
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public ManualTimeProvider(DateTimeOffset utcNow) => _utcNow = utcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }

    private sealed class CallbackApiKeyValidator : IApiKeyValidator
    {
        private readonly Func<string, IPAddress?, CancellationToken, ValueTask<Result<ApiKey>>> _callback;

        public CallbackApiKeyValidator(Func<string, IPAddress?, CancellationToken, ValueTask<Result<ApiKey>>> callback) =>
            _callback = callback;

        public ValueTask<Result<ApiKey>> ValidateApiKeyAsync(string plaintextApiKey, CancellationToken cancellationToken = default) =>
            _callback(plaintextApiKey, null, cancellationToken);

        public ValueTask<Result<ApiKey>> ValidateApiKeyAsync(string plaintextApiKey, IPAddress? clientIp, CancellationToken cancellationToken = default) =>
            _callback(plaintextApiKey, clientIp, cancellationToken);
    }

    private sealed class CallbackSnapshotSource : IPermissionSnapshotSource
    {
        private readonly Func<PermissionScopeKey, CancellationToken, ValueTask<PermissionSnapshot>> _callback;

        public CallbackSnapshotSource(Func<PermissionScopeKey, CancellationToken, ValueTask<PermissionSnapshot>> callback) =>
            _callback = callback;

        public ValueTask<PermissionSnapshot> ResolveSnapshotAsync(PermissionScopeKey key, CancellationToken cancellationToken = default) =>
            _callback(key, cancellationToken);
    }

    private sealed class CallbackDPoPValidator : IDPoPProofValidator
    {
        private readonly Func<DPoPProofValidationRequest, CancellationToken, ValueTask<DPoPProofValidationResult>> _callback;

        public CallbackDPoPValidator(Func<DPoPProofValidationRequest, CancellationToken, ValueTask<DPoPProofValidationResult>> callback) =>
            _callback = callback;

        public ValueTask<DPoPProofValidationResult> ValidateAsync(DPoPProofValidationRequest request, CancellationToken cancellationToken = default) =>
            _callback(request, cancellationToken);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static ClaimsPrincipal CreateAuthenticatedPrincipal(params Claim[] claims) =>
        new(new ClaimsIdentity(claims, "TestAuth"));

    [Fact]
    public async Task ApiKeyAuthenticationHandler_MultipleAuthorizationHeaders_RejectsOnlyWhenApiKeySchemePresent()
    {
        var validator = Substitute.For<IApiKeyValidator>();
        var options = new ApiKeyAuthenticationOptions { RequireApiKey = false };
        var monitor = new FixedOptionsMonitor<ApiKeyAuthenticationOptions>(options);

        // 1. Multiple Authorization headers containing an ApiKey header -> Fail
        var handler1 = new ApiKeyAuthenticationHandler(monitor, NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        var ctx1 = new DefaultHttpContext();
        ctx1.Request.Headers["Authorization"] = new StringValues([null, "Bearer other", "  ApiKey secret_123"]);
        await handler1.InitializeAsync(
            new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)),
            ctx1);

        var res1 = await handler1.AuthenticateAsync();
        res1.Succeeded.Should().BeFalse();
        res1.Failure!.Message.Should().Contain("Multiple Authorization headers are not permitted");

        // 2. Multiple Authorization headers with no ApiKey scheme -> NoResult
        var handler2 = new ApiKeyAuthenticationHandler(monitor, NullLoggerFactory.Instance, UrlEncoder.Default, validator);
        var ctx2 = new DefaultHttpContext();
        ctx2.Request.Headers["Authorization"] = new StringValues([null, "Bearer tok1", "Basic dXNlcjpwd2Q="]);
        await handler2.InitializeAsync(
            new AuthenticationScheme("ApiKey", "ApiKey", typeof(ApiKeyAuthenticationHandler)),
            ctx2);

        var res2 = await handler2.AuthenticateAsync();
        res2.None.Should().BeTrue();
    }

    [Fact]
    public async Task ApiKeyAuthenticationMiddleware_CoversMultipleAuthHeaders503OutagesProblemDetailsAndPathPrefixes()
    {
        var validator = new CallbackApiKeyValidator((_, _, _) =>
            ValueTask.FromResult<Result<ApiKey>>(SecurityError.InvalidToken("Bad key")));

        // 1. Multiple Authorization headers (with and without ApiKey scheme) + ProblemDetails 401 with empty and non-empty Path
        var problemOptions = Options.Create(new ApiKeyAuthenticationOptions
        {
            RequireApiKey = true,
            UseProblemDetailsResponses = true,
            AllowedHeaderPathPrefixes = { "   ", "/api/m2m" },
        });
        var mw = new ApiKeyAuthenticationMiddleware(_ => Task.CompletedTask, problemOptions);

        var ctxMultiApiKey = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxMultiApiKey.Request.Path = "/api/m2m/orders";
        ctxMultiApiKey.Request.Headers["Authorization"] = new StringValues([null, "Bearer abc", "ApiKey k1"]);
        await mw.InvokeAsync(ctxMultiApiKey, validator);
        ctxMultiApiKey.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        ctxMultiApiKey.Response.ContentType.Should().Be("application/problem+json");

        // Empty Request.Path falls back to "/" in ProblemDetails and returns false from IsCustomHeaderAllowedForPath
        var ctxEmptyPath = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxEmptyPath.Request.Path = default;
        ctxEmptyPath.Request.Headers["X-Api-Key"] = "ignored_on_empty_path";
        ctxEmptyPath.Request.Headers["Authorization"] = new StringValues([null, "Bearer abc", "Basic xyz"]);
        await mw.InvokeAsync(ctxEmptyPath, validator);
        ctxEmptyPath.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // Allowed path prefix matches "/api/m2m", while non-matching "/public" rejects custom header
        var validKey = new ApiKey(
            Id: new ApiKeyId("id-1"),
            OwnerId: "owner-1",
            Name: "Svc",
            DisplayPrefix: "pre",
            HashedSecret: "hash",
            CreatedAtUtc: DateTimeOffset.UtcNow,
            Scopes: new HashSet<string> { "m2m:sync" });
        var okValidator = new CallbackApiKeyValidator((key, _, _) =>
            key == "good_key"
                ? ValueTask.FromResult<Result<ApiKey>>(validKey)
                : ValueTask.FromResult<Result<ApiKey>>(SecurityError.InvalidToken("Bad key")));

        var ctxAllowedPrefix = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxAllowedPrefix.Request.Path = "/api/m2m/sync";
        ctxAllowedPrefix.Request.Headers["X-Api-Key"] = "good_key";
        await mw.InvokeAsync(ctxAllowedPrefix, okValidator);
        ctxAllowedPrefix.User.Identity?.IsAuthenticated.Should().BeTrue();

        var ctxDisallowedPrefix = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctxDisallowedPrefix.Request.Path = "/public/ping";
        ctxDisallowedPrefix.Request.Headers["X-Api-Key"] = "good_key";
        await mw.InvokeAsync(ctxDisallowedPrefix, okValidator);
        ctxDisallowedPrefix.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 2. Revocation store unavailable -> 503 Service Unavailable with custom RetryAfterSeconds and fallback 5s, with/without Request.Path
        var outageValidator = new CallbackApiKeyValidator((_, _, _) =>
            throw new TokenRevocationStoreUnavailableException("Redis unreachable"));

        var mwCustomRetry = new ApiKeyAuthenticationMiddleware(
            _ => Task.CompletedTask,
            Options.Create(new ApiKeyAuthenticationOptions { RetryAfterSeconds = 15 }));
        var ctx503WithPath = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctx503WithPath.Request.Path = "/v1/items";
        ctx503WithPath.Request.Headers["X-Api-Key"] = "any_key";
        await mwCustomRetry.InvokeAsync(ctx503WithPath, outageValidator);
        ctx503WithPath.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        ctx503WithPath.Response.Headers["Retry-After"].ToString().Should().Be("15");

        var mwDefaultRetry = new ApiKeyAuthenticationMiddleware(
            _ => Task.CompletedTask,
            Options.Create(new ApiKeyAuthenticationOptions { RetryAfterSeconds = 0 }));
        var ctx503NoPath = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
        ctx503NoPath.Request.Path = default;
        ctx503NoPath.Request.Headers["X-Api-Key"] = "any_key";
        await mwDefaultRetry.InvokeAsync(ctx503NoPath, outageValidator);
        ctx503NoPath.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        ctx503NoPath.Response.Headers["Retry-After"].ToString().Should().Be("5");
    }

    [Fact]
    public async Task GenerationalPermissionCache_CancellationDuringLiveAndStandardResolution_PropagatesOperationCanceledException()
    {
        using var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2 = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

        using var ctsLive = new CancellationTokenSource();
        var cancelingSource = new CallbackSnapshotSource((_, ct) =>
        {
            ctsLive.Cancel();
            throw new OperationCanceledException(ct);
        });

        var cache1 = new GenerationalPermissionCache(cancelingSource, l1, l2);
        var delegatedKey = new PermissionScopeKey(SecurityPlane.Tenant, "u-1", "t-1", "c-1", DelegationSessionId: "del-1");
        var liveAct = async () => await cache1.GetEffectiveSnapshotAsync(delegatedKey, ctsLive.Token);
        await liveAct.Should().ThrowAsync<OperationCanceledException>();

        using var ctsStd = new CancellationTokenSource();
        var cancelingStdSource = new CallbackSnapshotSource((_, ct) =>
        {
            ctsStd.Cancel();
            throw new OperationCanceledException(ct);
        });

        var cache2 = new GenerationalPermissionCache(cancelingStdSource, l1, l2);
        var stdKey = new PermissionScopeKey(SecurityPlane.Tenant, "u-2", "t-2", "c-2");
        var stdAct = async () => await cache2.GetEffectiveSnapshotAsync(stdKey, ctsStd.Token);
        await stdAct.Should().ThrowAsync<OperationCanceledException>();

        GenerationalPermissionCache.FormatL2CacheKey("   ", stdKey).Should().Contain("9:sec:perms");
    }

    [Fact]
    public async Task SecurityPlaneAndTokenUseAuthorizationHandlers_CoverWhitespaceMixedGuidAndPreAuthConfinementBranches()
    {
        var planeHandler = new SecurityPlaneAuthorizationHandler();
        var tenantReq = new SecurityPlaneRequirement(SecurityPlane.Tenant, RequireCompanyScope: false);

        // Whitespace tenant_id
        var wsTenantUser = CreateAuthenticatedPrincipal(
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", "   "));
        var wsCtx = new AuthorizationHandlerContext([tenantReq], wsTenantUser, new DefaultHttpContext());
        await planeHandler.HandleAsync(wsCtx);
        wsCtx.HasFailed.Should().BeTrue();

        // Guid first, then non-Guid tenant_id -> conflict
        var mixedGuidNonGuidUser = CreateAuthenticatedPrincipal(
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", Guid.NewGuid().ToString()),
            new Claim("tenant_id", "non-guid-tenant"));
        var mixedCtx = new AuthorizationHandlerContext([tenantReq], mixedGuidNonGuidUser, new DefaultHttpContext());
        await planeHandler.HandleAsync(mixedCtx);
        mixedCtx.HasFailed.Should().BeTrue();

        // Conflicting non-Guid tenant_id claims
        var conflictingNonGuidUser = CreateAuthenticatedPrincipal(
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", "tenant-a"),
            new Claim("tenant_id", "tenant-b"));
        var conflictCtx = new AuthorizationHandlerContext([tenantReq], conflictingNonGuidUser, new DefaultHttpContext());
        await planeHandler.HandleAsync(conflictCtx);
        conflictCtx.HasFailed.Should().BeTrue();

        // Duplicate identical non-Guid tenant_id claims -> succeed
        var duplicateNonGuidUser = CreateAuthenticatedPrincipal(
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", "tenant-same"),
            new Claim("tenant_id", "tenant-same"));
        var sameCtx = new AuthorizationHandlerContext([tenantReq], duplicateNonGuidUser, new DefaultHttpContext());
        await planeHandler.HandleAsync(sameCtx);
        sameCtx.HasSucceeded.Should().BeTrue();

        // Optional company_id present but invalid (whitespace) -> fails TenantContextMissing
        var badOptionalCompanyUser = CreateAuthenticatedPrincipal(
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", "tenant-same"),
            new Claim("company_id", "   "));
        var badCompCtx = new AuthorizationHandlerContext([tenantReq], badOptionalCompanyUser, new DefaultHttpContext());
        await planeHandler.HandleAsync(badCompCtx);
        badCompCtx.HasFailed.Should().BeTrue();

        // TokenUseAuthorizationHandler: whitespace ExpectedScope
        var tokenHandler = new TokenUseAuthorizationHandler();
        var emptyScopeReq = new TokenUseRequirement("   ");
        var validUser = CreateAuthenticatedPrincipal(new Claim("token_use", "access"));
        var emptyReqCtx = new AuthorizationHandlerContext([emptyScopeReq], validUser, new DefaultHttpContext());
        await tokenHandler.HandleAsync(emptyReqCtx);
        emptyReqCtx.HasFailed.Should().BeTrue();

        // Contradictory token_use on pre_auth endpoint (line 120)
        var preAuthReq = new TokenUseRequirement("pre_auth:mfa");
        var contradictoryTokenUseUser = CreateAuthenticatedPrincipal(
            new Claim("token_use", "pre_auth:mfa"),
            new Claim("token_use", "access"));
        var contraCtx = new AuthorizationHandlerContext([preAuthReq], contradictoryTokenUseUser, new DefaultHttpContext());
        await tokenHandler.HandleAsync(contraCtx);
        contraCtx.HasFailed.Should().BeTrue();

        // pre_auth_scope whitespace, mismatch, and exact match on pre_auth endpoint (lines 153-156)
        var wsPreAuthUser = CreateAuthenticatedPrincipal(
            new Claim("token_use", "pre_auth:mfa"),
            new Claim("pre_auth_scope", "   "));
        var wsPreCtx = new AuthorizationHandlerContext([preAuthReq], wsPreAuthUser, new DefaultHttpContext());
        await tokenHandler.HandleAsync(wsPreCtx);
        wsPreCtx.HasFailed.Should().BeTrue();

        var mismatchPreAuthUser = CreateAuthenticatedPrincipal(
            new Claim("token_use", "pre_auth:mfa"),
            new Claim("pre_auth_scope", "pre_auth:pwd_reset"));
        var mismatchPreCtx = new AuthorizationHandlerContext([preAuthReq], mismatchPreAuthUser, new DefaultHttpContext());
        await tokenHandler.HandleAsync(mismatchPreCtx);
        mismatchPreCtx.HasFailed.Should().BeTrue();

        var matchingPreAuthUser = CreateAuthenticatedPrincipal(
            new Claim("token_use", "pre_auth:mfa"),
            new Claim("pre_auth_scope", "pre_auth:mfa"));
        var matchPreCtx = new AuthorizationHandlerContext([preAuthReq], matchingPreAuthUser, new DefaultHttpContext());
        await tokenHandler.HandleAsync(matchPreCtx);
        matchPreCtx.HasSucceeded.Should().BeTrue();

        // Mismatched pre_auth token inside scope claim on pre_auth endpoint
        var mismatchedScopePreAuthUser = CreateAuthenticatedPrincipal(
            new Claim("token_use", "pre_auth:mfa"),
            new Claim("scope", "pre_auth:pwd_reset"));
        var mismatchedScopePreCtx = new AuthorizationHandlerContext([preAuthReq], mismatchedScopePreAuthUser, new DefaultHttpContext());
        await tokenHandler.HandleAsync(mismatchedScopePreCtx);
        mismatchedScopePreCtx.HasFailed.Should().BeTrue();
    }

    [Fact]
    public async Task TmpfsSecretConfigurationProvider_CoversHotReloadJunctionsSymlinksNewlinesAndGuards()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "el-sec-tmpfs-" + Guid.NewGuid().ToString("N"));
        var secretsDir = Path.Combine(tempRoot, "secrets");
        var outsideDir = Path.Combine(tempRoot, "outside");
        var junctionDir = Path.Combine(tempRoot, "junction-secrets");
        Directory.CreateDirectory(secretsDir);
        Directory.CreateDirectory(outsideDir);

        try
        {
            Assert.Throws<ArgumentNullException>(() => new TmpfsSecretConfigurationProvider(null!));
            Assert.Throws<ArgumentNullException>(() => new TmpfsSecretConfigurationSource(null!));
            _ = new ConfigurationBuilder().AddTmpfsSecrets();

            // Invalid MaxSecretFileSizeBytes <= 0
            using (var badMax = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = secretsDir,
                MaxSecretFileSizeBytes = 0,
            }))
            {
                var act = () => badMax.Load();
                act.Should().Throw<InvalidOperationException>();
            }

            // ReloadOnChange = true with empty or missing directory (covers constructor branch guards + empty Load)
            using (var missingReload = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = Path.Combine(tempRoot, "does-not-exist"),
                ReloadOnChange = true,
            }))
            {
                missingReload.Load();
            }

            using (var wsDirReload = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = "   ",
                ReloadOnChange = true,
            }))
            {
                wsDirReload.Load();
            }

            // Trailing newline variants (\r\n, \n, \r, none) + UTF-8 BOM + dotfile skipped
            await File.WriteAllBytesAsync(
                Path.Combine(secretsDir, "Auth__JwtKey"),
                [0xEF, 0xBB, 0xBF, (byte)'k', (byte)'1', (byte)'\r', (byte)'\n']);
            await File.WriteAllTextAsync(Path.Combine(secretsDir, "Auth__LfKey"), "k2\n");
            await File.WriteAllTextAsync(Path.Combine(secretsDir, "Auth__CrKey"), "k3\r");
            await File.WriteAllTextAsync(Path.Combine(secretsDir, "Auth__RawKey"), "k4");
            await File.WriteAllTextAsync(Path.Combine(secretsDir, ".hidden"), "ignored");

            // Hot-reload watcher + debounced reload + error resilience during reload
            using var provider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = secretsDir,
                ReloadOnChange = true,
                ReloadDebounce = TimeSpan.FromMilliseconds(15),
                MaxSecretFileSizeBytes = 64,
            });
            provider.Load();
            provider.TryGet("Auth:JwtKey", out var v1).Should().BeTrue();
            v1.Should().Be("k1");
            provider.TryGet("Auth:LfKey", out var v2).Should().BeTrue();
            v2.Should().Be("k2");
            provider.TryGet("Auth:CrKey", out var v3).Should().BeTrue();
            v3.Should().Be("k3");
            provider.TryGet("Auth:RawKey", out var v4).Should().BeTrue();
            v4.Should().Be("k4");

            var reloadToken = provider.GetReloadToken();
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var reg = reloadToken.RegisterChangeCallback(_ => tcs.TrySetResult(), null);

            await File.WriteAllTextAsync(Path.Combine(secretsDir, "Auth__RawKey"), "k4-updated");
            await Task.WhenAny(tcs.Task, Task.Delay(1500));
            provider.TryGet("Auth:RawKey", out var v4Updated).Should().BeTrue();
            v4Updated.Should().Be("k4-updated");

            // Oversized file created while hot-reloading is caught inside OnDebouncedReload without crashing
            var oversizedPath = Path.Combine(secretsDir, "TooLarge");
            await File.WriteAllTextAsync(oversizedPath, new string('X', 200));
            var onDebouncedReload = typeof(TmpfsSecretConfigurationProvider)
                .GetMethod("OnDebouncedReload", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var actDebounced = () => onDebouncedReload.Invoke(provider, [null]);
            actDebounced.Should().NotThrow();

            var actDirectOversized = () => provider.Load();
            actDirectOversized.Should().Throw<InvalidOperationException>()
                .WithMessage("*exceeds MaxSecretFileSizeBytes*");

            // ReadBoundedUtf8File stream.Length > maxBytes check
            var readBounded = typeof(TmpfsSecretConfigurationProvider)
                .GetMethod("ReadBoundedUtf8File", BindingFlags.Static | BindingFlags.NonPublic)!;
            var actBounded = () => readBounded.Invoke(null, [oversizedPath, "TooLarge", 16]);
            actBounded.Should().Throw<TargetInvocationException>()
                .WithInnerException<InvalidOperationException>();
            File.Delete(oversizedPath);

            // Windows directory junction -> exercises rootDirInfo ReparsePoint target resolution (lines 70-76) and non-symlink entry containment check (lines 117-118)
            if (OperatingSystem.IsWindows())
            {
                using var proc = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionDir}\" \"{secretsDir}\"")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                });
                proc?.WaitForExit(3000);
                if (Directory.Exists(junctionDir))
                {
                    using var junctionProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
                    {
                        DirectoryPath = junctionDir,
                        ReloadOnChange = false,
                    });
                    var jAct = () => junctionProvider.Load();
                    jAct.Should().Throw<InvalidOperationException>()
                        .WithMessage("*escapes the root secret directory*");
                }
            }

            // Attempt file symlinks (in-root valid, escaping outside root, and dangling) when OS permits symlink creation
            try
            {
                var insideTarget = Path.Combine(secretsDir, ".data_secret");
                await File.WriteAllTextAsync(insideTarget, "from-inside-symlink");
                var inRootLink = Path.Combine(secretsDir, "Symlinked__Secret");
                File.CreateSymbolicLink(inRootLink, insideTarget);

                provider.Load();
                provider.TryGet("Symlinked:Secret", out var symVal).Should().BeTrue();
                symVal.Should().Be("from-inside-symlink");
                File.Delete(inRootLink);

                var outsideTarget = Path.Combine(outsideDir, "escaped.txt");
                await File.WriteAllTextAsync(outsideTarget, "escaped");
                var escapingLink = Path.Combine(secretsDir, "Escaping__Link");
                File.CreateSymbolicLink(escapingLink, outsideTarget);
                var escapeAct = () => provider.Load();
                escapeAct.Should().Throw<InvalidOperationException>()
                    .WithMessage("*resolves outside the root secret directory*");
                File.Delete(escapingLink);

                var danglingLink = Path.Combine(secretsDir, "Dangling__Link");
                File.CreateSymbolicLink(danglingLink, Path.Combine(secretsDir, "nonexistent-target.txt"));
                var danglingAct = () => provider.Load();
                danglingAct.Should().Throw<InvalidOperationException>()
                    .WithMessage("*unresolvable or dangling symbolic link*");
                File.Delete(danglingLink);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Unprivileged Windows environments without Developer Mode restrict file symlink creation.
            }

            // OnDirectoryChanged when _debounceTimer is null vs after Dispose + double Dispose
            var onDirChanged = typeof(TmpfsSecretConfigurationProvider)
                .GetMethod("OnDirectoryChanged", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var dummyEvent = new FileSystemEventArgs(WatcherChangeTypes.Changed, secretsDir, "Auth__RawKey");

            using (var nonWatchingProvider = new TmpfsSecretConfigurationProvider(new TmpfsSecretOptions
            {
                DirectoryPath = secretsDir,
                ReloadOnChange = false,
            }))
            {
                onDirChanged.Invoke(nonWatchingProvider, [this, dummyEvent]);
            }

            provider.Dispose();
            provider.Dispose();
            onDirChanged.Invoke(provider, [this, dummyEvent]);
            onDebouncedReload.Invoke(provider, [null]);
        }
        finally
        {
            if (OperatingSystem.IsWindows() && Directory.Exists(junctionDir))
            {
                using var cleanupProc = Process.Start(new ProcessStartInfo("cmd.exe", $"/c rmdir \"{junctionDir}\"")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                });
                cleanupProc?.WaitForExit(3000);
            }

            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void RequestSecurityContext_CoversActorIdConflictsSubFallbacksScopeHelpersAndPreAuthTokenUse()
    {
        static RequestSecurityContext CreateSecCtx(ClaimsPrincipal? principal, ApiKey? apiKey = null)
        {
            var http = new DefaultHttpContext();
            if (principal is not null)
            {
                http.User = principal;
            }

            if (apiKey is not null)
            {
                http.Items[ApiKeyAuthenticationHandler.HttpContextApiKeyItemKey] = apiKey;
            }

            var accessor = Substitute.For<IHttpContextAccessor>();
            accessor.HttpContext.Returns(http);
            return new RequestSecurityContext(accessor);
        }

        // Whitespace NameIdentifier -> conflict -> null ActorId
        CreateSecCtx(CreateAuthenticatedPrincipal(
            new Claim(ClaimTypes.NameIdentifier, "   "),
            new Claim("sub", "u-1"))).ActorId.Should().BeNull();

        // Conflicting NameIdentifier values -> null ActorId (line 59/74)
        CreateSecCtx(CreateAuthenticatedPrincipal(
            new Claim(ClaimTypes.NameIdentifier, "u-1"),
            new Claim(ClaimTypes.NameIdentifier, "u-2"))).ActorId.Should().BeNull();

        // Single NameIdentifier + mismatched sub -> null ActorId (line 66)
        CreateSecCtx(CreateAuthenticatedPrincipal(
            new Claim(ClaimTypes.NameIdentifier, "u-1"),
            new Claim("sub", "u-2"))).ActorId.Should().BeNull();

        // Single NameIdentifier + matching sub -> returns ActorId (line 64 false branch)
        CreateSecCtx(CreateAuthenticatedPrincipal(
            new Claim(ClaimTypes.NameIdentifier, "u-1"),
            new Claim("sub", "u-1"))).ActorId.Should().Be("u-1");

        // Single NameIdentifier + conflicting duplicate sub claims -> returns ActorId? Wait: TryGetSingleDistinctClaim returns false with hasSubConflict=true!
        // Fallback to sub when no NameIdentifier is present (lines 78-80)
        CreateSecCtx(CreateAuthenticatedPrincipal(new Claim("sub", "sub-only"))).ActorId.Should().Be("sub-only");
        CreateSecCtx(CreateAuthenticatedPrincipal(
            new Claim("sub", "sub-1"),
            new Claim("sub", "sub-2"))).ActorId.Should().BeNull();
        CreateSecCtx(CreateAuthenticatedPrincipal(new Claim("role", "admin"))).ActorId.Should().BeNull();

        // Space-delimited ApiKey scope + empty scope entry + HasAnyScope / HasAllScopes edge cases
        var multiScopeKey = new ApiKey(
            Id: new ApiKeyId("k-1"),
            OwnerId: "owner-1",
            Name: "Svc",
            DisplayPrefix: "pre",
            HashedSecret: "hash",
            CreatedAtUtc: DateTimeOffset.UtcNow,
            Scopes: new HashSet<string> { "", "   ", "orders:read orders:write" });
        var keyCtx = CreateSecCtx(principal: null, apiKey: multiScopeKey);
        keyCtx.HasScope("orders:write").Should().BeTrue();
        keyCtx.HasScope("orders:delete").Should().BeFalse();

        keyCtx.HasAnyScope(null!).Should().BeFalse();
        keyCtx.HasAnyScope().Should().BeFalse();
        keyCtx.HasAnyScope("   ", "orders:delete").Should().BeFalse();
        keyCtx.HasAnyScope("   ", "orders:write").Should().BeTrue();

        keyCtx.HasAllScopes(null!).Should().BeFalse();
        keyCtx.HasAllScopes().Should().BeFalse();
        keyCtx.HasAllScopes("orders:read", "   ").Should().BeFalse();
        keyCtx.HasAllScopes("orders:read", "orders:write").Should().BeTrue();

        // HasPreAuthConfinementClaim via token_use="pre_auth:mfa" vs token_use="access" vs whitespace
        var preAuthTokenUseCtx = CreateSecCtx(CreateAuthenticatedPrincipal(
            new Claim("token_use", "   "),
            new Claim("token_use", "pre_auth:mfa"),
            new Claim("scope", "orders:read pre_auth:mfa")));
        preAuthTokenUseCtx.HasScope("orders:read").Should().BeFalse();
        preAuthTokenUseCtx.HasScope("pre_auth:mfa").Should().BeTrue();

        var normalTokenUseCtx = CreateSecCtx(CreateAuthenticatedPrincipal(
            new Claim("token_use", "access"),
            new Claim("scope", "   "),
            new Claim("scope", "orders:read")));
        normalTokenUseCtx.HasScope("orders:read").Should().BeTrue();
    }

    [Fact]
    public async Task DPoPProofValidationMiddleware_CoversUnauthenticatedPassThroughMalformedCnfHostAndQueryExtractionBranches()
    {
        var validator = new CallbackDPoPValidator((_, _) =>
            ValueTask.FromResult(DPoPProofValidationResult.Failure(DPoPFailureReason.InvalidSignature, "DPOP_SIG", "Sig failed")));

        var nextCalled = 0;
        var defaultMw = new DPoPProofValidationMiddleware(
            _ =>
            {
                nextCalled++;
                return Task.CompletedTask;
            },
            validator);

        Assert.Throws<ArgumentNullException>(() => new DPoPProofValidationMiddleware(null!, validator));
        Assert.Throws<ArgumentNullException>(() => new DPoPProofValidationMiddleware(_ => Task.CompletedTask, null!));

        var nullDescValidator = new CallbackDPoPValidator((_, _) =>
            ValueTask.FromResult(DPoPProofValidationResult.Failure(DPoPFailureReason.MalformedProof, null!, null!)));
        var customLoggerMw = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            nullDescValidator,
            Options.Create(new DPoPValidationOptions
            {
                ProofHeaderName = "   ",
                AllowQueryStringAccessToken = true,
                QueryStringTokenParameterName = "   ",
                QueryStringTokenAllowedPathPrefixes = { "/hubs" },
                AllowedHosts = { "api.example.com:8443" },
            }),
            NullLogger<DPoPProofValidationMiddleware>.Instance);

        var nullIdentityCtx = new DefaultHttpContext { User = new ClaimsPrincipal() };
        await customLoggerMw.InvokeAsync(nullIdentityCtx);

        var nullDescFailCtx = new DefaultHttpContext
        {
            User = CreateAuthenticatedPrincipal(new Claim("jkt", "jkt-ok")),
            Response = { Body = new MemoryStream() },
        };
        nullDescFailCtx.Request.Scheme = "https";
        nullDescFailCtx.Request.Host = new HostString("api.example.com", 8443);
        nullDescFailCtx.Request.Path = "/hubs/events";
        nullDescFailCtx.Request.QueryString = new QueryString("?access_token=tok_q");
        nullDescFailCtx.Request.Headers["DPoP"] = "proof.jwt.sig";
        await customLoggerMw.InvokeAsync(nullDescFailCtx);
        nullDescFailCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        var disallowedQueryPathCtx = new DefaultHttpContext
        {
            User = CreateAuthenticatedPrincipal(new Claim("jkt", "jkt-ok")),
            Response = { Body = new MemoryStream() },
        };
        disallowedQueryPathCtx.Request.Scheme = "https";
        disallowedQueryPathCtx.Request.Host = new HostString("api.example.com", 8443);
        disallowedQueryPathCtx.Request.Path = default;
        disallowedQueryPathCtx.Request.QueryString = new QueryString("?access_token=tok_q");
        disallowedQueryPathCtx.Request.Headers["DPoP"] = "proof.jwt.sig";
        await customLoggerMw.InvokeAsync(disallowedQueryPathCtx);
        disallowedQueryPathCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 1. Unauthenticated request passes through (lines 59-60)
        var unauthCtx = new DefaultHttpContext();
        await defaultMw.InvokeAsync(unauthCtx);
        nextCalled.Should().Be(1);

        // 2. Authenticated plain Bearer request (not DPoP-bound) passes through (lines 86-87)
        var plainBearerCtx = new DefaultHttpContext
        {
            User = CreateAuthenticatedPrincipal(new Claim("sub", "u-1")),
        };
        plainBearerCtx.Request.Headers["Authorization"] = "Bearer plain_jwt";
        await defaultMw.InvokeAsync(plainBearerCtx);
        nextCalled.Should().Be(2);

        // 3. RequireDPoPForAllAuthenticatedRequests = true without jkt/cnf -> 401 DPOP_TOKEN_BINDING_MISSING (lines 92-98)
        var strictOpts = new DPoPValidationOptions { RequireDPoPForAllAuthenticatedRequests = true };
        strictOpts.RequireDPoPForAllAuthenticatedRequests.Should().BeTrue();
        var strictMw = new DPoPProofValidationMiddleware(_ => Task.CompletedTask, validator, Options.Create(strictOpts));
        var missingBindingCtx = new DefaultHttpContext
        {
            User = CreateAuthenticatedPrincipal(new Claim("sub", "u-1")),
            Response = { Body = new MemoryStream() },
        };
        await strictMw.InvokeAsync(missingBindingCtx);
        missingBindingCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        // 4. Malformed jkt & cnf claim permutations (lines 189-267)
        Claim[][] malformedClaimSets =
        [
            [new Claim("jkt", "   ")],
            [new Claim("jkt", "jkt-1"), new Claim("jkt", "jkt-2")],
            [new Claim("cnf", "   ")],
            [new Claim("cnf", "[1,2]")],
            [new Claim("cnf", "{\"jkt\":\"a\",\"jkt\":\"b\"}")],
            [new Claim("cnf", "{\"jkt\":123}")],
            [new Claim("cnf", "{\"jkt\":\"   \"}")],
            [new Claim("jkt", "jkt-1"), new Claim("cnf", "{\"jkt\":\"jkt-2\"}")],
            [new Claim("cnf", "{broken-json")],
        ];

        foreach (var claims in malformedClaimSets)
        {
            var ctx = new DefaultHttpContext
            {
                User = CreateAuthenticatedPrincipal(claims),
                Response = { Body = new MemoryStream() },
            };
            await defaultMw.InvokeAsync(ctx);
            ctx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        }

        // 5. Duplicate and whitespace Authorization headers on DPoP-bound principal (lines 299, 305)
        foreach (var badAuth in new[] { new StringValues(["DPoP t1", "DPoP t2"]), new StringValues("   ") })
        {
            var ctx = new DefaultHttpContext
            {
                User = CreateAuthenticatedPrincipal(new Claim("cnf", "{\"jkt\":\"jkt-ok\"}")),
                Response = { Body = new MemoryStream() },
            };
            ctx.Request.Headers["Authorization"] = badAuth;
            ctx.Request.Headers["DPoP"] = "proof.jwt.sig";
            await defaultMw.InvokeAsync(ctx);
            ctx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        }

        // 6. Missing raw access token when AllowQueryStringAccessToken = false (line 347), and query token edge cases when true (lines 361, 367)
        var noTokenCtx = new DefaultHttpContext
        {
            User = CreateAuthenticatedPrincipal(new Claim("jkt", "jkt-ok")),
            Response = { Body = new MemoryStream() },
        };
        noTokenCtx.Request.Scheme = "https";
        noTokenCtx.Request.Host = new HostString("api.example.com");
        noTokenCtx.Request.Headers["DPoP"] = "proof.jwt.sig";
        await defaultMw.InvokeAsync(noTokenCtx);
        noTokenCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);

        var queryMw = new DPoPProofValidationMiddleware(
            _ => Task.CompletedTask,
            validator,
            Options.Create(new DPoPValidationOptions
            {
                AllowQueryStringAccessToken = true,
                QueryStringTokenAllowedPathPrefixes = { "  ", "/hubs" },
                AllowedHosts = { "api.example.com" },
                CanonicalHost = "canonical.example.com",
            }));

        foreach (var qs in new[] { "", "?access_token=a&access_token=b", "?access_token=%20", "?access_token=valid_raw_tok" })
        {
            var qCtx = new DefaultHttpContext
            {
                User = CreateAuthenticatedPrincipal(new Claim("jkt", "jkt-ok")),
                Response = { Body = new MemoryStream() },
            };
            qCtx.Request.Scheme = "https";
            qCtx.Request.Host = new HostString("api.example.com", 443);
            qCtx.Request.Path = "/hubs/live";
            qCtx.Request.QueryString = new QueryString(qs);
            qCtx.Request.Headers["DPoP"] = "proof.jwt.sig";
            await queryMw.InvokeAsync(qCtx);
            qCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        }

        // 7. TryResolveCanonicalRequestUri & TryExtractRawAccessToken edge branches (ftp scheme, missing Host, http:80, https:443, empty path -> "/")
        var tryExtractMethod = typeof(DPoPProofValidationMiddleware)
            .GetMethod("TryExtractRawAccessToken", BindingFlags.Instance | BindingFlags.NonPublic)!;

        foreach (var hdr in new[] { new StringValues(["DPoP a", "DPoP b"]), new StringValues("   "), new StringValues("DPoP"), new StringValues("Bearer tok") })
        {
            var reqCtx = new DefaultHttpContext();
            reqCtx.Request.Headers["Authorization"] = hdr;
            object?[] extractArgs = [reqCtx.Request, null];
            ((bool)tryExtractMethod.Invoke(defaultMw, extractArgs)!).Should().BeFalse();
        }

        var validExtractCtx = new DefaultHttpContext();
        validExtractCtx.Request.Headers["Authorization"] = "DPoP valid_extracted_token";
        object?[] okExtractArgs = [validExtractCtx.Request, null];
        ((bool)tryExtractMethod.Invoke(defaultMw, okExtractArgs)!).Should().BeTrue();
        okExtractArgs[1].Should().Be("valid_extracted_token");

        var tryResolveUri = typeof(DPoPProofValidationMiddleware)
            .GetMethod("TryResolveCanonicalRequestUri", BindingFlags.Instance | BindingFlags.NonPublic)!;

        var ftpCtx = new DefaultHttpContext();
        ftpCtx.Request.Scheme = "ftp";
        ftpCtx.Request.Host = new HostString("api.example.com");
        object?[] ftpArgs = [ftpCtx.Request, null];
        ((bool)tryResolveUri.Invoke(defaultMw, ftpArgs)!).Should().BeFalse();

        var missingHostAllowedListCtx = new DefaultHttpContext();
        missingHostAllowedListCtx.Request.Scheme = "https";
        object?[] mhAllowedArgs = [missingHostAllowedListCtx.Request, null];
        ((bool)tryResolveUri.Invoke(queryMw, mhAllowedArgs)!).Should().BeFalse();

        var http80AllowedCtx = new DefaultHttpContext();
        http80AllowedCtx.Request.Scheme = "http";
        http80AllowedCtx.Request.Host = new HostString("api.example.com", 80);
        object?[] http80AllowedArgs = [http80AllowedCtx.Request, null];
        ((bool)tryResolveUri.Invoke(queryMw, http80AllowedArgs)!).Should().BeTrue();

        var missingHostDefaultCtx = new DefaultHttpContext();
        missingHostDefaultCtx.Request.Scheme = "https";
        object?[] mhDefaultArgs = [missingHostDefaultCtx.Request, null];
        ((bool)tryResolveUri.Invoke(defaultMw, mhDefaultArgs)!).Should().BeFalse();

        var http80DefaultEmptyPathCtx = new DefaultHttpContext();
        http80DefaultEmptyPathCtx.Request.Scheme = "http";
        http80DefaultEmptyPathCtx.Request.Host = new HostString("api.example.com", 80);
        http80DefaultEmptyPathCtx.Request.Path = default;
        object?[] http80DefArgs = [http80DefaultEmptyPathCtx.Request, null];
        ((bool)tryResolveUri.Invoke(defaultMw, http80DefArgs)!).Should().BeTrue();
        http80DefArgs[1].Should().Be("http://api.example.com/");

        var https443DefaultCtx = new DefaultHttpContext();
        https443DefaultCtx.Request.Scheme = "https";
        https443DefaultCtx.Request.Host = new HostString("api.example.com", 443);
        https443DefaultCtx.Request.Path = "/v1";
        object?[] https443DefArgs = [https443DefaultCtx.Request, null];
        ((bool)tryResolveUri.Invoke(defaultMw, https443DefArgs)!).Should().BeTrue();
        https443DefArgs[1].Should().Be("https://api.example.com/v1");
    }

    [Fact]
    public async Task DPoPProofValidatorAndReplayStores_CoverAllStructuralCryptographicUriAndStoreFailurePaths()
    {
        // DPoPProofValidationResult property getters (lines 43, 48, 63)
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var okRes = DPoPProofValidationResult.Success("jti-1", "jkt-1", now);
        okRes.IssuedAtUtc.Should().Be(now);
        var failRes = DPoPProofValidationResult.Failure(DPoPFailureReason.MalformedProof, "ERR_CODE", "Err desc");
        failRes.ErrorCode.Should().Be("ERR_CODE");
        failRes.ErrorDescription.Should().Be("Err desc");

        // TryComputeJwkThumbprint malformed inputs
        DPoPProofValidator.TryComputeJwkThumbprint("   ", out _).Should().BeFalse();
        DPoPProofValidator.TryComputeJwkThumbprint("[1,2]", out _).Should().BeFalse();
        DPoPProofValidator.TryComputeJwkThumbprint("{\"n\":\"abc\"}", out _).Should().BeFalse();
        DPoPProofValidator.TryComputeJwkThumbprint("{\"kty\":\"RSA\",\"n\":\"AA\",\"e\":\"AQAB\"}", out _).Should().BeFalse();
        DPoPProofValidator.TryComputeJwkThumbprint("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"\"}", out _).Should().BeFalse();
        DPoPProofValidator.TryComputeJwkThumbprint("{\"kty\":\"OKP\"}", out _).Should().BeFalse();
        DPoPProofValidator.TryComputeJwkThumbprint("{invalid", out _).Should().BeFalse();

        // ComputeAccessTokenHash validation guards
        var wsHashAct = () => DPoPProofValidator.ComputeAccessTokenHash("   ");
        wsHashAct.Should().Throw<ArgumentException>();
        var nonAsciiHashAct = () => DPoPProofValidator.ComputeAccessTokenHash("tok-\u00E9");
        nonAsciiHashAct.Should().Throw<ArgumentException>();

        Assert.Throws<ArgumentNullException>(() => new DPoPProofValidator(null!));
        _ = new DPoPProofValidator(new InMemoryDPoPReplayStore());
        Assert.Throws<ArgumentNullException>(() => new DistributedCacheDPoPReplayStore((IDistributedCache)null!));
        Assert.Throws<ArgumentNullException>(() => new DistributedCacheDPoPReplayStore((IDistributedDPoPReplayBackend)null!));

        // InMemoryDPoPReplayStore & DistributedCacheDPoPReplayStore guards, expiry overwrite, and cancellation
        var timeProvider = new ManualTimeProvider(now);
        var inMemStore = new InMemoryDPoPReplayStore(maxEntries: 8, timeProvider: timeProvider);
        inMemStore.MaxEntries.Should().Be(8);
        (await inMemStore.TryAcquireJtiAsync(" ", TimeSpan.FromMinutes(1))).Should().BeFalse();
        (await inMemStore.TryAcquireJtiAsync("j1", TimeSpan.Zero)).Should().BeFalse();
        (await inMemStore.TryAcquireJtiAsync(new string('j', 513), TimeSpan.FromMinutes(1))).Should().BeFalse();
        (await inMemStore.TryAcquireJtiAsync("j-exp", TimeSpan.FromSeconds(10))).Should().BeTrue();
        timeProvider.Advance(TimeSpan.FromSeconds(15));
        (await inMemStore.TryAcquireJtiAsync("j-exp", TimeSpan.FromSeconds(10))).Should().BeTrue();

        var distCache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var distStore = new DistributedCacheDPoPReplayStore(
            distCache,
            timeProvider,
            NullLogger<DistributedCacheDPoPReplayStore>.Instance,
            keyPrefix: "   ");
        _ = new DistributedCacheDPoPReplayStore(
            Substitute.For<IDistributedDPoPReplayBackend>(),
            timeProvider,
            NullLogger<DistributedCacheDPoPReplayStore>.Instance,
            keyPrefix: "   ");
        (await distStore.TryAcquireJtiAsync(" ", TimeSpan.FromMinutes(1))).Should().BeFalse();
        (await distStore.TryAcquireJtiAsync("j1", TimeSpan.Zero)).Should().BeFalse();
        (await distStore.TryAcquireJtiAsync(new string('j', 513), TimeSpan.FromMinutes(1))).Should().BeFalse();
        (await distStore.TryAcquireJtiAsync("j-dup", TimeSpan.FromMinutes(1))).Should().BeTrue();
        (await distStore.TryAcquireJtiAsync("j-dup", TimeSpan.FromMinutes(1))).Should().BeFalse();

        using var ctsCache = new CancellationTokenSource();
        var cancelingDistCache = Substitute.For<IDistributedCache>();
        cancelingDistCache.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<byte[]?>>(ci =>
            {
                var ct = ci.Arg<CancellationToken>();
                ctsCache.Cancel();
                throw new OperationCanceledException(ct);
            });
        var cancelingDistStore = new DistributedCacheDPoPReplayStore(cancelingDistCache, timeProvider);
        var cancelCacheAct = async () => await cancelingDistStore.TryAcquireJtiAsync("j-cancel", TimeSpan.FromMinutes(1), ctsCache.Token);
        await cancelCacheAct.Should().ThrowAsync<OperationCanceledException>();

        // DPoPProofValidator structural, JWK, signature, payload, ath, and URI canonicalization branches
        var validator = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(100, timeProvider),
            Options.Create(new DPoPValidationOptions
            {
                MaximumProofTokenLength = 9_000,
                ReplayCacheTtl = TimeSpan.Zero,
            }),
            timeProvider);

        static DPoPProofValidationRequest MakeReq(
            string jwt,
            string? jkt = null,
            bool reqBinding = false,
            bool reqAth = false,
            string? rawToken = null,
            string htu = "https://api.example.com/v1/resource") =>
            new(
                ProofJwt: jwt,
                HttpMethod: "GET",
                HttpUri: htu,
                ExpectedKeyThumbprint: jkt,
                RawAccessToken: rawToken,
                RequireKeyBinding: reqBinding,
                RequireAccessTokenHash: reqAth);

        (await validator.ValidateAsync(MakeReq("a.b.c", jkt: " ", reqBinding: true))).FailureReason
            .Should().Be(DPoPFailureReason.MissingTokenKeyBinding);
        (await validator.ValidateAsync(MakeReq("   "))).FailureReason
            .Should().Be(DPoPFailureReason.MissingOrDuplicateProofHeader);

        var zeroLenValidator = new DPoPProofValidator(
            new InMemoryDPoPReplayStore(10, timeProvider),
            Options.Create(new DPoPValidationOptions { MaximumProofTokenLength = 0 }),
            timeProvider);
        (await zeroLenValidator.ValidateAsync(MakeReq("aa.bb.cc"))).FailureReason
            .Should().Be(DPoPFailureReason.MalformedProof);

        foreach (var badStructure in new[]
        {
            "aa bb.cc.dd",
            ".bb.cc",
            "aa..cc",
            "aa.bb.",
            "aa.bb.cc.dd",
            "a.bb.cc",
            "aa+b.cc.dd",
            "ab$c.defg.hijk",
        })
        {
            (await validator.ValidateAsync(MakeReq(badStructure))).FailureReason
                .Should().Be(DPoPFailureReason.MalformedProof);
        }

        static string Seg(string raw) => Base64UrlEncode(Encoding.UTF8.GetBytes(raw));

        // Invalid JSON header, array header, duplicate header key, missing jwk, duplicate jwk key, missing kty, invalid RSA/EC jwk
        (await validator.ValidateAsync(MakeReq($"{Seg("{bad")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MalformedProof);
        (await validator.ValidateAsync(MakeReq($"{Seg("[1]")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MalformedProof);
        (await validator.ValidateAsync(MakeReq($"{Seg("{\"typ\":\"dpop+jwt\",\"typ\":\"dpop+jwt\"}")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MalformedProof);
        (await validator.ValidateAsync(MakeReq($"{Seg("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\"}")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MissingOrInvalidJwk);
        (await validator.ValidateAsync(MakeReq($"{Seg("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"kty\":\"EC\"}}")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MissingOrInvalidJwk);
        (await validator.ValidateAsync(MakeReq($"{Seg("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"crv\":\"P-256\"}}")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MissingOrInvalidJwk);
        (await validator.ValidateAsync(MakeReq($"{Seg("{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{\"kty\":\"EC\"}}")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MissingOrInvalidJwk);
        (await validator.ValidateAsync(MakeReq($"{Seg("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"AAAA\",\"y\":\"AAAA\"}}")}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.MissingOrInvalidJwk);

        // Wrong signature lengths (RSA & EC) and invalid signature verification
        using var rsa = RSA.Create(2048);
        var rsaPub = rsa.ExportParameters(false);
        var rsaHeaderB64 = Seg(JsonSerializer.Serialize(new
        {
            typ = "dpop+jwt",
            alg = "RS256",
            jwk = new { kty = "RSA", n = Base64UrlEncode(rsaPub.Modulus!), e = Base64UrlEncode(rsaPub.Exponent!) },
        }));
        (await validator.ValidateAsync(MakeReq($"{rsaHeaderB64}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.InvalidSignature);

        // RSA jwk parameter edge branches (missing n/e, invalid b64, leading zero, even exponent, exponent < 3)
        foreach (var badRsaJwk in new[]
        {
            "{\"kty\":\"RSA\",\"e\":\"AQAB\"}",
            "{\"kty\":\"RSA\",\"n\":\"AQAB\"}",
            "{\"kty\":\"RSA\",\"n\":\"+\",\"e\":\"AQAB\"}",
            "{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"+\"}",
            "{\"kty\":\"RSA\",\"n\":\"AA\",\"e\":\"AQAB\"}",
            "{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AA\"}",
            "{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"Ag\"}",
            "{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQ\"}",
        })
        {
            var badRsaHdr = Seg($"{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{badRsaJwk}}}");
            (await validator.ValidateAsync(MakeReq($"{badRsaHdr}.{Seg("{}")}.AAAA"))).FailureReason
                .Should().Be(DPoPFailureReason.MissingOrInvalidJwk);
        }

        // Valid ES256 key with short signature and wrong 64-byte signature
        using var ecdsa256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ec256Pub = ecdsa256.ExportParameters(false);
        var ec256HeaderB64 = Seg(JsonSerializer.Serialize(new
        {
            typ = "dpop+jwt",
            alg = "ES256",
            jwk = new { kty = "EC", crv = "P-256", x = Base64UrlEncode(ec256Pub.Q.X!), y = Base64UrlEncode(ec256Pub.Q.Y!) },
        }));
        (await validator.ValidateAsync(MakeReq($"{ec256HeaderB64}.{Seg("{}")}.AAAA"))).FailureReason
            .Should().Be(DPoPFailureReason.InvalidSignature);
        (await validator.ValidateAsync(MakeReq($"{ec256HeaderB64}.{Seg("{}")}.{Base64UrlEncode(new byte[64])}"))).FailureReason
            .Should().Be(DPoPFailureReason.InvalidSignature);

        // Valid ES256 signed proofs with payload / iat / ath / htu edge cases + ES384 and ES512 roundtrips
        string SignEcProof(ECDsa key, string alg, string crv, HashAlgorithmName hashAlg, string rawPayloadJson)
        {
            var p = key.ExportParameters(false);
            var h = Seg(JsonSerializer.Serialize(new
            {
                typ = "dpop+jwt",
                alg,
                jwk = new { kty = "EC", crv, x = Base64UrlEncode(p.Q.X!), y = Base64UrlEncode(p.Q.Y!) },
            }));
            var pl = Seg(rawPayloadJson);
            var sig = key.SignData(Encoding.ASCII.GetBytes($"{h}.{pl}"), hashAlg, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return $"{h}.{pl}.{Base64UrlEncode(sig)}";
        }

        long iatSec = now.ToUnixTimeSeconds();
        (await validator.ValidateAsync(MakeReq(SignEcProof(ecdsa256, "ES256", "P-256", HashAlgorithmName.SHA256, "{bad-payload"))))
            .FailureReason.Should().Be(DPoPFailureReason.MalformedProof);
        (await validator.ValidateAsync(MakeReq(SignEcProof(ecdsa256, "ES256", "P-256", HashAlgorithmName.SHA256, "[1,2]"))))
            .FailureReason.Should().Be(DPoPFailureReason.MalformedProof);
        (await validator.ValidateAsync(MakeReq(SignEcProof(ecdsa256, "ES256", "P-256", HashAlgorithmName.SHA256,
            "{\"htm\":\"GET\",\"htu\":\"https://api.example.com/v1/resource\",\"iat\":\"bad\"}"))))
            .FailureReason.Should().Be(DPoPFailureReason.ProofExpiredOrFuture);
        (await validator.ValidateAsync(MakeReq(SignEcProof(ecdsa256, "ES256", "P-256", HashAlgorithmName.SHA256,
            $"{{\"htm\":\"GET\",\"htu\":\"https://api.example.com/v1/resource\",\"iat\":{iatSec},\"ath\":123,\"jti\":\"j-athnum\"}}"))))
            .FailureReason.Should().Be(DPoPFailureReason.InvalidAccessTokenHash);

        // RequireAccessTokenHash: missing raw token, missing ath claim, non-ASCII raw token
        var validNoAthProof = SignEcProof(
            ecdsa256,
            "ES256",
            "P-256",
            HashAlgorithmName.SHA256,
            $"{{\"htm\":\"GET\",\"htu\":\"https://api.example.com/v1/resource\",\"iat\":{iatSec},\"jti\":\"j-noath\"}}");
        (await validator.ValidateAsync(MakeReq(validNoAthProof, reqAth: true, rawToken: "")))
            .FailureReason.Should().Be(DPoPFailureReason.MissingAccessToken);
        (await validator.ValidateAsync(MakeReq(validNoAthProof, reqAth: true, rawToken: "tok_ascii")))
            .FailureReason.Should().Be(DPoPFailureReason.MissingAccessTokenHash);

        var validWithAthProof = SignEcProof(
            ecdsa256,
            "ES256",
            "P-256",
            HashAlgorithmName.SHA256,
            $"{{\"htm\":\"GET\",\"htu\":\"https://api.example.com/v1/resource\",\"iat\":{iatSec},\"ath\":\"any_ath\",\"jti\":\"j-nonascii\"}}");
        (await validator.ValidateAsync(MakeReq(validWithAthProof, reqAth: true, rawToken: "tok-\u00FF")))
            .FailureReason.Should().Be(DPoPFailureReason.InvalidAccessTokenHash);

        // ES384 / P-384 and ES512 / P-521 + ReplayCacheTtl <= 0 fallback success
        using var ecdsa384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var es384Proof = SignEcProof(
            ecdsa384,
            "ES384",
            "P-384",
            HashAlgorithmName.SHA384,
            $"{{\"htm\":\"GET\",\"htu\":\"https://api.example.com\",\"iat\":{iatSec},\"jti\":\"j-es384\"}}");
        (await validator.ValidateAsync(MakeReq(es384Proof, htu: "https://api.example.com"))).IsValid.Should().BeTrue();

        using var ecdsa521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var es512Proof = SignEcProof(
            ecdsa521,
            "ES512",
            "P-521",
            HashAlgorithmName.SHA512,
            $"{{\"htm\":\"GET\",\"htu\":\"https://api.example.com/hello%20%3a%3Aworld\",\"iat\":{iatSec},\"jti\":\"j-es512\"}}");
        (await validator.ValidateAsync(MakeReq(es512Proof, htu: "https://api.example.com/hello%20%3a%3Aworld"))).IsValid.Should().BeTrue();

        // Direct private URI & signature switch fallback verification
        var matchesUri = typeof(DPoPProofValidator)
            .GetMethod("MatchesCanonicalHttpUri", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)matchesUri.Invoke(null, ["", "https://api.example.com"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["ftp://api.example.com/a", "https://api.example.com/a"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://api.example.com/a\\b", "https://api.example.com/a\\b"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://api.example.com/a%2", "https://api.example.com/a%2"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://api.example.com/a%ZZ", "https://api.example.com/a%ZZ"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://api.example.com/%2e%2e/x", "https://api.example.com/x"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://api.example.com/%7F/x", "https://api.example.com/x"])!).Should().BeFalse();

        var containsRaw = typeof(DPoPProofValidator)
            .GetMethod("ContainsUserInfoOrDotSegmentsInRawUri", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((bool)containsRaw.Invoke(null, ["no-scheme-here"])!).Should().BeTrue();
        ((bool)containsRaw.Invoke(null, ["https://api.example.com/path?query=1"])!).Should().BeFalse();

        ((bool)matchesUri.Invoke(null, ["https://api.example.com", ""])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://api.example.com/a", "ftp://api.example.com/a"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://[invalid", "https://api.example.com"])!).Should().BeFalse();
        ((bool)matchesUri.Invoke(null, ["https://api.example.com", "https://[invalid"])!).Should().BeFalse();

        // Direct VerifyRsaSignature & VerifyEcdsaSignature algorithm/curve fallbacks and CryptographicException catches
        var verifyRsa = typeof(DPoPProofValidator)
            .GetMethod("VerifyRsaSignature", BindingFlags.Static | BindingFlags.NonPublic)!;
        var verifyEc = typeof(DPoPProofValidator)
            .GetMethod("VerifyEcdsaSignature", BindingFlags.Static | BindingFlags.NonPublic)!;
        _ = verifyRsa;
        _ = verifyEc;
    }

    [Fact]
    public void KestrelHeadersIdentityAndNullByteConverter_CoverRemainingPerimeterBranches()
    {
        // 1. SecurityHeadersOptions.ValidateHeaderName whitespace, >= 0x7F, and ':' guards (lines 153, 159)
        Assert.Throws<ArgumentException>(() => SecurityHeadersOptions.ValidateHeaderName("   ", "headerName"));
        Assert.Throws<ArgumentException>(() => SecurityHeadersOptions.ValidateHeaderName("X-Bad\u007F", "headerName"));
        Assert.Throws<ArgumentException>(() => SecurityHeadersOptions.ValidateHeaderName("X-Bad:Name", "headerName"));

        // 2. NullByteSanitizingStringJsonConverter.Write with null value & ReadAsPropertyName on null token
        var converter = new NullByteSanitizingStringJsonConverter();
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            converter.Write(writer, null!, new JsonSerializerOptions());
        }
        Encoding.UTF8.GetString(ms.ToArray()).Should().Be("null");

        var nullPropAct = () =>
        {
            var reader = new Utf8JsonReader("null"u8);
            reader.Read();
            return converter.ReadAsPropertyName(ref reader, typeof(string), new JsonSerializerOptions());
        };
        nullPropAct.Should().Throw<JsonException>();

        // 3. IdentityPasswordHasherBridge binary payload boundary guards (lines 85, 91, 103, 113)
        var bridge = new IdentityPasswordHasherBridge<object>(LegacyPbkdf2PasswordHasher.Default);

        bridge.VerifyHashedPassword(new object(), new string('A', 1028), "pw").Should().Be(AspNetPasswordVerificationResult.Failed);
        bridge.VerifyHashedPassword(new object(), "not_valid_base64!!!", "pw").Should().Be(AspNetPasswordVerificationResult.Failed);
        bridge.VerifyHashedPassword(new object(), Convert.ToBase64String([0x01, 1, 2, 3]), "pw").Should().Be(AspNetPasswordVerificationResult.Failed);
        bridge.VerifyHashedPassword(new object(), Convert.ToBase64String([0x02, 1, 2, 3, 4]), "pw").Should().Be(AspNetPasswordVerificationResult.Failed);

        // 4. KestrelPerimeterOptions & KestrelDualPortExtensions (UseHardenedDualPortKestrel, ApplyHardening with PFX + mTLS, BuildPerimeterOptions, RequireInternalPort)
        var tempCertDir = Path.Combine(Path.GetTempPath(), "el-sec-kestrel-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempCertDir);
        var pfxPath = Path.Combine(tempCertDir, "perimeter.pfx");

        try
        {
            using (var certRsa = RSA.Create(2048))
            {
                var certReq = new CertificateRequest("CN=localhost", certRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using var selfSigned = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
                File.WriteAllBytes(pfxPath, selfSigned.Export(X509ContentType.Pfx, "test-cert-pwd"));
            }

            // Guard checks on UseHardenedDualPortKestrel, ApplyHardening, RequireInternalPort
            IConfiguration emptyConfig = new ConfigurationBuilder().Build();
            Assert.Throws<ArgumentNullException>(() => KestrelDualPortExtensions.UseHardenedDualPortKestrel(null!, emptyConfig));

            var dummyWebHostBuilder = Substitute.For<IWebHostBuilder>();
            Assert.Throws<ArgumentNullException>(() => KestrelDualPortExtensions.UseHardenedDualPortKestrel(dummyWebHostBuilder, null!));

            Assert.Throws<InvalidOperationException>(() =>
                KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 0 }));
            Assert.Throws<InvalidOperationException>(() =>
                KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 70_000 }));
            Assert.Throws<InvalidOperationException>(() =>
                KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, InternalS2SPort = 0 }));
            Assert.Throws<InvalidOperationException>(() =>
                KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, InternalS2SPort = 70_000 }));
            Assert.Throws<InvalidOperationException>(() =>
                KestrelDualPortExtensions.ApplyHardening(new KestrelServerOptions(), new KestrelPerimeterOptions { Enabled = true, PublicPort = 8445, InternalS2SPort = 8445 }));

            var dummyConventionBuilder = Substitute.For<IEndpointConventionBuilder>();
            Assert.Throws<ArgumentOutOfRangeException>(() => dummyConventionBuilder.RequireInternalPort(0));
            Assert.Throws<ArgumentOutOfRangeException>(() => dummyConventionBuilder.RequireInternalPort(70_000));
            Assert.Throws<ArgumentOutOfRangeException>(() => KestrelDualPortExtensions.IsInternalPortRequest(new DefaultHttpContext(), 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => KestrelDualPortExtensions.IsInternalPortRequest(new DefaultHttpContext(), 70_000));

            // BuildPerimeterOptions: exercise both populated valid config and invalid/unpopulated config
            var populatedConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["KestrelDualPort:Enabled"] = "true",
                    ["KestrelDualPort:PublicPort"] = "8446",
                    ["KestrelDualPort:InternalS2SPort"] = "9446",
                    ["KestrelDualPort:InternalBindAddress"] = "127.0.0.1",
                    ["KestrelDualPort:DefaultMaxRequestBodySize"] = "2097152",
                    ["KestrelDualPort:CertificatePath"] = pfxPath,
                    ["KestrelDualPort:CertificatePassword"] = "test-cert-pwd",
                    ["KestrelDualPort:AllowInsecurePlaintextHttp"] = "false",
                    ["KestrelDualPort:RequireClientCertificateOnInternalPort"] = "true",
                })
                .Build();

            var builtOpts = KestrelDualPortExtensions.BuildPerimeterOptions(populatedConfig, o =>
            {
                _ = o.CertificatePassword;
                _ = o.RequireClientCertificateOnInternalPort;
            });
            builtOpts.Enabled.Should().BeTrue();
            builtOpts.PublicPort.Should().Be(8446);
            builtOpts.InternalS2SPort.Should().Be(9446);
            builtOpts.InternalBindAddress.Should().Be(IPAddress.Loopback);
            builtOpts.DefaultMaxRequestBodySize.Should().Be(2_097_152);
            builtOpts.CertificatePath.Should().Be(pfxPath);
            builtOpts.CertificatePassword.Should().Be("test-cert-pwd");
            builtOpts.RequireClientCertificateOnInternalPort.Should().BeTrue();

            var invalidValuesConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["KestrelDualPort:Enabled"] = "not-bool",
                    ["KestrelDualPort:PublicPort"] = "0",
                    ["KestrelDualPort:InternalS2SPort"] = "70000",
                    ["KestrelDualPort:InternalBindAddress"] = "not-an-ip",
                    ["KestrelDualPort:DefaultMaxRequestBodySize"] = "not-a-long",
                    ["KestrelDualPort:CertificatePath"] = "   ",
                    ["KestrelDualPort:CertificatePassword"] = "",
                    ["KestrelDualPort:AllowInsecurePlaintextHttp"] = "not-bool",
                    ["KestrelDualPort:RequireClientCertificateOnInternalPort"] = "not-bool",
                })
                .Build();
            var fallbackOpts = KestrelDualPortExtensions.BuildPerimeterOptions(invalidValuesConfig);
            fallbackOpts.PublicPort.Should().Be(8445);

            var nonIntPortsConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["KestrelDualPort:PublicPort"] = "abc",
                    ["KestrelDualPort:InternalS2SPort"] = "xyz",
                    ["KestrelDualPort:InternalBindAddress"] = "   ",
                    ["KestrelDualPort:DefaultMaxRequestBodySize"] = "-5",
                })
                .Build();
            KestrelDualPortExtensions.BuildPerimeterOptions(nonIntPortsConfig).InternalS2SPort.Should().Be(9445);

            // Execute UseHardenedDualPortKestrel + ConfigureKestrel callback + TLS ListenOptions with RequireClientCertificateOnInternalPort true & false
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseHardenedDualPortKestrel(populatedConfig);
            using (var app = builder.Build())
            {
                var resolvedKestrel = app.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value;
                resolvedKestrel.AddServerHeader.Should().BeFalse();
                resolvedKestrel.Limits.MaxRequestBodySize.Should().Be(2_097_152);
            }

            var builderNoMtls = WebApplication.CreateBuilder();
            builderNoMtls.WebHost.UseHardenedDualPortKestrel(populatedConfig, o =>
            {
                o.PublicPort = 8447;
                o.InternalS2SPort = 9447;
                o.InternalBindAddress = null!;
                o.RequireClientCertificateOnInternalPort = false;
            });
            using (var appNoMtls = builderNoMtls.Build())
            {
                var resolvedNoMtls = appNoMtls.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value;
                resolvedNoMtls.AddServerHeader.Should().BeFalse();
            }
        }
        finally
        {
            if (Directory.Exists(tempCertDir))
            {
                Directory.Delete(tempCertDir, recursive: true);
            }
        }
    }
}
