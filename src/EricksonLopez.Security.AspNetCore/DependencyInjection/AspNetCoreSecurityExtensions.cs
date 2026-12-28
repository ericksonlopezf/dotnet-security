// Copyright © Erickson Lopez. MIT License.

namespace Microsoft.Extensions.DependencyInjection;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Authentication;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.AspNetCore.Context;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.AspNetCore.Headers;
using EricksonLopez.Security.AspNetCore.Revocation;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

/// <summary>
/// Provides extension methods for registering and configuring ASP.NET Core security middleware,
/// headers, and request context services in an <see cref="IServiceCollection"/>.
/// </summary>
public static class AspNetCoreSecurityExtensions
{
    /// <summary>
    /// Registers ASP.NET Core security services including headers options, API key authentication options,
    /// and scoped <see cref="IRequestSecurityContext"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configureHeaders">Optional action to configure security headers.</param>
    /// <param name="configureApiKeyAuth">Optional action to configure API key authentication.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddSecurityAspNetCore(
        this IServiceCollection services,
        Action<SecurityHeadersOptions>? configureHeaders = null,
        Action<ApiKeyAuthenticationOptions>? configureApiKeyAuth = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddHttpContextAccessor();
        services.AddScoped<IRequestSecurityContext, RequestSecurityContext>();
        services.AddOptions();

        if (configureHeaders is not null)
        {
            services.Configure(configureHeaders);
        }

        if (configureApiKeyAuth is not null)
        {
            services.Configure(configureApiKeyAuth);
        }

        return services;
    }

    /// <summary>
    /// Adds <see cref="SecurityHeadersMiddleware"/> to the application request pipeline.
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The application builder for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="app"/> is <see langword="null"/>.</exception>
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseMiddleware<SecurityHeadersMiddleware>();
    }

    /// <summary>
    /// Adds <see cref="ApiKeyAuthenticationMiddleware"/> to the application request pipeline.
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The application builder for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="app"/> is <see langword="null"/>.</exception>
    public static IApplicationBuilder UseApiKeyAuthentication(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseMiddleware<ApiKeyAuthenticationMiddleware>();
    }

    /// <summary>
    /// Configures API Key authentication using the native ASP.NET Core AuthenticationHandler.
    /// </summary>
    /// <param name="builder">The authentication builder.</param>
    /// <param name="configureOptions">An action to configure the <see cref="ApiKeyAuthenticationOptions"/>.</param>
    /// <returns>The original <see cref="AuthenticationBuilder"/> instance.</returns>
    public static AuthenticationBuilder AddApiKeySupport(
        this AuthenticationBuilder builder,
        Action<ApiKeyAuthenticationOptions>? configureOptions = null)
    {
        return builder.AddScheme<ApiKeyAuthenticationOptions, ApiKeyAuthenticationHandler>(
            "ApiKey",
            "API Key Authentication",
            configureOptions ?? (_ => { }));
    }

    /// <summary>
    /// Registers <see cref="EricksonLopez.Security.AspNetCore.Identity.IdentityPasswordHasherBridge{TUser}"/>
    /// as a singleton <see cref="Microsoft.AspNetCore.Identity.IPasswordHasher{TUser}"/>, replacing any existing registration.
    /// </summary>
    /// <typeparam name="TUser">The user entity type.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddEricksonLopezIdentityPasswordHasher<TUser>(this IServiceCollection services)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(services);
        services.Replace(ServiceDescriptor.Singleton<Microsoft.AspNetCore.Identity.IPasswordHasher<TUser>, EricksonLopez.Security.AspNetCore.Identity.IdentityPasswordHasherBridge<TUser>>());
        return services;
    }

    /// <summary>
    /// Registers Zero-Trust multi-plane authorization handlers (<see cref="TokenUseAuthorizationHandler"/>,
    /// <see cref="SecurityPlaneAuthorizationHandler"/>, <see cref="AssuranceLevelAuthorizationHandler"/>) and
    /// <see cref="SafeMultiSchemeAuthorizationResultHandler"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configureResultHandler">Optional action configuring <see cref="SafeAuthorizationResultHandlerOptions"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddZeroTrustMultiPlaneAuthorization(
        this IServiceCollection services,
        Action<SafeAuthorizationResultHandlerOptions>? configureResultHandler = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddHttpContextAccessor();
        services.AddOptions();
        if (configureResultHandler is not null)
        {
            services.Configure(configureResultHandler);
        }

        services.AddScoped<IAuthorizationHandler, TokenUseAuthorizationHandler>();
        services.AddScoped<IAuthorizationHandler, SecurityPlaneAuthorizationHandler>();
        services.AddScoped<IAuthorizationHandler, AssuranceLevelAuthorizationHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, SafeMultiSchemeAuthorizationResultHandler>();

        return services;
    }

    /// <summary>
    /// Registers <see cref="DistributedCacheFailClosedTokenDenyList"/> as the singleton <see cref="ITokenDenyList"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="tokenKeyPrefix">Optional distributed cache prefix for revoked token JTIs (defaults to <c>"token_deny:"</c>).</param>
    /// <param name="principalKeyPrefix">Optional distributed cache prefix for globally revoked principals (defaults to <c>"user_deny:"</c>).</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddFailClosedTokenDenyList(
        this IServiceCollection services,
        string tokenKeyPrefix = "token_deny:",
        string principalKeyPrefix = "user_deny:")
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSingleton<ITokenDenyList>(sp => new DistributedCacheFailClosedTokenDenyList(
            sp.GetRequiredService<IDistributedCache>(),
            sp.GetService<ILogger<DistributedCacheFailClosedTokenDenyList>>(),
            tokenKeyPrefix,
            principalKeyPrefix));

        return services;
    }

    /// <summary>
    /// Registers <see cref="GenerationalPermissionCache"/> as <see cref="IGenerationalPermissionCache"/> using a pre-registered <see cref="IPermissionSnapshotSource"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional action configuring <see cref="GenerationalPermissionCacheOptions"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddGenerationalPermissionCache(
        this IServiceCollection services,
        Action<GenerationalPermissionCacheOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddMemoryCache();
        services.AddOptions();
        if (configure is not null)
        {
            services.Configure(configure);
        }

        services.AddScoped<IGenerationalPermissionCache, GenerationalPermissionCache>();
        return services;
    }

    /// <summary>
    /// Registers <typeparamref name="TSource"/> as <see cref="IPermissionSnapshotSource"/> along with <see cref="GenerationalPermissionCache"/>.
    /// </summary>
    /// <typeparam name="TSource">The authoritative <see cref="IPermissionSnapshotSource"/> implementation.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional action configuring <see cref="GenerationalPermissionCacheOptions"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddGenerationalPermissionCache<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TSource>(
        this IServiceCollection services,
        Action<GenerationalPermissionCacheOptions>? configure = null)
        where TSource : class, IPermissionSnapshotSource
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddScoped<IPermissionSnapshotSource, TSource>();
        return services.AddGenerationalPermissionCache(configure);
    }

    /// <summary>
    /// Registers RFC 9449 DPoP proof validation services (<see cref="IDPoPProofValidator"/> and bounded <see cref="InMemoryDPoPReplayStore"/> default).
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional action configuring <see cref="DPoPValidationOptions"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddDPoPValidation(
        this IServiceCollection services,
        Action<DPoPValidationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddOptions();
        if (configure is not null)
        {
            services.Configure(configure);
        }

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IDPoPReplayStore>(sp => new InMemoryDPoPReplayStore(
            maxEntries: 100_000,
            timeProvider: sp.GetService<TimeProvider>()));
        services.TryAddSingleton<IDPoPProofValidator, DPoPProofValidator>();

        return services;
    }

    /// <summary>
    /// Registers <see cref="DistributedCacheDPoPReplayStore"/> as the singleton <see cref="IDPoPReplayStore"/>,
    /// preferring an atomic <see cref="IDistributedDPoPReplayBackend"/> when registered in the container and falling back to <see cref="IDistributedCache"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="keyPrefix">Optional distributed cache key prefix (defaults to <c>"sec:dpop:jti:"</c>).</param>
    /// <param name="maxLocalBarrierEntries">Maximum entries in the in-process L1 anti-replay barrier (defaults to 100,000).</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddDistributedDPoPReplayStore(
        this IServiceCollection services,
        string keyPrefix = "sec:dpop:jti:",
        int maxLocalBarrierEntries = 100_000)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<IDPoPReplayStore>(sp =>
        {
            var atomicBackend = sp.GetService<IDistributedDPoPReplayBackend>();
            if (atomicBackend is not null)
            {
                return new DistributedCacheDPoPReplayStore(
                    atomicBackend,
                    sp.GetService<TimeProvider>(),
                    sp.GetService<ILogger<DistributedCacheDPoPReplayStore>>(),
                    keyPrefix,
                    maxLocalBarrierEntries);
            }

            return new DistributedCacheDPoPReplayStore(
                sp.GetRequiredService<IDistributedCache>(),
                sp.GetService<TimeProvider>(),
                sp.GetService<ILogger<DistributedCacheDPoPReplayStore>>(),
                keyPrefix,
                maxLocalBarrierEntries);
        });

        return services;
    }

    /// <summary>
    /// Registers <typeparamref name="TBackend"/> as the cluster-atomic <see cref="IDistributedDPoPReplayBackend"/> alongside
    /// <see cref="DistributedCacheDPoPReplayStore"/> for multi-node active-active DPoP replay prevention.
    /// </summary>
    /// <typeparam name="TBackend">The atomic <see cref="IDistributedDPoPReplayBackend"/> implementation.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="keyPrefix">Optional distributed cache key prefix (defaults to <c>"sec:dpop:jti:"</c>).</param>
    /// <param name="maxLocalBarrierEntries">Maximum entries in the in-process L1 anti-replay barrier (defaults to 100,000).</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddDistributedDPoPReplayStore<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TBackend>(
        this IServiceCollection services,
        string keyPrefix = "sec:dpop:jti:",
        int maxLocalBarrierEntries = 100_000)
        where TBackend : class, IDistributedDPoPReplayBackend
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSingleton<IDistributedDPoPReplayBackend, TBackend>();
        return services.AddDistributedDPoPReplayStore(keyPrefix, maxLocalBarrierEntries);
    }

    /// <summary>
    /// Adds <see cref="DPoPProofValidationMiddleware"/> to the ASP.NET Core request pipeline.
    /// Place after <c>UseAuthentication()</c> and before <c>UseAuthorization()</c> or endpoint execution.
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The application builder for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="app"/> is <see langword="null"/>.</exception>
    public static IApplicationBuilder UseDPoPValidation(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseMiddleware<DPoPProofValidationMiddleware>();
    }

    /// <summary>
    /// Registers the Zero-Trust ABAC engine (<see cref="IAbacPolicyEngine"/>), optional global
    /// <see cref="AbacPolicy"/> definitions, and <see cref="ZeroTrustAuthorizationHandler"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="policies">Optional ABAC policies evaluated by <see cref="ZeroTrustAuthorizationHandler"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddZeroTrustAuthorization(
        this IServiceCollection services,
        IEnumerable<AbacPolicy>? policies = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddHttpContextAccessor();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IAbacPolicyEngine, AbacPolicyEngine>();

        if (policies is not null)
        {
            foreach (var policy in policies)
            {
                if (policy is not null)
                {
                    services.AddSingleton(policy);
                }
            }
        }

        services.AddScoped<IAuthorizationHandler, ZeroTrustAuthorizationHandler>();
        return services;
    }
}
