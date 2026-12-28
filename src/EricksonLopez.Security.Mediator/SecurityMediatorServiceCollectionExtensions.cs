// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;
using EricksonLopez.Mediator;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

/// <summary>
/// Dependency injection registration helpers for <see cref="ZeroTrustAuthorizationBehavior{TRequest,TResponse}"/>.
/// </summary>
public static class SecurityMediatorServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ZeroTrustMediatorOptions"/> as a singleton (replacing any prior registration) and
    /// registers <see cref="ZeroTrustAuthorizationBehavior{TRequest,TResponse}"/> as a transient
    /// <see cref="IPipelineBehavior{TRequest,TResponse}"/> in the service collection.
    /// </summary>
    /// <param name="services">The target service collection.</param>
    /// <param name="configure">Optional callback to configure <see cref="ZeroTrustMediatorOptions"/>.</param>
    /// <returns>The same <paramref name="services"/> instance for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddZeroTrustMediatorAuthorization(
        this IServiceCollection services,
        Action<ZeroTrustMediatorOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var options = new ZeroTrustMediatorOptions();
        configure?.Invoke(options);
        services.Replace(ServiceDescriptor.Singleton(options));

        services.AddTransient(typeof(IPipelineBehavior<,>), typeof(ZeroTrustAuthorizationBehavior<,>));
        return services;
    }
}
