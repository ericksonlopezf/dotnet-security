// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

/// <summary>
/// Provides extension methods for registering Public Key Infrastructure (PKI) certificate validation,
/// OCSP, CRL caching, and RFC 3161 timestamping services into the service collection.
/// </summary>
public static class SecurityPkiServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ICertificateChainValidator"/>, <see cref="IOcspClient"/>,
    /// <see cref="ICrlCache"/>, and <see cref="ITimeStampClient"/> with default <see cref="PkiOptions"/>.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <returns>The same service collection instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddSecurityPki(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        return services.AddSecurityPki(_ => { });
    }

    /// <summary>
    /// Registers <see cref="ICertificateChainValidator"/>, <see cref="IOcspClient"/>,
    /// <see cref="ICrlCache"/>, and <see cref="ITimeStampClient"/> using the provided configuration callback.
    /// </summary>
    /// <remarks>
    /// Registers <see cref="PkiOptions"/> with <c>TryAddSingleton</c> and registers all four PKI services with
    /// <see cref="ServiceLifetime.Singleton"/> lifetime (repeated calls overwrite previous service registrations).
    /// </remarks>
    /// <param name="services">The service collection to configure.</param>
    /// <param name="configure">An action delegate used to configure <see cref="PkiOptions"/>.</param>
    /// <returns>The same <paramref name="services"/> instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="configure"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddSecurityPki(this IServiceCollection services, Action<PkiOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new PkiOptions();
        configure(options);

        services.TryAddSingleton(options);
        services.AddSingleton<ICertificateChainValidator>(sp =>
            new CertificateChainValidator(options.TimeProvider ?? sp.GetService<TimeProvider>()));
        services.AddSingleton<IOcspClient>(sp =>
            new OcspClient(httpClient: null, timeProvider: sp.GetService<TimeProvider>(), pkiOptions: options));
        services.AddSingleton<ICrlCache>(sp =>
            new CrlCache(httpClient: null, timeProvider: sp.GetService<TimeProvider>(), pkiOptions: options));
        services.AddSingleton<ITimeStampClient>(sp =>
            new TimeStampClient(httpClient: null, timeProvider: sp.GetService<TimeProvider>(), pkiOptions: options));

        return services;
    }
}
