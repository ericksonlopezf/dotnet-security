// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3;

using System;
using System.Net.Http;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides extension methods to register FIDO Alliance MDS3 metadata services into the DI container.
/// </summary>
public static class Mds3ServiceCollectionExtensions
{
    /// <summary>
    /// Registers the FIDO Alliance MDS3 metadata service and replaces the attestation trust store in the dependency injection container.
    /// </summary>
    /// <remarks>
    /// Configures <see cref="Mds3Options"/>, registers a named <see cref="HttpClient"/> for <see cref="HttpMds3MetadataService"/>
    /// with a 30-second timeout, registers <see cref="IMds3MetadataService"/> via <c>TryAddSingleton</c>, and replaces any existing
    /// <see cref="IAttestationTrustStore"/> registration with <see cref="Mds3AttestationTrustStore"/> as a <see cref="ServiceLifetime.Singleton"/>.
    /// </remarks>
    /// <param name="services">The service collection to add registrations to.</param>
    /// <param name="configureOptions">An optional configuration delegate for <see cref="Mds3Options"/>.</param>
    /// <returns>The same <paramref name="services"/> instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddFidoMds3(
        this IServiceCollection services,
        Action<Mds3Options>? configureOptions = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        if (configureOptions is not null)
        {
            services.Configure(configureOptions);
        }
        else
        {
            services.Configure<Mds3Options>(static _ => { });
        }

        // Register named HttpClient via IHttpClientFactory to avoid socket exhaustion across singleton lifetimes
        services.AddHttpClient(nameof(HttpMds3MetadataService), static client =>
        {
            client.Timeout = TimeSpan.FromSeconds(30);
            client.DefaultRequestHeaders.Add("Accept", "application/jwt");
        });

        services.TryAddSingleton<IMds3MetadataService>(static sp => new HttpMds3MetadataService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<IOptions<Mds3Options>>(),
            sp.GetRequiredService<ILogger<HttpMds3MetadataService>>(),
            sp.GetService<TimeProvider>()));

        services.Replace(ServiceDescriptor.Singleton<IAttestationTrustStore, Mds3AttestationTrustStore>());

        return services;
    }
}
