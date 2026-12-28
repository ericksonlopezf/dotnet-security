// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql;

using System;
using EricksonLopez.Security.Abstractions.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;

/// <summary>
/// Provides extension methods for registering the PostgreSQL-backed Zero-Trust token revocation store.
/// </summary>
public static class ZeroTrustPostgreSqlServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="PostgreSqlTokenRevocationStore"/>, <see cref="ITokenRevocationStore"/>, and
    /// <see cref="ITokenDenyList"/> as singletons, along with <see cref="TimeProvider.System"/> if not already registered.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <param name="configure">Action to configure <see cref="ZeroTrustPostgreSqlOptions"/>.</param>
    /// <returns>The same <paramref name="services"/> instance for method chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="configure"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddZeroTrustPostgreSqlRevocationStore(
        this IServiceCollection services,
        Action<ZeroTrustPostgreSqlOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<ZeroTrustPostgreSqlOptions>().Configure(configure);
        services.TryAddSingleton(TimeProvider.System);

        services.AddSingleton<PostgreSqlTokenRevocationStore>(sp =>
        {
            var opts = sp.GetRequiredService<IOptions<ZeroTrustPostgreSqlOptions>>();
            var timeProvider = sp.GetService<TimeProvider>();
            var logger = sp.GetService<ILogger<PostgreSqlTokenRevocationStore>>();
            var existingDataSource = sp.GetService<NpgsqlDataSource>();

            return string.IsNullOrWhiteSpace(opts.Value.ConnectionString) && existingDataSource is not null
                ? new PostgreSqlTokenRevocationStore(existingDataSource, opts, timeProvider, logger)
                : new PostgreSqlTokenRevocationStore(opts, timeProvider, logger);
        });

        services.AddSingleton<ITokenRevocationStore>(sp => sp.GetRequiredService<PostgreSqlTokenRevocationStore>());
        services.AddSingleton<ITokenDenyList>(sp => sp.GetRequiredService<PostgreSqlTokenRevocationStore>());

        return services;
    }
}
