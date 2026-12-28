// Copyright © Erickson Lopez. MIT License.

namespace Microsoft.Extensions.DependencyInjection;

using System;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Randomness;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Cryptography.Passwords;
using EricksonLopez.Security.Cryptography.Randomness;
using Microsoft.Extensions.DependencyInjection.Extensions;

/// <summary>
/// Provides idempotent extension methods for registering cryptographic services in an <see cref="IServiceCollection"/>.
/// </summary>
public static class CryptographyServiceCollectionExtensions
{
    /// <summary>
    /// Registers the core cryptography primitives (RNG, ConstantTimeComparer, AEAD AES-GCM, and PBKDF2 PasswordHasher) as singletons using <c>TryAddSingleton</c>.
    /// </summary>
    /// <param name="services">The service collection to register cryptographic services into.</param>
    /// <returns>The configured <see cref="IServiceCollection"/> instance.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddEricksonLopezCryptographyCore(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<ICryptographicRandomNumberGenerator, CryptographicRandomNumberGenerator>();
        services.TryAddSingleton<IConstantTimeComparer, ConstantTimeComparer>();
        services.TryAddSingleton<IAuthenticatedEncryptionEngine, AesGcmAuthenticatedEncryptionEngine>();
        services.TryAddSingleton<IPasswordHasher, Pbkdf2PasswordHasher>();

        return services;
    }

    /// <summary>
    /// Registers a concurrency-bounded <see cref="BoundedPasswordHasher"/> wrapping <see cref="Argon2idPasswordHasher"/>
    /// (as well as <see cref="IPasswordHasher"/> and <see cref="IAsyncPasswordHasher"/>) as singletons using <c>TryAddSingleton</c>.
    /// </summary>
    /// <param name="services">The service collection to register the password hasher services into.</param>
    /// <param name="configure">Optional callback to configure <see cref="BoundedPasswordHasherOptions"/>.</param>
    /// <returns>The configured <see cref="IServiceCollection"/> instance.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddBoundedArgon2PasswordHasher(
        this IServiceCollection services,
        Action<BoundedPasswordHasherOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var options = new BoundedPasswordHasherOptions();
        configure?.Invoke(options);

        services.TryAddSingleton(options);
        services.TryAddSingleton<BoundedPasswordHasher>(sp =>
        {
            var resolvedOptions = sp.GetRequiredService<BoundedPasswordHasherOptions>();
            var comparer = sp.GetService<IConstantTimeComparer>() ?? ConstantTimeComparer.Shared;
            var random = sp.GetService<ICryptographicRandomNumberGenerator>() ?? new CryptographicRandomNumberGenerator();
            var inner = new Argon2idPasswordHasher(
                memorySizeKb: 65536,
                iterations: 3,
                parallelism: 4,
                saltSizeBytes: 16,
                maxAllowedMemoryCost: Argon2idPasswordHasher.DefaultMaxAllowedMemoryCost,
                maxConcurrency: 0,
                comparer: comparer,
                random: random,
                useInternalThrottle: false);
            return new BoundedPasswordHasher(inner, resolvedOptions, ownsInner: true);
        });
        services.TryAddSingleton<IPasswordHasher>(sp => sp.GetRequiredService<BoundedPasswordHasher>());
        services.TryAddSingleton<IAsyncPasswordHasher>(sp => sp.GetRequiredService<BoundedPasswordHasher>());
        return services;
    }
}
