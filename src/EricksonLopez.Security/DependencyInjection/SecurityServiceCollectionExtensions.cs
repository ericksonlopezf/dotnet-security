// Copyright © Erickson Lopez. MIT License.

namespace Microsoft.Extensions.DependencyInjection;

using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Randomness;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection.Extensions;

/// <summary>
/// Provides extension methods for registering <c>EricksonLopez.Security</c> services,
/// cryptographic engines, key managers, password hashers, token generators, and secret protectors in the dependency injection container.
/// </summary>
public static class SecurityServiceCollectionExtensions
{
    /// <summary>
    /// Registers core security primitives, CSPRNG randomness, constant-time comparers, and envelope serializers using <c>TryAddSingleton</c>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddSecurityCore(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<ICryptographicRandomNumberGenerator>(CryptographicRandom.Shared);
        services.TryAddSingleton<IConstantTimeComparer>(ConstantTimeComparer.Shared);
        services.TryAddSingleton<IAuthenticatedEncryptionEngine>(AesGcmEncryptionEngine.Shared);
        services.TryAddSingleton<ISecurityEnvelopeSerializer>(BinarySecurityEnvelopeSerializer.Shared);

        return services;
    }

    /// <summary>
    /// Registers key management infrastructure: in-memory key store (fallback if none registered), key ring, and key lifecycle manager.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddKeyManagement(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSecurityCore();
        services.TryAddSingleton<IKeyStore, InMemoryKeyStore>();
        services.TryAddSingleton<IKeyRevocationNotifier, InProcessKeyRevocationNotifier>();
        services.TryAddSingleton<KeyRing>(sp => new KeyRing(
            sp.GetRequiredService<IKeyStore>(),
            sp.GetService<KeyRingOptions>(),
            sp.GetService<IKeyRevocationNotifier>(),
            sp.GetService<TimeProvider>()));
        services.TryAddSingleton<IKeyRing>(sp => sp.GetRequiredService<KeyRing>());
        services.TryAddSingleton<IEncryptionKeyProvider>(sp => sp.GetRequiredService<KeyRing>());
        services.TryAddSingleton<IKeyLifecycleManager>(sp => new KeyLifecycleManager(
            sp.GetRequiredService<IKeyStore>(),
            null,
            false,
            sp.GetService<IKeyRevocationNotifier>(),
            sp.GetService<IKeyRing>(),
            sp.GetService<TimeProvider>()));

        return services;
    }

    /// <summary>
    /// Registers a distributed key revocation notifier using a custom asynchronous dispatch delegate (e.g., Redis Pub/Sub, RabbitMQ, Kafka),
    /// replacing any previously registered <see cref="IKeyRevocationNotifier"/> singleton.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="publishHandler">The delegate invoked to broadcast revocation events to an external message broker.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="publishHandler"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddDistributedKeyRevocationNotifier(
        this IServiceCollection services,
        Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask> publishHandler)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(publishHandler);

        var notifier = new DelegateKeyRevocationNotifier(publishHandler);
        services.Replace(ServiceDescriptor.Singleton<DelegateKeyRevocationNotifier>(notifier));
        services.Replace(ServiceDescriptor.Singleton<IKeyRevocationNotifier>(notifier));

        return services;
    }

    /// <summary>
    /// Registers a distributed key revocation notifier using a service-provider-resolved asynchronous dispatch delegate,
    /// replacing any previously registered <see cref="IKeyRevocationNotifier"/> singleton.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="publishHandlerFactory">The factory function that resolves the publish delegate from the service provider.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="publishHandlerFactory"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddDistributedKeyRevocationNotifier(
        this IServiceCollection services,
        Func<IServiceProvider, Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask>> publishHandlerFactory)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(publishHandlerFactory);

        services.Replace(ServiceDescriptor.Singleton<DelegateKeyRevocationNotifier>(sp =>
        {
            var handler = publishHandlerFactory(sp);
            return new DelegateKeyRevocationNotifier(handler);
        }));
        services.Replace(ServiceDescriptor.Singleton<IKeyRevocationNotifier>(sp => sp.GetRequiredService<DelegateKeyRevocationNotifier>()));

        return services;
    }

    /// <summary>
    /// Registers singleton password hashing services (<see cref="Pbkdf2PasswordHasher"/> as the primary hasher,
    /// <see cref="LegacyPbkdf2PasswordHasher"/>, and <see cref="CompositePasswordHasher"/> as <see cref="IPasswordHasher"/>
    /// and <see cref="ISimplePasswordHasher"/>) using <c>TryAddSingleton</c>.
    /// </summary>
    /// <remarks>
    /// <see cref="CompositePasswordHasher"/> hashes new passwords with <see cref="Pbkdf2PasswordHasher"/> and verifies
    /// stored PBKDF2-HMAC-SHA512, Argon2id, and legacy PBKDF2 hashes.
    /// </remarks>
    /// <param name="services">The service collection.</param>
    /// <param name="iterations">Optional iterations count for PBKDF2 (<c>10,000..600,000</c>; defaults to <c>210,000</c>).</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddPasswordSecurity(this IServiceCollection services, int iterations = Pbkdf2PasswordHasher.DefaultIterations)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<Pbkdf2PasswordHasher>(_ => new Pbkdf2PasswordHasher(iterations));
        services.TryAddSingleton<LegacyPbkdf2PasswordHasher>(_ => LegacyPbkdf2PasswordHasher.Default);
        services.TryAddSingleton<CompositePasswordHasher>(sp =>
            new CompositePasswordHasher(
                primaryHasher: sp.GetRequiredService<Pbkdf2PasswordHasher>(),
                additionalHashers: [sp.GetRequiredService<LegacyPbkdf2PasswordHasher>()]));
        services.TryAddSingleton<IPasswordHasher>(sp => sp.GetRequiredService<CompositePasswordHasher>());
        services.TryAddSingleton<ISimplePasswordHasher>(sp => sp.GetRequiredService<CompositePasswordHasher>());

        return services;
    }

    /// <summary>
    /// Registers token security infrastructure: opaque token generators, keyed HMAC-SHA256 token hashers, and API key generators/validators.
    /// </summary>
    /// <remarks>
    /// <see cref="ITokenHasher"/> requires either an explicit <paramref name="pepperKey"/> (at least 32 bytes), an active
    /// <see cref="KeyPurpose.TokenProtection"/> key, or an active <see cref="KeyPurpose.Encryption"/> key (from which a
    /// 256-bit HMAC subkey is derived via HKDF-SHA256) provisioned in <see cref="IKeyRing"/>; otherwise, resolving
    /// <see cref="ITokenHasher"/> throws <see cref="InvalidOperationException"/>. Silent keyless or ephemeral random peppers are rejected fail-closed.
    /// </remarks>
    /// <param name="services">The service collection.</param>
    /// <param name="pepperKey">Optional application-level pepper key bytes (minimum 32 bytes / 256 bits) for HMAC-SHA256 hashing.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="pepperKey"/> is provided with fewer than 32 bytes.</exception>
    public static IServiceCollection AddTokenSecurity(this IServiceCollection services, byte[]? pepperKey = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        byte[]? configuredPepper = null;
        if (pepperKey is not null)
        {
            if (pepperKey.Length < 32)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(pepperKey),
                    pepperKey.Length,
                    "HMAC-SHA256 token pepper key must be at least 256 bits (32 bytes).");
            }

            configuredPepper = (byte[])pepperKey.Clone();
        }

        services.AddSecurityCore();
        services.TryAddSingleton<IApiKeyStore, InMemoryApiKeyStore>();
        services.TryAddSingleton<ITokenGenerator>(OpaqueTokenGenerator.Shared);
        services.TryAddSingleton<ITokenHasher>(sp =>
        {
            if (configuredPepper is not null)
            {
                return new HmacSha256TokenHasher(configuredPepper);
            }

            var keyRing = sp.GetService<IKeyRing>();
            if (keyRing is not null)
            {
                var keyResult = keyRing.GetActiveKey(KeyPurpose.TokenProtection);
                if (keyResult.IsSuccess)
                {
                    using var k = keyResult.Value;
                    return new HmacSha256TokenHasher(k.GetKeyBytes());
                }

                // When an active master encryption key is provisioned in IKeyRing without a dedicated TokenProtection key,
                // derive a cryptographically isolated 256-bit HMAC subkey via HKDF-SHA256 (never reusing raw AEAD key bytes).
                var encKeyResult = keyRing.GetActiveKey(KeyPurpose.Encryption);
                if (encKeyResult.IsSuccess)
                {
                    using var encKey = encKeyResult.Value;
                    Span<byte> derivedPepper = stackalloc byte[32];
                    try
                    {
                        HKDF.DeriveKey(
                            HashAlgorithmName.SHA256,
                            encKey.GetKeyBytes(),
                            derivedPepper,
                            salt: default,
                            info: "EricksonLopez.Security.Tokens.HmacPepper.v1"u8);
                        return new HmacSha256TokenHasher(derivedPepper);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(derivedPepper);
                    }
                }
            }

            throw new InvalidOperationException(
                "ITokenHasher requires an explicit >= 32-byte pepperKey passed to AddTokenSecurity/AddEricksonLopezSecurity " +
                "or an active key provisioned in IKeyRing. Silent keyless or ephemeral random peppers are prohibited.");
        });
        services.TryAddSingleton<IApiKeyGenerator, ApiKeyGenerator>();
        services.TryAddSingleton<IApiKeyValidator>(sp => new ApiKeyValidator(
            sp.GetRequiredService<IApiKeyStore>(),
            sp.GetRequiredService<ITokenHasher>()));

        return services;
    }

    /// <summary>
    /// Registers envelope-based secret protection and secret resolution infrastructure.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddSecretProtection(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddKeyManagement();
        services.TryAddSingleton<ISecretProtector, AesGcmSecretProtector>();
        services.TryAddSingleton<ISecretStore, EnvironmentSecretStore>();
        services.TryAddSingleton<ISecretResolver>(sp => new CompositeSecretResolver(
            sp.GetRequiredService<ISecretStore>(),
            allowRawSecrets: false));

        return services;
    }

    /// <summary>
    /// Registers the complete suite of <c>EricksonLopez.Security</c> services in one call.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="tokenPepperKey">
    /// Optional 256-bit+ application pepper key for <see cref="ITokenHasher"/>. When omitted, an active
    /// <see cref="KeyPurpose.TokenProtection"/> key (or HKDF-derived subkey from <see cref="KeyPurpose.Encryption"/>) in <see cref="IKeyRing"/> is used.
    /// </param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tokenPepperKey"/> is provided with fewer than 32 bytes.</exception>
    public static IServiceCollection AddEricksonLopezSecurity(this IServiceCollection services, byte[]? tokenPepperKey = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddPasswordSecurity();
        services.AddSecretProtection();
        services.AddTokenSecurity(tokenPepperKey);

        return services;
    }

    /// <summary>
    /// Registers <see cref="IVersionedSecretProtector"/> (<see cref="VersionedAesGcmSecretProtector"/>) for compact
    /// <c>v1.&lt;base64url&gt;</c> AES-256-GCM secret protection with external contextual AAD and HKDF key-version derivation.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Action configuring <see cref="VersionedSecretProtectorOptions"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="configure"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddVersionedSecretProtection(
        this IServiceCollection services,
        Action<VersionedSecretProtectorOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.Configure(configure);
        services.TryAddSingleton<IVersionedSecretProtector, VersionedAesGcmSecretProtector>();
        return services;
    }

    /// <summary>
    /// Registers <see cref="IVersionedCredentialHmacService"/> (<see cref="VersionedCredentialHmacService"/>) and
    /// <see cref="IServiceCredentialEvaluator"/> (<see cref="ServiceCredentialEvaluator"/>) for domain-separated HMAC-SHA256
    /// backup codes, refresh tokens, and M2M service credentials with grace-window and CIDR enforcement.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Action configuring <see cref="VersionedCredentialHmacOptions"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="configure"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddVersionedCredentialHmac(
        this IServiceCollection services,
        Action<VersionedCredentialHmacOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.Configure(configure);
        services.TryAddSingleton<IVersionedCredentialHmacService, VersionedCredentialHmacService>();
        services.TryAddSingleton<IServiceCredentialEvaluator, ServiceCredentialEvaluator>();
        return services;
    }

    /// <summary>
    /// Registers a singleton <see cref="IRsaKeyRing"/> instance constructed by <paramref name="factory"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="factory">Factory resolving the in-memory <see cref="IRsaKeyRing"/>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> or <paramref name="factory"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddRsaKeyRing(
        this IServiceCollection services,
        Func<IServiceProvider, IRsaKeyRing> factory)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(factory);

        services.TryAddSingleton(factory);
        return services;
    }

    /// <summary>
    /// Registers <see cref="LocalAesGcmKmsKeyWrappingProvider"/> as the singleton <see cref="IKmsKeyWrappingProvider"/>
    /// using the supplied 256-bit Key Encryption Key (KEK).
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="keyEncryptionKey">The 32-byte (256-bit) KEK material.</param>
    /// <param name="requireAssociatedData">When <see langword="true"/>, empty AAD is rejected fail-closed.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyEncryptionKey"/> is not 32 bytes.</exception>
    public static IServiceCollection AddLocalKmsKeyWrapping(
        this IServiceCollection services,
        ReadOnlySpan<byte> keyEncryptionKey,
        bool requireAssociatedData = false)
    {
        ArgumentNullException.ThrowIfNull(services);

        var provider = new LocalAesGcmKmsKeyWrappingProvider(keyEncryptionKey, requireAssociatedData);
        services.TryAddSingleton<LocalAesGcmKmsKeyWrappingProvider>(provider);
        services.TryAddSingleton<IKmsKeyWrappingProvider>(provider);
        return services;
    }

    /// <summary>
    /// Registers <see cref="RsaKeyEnvelopeProtector"/> for KMS-wrapped PKCS#8 RSA key generation, rotation, and unwrapping.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="aadDomainPrefix">Optional domain-separation prefix bound into <c>kid</c> AAD.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <see langword="null"/>.</exception>
    public static IServiceCollection AddRsaKeyEnvelopeProtector(
        this IServiceCollection services,
        string aadDomainPrefix = "ericksonlopez.rsa-kek.v1")
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<RsaKeyEnvelopeProtector>(sp => new RsaKeyEnvelopeProtector(
            sp.GetRequiredService<IKmsKeyWrappingProvider>(),
            sp.GetService<TimeProvider>(),
            aadDomainPrefix));
        return services;
    }
}
