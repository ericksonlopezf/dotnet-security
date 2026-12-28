// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Configuration;

using System;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Provides extension methods for registering <see cref="TmpfsSecretConfigurationProvider"/> on <see cref="IConfigurationBuilder"/>.
/// </summary>
public static class TmpfsSecretConfigurationExtensions
{
    /// <summary>
    /// Adds Docker/Kubernetes tmpfs RAM-backed secret files to <paramref name="builder"/>.
    /// </summary>
    /// <param name="builder">The configuration builder.</param>
    /// <param name="configure">Optional callback to customize <see cref="TmpfsSecretOptions"/>.</param>
    /// <returns>The configured <see cref="IConfigurationBuilder"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> is <see langword="null"/>.</exception>
    public static IConfigurationBuilder AddTmpfsSecrets(
        this IConfigurationBuilder builder,
        Action<TmpfsSecretOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        var options = new TmpfsSecretOptions();
        configure?.Invoke(options);
        return builder.Add(new TmpfsSecretConfigurationSource(options));
    }
}
