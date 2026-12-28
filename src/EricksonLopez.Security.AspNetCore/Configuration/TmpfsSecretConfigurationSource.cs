// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Configuration;

using System;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Represents an <see cref="IConfigurationSource"/> backed by container tmpfs secret files.
/// </summary>
public sealed class TmpfsSecretConfigurationSource : IConfigurationSource
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TmpfsSecretConfigurationSource"/> class.
    /// </summary>
    /// <param name="options">The tmpfs secret options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    public TmpfsSecretConfigurationSource(TmpfsSecretOptions options)
    {
        Options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>
    /// Gets the configured <see cref="TmpfsSecretOptions"/>.
    /// </summary>
    public TmpfsSecretOptions Options { get; }

    /// <inheritdoc />
    public IConfigurationProvider Build(IConfigurationBuilder builder) =>
        new TmpfsSecretConfigurationProvider(Options);
}
