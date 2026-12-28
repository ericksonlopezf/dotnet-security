// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Configuration;

using System;

/// <summary>
/// Configures Docker/Kubernetes RAM-backed tmpfs secret file loading, symlink root confinement, file size bounds,
/// and debounced hot-reloading for <see cref="TmpfsSecretConfigurationProvider"/>.
/// </summary>
public sealed class TmpfsSecretOptions
{
    /// <summary>
    /// Gets or sets the directory path containing secret files (for example, <c>"/run/secrets"</c>).
    /// </summary>
    /// <value>The directory path searched for secret files. The default value is <c>"/run/secrets"</c>.</value>
    public string DirectoryPath { get; set; } = "/run/secrets";

    /// <summary>
    /// Gets or sets a value indicating whether file changes in <see cref="DirectoryPath"/> trigger automatic <c>IConfiguration</c> reloads.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to watch the directory for changes and reload configuration; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool ReloadOnChange { get; set; } = true;

    /// <summary>
    /// Gets or sets the debounce window used to coalesce atomic multi-file Kubernetes CSI (<c>..data</c> symlink) rotations into a single reload.
    /// </summary>
    /// <value>The reload debounce interval. The default value is <c>150</c> milliseconds (<c>TimeSpan.FromMilliseconds(150)</c>).</value>
    public TimeSpan ReloadDebounce { get; set; } = TimeSpan.FromMilliseconds(150);

    /// <summary>
    /// Gets or sets the maximum permitted secret file size in bytes enforced prior to reading file contents.
    /// </summary>
    /// <value>A positive integer byte limit. The default value is <c>65,536</c> bytes (64 KiB).</value>
    public int MaxSecretFileSizeBytes { get; set; } = 65_536;
}
