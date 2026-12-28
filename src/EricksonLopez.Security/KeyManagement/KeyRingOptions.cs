// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;

/// <summary>
/// Specifies configuration options for <see cref="KeyRing"/> instance-level caching, clock, and lifecycle behaviors.
/// </summary>
public sealed class KeyRingOptions
{
    private TimeSpan _cacheTtl = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyRingOptions"/> class.
    /// </summary>
    public KeyRingOptions()
    {
    }

    /// <summary>
    /// Gets or sets the time-to-live for in-memory cached cryptographic keys.
    /// </summary>
    /// <value>
    /// A non-negative <see cref="TimeSpan"/>. Set to <see cref="TimeSpan.Zero"/> to disable caching.
    /// The default value is <c>30</c> seconds (<c>TimeSpan.FromSeconds(30)</c>) to minimize plaintext exposure in memory dumps.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> is negative.</exception>
    public TimeSpan CacheTtl
    {
        get => _cacheTtl;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.Zero);
            _cacheTtl = value;
        }
    }

    /// <summary>
    /// Gets or sets an optional <see cref="System.TimeProvider"/> used to evaluate cache TTL and key expiration timestamps.
    /// </summary>
    /// <value>
    /// The time provider instance, or <see langword="null"/> to fall back to <see cref="TimeProvider.System"/>.
    /// The default value is <see langword="null"/>.
    /// </value>
    public TimeProvider? TimeProvider { get; set; }
}
