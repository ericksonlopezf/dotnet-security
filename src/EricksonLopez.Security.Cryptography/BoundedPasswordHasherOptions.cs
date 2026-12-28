// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography;

using System;

/// <summary>
/// Configures the concurrency semaphore ceiling and wait timeout for <see cref="BoundedPasswordHasher"/>.
/// </summary>
public sealed class BoundedPasswordHasherOptions
{
    /// <summary>
    /// Gets or sets the maximum number of simultaneous password hashing/verification evaluations allowed per process.
    /// </summary>
    /// <value>
    /// A positive integer specifying the maximum concurrency slots.
    /// The default value is <c>Math.Clamp(Environment.ProcessorCount * 2, 2, 16)</c>.
    /// </value>
    public int MaxConcurrency { get; set; } = Math.Clamp(Environment.ProcessorCount * 2, 2, 16);

    /// <summary>
    /// Gets or sets the maximum duration a caller waits to acquire a KDF concurrency slot before failing closed.
    /// </summary>
    /// <value>
    /// A positive <see cref="TimeSpan"/> specifying the slot acquisition timeout.
    /// The default value is <c>TimeSpan.FromSeconds(15)</c> (15 seconds).
    /// </value>
    public TimeSpan AcquireTimeout { get; set; } = TimeSpan.FromSeconds(15);
}
