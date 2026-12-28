// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;

/// <summary>
/// Configures TTL windows and cache key namespacing for <see cref="GenerationalPermissionCache"/>.
/// </summary>
public sealed class GenerationalPermissionCacheOptions
{
    /// <summary>
    /// Gets or sets the L1 in-memory (<see cref="Microsoft.Extensions.Caching.Memory.IMemoryCache"/>) entry TTL.
    /// </summary>
    /// <value>The L1 cache entry lifetime. The default value is <c>15</c> seconds (<c>TimeSpan.FromSeconds(15)</c>).</value>
    public TimeSpan L1Ttl { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>
    /// Gets or sets the L2 distributed (<see cref="Microsoft.Extensions.Caching.Distributed.IDistributedCache"/>) snapshot TTL.
    /// </summary>
    /// <value>The L2 cache entry lifetime. The default value is <c>5</c> minutes (<c>TimeSpan.FromMinutes(5)</c>).</value>
    public TimeSpan L2Ttl { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the retention TTL for L2 principal and tenant epoch keys.
    /// </summary>
    /// <value>The epoch key retention lifetime. The default value is <c>7</c> days (<c>TimeSpan.FromDays(7)</c>).</value>
    public TimeSpan EpochTtl { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Gets or sets the distributed and in-memory cache key namespace prefix.
    /// </summary>
    /// <value>The cache key prefix string. The default value is <c>"sec:perms"</c>.</value>
    public string KeyPrefix { get; set; } = "sec:perms";
}
