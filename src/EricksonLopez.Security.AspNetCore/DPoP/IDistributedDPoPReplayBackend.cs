// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines a cluster-wide atomic compare-and-set anti-replay backend (such as Redis <c>SET key val NX PX ttl</c>
/// or a relational unique-key insert) for multi-node <see cref="DistributedCacheDPoPReplayStore"/> deployments.
/// </summary>
public interface IDistributedDPoPReplayBackend
{
    /// <summary>
    /// Atomically stores <paramref name="key"/> with expiration <paramref name="ttl"/> only if the key does not currently exist.
    /// </summary>
    /// <param name="key">The fully qualified replay cache key.</param>
    /// <param name="ttl">The time-to-live duration for which the key must remain reserved.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result is
    /// <see langword="true"/> if the key did not exist and was atomically stored;
    /// <see langword="false"/> if the key already existed or could not be acquired.
    /// </returns>
    Task<bool> TryStoreIfNotExistsAsync(
        string key,
        TimeSpan ttl,
        CancellationToken cancellationToken = default);
}
