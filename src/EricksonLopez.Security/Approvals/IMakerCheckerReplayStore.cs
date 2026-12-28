// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Approvals;

using System;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines an atomic single-use replay prevention store for Maker-Checker approval grants,
/// ensuring each signed <c>GrantId</c> can be redeemed at most once before its expiration deadline.
/// </summary>
public interface IMakerCheckerReplayStore
{
    /// <summary>
    /// Atomically records <paramref name="grantId"/> as consumed until <paramref name="expiresAtUtc"/> if it has not been consumed yet.
    /// </summary>
    /// <param name="grantId">The unique canonical grant identifier.</param>
    /// <param name="expiresAtUtc">The UTC expiration timestamp of the grant.</param>
    /// <returns><see langword="true"/> if the grant was newly consumed; <see langword="false"/> if it was already consumed, expired, or rejected fail-closed.</returns>
    bool TryConsumeGrant(string grantId, DateTimeOffset expiresAtUtc);

    /// <summary>
    /// Atomically records <paramref name="grantId"/> as consumed asynchronously until <paramref name="expiresAtUtc"/> if it has not been consumed yet.
    /// </summary>
    /// <param name="grantId">The unique canonical grant identifier.</param>
    /// <param name="expiresAtUtc">The UTC expiration timestamp of the grant.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result is <see langword="true"/> if the grant was newly consumed; <see langword="false"/> if it was already consumed, expired, or rejected fail-closed.
    /// </returns>
    ValueTask<bool> TryConsumeGrantAsync(
        string grantId,
        DateTimeOffset expiresAtUtc,
        CancellationToken cancellationToken = default);
}
