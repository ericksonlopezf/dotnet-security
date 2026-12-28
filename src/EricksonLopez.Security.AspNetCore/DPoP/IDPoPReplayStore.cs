// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines an atomic anti-replay store for RFC 9449 DPoP proof <c>jti</c> identifiers.
/// </summary>
public interface IDPoPReplayStore
{
    /// <summary>
    /// Atomically records <paramref name="jti"/> with the specified <paramref name="ttl"/> if it has not already been seen
    /// within its active validity window.
    /// </summary>
    /// <param name="jti">The unique DPoP proof token identifier.</param>
    /// <param name="ttl">The time-to-live duration for which the <c>jti</c> must remain blocked from replay.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result is <see langword="true"/> if <paramref name="jti"/> was newly acquired and is not a replay;
    /// <see langword="false"/> if <paramref name="jti"/> was already seen, invalid, or the store is saturated/unavailable (fail-closed).
    /// </returns>
    ValueTask<bool> TryAcquireJtiAsync(
        string jti,
        TimeSpan ttl,
        CancellationToken cancellationToken = default);
}
