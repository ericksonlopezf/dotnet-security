// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Defines a durable, fail-closed revocation store for individual tokens (<c>jti</c>)
/// and global principal sessions (<c>sub</c>).
/// </summary>
public interface ITokenRevocationStore
{
    /// <summary>
    /// Records a token identifier (<c>jti</c>) as revoked until <paramref name="expiresAt"/>.
    /// </summary>
    /// <param name="jti">The unique token identifier (<c>jti</c>).</param>
    /// <param name="expiresAt">The UTC timestamp when the token naturally expires and the entry becomes eligible for purge.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result indicates success or contains a validation or storage <see cref="Error"/>.
    /// </returns>
    ValueTask<Result> RevokeTokenAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Determines whether a token identifier (<c>jti</c>) has been revoked and has not yet expired.
    /// Callers must treat failures fail-closed as denied.
    /// </summary>
    /// <param name="jti">The unique token identifier (<c>jti</c>).</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains <see langword="true"/> if revoked, <see langword="false"/> if not revoked,
    /// or a validation or storage <see cref="Error"/> if the store is unavailable.
    /// </returns>
    ValueTask<Result<bool>> IsTokenRevokedAsync(string jti, CancellationToken cancellationToken = default);

    /// <summary>
    /// Globally revokes all tokens for a principal until <paramref name="expiresAt"/>.
    /// </summary>
    /// <param name="principalId">The unique user or service principal identifier.</param>
    /// <param name="expiresAt">The UTC timestamp until which the principal revocation remains active.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result indicates success or contains a validation or storage <see cref="Error"/>.
    /// </returns>
    ValueTask<Result> RevokePrincipalAsync(string principalId, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Determines whether a principal identifier is currently subject to global token revocation.
    /// Callers must treat failures fail-closed as denied.
    /// </summary>
    /// <param name="principalId">The unique user or service principal identifier.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains <see langword="true"/> if revoked, <see langword="false"/> if not revoked,
    /// or a validation or storage <see cref="Error"/> if the store is unavailable.
    /// </returns>
    ValueTask<Result<bool>> IsPrincipalRevokedAsync(string principalId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes expired revocation entries whose <c>expires_at</c> timestamp is at or before current UTC time.
    /// </summary>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the number of purged entries on success, or a storage <see cref="Error"/>.
    /// </returns>
    ValueTask<Result<int>> PurgeExpiredAsync(CancellationToken cancellationToken = default);
}
