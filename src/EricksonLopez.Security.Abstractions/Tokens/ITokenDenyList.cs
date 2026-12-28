// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines a fail-closed distributed token and principal revocation deny-list contract for immediate invalidation
/// of compromised JWTs (<c>jti</c>) and active principal sessions.
/// </summary>
public interface ITokenDenyList
{
    /// <summary>
    /// Adds a specific token identifier (<c>jti</c>) to the revocation deny-list for its remaining time-to-live.
    /// </summary>
    /// <param name="jti">The unique token identifier (<c>jti</c>).</param>
    /// <param name="ttl">The time-to-live duration for the revocation entry.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>A task representing the asynchronous revocation write.</returns>
    /// <exception cref="TokenRevocationStoreUnavailableException">The underlying revocation store is unreachable.</exception>
    Task DenyTokenAsync(string jti, TimeSpan ttl, CancellationToken cancellationToken = default);

    /// <summary>
    /// Determines whether a specific token identifier (<c>jti</c>) has been revoked.
    /// Implementations must enforce fail-closed semantics: empty <paramref name="jti"/> returns <see langword="true"/>,
    /// and store connectivity failures throw <see cref="TokenRevocationStoreUnavailableException"/>.
    /// </summary>
    /// <param name="jti">The unique token identifier (<c>jti</c>).</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns><see langword="true"/> if the token is denied or missing a valid identifier; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="TokenRevocationStoreUnavailableException">The underlying revocation store is unreachable.</exception>
    Task<bool> IsTokenDeniedAsync(string jti, CancellationToken cancellationToken = default);

    /// <summary>
    /// Globally revokes all active tokens for a principal identifier over the specified <paramref name="ttl"/> window.
    /// </summary>
    /// <param name="principalId">The unique user or service principal identifier.</param>
    /// <param name="ttl">The revocation window duration (must cover maximum token lifetime).</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>A task representing the asynchronous principal revocation write.</returns>
    /// <exception cref="TokenRevocationStoreUnavailableException">The underlying revocation store is unreachable.</exception>
    Task DenyPrincipalAsync(string principalId, TimeSpan ttl, CancellationToken cancellationToken = default);

    /// <summary>
    /// Determines whether a principal identifier is currently subject to global token revocation.
    /// Implementations must enforce fail-closed semantics: empty <paramref name="principalId"/> returns <see langword="true"/>,
    /// and store connectivity failures throw <see cref="TokenRevocationStoreUnavailableException"/>.
    /// </summary>
    /// <param name="principalId">The unique user or service principal identifier.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns><see langword="true"/> if the principal is denied or empty; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="TokenRevocationStoreUnavailableException">The underlying revocation store is unreachable.</exception>
    Task<bool> IsPrincipalDeniedAsync(string principalId, CancellationToken cancellationToken = default);
}
