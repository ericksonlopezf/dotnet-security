// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Abstractions;

using System;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines the contract for a replay cache that prevents SAML 2.0 assertion replay attacks across HTTP requests.
/// </summary>
public interface ISaml2ReplayCache
{
    /// <summary>
    /// Attempts to add an assertion ID to the cache with an expiration timestamp.
    /// </summary>
    /// <param name="assertionId">The unique ID of the SAML assertion.</param>
    /// <param name="expiration">The UTC timestamp when the assertion expires.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> whose result is <see langword="true"/> if the assertion ID was newly added,
    /// or <see langword="false"/> if it was already processed (replay detected) or rejected by capacity policy.
    /// </returns>
    Task<bool> TryAddAsync(string assertionId, DateTimeOffset expiration, CancellationToken cancellationToken = default);

    /// <summary>
    /// Checks whether an assertion ID is currently present in the cache and unexpired.
    /// </summary>
    /// <param name="assertionId">The unique ID of the SAML assertion.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> whose result is <see langword="true"/> if the assertion ID exists in the cache
    /// and has not expired; otherwise, <see langword="false"/>.
    /// </returns>
    Task<bool> ContainsAsync(string assertionId, CancellationToken cancellationToken = default);
}
