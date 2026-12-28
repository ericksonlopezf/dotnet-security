// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Authorization;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines a two-tier (L1 in-memory + L2 distributed epoch-keyed) stampede-protected permission cache
/// with strict fail-closed semantics (<see cref="PermissionSnapshot.Deny"/>) upon backing store or cache outages.
/// </summary>
public interface IGenerationalPermissionCache
{
    /// <summary>
    /// Resolves the effective <see cref="PermissionSnapshot"/> for <paramref name="key"/> using generational L1+L2 caching,
    /// bypassing caches for delegated/impersonated sessions, and returning <see cref="PermissionSnapshot.Deny"/> on failure.
    /// </summary>
    /// <param name="key">The multi-plane permission scope key.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the effective <see cref="PermissionSnapshot"/>.
    /// </returns>
    ValueTask<PermissionSnapshot> GetEffectiveSnapshotAsync(
        PermissionScopeKey key,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically bumps the L1 generation and the L2 principal epoch for <paramref name="principalId"/>,
    /// immediately invalidating all cached snapshots for that user or service principal without <c>SCAN</c> operations.
    /// </summary>
    /// <param name="principalId">The user or service principal identifier to invalidate.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>A <see cref="ValueTask"/> representing the asynchronous (or synchronously completed) invalidation operation.</returns>
    ValueTask InvalidatePrincipalAsync(string principalId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically bumps the L1 generation and the L2 principal epochs for a batch of <paramref name="principalIds"/> (for example, after a role mutation).
    /// </summary>
    /// <param name="principalIds">The principal identifiers to invalidate.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>A <see cref="ValueTask"/> representing the asynchronous (or synchronously completed) batch invalidation operation.</returns>
    ValueTask InvalidatePrincipalsAsync(IEnumerable<string> principalIds, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically bumps the L1 generation and the L2 tenant epoch for <paramref name="tenantId"/>,
    /// immediately invalidating all cached snapshots across the entire tenant in O(1) time.
    /// </summary>
    /// <param name="tenantId">The tenant identifier to invalidate.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>A <see cref="ValueTask"/> representing the asynchronous (or synchronously completed) invalidation operation.</returns>
    ValueTask InvalidateTenantAsync(string tenantId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Immediately bumps the local L1 in-memory generation counter so subsequent reads re-verify against L2 epochs.
    /// </summary>
    void InvalidateLocalGeneration();
}
