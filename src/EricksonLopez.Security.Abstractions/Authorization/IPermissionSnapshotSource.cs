// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Authorization;

using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines the authoritative persistence data source used by <see cref="IGenerationalPermissionCache"/>
/// on L1+L2 cache misses or live delegated session evaluations.
/// </summary>
public interface IPermissionSnapshotSource
{
    /// <summary>
    /// Resolves the authoritative <see cref="PermissionSnapshot"/> for <paramref name="key"/> from the backing store.
    /// </summary>
    /// <param name="key">The multi-plane permission scope key.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the resolved <see cref="PermissionSnapshot"/>.
    /// </returns>
    ValueTask<PermissionSnapshot> ResolveSnapshotAsync(
        PermissionScopeKey key,
        CancellationToken cancellationToken = default);
}
