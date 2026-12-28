// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Authorization;

using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Identifies the exact multi-plane security scope for resolving and caching a <see cref="PermissionSnapshot"/>.
/// </summary>
/// <param name="Plane">The execution <see cref="SecurityPlane"/> (<c>Control</c>, <c>Tenant</c>, or <c>Service</c>).</param>
/// <param name="PrincipalId">The user identifier (human planes) or service principal identifier (<c>Service</c> plane).</param>
/// <param name="TenantId">Optional tenant identifier (mandatory for <see cref="SecurityPlane.Tenant"/> and <see cref="SecurityPlane.Service"/>).</param>
/// <param name="CompanyId">Optional organization unit / company identifier.</param>
/// <param name="DelegationSessionId">Optional support delegation or impersonation session identifier. When non-empty, caches must be bypassed so revocation is evaluated live.</param>
public sealed record PermissionScopeKey(
    SecurityPlane Plane,
    string PrincipalId,
    string? TenantId = null,
    string? CompanyId = null,
    string? DelegationSessionId = null)
{
    /// <summary>
    /// Gets a value indicating whether this scope represents a live delegated/impersonated session that must bypass L1/L2 caching.
    /// </summary>
    public bool RequiresLiveEvaluation => !string.IsNullOrWhiteSpace(DelegationSessionId);

    /// <summary>
    /// Gets a value indicating whether this scope key satisfies mandatory security-plane isolation invariants
    /// (defined active plane, non-empty principal identifier, and non-empty tenant identifier on <see cref="SecurityPlane.Tenant"/> and <see cref="SecurityPlane.Service"/>).
    /// </summary>
    public bool IsValid =>
        Plane is SecurityPlane.Control or SecurityPlane.Tenant or SecurityPlane.Service &&
        !string.IsNullOrWhiteSpace(PrincipalId) &&
        (Plane == SecurityPlane.Control || !string.IsNullOrWhiteSpace(TenantId));
}
