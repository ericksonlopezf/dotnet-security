// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Approvals;

using System;

/// <summary>
/// Represents a cryptographically verified Maker-Checker supervisor approval grant bound to an explicit actor/maker,
/// approver/checker, company, scope, optional target resource and payload digest, and single-use expiration window.
/// </summary>
/// <param name="GrantId">The unique grant identifier (UUIDv7).</param>
/// <param name="CompanyId">The isolated company identifier to which this grant is bound (<see cref="Guid.Empty"/> when string-principal scoped).</param>
/// <param name="ApproverId">The authenticated supervisor/approver GUID (<see cref="Guid.Empty"/> when non-GUID string principal).</param>
/// <param name="ActorId">The requesting operator GUID (<see cref="Guid.Empty"/> when non-GUID string principal).</param>
/// <param name="Scope">The normalized operation scope authorized by this grant.</param>
/// <param name="IssuedAtUtc">The UTC timestamp at which the grant was signed.</param>
/// <param name="ExpiresAtUtc">The UTC expiration timestamp after which the grant is rejected.</param>
public sealed record VerifiedApprovalGrant(
    Guid GrantId,
    Guid CompanyId,
    Guid ApproverId,
    Guid ActorId,
    string Scope,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc)
{
    /// <summary>
    /// Gets the canonical requesting maker/operator principal identifier.
    /// </summary>
    public string MakerId { get; init; } = ActorId == Guid.Empty ? string.Empty : ActorId.ToString("N");

    /// <summary>
    /// Gets the canonical approving checker/supervisor principal identifier.
    /// </summary>
    public string CheckerId { get; init; } = ApproverId == Guid.Empty ? string.Empty : ApproverId.ToString("N");

    /// <summary>
    /// Gets the bound target resource identifier, or <c>"*"</c> when issued via an unbound legacy overload.
    /// </summary>
    public string TargetResourceId { get; init; } = "*";

    /// <summary>
    /// Gets the bound lowercase SHA-256 hex digest of the approved operation payload, or <c>"*"</c> when issued via an unbound legacy overload.
    /// </summary>
    public string PayloadSha256Hex { get; init; } = "*";
}
