// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Approvals;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Defines the contract for issuing and validating cryptographic single-use Maker-Checker approval grants enforcing
/// dual-control separation of duties (<c>ApproverId != ActorId</c> / <c>MakerId != CheckerId</c>), company isolation,
/// operation scope, target resource and payload binding, replay prevention, and short-lived expiration.
/// </summary>
public interface IMakerCheckerGrantValidator
{
    /// <summary>
    /// Issues a signed short-lived Maker-Checker approval grant token for an authorized approver distinct from the requesting actor.
    /// </summary>
    /// <param name="approverId">The authenticated supervisor/approver user identifier.</param>
    /// <param name="actorId">The requesting operator user identifier (must differ from <paramref name="approverId"/>).</param>
    /// <param name="companyId">The company identifier scoping the operation.</param>
    /// <param name="scope">The required operation scope (for example, <c>"sales:sell-below-cost"</c>).</param>
    /// <param name="ttl">Optional custom grant time-to-live. When <see langword="null"/>, defaults to 5 minutes.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the signed compact grant token string on success;
    /// otherwise, a validation or forbidden <see cref="Error"/>.
    /// </returns>
    Result<string> IssueGrant(
        Guid approverId,
        Guid actorId,
        Guid companyId,
        string scope,
        TimeSpan? ttl = null);

    /// <summary>
    /// Issues a signed short-lived Maker-Checker approval grant token bound to a specific target resource and operation payload SHA-256 digest.
    /// </summary>
    /// <param name="approverId">The authenticated supervisor/approver user identifier.</param>
    /// <param name="actorId">The requesting operator user identifier (must differ from <paramref name="approverId"/>).</param>
    /// <param name="companyId">The company identifier scoping the operation.</param>
    /// <param name="scope">The required operation scope.</param>
    /// <param name="targetResourceId">The target resource identifier being approved (e.g., <c>"wire-transfer:9912"</c>).</param>
    /// <param name="payloadSha256Hex">The SHA-256 hex digest of the exact approved request payload/amount.</param>
    /// <param name="ttl">Optional custom grant time-to-live. When <see langword="null"/>, defaults to 5 minutes.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the signed compact grant token string on success;
    /// otherwise, a validation or forbidden <see cref="Error"/>.
    /// </returns>
    Result<string> IssueGrant(
        Guid approverId,
        Guid actorId,
        Guid companyId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex,
        TimeSpan? ttl = null);

    /// <summary>
    /// Issues a signed short-lived Maker-Checker approval grant token for string principal identifiers using wildcard resource/payload defaults.
    /// </summary>
    /// <param name="makerId">The requesting maker/operator principal identifier.</param>
    /// <param name="checkerId">The approving checker/supervisor principal identifier (must differ from <paramref name="makerId"/>).</param>
    /// <param name="scope">The required operation scope.</param>
    /// <param name="ttl">Optional custom grant time-to-live. When <see langword="null"/>, defaults to 5 minutes.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the signed compact grant token string on success;
    /// otherwise, a validation or forbidden <see cref="Error"/>.
    /// </returns>
    Result<string> IssueGrant(
        string makerId,
        string checkerId,
        string scope,
        TimeSpan? ttl = null);

    /// <summary>
    /// Issues a signed short-lived Maker-Checker approval grant token for string principal identifiers bound to a specific target resource and payload SHA-256 digest.
    /// </summary>
    /// <param name="makerId">The requesting maker/operator principal identifier.</param>
    /// <param name="checkerId">The approving checker/supervisor principal identifier (must differ from <paramref name="makerId"/>).</param>
    /// <param name="scope">The required operation scope.</param>
    /// <param name="targetResourceId">The target resource identifier being approved.</param>
    /// <param name="payloadSha256Hex">The SHA-256 hex digest of the exact approved request payload.</param>
    /// <param name="ttl">Optional custom grant time-to-live. When <see langword="null"/>, defaults to 5 minutes.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the signed compact grant token string on success;
    /// otherwise, a validation or forbidden <see cref="Error"/>.
    /// </returns>
    Result<string> IssueGrant(
        string makerId,
        string checkerId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex,
        TimeSpan? ttl = null);

    /// <summary>
    /// Validates and atomically consumes a signed Maker-Checker approval grant token synchronously in constant time.
    /// </summary>
    /// <param name="token">The compact signed approval token.</param>
    /// <param name="actorId">The requesting operator user identifier executing the guarded action.</param>
    /// <param name="companyId">The active company identifier.</param>
    /// <param name="requiredScope">The required operation scope.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the verified <see cref="VerifiedApprovalGrant"/> on success;
    /// otherwise, an unauthorized, forbidden, or validation <see cref="Error"/>.
    /// </returns>
    Result<VerifiedApprovalGrant> Validate(
        ReadOnlySpan<char> token,
        Guid actorId,
        Guid companyId,
        string requiredScope);

    /// <summary>
    /// Validates and atomically consumes a resource- and payload-bound Maker-Checker approval grant token synchronously.
    /// </summary>
    /// <param name="token">The compact signed approval token.</param>
    /// <param name="actorId">The requesting operator user identifier executing the guarded action.</param>
    /// <param name="companyId">The active company identifier.</param>
    /// <param name="requiredScope">The required operation scope.</param>
    /// <param name="expectedTargetResourceId">The target resource identifier being mutated.</param>
    /// <param name="expectedPayloadSha256Hex">The SHA-256 hex digest of the executing payload.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing the verified <see cref="VerifiedApprovalGrant"/> on success;
    /// otherwise, an unauthorized, forbidden, or validation <see cref="Error"/>.
    /// </returns>
    Result<VerifiedApprovalGrant> Validate(
        ReadOnlySpan<char> token,
        Guid actorId,
        Guid companyId,
        string requiredScope,
        string expectedTargetResourceId,
        string expectedPayloadSha256Hex);

    /// <summary>
    /// Validates and atomically consumes a signed Maker-Checker approval grant token asynchronously.
    /// </summary>
    /// <param name="token">The compact signed approval token.</param>
    /// <param name="actorId">The requesting operator user identifier executing the guarded action.</param>
    /// <param name="companyId">The active company identifier.</param>
    /// <param name="requiredScope">The required operation scope.</param>
    /// <param name="ct">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="VerifiedApprovalGrant"/> on success;
    /// otherwise, an unauthorized, forbidden, or validation <see cref="Error"/>.
    /// </returns>
    ValueTask<Result<VerifiedApprovalGrant>> ValidateAsync(
        string token,
        Guid actorId,
        Guid companyId,
        string requiredScope,
        CancellationToken ct = default);

    /// <summary>
    /// Validates and atomically consumes a resource- and payload-bound Maker-Checker approval grant token asynchronously.
    /// </summary>
    /// <param name="token">The compact signed approval token.</param>
    /// <param name="actorId">The requesting operator user identifier executing the guarded action.</param>
    /// <param name="companyId">The active company identifier.</param>
    /// <param name="requiredScope">The required operation scope.</param>
    /// <param name="expectedTargetResourceId">The target resource identifier being mutated.</param>
    /// <param name="expectedPayloadSha256Hex">The SHA-256 hex digest of the executing payload.</param>
    /// <param name="ct">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="VerifiedApprovalGrant"/> on success;
    /// otherwise, an unauthorized, forbidden, or validation <see cref="Error"/>.
    /// </returns>
    ValueTask<Result<VerifiedApprovalGrant>> ValidateAsync(
        string token,
        Guid actorId,
        Guid companyId,
        string requiredScope,
        string expectedTargetResourceId,
        string expectedPayloadSha256Hex,
        CancellationToken ct = default);

    /// <summary>
    /// Validates and atomically consumes an unbound string-principal Maker-Checker approval grant token asynchronously.
    /// </summary>
    /// <param name="token">The compact signed approval token.</param>
    /// <param name="expectedMakerId">The requesting maker/operator principal identifier.</param>
    /// <param name="expectedScope">The required operation scope.</param>
    /// <param name="ct">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="VerifiedApprovalGrant"/> on success;
    /// otherwise, an unauthorized, forbidden, or validation <see cref="Error"/>.
    /// </returns>
    ValueTask<Result<VerifiedApprovalGrant>> ValidateAsync(
        string token,
        string expectedMakerId,
        string expectedScope,
        CancellationToken ct = default);

    /// <summary>
    /// Validates and atomically consumes a resource- and payload-bound string-principal Maker-Checker approval grant token asynchronously.
    /// </summary>
    /// <param name="token">The compact signed approval token.</param>
    /// <param name="expectedMakerId">The requesting maker/operator principal identifier.</param>
    /// <param name="expectedScope">The required operation scope.</param>
    /// <param name="expectedTargetResourceId">The expected target resource identifier.</param>
    /// <param name="expectedPayloadSha256Hex">The expected SHA-256 hex digest of the operation payload.</param>
    /// <param name="ct">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="VerifiedApprovalGrant"/> on success;
    /// otherwise, an unauthorized, forbidden, or validation <see cref="Error"/>.
    /// </returns>
    ValueTask<Result<VerifiedApprovalGrant>> ValidateGrantAsync(
        string token,
        string expectedMakerId,
        string expectedScope,
        string expectedTargetResourceId,
        string expectedPayloadSha256Hex,
        CancellationToken ct = default);
}
