// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;

/// <summary>
/// Represents the outcome of validating an RFC 9449 DPoP proof JWT.
/// </summary>
public sealed class DPoPProofValidationResult
{
    private DPoPProofValidationResult(
        bool isValid,
        DPoPFailureReason failureReason,
        string? errorCode,
        string? errorDescription,
        string? jti,
        string? jwkThumbprint,
        DateTimeOffset? issuedAtUtc)
    {
        IsValid = isValid;
        FailureReason = failureReason;
        ErrorCode = errorCode;
        ErrorDescription = errorDescription;
        Jti = jti;
        JwkThumbprint = jwkThumbprint;
        IssuedAtUtc = issuedAtUtc;
    }

    /// <summary>
    /// Gets a value indicating whether the DPoP proof passed all structural, cryptographic, binding, freshness, and anti-replay checks.
    /// </summary>
    public bool IsValid { get; }

    /// <summary>
    /// Gets the structured failure reason when <see cref="IsValid"/> is <see langword="false"/>, or <see cref="DPoPFailureReason.None"/> on success.
    /// </summary>
    public DPoPFailureReason FailureReason { get; }

    /// <summary>
    /// Gets the deterministic machine-readable error identifier when <see cref="IsValid"/> is <see langword="false"/>.
    /// </summary>
    public string? ErrorCode { get; }

    /// <summary>
    /// Gets the RFC 9449 <c>error_description</c> diagnostic summary when <see cref="IsValid"/> is <see langword="false"/>.
    /// </summary>
    public string? ErrorDescription { get; }

    /// <summary>
    /// Gets the validated <c>jti</c> proof identifier when <see cref="IsValid"/> is <see langword="true"/>.
    /// </summary>
    public string? Jti { get; }

    /// <summary>
    /// Gets the validated RFC 7638 JWK SHA-256 thumbprint (<c>jkt</c>) when <see cref="IsValid"/> is <see langword="true"/>.
    /// </summary>
    public string? JwkThumbprint { get; }

    /// <summary>
    /// Gets the validated <c>iat</c> timestamp when <see cref="IsValid"/> is <see langword="true"/>.
    /// </summary>
    public DateTimeOffset? IssuedAtUtc { get; }

    /// <summary>
    /// Gets the RFC 9449 §7.1 <c>WWW-Authenticate: DPoP error="..."</c> token corresponding to <see cref="FailureReason"/>.
    /// </summary>
    public string WwwAuthenticateError =>
        FailureReason is DPoPFailureReason.KeyThumbprintMismatch or DPoPFailureReason.MissingTokenKeyBinding
            ? "invalid_token"
            : "invalid_dpop_proof";

    /// <summary>
    /// Creates a successful <see cref="DPoPProofValidationResult"/>.
    /// </summary>
    /// <param name="jti">The validated proof <c>jti</c>.</param>
    /// <param name="jwkThumbprint">The validated RFC 7638 JWK SHA-256 thumbprint.</param>
    /// <param name="issuedAtUtc">The validated <c>iat</c> timestamp.</param>
    /// <returns>A valid <see cref="DPoPProofValidationResult"/>.</returns>
    public static DPoPProofValidationResult Success(string jti, string jwkThumbprint, DateTimeOffset issuedAtUtc) =>
        new(
            isValid: true,
            failureReason: DPoPFailureReason.None,
            errorCode: null,
            errorDescription: null,
            jti: jti,
            jwkThumbprint: jwkThumbprint,
            issuedAtUtc: issuedAtUtc);

    /// <summary>
    /// Creates a failed <see cref="DPoPProofValidationResult"/>.
    /// </summary>
    /// <param name="reason">The structured failure reason.</param>
    /// <param name="errorCode">The machine-readable error identifier.</param>
    /// <param name="errorDescription">The human-readable RFC 9449 error description.</param>
    /// <returns>A failed <see cref="DPoPProofValidationResult"/>.</returns>
    public static DPoPProofValidationResult Failure(DPoPFailureReason reason, string errorCode, string errorDescription) =>
        new(
            isValid: false,
            failureReason: reason,
            errorCode: errorCode,
            errorDescription: errorDescription,
            jti: null,
            jwkThumbprint: null,
            issuedAtUtc: null);
}
