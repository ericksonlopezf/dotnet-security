// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

/// <summary>
/// Defines canonical <see cref="Microsoft.AspNetCore.Http.HttpContext.Items"/> keys and machine-readable
/// authorization failure codes used across Zero-Trust authentication and authorization handlers.
/// </summary>
public static class AuthorizationFailureConstants
{
    /// <summary>
    /// Specifies the <see cref="Microsoft.AspNetCore.Http.HttpContext.Items"/> key storing the machine-readable authorization failure code.
    /// </summary>
    public const string FailureCodeItemKey = "AuthFailureCode";

    /// <summary>
    /// Specifies the <see cref="Microsoft.AspNetCore.Http.HttpContext.Items"/> key flagging fail-closed authentication/revocation infrastructure unavailability (<c>503</c>).
    /// </summary>
    public const string InfrastructureUnavailableItemKey = "AuthInfrastructureUnavailable";

    /// <summary>
    /// Specifies the failure code emitted when revocation or authorization infrastructure is unreachable (<c>503</c>).
    /// </summary>
    public const string ServiceUnavailable = "SERVICE_UNAVAILABLE";

    /// <summary>
    /// Specifies the failure code emitted when a token's <c>scope</c> / <c>token_use</c> claim does not match the endpoint's bounded purpose.
    /// </summary>
    public const string InvalidTokenScope = "INVALID_TOKEN_SCOPE";

    /// <summary>
    /// Specifies the failure code emitted when an operation is prohibited during a delegated support impersonation session.
    /// </summary>
    public const string ImpersonationForbidden = "IMPERSONATION_FORBIDDEN";

    /// <summary>
    /// Specifies the failure code emitted when a principal attempts to cross <c>CONTROL</c>, <c>TENANT</c>, or <c>M2M</c> plane boundaries.
    /// </summary>
    public const string SecurityPlaneForbidden = "SECURITY_PLANE_FORBIDDEN";

    /// <summary>
    /// Specifies the failure code emitted when a <c>TENANT</c> or <c>M2M</c> principal lacks mandatory tenant or organization scope claims.
    /// </summary>
    public const string TenantContextMissing = "TENANT_CONTEXT_MISSING";

    /// <summary>
    /// Specifies the failure code emitted when a <c>CONTROL</c> plane token is contaminated with tenant or company claims.
    /// </summary>
    public const string ControlPlaneContaminated = "CONTROL_PLANE_CONTAMINATED";

    /// <summary>
    /// Specifies the failure code emitted when an operation requires elevated multi-factor assurance (<c>AAL2+</c>).
    /// </summary>
    public const string StepUpMfaRequired = "STEP_UP_MFA_REQUIRED";

    /// <summary>
    /// Specifies the failure code emitted when a principal account or membership is suspended or revoked.
    /// </summary>
    public const string MembershipSuspended = "MEMBERSHIP_SUSPENDED";

    /// <summary>
    /// Specifies the failure code emitted when the target tenant or organization unit is suspended or inactive.
    /// </summary>
    public const string TenantSuspended = "TENANT_SUSPENDED";

    /// <summary>
    /// Specifies the failure code emitted when the principal lacks the required permission code.
    /// </summary>
    public const string PermissionRevoked = "PERMISSION_REVOKED";

    /// <summary>
    /// Specifies the failure code emitted when an M2M API credential is missing, malformed, revoked, or expired.
    /// </summary>
    public const string InvalidApiKey = "INVALID_API_KEY";
}
