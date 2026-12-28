// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

/// <summary>
/// Defines canonical authentication scheme names for purpose-bounded JWT bearer and M2M API key pipelines.
/// </summary>
public static class BoundedAuthSchemeNames
{
    /// <summary>
    /// Specifies the operational human session RS256 access token scheme (<c>scope = "access"</c>).
    /// </summary>
    public const string Bearer = "Bearer";

    /// <summary>
    /// Specifies the pre-authentication onboarding RS256 token scheme (<c>scope = "pre_auth:onboarding"</c>).
    /// </summary>
    public const string OnboardingBearer = "OnboardingBearer";

    /// <summary>
    /// Specifies the pre-authentication MFA challenge RS256 token scheme (<c>scope = "pre_auth:mfa"</c>).
    /// </summary>
    public const string MfaChallengeBearer = "MfaChallengeBearer";

    /// <summary>
    /// Specifies the pre-authentication multi-tenant selection RS256 token scheme (<c>scope = "pre_auth:tenant_selection"</c>).
    /// </summary>
    public const string TenantSelectionBearer = "TenantSelectionBearer";

    /// <summary>
    /// Specifies the machine-to-machine (M2M) service credential authentication scheme (<c>scope = "m2m"</c>).
    /// </summary>
    public const string ApiKey = "ApiKey";

    /// <summary>
    /// Specifies the comma-delimited list of all human JWT authentication schemes.
    /// </summary>
    public const string AllHumanBearerSchemes =
        Bearer + "," + OnboardingBearer + "," + MfaChallengeBearer + "," + TenantSelectionBearer;
}
