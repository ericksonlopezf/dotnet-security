// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;
using System.Security.Claims;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Primitives;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Evaluates <see cref="SecurityPlaneRequirement"/> against verified principal claims (<c>plane</c>, <c>tenant_id</c>, <c>company_id</c>),
/// preventing cross-plane lateral movement, rejecting duplicate/contradictory plane or scope claims fail-closed,
/// and rejecting contaminated <c>CONTROL</c> plane tokens.
/// </summary>
public sealed class SecurityPlaneAuthorizationHandler : AuthorizationHandler<SecurityPlaneRequirement>
{
    private readonly IHttpContextAccessor? _httpContextAccessor;

    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityPlaneAuthorizationHandler"/> class.
    /// </summary>
    /// <param name="httpContextAccessor">Optional HTTP context accessor used to record failure reason codes.</param>
    public SecurityPlaneAuthorizationHandler(IHttpContextAccessor? httpContextAccessor = null)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    /// <inheritdoc />
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        SecurityPlaneRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(requirement);

        if (context.User.Identity?.IsAuthenticated != true ||
            requirement.ExpectedPlane is not (SecurityPlane.Control or SecurityPlane.Tenant or SecurityPlane.Service))
        {
            SetFailureCode(context, AuthorizationFailureConstants.SecurityPlaneForbidden);
            context.Fail();
            return Task.CompletedTask;
        }

        if (!TryGetSingleSecurityPlane(context.User, out var actualPlane) ||
            actualPlane != requirement.ExpectedPlane)
        {
            SetFailureCode(context, AuthorizationFailureConstants.SecurityPlaneForbidden);
            context.Fail();
            return Task.CompletedTask;
        }

        if (requirement.ExpectedPlane is SecurityPlane.Tenant or SecurityPlane.Service)
        {
            bool validTenant = TryGetSingleValidScopeClaim(context.User, "tenant_id", out _, out _);
            bool validCompany = TryGetSingleValidScopeClaim(context.User, "company_id", out _, out bool hasAnyCompanyClaim);

            if (!validTenant ||
                (requirement.RequireCompanyScope && !validCompany) ||
                (!requirement.RequireCompanyScope && hasAnyCompanyClaim && !validCompany))
            {
                SetFailureCode(context, AuthorizationFailureConstants.TenantContextMissing);
                context.Fail();
                return Task.CompletedTask;
            }
        }
        else
        {
            // Control plane: strictly ZERO tenant_id or company_id claims may exist across FindAll (even empty/contradictory pairs).
            if (HasAnyClaim(context.User, "tenant_id") || HasAnyClaim(context.User, "company_id"))
            {
                SetFailureCode(context, AuthorizationFailureConstants.ControlPlaneContaminated);
                context.Fail();
                return Task.CompletedTask;
            }
        }

        context.Succeed(requirement);
        return Task.CompletedTask;
    }

    private static bool TryGetSingleSecurityPlane(ClaimsPrincipal user, out SecurityPlane resolvedPlane)
    {
        resolvedPlane = SecurityPlane.None;
        bool foundAny = false;

        foreach (var claim in user.FindAll("plane"))
        {
            if (!SecurityPlaneWireFormat.TryParseWireCode(claim.Value, out var parsed) ||
                parsed == SecurityPlane.None)
            {
                resolvedPlane = SecurityPlane.None;
                return false;
            }

            if (foundAny && parsed != resolvedPlane)
            {
                resolvedPlane = SecurityPlane.None;
                return false;
            }

            resolvedPlane = parsed;
            foundAny = true;
        }

        return foundAny && resolvedPlane != SecurityPlane.None;
    }

    private static bool TryGetSingleValidScopeClaim(
        ClaimsPrincipal user,
        string claimType,
        out string? resolvedValue,
        out bool hasAnyClaim)
    {
        resolvedValue = null;
        hasAnyClaim = false;
        Guid? resolvedGuid = null;

        foreach (var claim in user.FindAll(claimType))
        {
            hasAnyClaim = true;
            if (string.IsNullOrWhiteSpace(claim.Value))
            {
                resolvedValue = null;
                return false;
            }

            var trimmed = claim.Value.Trim();
            if (Guid.TryParse(trimmed, out var parsedGuid))
            {
                if (parsedGuid == Guid.Empty)
                {
                    resolvedValue = null;
                    return false;
                }

                if (resolvedValue is not null && (!resolvedGuid.HasValue || resolvedGuid.Value != parsedGuid))
                {
                    resolvedValue = null;
                    return false;
                }

                resolvedGuid = parsedGuid;
                resolvedValue ??= trimmed;
            }
            else
            {
                if (resolvedValue is not null &&
                    (resolvedGuid.HasValue || !string.Equals(resolvedValue, trimmed, StringComparison.Ordinal)))
                {
                    resolvedValue = null;
                    return false;
                }

                resolvedValue = trimmed;
            }
        }

        return hasAnyClaim && resolvedValue is not null;
    }

    private static bool HasAnyClaim(ClaimsPrincipal user, string claimType)
    {
        foreach (var _ in user.FindAll(claimType))
        {
            return true;
        }

        return false;
    }

    private void SetFailureCode(AuthorizationHandlerContext context, string code)
    {
        var httpContext = context.Resource as HttpContext ?? _httpContextAccessor?.HttpContext;
        if (httpContext is not null)
        {
            httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey] = code;
        }
    }
}
