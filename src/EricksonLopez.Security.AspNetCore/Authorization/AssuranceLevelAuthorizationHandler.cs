// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;
using System.Security.Claims;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Primitives;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Evaluates <see cref="AssuranceLevelRequirement"/> against all <c>aal</c> claims on the principal,
/// failing closed on contradictory or unparseable duplicate claims and stamping <see cref="AuthorizationFailureConstants.StepUpMfaRequired"/>
/// when step-up MFA assurance is insufficient.
/// </summary>
public sealed class AssuranceLevelAuthorizationHandler : AuthorizationHandler<AssuranceLevelRequirement>
{
    private readonly IHttpContextAccessor? _httpContextAccessor;

    /// <summary>
    /// Initializes a new instance of the <see cref="AssuranceLevelAuthorizationHandler"/> class.
    /// </summary>
    /// <param name="httpContextAccessor">Optional HTTP context accessor used to record failure reason codes.</param>
    public AssuranceLevelAuthorizationHandler(IHttpContextAccessor? httpContextAccessor = null)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    /// <inheritdoc />
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        AssuranceLevelRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(requirement);

        if (context.User.Identity?.IsAuthenticated != true)
        {
            context.Fail();
            return Task.CompletedTask;
        }

        if (!TryResolveEffectiveAssuranceLevel(context.User, out var effectiveAal) ||
            effectiveAal < requirement.MinimumAssuranceLevel)
        {
            var httpContext = context.Resource as HttpContext ?? _httpContextAccessor?.HttpContext;
            if (httpContext is not null)
            {
                httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey] = AuthorizationFailureConstants.StepUpMfaRequired;
            }

            context.Fail();
            return Task.CompletedTask;
        }

        context.Succeed(requirement);
        return Task.CompletedTask;
    }

    private static bool TryResolveEffectiveAssuranceLevel(
        ClaimsPrincipal user,
        out AuthenticationAssuranceLevel effectiveAal)
    {
        bool foundAny = false;
        effectiveAal = AuthenticationAssuranceLevel.Aal1;

        foreach (var claim in user.FindAll("aal"))
        {
            if (string.IsNullOrWhiteSpace(claim.Value) ||
                !AuthenticationAssuranceLevelWireFormat.TryParseWireCode(claim.Value, out var parsed) ||
                parsed == AuthenticationAssuranceLevel.None)
            {
                effectiveAal = AuthenticationAssuranceLevel.None;
                return false;
            }

            if (!foundAny)
            {
                effectiveAal = parsed;
                foundAny = true;
            }
            else if (parsed != effectiveAal)
            {
                // Contradictory duplicate 'aal' claims (e.g. [aal=aal3, aal=aal1]): fail closed!
                effectiveAal = AuthenticationAssuranceLevel.None;
                return false;
            }
        }

        return true;
    }
}
