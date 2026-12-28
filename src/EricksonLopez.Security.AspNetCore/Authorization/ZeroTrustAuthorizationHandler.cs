// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Evaluates <see cref="ZeroTrustRequirement"/> by verifying fail-closed token/principal revocation state
/// (via <see cref="ITokenRevocationStore"/> or <see cref="ITokenDenyList"/>) followed by fail-closed ABAC
/// policy evaluation via <see cref="IAbacPolicyEngine"/>.
/// </summary>
public sealed class ZeroTrustAuthorizationHandler : AuthorizationHandler<ZeroTrustRequirement>
{
    private readonly IAbacPolicyEngine _policyEngine;
    private readonly IReadOnlyList<AbacPolicy> _registeredPolicies;
    private readonly ITokenRevocationStore? _revocationStore;
    private readonly ITokenDenyList? _tokenDenyList;
    private readonly IHttpContextAccessor? _httpContextAccessor;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="ZeroTrustAuthorizationHandler"/> class.
    /// </summary>
    /// <param name="policyEngine">The ABAC policy decision point engine.</param>
    /// <param name="policies">Optional global ABAC policies registered in DI.</param>
    /// <param name="revocationStore">Optional durable <see cref="ITokenRevocationStore"/> (for example, PostgreSQL).</param>
    /// <param name="tokenDenyList">Optional fallback <see cref="ITokenDenyList"/>.</param>
    /// <param name="httpContextAccessor">Optional HTTP context accessor for environment attributes and failure diagnostics.</param>
    /// <param name="timeProvider">Optional <see cref="TimeProvider"/> for request timestamp environment attributes.</param>
    /// <exception cref="ArgumentNullException"><paramref name="policyEngine"/> is <see langword="null"/>.</exception>
    public ZeroTrustAuthorizationHandler(
        IAbacPolicyEngine policyEngine,
        IEnumerable<AbacPolicy>? policies = null,
        ITokenRevocationStore? revocationStore = null,
        ITokenDenyList? tokenDenyList = null,
        IHttpContextAccessor? httpContextAccessor = null,
        TimeProvider? timeProvider = null)
    {
        _policyEngine = policyEngine ?? throw new ArgumentNullException(nameof(policyEngine));
        _registeredPolicies = policies?.ToArray() ?? [];
        _revocationStore = revocationStore;
        _tokenDenyList = tokenDenyList;
        _httpContextAccessor = httpContextAccessor;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ZeroTrustRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(requirement);

        if (context.User.Identity?.IsAuthenticated != true)
        {
            MarkFailure(context, AuthorizationFailureConstants.PermissionRevoked, unavailable: false);
            context.Fail();
            return;
        }

        var subjectId = FindSingleNonEmptyClaim(context.User, "sub") ??
                        FindSingleNonEmptyClaim(context.User, ClaimTypes.NameIdentifier);
        var jti = FindSingleNonEmptyClaim(context.User, "jti");

        if (requirement.CheckRevocation)
        {
            if (requirement.RequireTokenId && string.IsNullOrWhiteSpace(jti))
            {
                MarkFailure(context, AuthorizationFailureConstants.InvalidTokenScope, unavailable: false);
                context.Fail();
                return;
            }

            if (_revocationStore is not null)
            {
                if (!string.IsNullOrWhiteSpace(jti))
                {
                    var tokenRevoked = await _revocationStore.IsTokenRevokedAsync(jti).ConfigureAwait(false);
                    if (tokenRevoked.IsFailure)
                    {
                        MarkFailure(context, AuthorizationFailureConstants.ServiceUnavailable, unavailable: true);
                        context.Fail();
                        return;
                    }

                    if (tokenRevoked.Value)
                    {
                        MarkFailure(context, AuthorizationFailureConstants.MembershipSuspended, unavailable: false);
                        context.Fail();
                        return;
                    }
                }

                if (!string.IsNullOrWhiteSpace(subjectId))
                {
                    var principalRevoked = await _revocationStore.IsPrincipalRevokedAsync(subjectId).ConfigureAwait(false);
                    if (principalRevoked.IsFailure)
                    {
                        MarkFailure(context, AuthorizationFailureConstants.ServiceUnavailable, unavailable: true);
                        context.Fail();
                        return;
                    }

                    if (principalRevoked.Value)
                    {
                        MarkFailure(context, AuthorizationFailureConstants.MembershipSuspended, unavailable: false);
                        context.Fail();
                        return;
                    }
                }
            }
            else if (_tokenDenyList is not null)
            {
                try
                {
                    if (!string.IsNullOrWhiteSpace(jti) &&
                        await _tokenDenyList.IsTokenDeniedAsync(jti).ConfigureAwait(false))
                    {
                        MarkFailure(context, AuthorizationFailureConstants.MembershipSuspended, unavailable: false);
                        context.Fail();
                        return;
                    }

                    if (!string.IsNullOrWhiteSpace(subjectId) &&
                        await _tokenDenyList.IsPrincipalDeniedAsync(subjectId).ConfigureAwait(false))
                    {
                        MarkFailure(context, AuthorizationFailureConstants.MembershipSuspended, unavailable: false);
                        context.Fail();
                        return;
                    }
                }
                catch (TokenRevocationStoreUnavailableException)
                {
                    MarkFailure(context, AuthorizationFailureConstants.ServiceUnavailable, unavailable: true);
                    context.Fail();
                    return;
                }
            }
        }

        var abacContext = requirement.ContextFactory is not null
            ? requirement.ContextFactory(context, requirement)
            : BuildDefaultAbacContext(context, requirement, subjectId);

        var policies = requirement.Policies ?? _registeredPolicies;
        var decision = _policyEngine.EvaluateFailClosed(abacContext, policies);

        if (decision.Status == AbacDecisionStatus.Permit)
        {
            context.Succeed(requirement);
        }
        else
        {
            MarkFailure(context, AuthorizationFailureConstants.PermissionRevoked, unavailable: false);
            context.Fail();
        }
    }

    private AbacContext BuildDefaultAbacContext(
        AuthorizationHandlerContext context,
        ZeroTrustRequirement requirement,
        string? subjectId)
    {
        var abac = new AbacContext()
            .WithAction(requirement.Action)
            .WithResource("Name", requirement.Resource)
            .WithResource("Type", requirement.Resource)
            .WithEnvironment("UtcNow", _timeProvider.GetUtcNow());

        if (!string.IsNullOrWhiteSpace(subjectId))
        {
            abac.WithSubject("Id", subjectId);
            abac.WithSubject("sub", subjectId);
        }

        var claimsByType = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var claim in context.User.Claims)
        {
            AddClaimValue(claimsByType, claim.Type, claim.Value);
            if (string.Equals(claim.Type, ClaimTypes.Role, StringComparison.Ordinal))
            {
                AddClaimValue(claimsByType, "role", claim.Value);
            }
        }

        foreach (var kvp in claimsByType)
        {
            object value = kvp.Value.Count == 1 ? kvp.Value[0] : kvp.Value;
            abac.WithSubject(kvp.Key, value);
        }

        var httpContext = context.Resource as HttpContext ?? _httpContextAccessor?.HttpContext;
        if (httpContext is not null)
        {
            abac.WithEnvironment("Method", httpContext.Request.Method);
            abac.WithEnvironment("Path", httpContext.Request.Path.Value ?? string.Empty);
            if (httpContext.Connection.RemoteIpAddress is { } remoteIp)
            {
                abac.WithEnvironment("RemoteIp", remoteIp.ToString());
            }
        }

        return abac;
    }

    private static void AddClaimValue(Dictionary<string, List<string>> map, string key, string value)
    {
        if (!map.TryGetValue(key, out var list))
        {
            list = [];
            map[key] = list;
        }

        if (!list.Contains(value, StringComparer.Ordinal))
        {
            list.Add(value);
        }
    }

    private static string? FindSingleNonEmptyClaim(ClaimsPrincipal user, string claimType)
    {
        string? value = null;
        foreach (var claim in user.FindAll(claimType))
        {
            if (string.IsNullOrWhiteSpace(claim.Value))
            {
                return null;
            }

            if (value is not null && !string.Equals(value, claim.Value, StringComparison.Ordinal))
            {
                return null; // Reject contradictory duplicate identity claims fail-closed
            }

            value = claim.Value;
        }

        return value;
    }

    private void MarkFailure(AuthorizationHandlerContext context, string failureCode, bool unavailable)
    {
        var httpContext = context.Resource as HttpContext ?? _httpContextAccessor?.HttpContext;
        if (httpContext is not null)
        {
            httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey] = failureCode;
            if (unavailable)
            {
                httpContext.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
            }
        }
    }
}
