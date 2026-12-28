// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Evaluates <see cref="TokenUseRequirement"/> across all <c>token_use</c>, <c>scope</c>, <c>scp</c>, <c>pre_auth_scope</c>, and <c>amr</c> claims
/// to prevent pre-authentication or cross-purpose tokens from accessing operational endpoints and to enforce anti-impersonation boundaries.
/// </summary>
public sealed class TokenUseAuthorizationHandler : AuthorizationHandler<TokenUseRequirement>
{
    private readonly IHttpContextAccessor? _httpContextAccessor;

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenUseAuthorizationHandler"/> class.
    /// </summary>
    /// <param name="httpContextAccessor">Optional HTTP context accessor used to record failure reason codes.</param>
    public TokenUseAuthorizationHandler(IHttpContextAccessor? httpContextAccessor = null)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    /// <inheritdoc />
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        TokenUseRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(requirement);

        if (context.User.Identity?.IsAuthenticated != true)
        {
            context.Fail();
            return Task.CompletedTask;
        }

        if (string.IsNullOrWhiteSpace(requirement.ExpectedScope))
        {
            SetFailureCode(context, AuthorizationFailureConstants.InvalidTokenScope);
            context.Fail();
            return Task.CompletedTask;
        }

        var expectedScope = requirement.ExpectedScope.Trim();
        bool endpointAllowsPreAuth = IsPreAuthOrChallengeIdentifier(expectedScope);

        // 1. Validate all token_use claims: reject multiple contradictory token_use values.
        if (!TryValidateTokenUseClaims(context.User, expectedScope, endpointAllowsPreAuth, out bool tokenUseMatched))
        {
            SetFailureCode(context, AuthorizationFailureConstants.InvalidTokenScope);
            context.Fail();
            return Task.CompletedTask;
        }

        // 2. Enforce strict pre-auth / MFA challenge confinement across pre_auth_scope, scope, scp, and amr claims.
        if (ViolatesPreAuthConfinement(context.User, expectedScope, endpointAllowsPreAuth))
        {
            SetFailureCode(context, AuthorizationFailureConstants.InvalidTokenScope);
            context.Fail();
            return Task.CompletedTask;
        }

        bool scopeMatched = tokenUseMatched || HasExactTokenScope(context.User, "scope", expectedScope);
        if (!scopeMatched)
        {
            SetFailureCode(context, AuthorizationFailureConstants.InvalidTokenScope);
            context.Fail();
            return Task.CompletedTask;
        }

        // 3. Enforce anti-impersonation across ALL delegation/impersonation claims (never FindFirst).
        if (requirement.DisallowImpersonation &&
            (HasAnyNonEmptyClaim(context.User, "act") ||
             HasAnyNonEmptyClaim(context.User, "delegator_user_id") ||
             HasAnyNonEmptyClaim(context.User, "imp_sid") ||
             HasAnyNonEmptyClaim(context.User, "impersonation_session_id")))
        {
            SetFailureCode(context, AuthorizationFailureConstants.ImpersonationForbidden);
            context.Fail();
            return Task.CompletedTask;
        }

        context.Succeed(requirement);
        return Task.CompletedTask;
    }

    private static bool TryValidateTokenUseClaims(
        ClaimsPrincipal user,
        string expectedScope,
        bool endpointAllowsPreAuth,
        out bool tokenUseMatched)
    {
        tokenUseMatched = false;
        string? singleTokenUse = null;

        foreach (var claim in user.FindAll("token_use"))
        {
            if (string.IsNullOrWhiteSpace(claim.Value))
            {
                continue;
            }

            var parts = claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                var part = parts[i];
                if (!endpointAllowsPreAuth && IsPreAuthOrChallengeIdentifier(part))
                {
                    return false;
                }

                if (singleTokenUse is not null && !string.Equals(singleTokenUse, part, StringComparison.Ordinal))
                {
                    // Contradictory duplicate token_use values (e.g. [token_use="pre_auth:mfa", token_use="access"])
                    return false;
                }

                singleTokenUse = part;
            }
        }

        if (singleTokenUse is not null)
        {
            if (!string.Equals(singleTokenUse, expectedScope, StringComparison.Ordinal))
            {
                return false;
            }

            tokenUseMatched = true;
        }

        return true;
    }

    private static bool ViolatesPreAuthConfinement(
        ClaimsPrincipal user,
        string expectedScope,
        bool endpointAllowsPreAuth)
    {
        // Any pre_auth_scope claim confines the token exclusively to that pre-auth scope.
        foreach (var claim in user.FindAll("pre_auth_scope"))
        {
            if (!endpointAllowsPreAuth)
            {
                return true;
            }

            if (string.IsNullOrWhiteSpace(claim.Value) ||
                !string.Equals(claim.Value.Trim(), expectedScope, StringComparison.Ordinal))
            {
                return true;
            }
        }

        // Inspect all scope and scp tokens for pre-auth contamination.
        foreach (var claimType in new[] { "scope", "scp" })
        {
            foreach (var claim in user.FindAll(claimType))
            {
                if (string.IsNullOrWhiteSpace(claim.Value))
                {
                    continue;
                }

                var parts = claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    if (IsPreAuthOrChallengeIdentifier(parts[i]))
                    {
                        if (!endpointAllowsPreAuth ||
                            !string.Equals(parts[i], expectedScope, StringComparison.Ordinal))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        // Inspect all amr claims for restricted incomplete MFA challenge markers.
        if (!endpointAllowsPreAuth)
        {
            foreach (var claim in user.FindAll("amr"))
            {
                if (string.IsNullOrWhiteSpace(claim.Value))
                {
                    continue;
                }

                var parts = claim.Value.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    if (IsRestrictedPreAuthAmr(parts[i]))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static bool IsPreAuthOrChallengeIdentifier(string token) =>
        token.StartsWith("pre_auth", StringComparison.OrdinalIgnoreCase) ||
        token.StartsWith("pre-auth", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(token, "mfa_challenge", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(token, "mfa_pending", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(token, "pwd_reset", StringComparison.OrdinalIgnoreCase);

    private static bool IsRestrictedPreAuthAmr(string amrValue) =>
        amrValue.StartsWith("pre_auth", StringComparison.OrdinalIgnoreCase) ||
        amrValue.StartsWith("pre-auth", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(amrValue, "mfa_challenge", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(amrValue, "mfa_pending", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(amrValue, "challenge_pending", StringComparison.OrdinalIgnoreCase);

    private static bool HasAnyNonEmptyClaim(ClaimsPrincipal user, string claimType)
    {
        foreach (var claim in user.FindAll(claimType))
        {
            if (!string.IsNullOrWhiteSpace(claim.Value))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasExactTokenScope(ClaimsPrincipal user, string claimType, string expectedScope)
    {
        foreach (var claim in user.FindAll(claimType))
        {
            if (string.IsNullOrWhiteSpace(claim.Value))
            {
                continue;
            }

            var parts = claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                if (string.Equals(parts[i], expectedScope, StringComparison.Ordinal))
                {
                    return true;
                }
            }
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
