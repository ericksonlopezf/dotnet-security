// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Context;

using System;
using System.Security.Claims;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Provides a scoped implementation of <see cref="IRequestSecurityContext"/> that resolves security properties
/// from the active <see cref="IHttpContextAccessor"/>, failing closed on unauthenticated or contradictory identity claims.
/// </summary>
public sealed class RequestSecurityContext : IRequestSecurityContext
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    /// <summary>
    /// Initializes a new instance of the <see cref="RequestSecurityContext"/> class with the specified HTTP context accessor.
    /// </summary>
    /// <param name="httpContextAccessor">The accessor for retrieving the ambient HTTP context.</param>
    /// <exception cref="ArgumentNullException"><paramref name="httpContextAccessor"/> is <see langword="null"/>.</exception>
    public RequestSecurityContext(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor ?? throw new ArgumentNullException(nameof(httpContextAccessor));
    }

    private HttpContext? HttpContext => _httpContextAccessor.HttpContext;

    /// <summary>
    /// Gets a value indicating whether the current request is authenticated.
    /// </summary>
    public bool IsAuthenticated => HttpContext?.User?.Identity?.IsAuthenticated == true;

    /// <summary>
    /// Gets the unique, unambiguous identifier of the authenticated actor (user or subject) for the current request,
    /// or <see langword="null"/> when unauthenticated or when contradictory duplicate subject claims are present.
    /// </summary>
    public string? ActorId
    {
        get
        {
            if (!IsAuthenticated)
            {
                return null;
            }

            var user = HttpContext?.User;
            if (user is null)
            {
                return null;
            }

            if (TryGetSingleDistinctClaim(user, ClaimTypes.NameIdentifier, out var actorId, out bool hasNameIdConflict))
            {
                if (hasNameIdConflict)
                {
                    return null;
                }

                if (TryGetSingleDistinctClaim(user, "sub", out var subId, out bool hasSubConflict))
                {
                    if (hasSubConflict || !string.Equals(actorId, subId, StringComparison.Ordinal))
                    {
                        return null;
                    }
                }

                return actorId;
            }

            if (hasNameIdConflict)
            {
                return null;
            }

            return TryGetSingleDistinctClaim(user, "sub", out var fallbackSub, out bool subConflict) && !subConflict
                ? fallbackSub
                : null;
        }
    }

    /// <summary>
    /// Gets the authenticated API key associated with the current HTTP request, if authenticated via API key.
    /// </summary>
    public ApiKey? ApiKey => HttpContext?.Items[ApiKeyAuthenticationHandler.HttpContextApiKeyItemKey] as ApiKey;

    /// <summary>
    /// Gets the claims principal associated with the current HTTP request context.
    /// </summary>
    public ClaimsPrincipal? Principal => HttpContext?.User;

    /// <inheritdoc />
    public bool HasScope(string scope)
    {
        if (string.IsNullOrWhiteSpace(scope))
        {
            return false;
        }

        var trimmedScope = scope.Trim();

        if (ApiKey is not null)
        {
            if (ApiKey.HasScope(trimmedScope))
            {
                return true;
            }

            if (ApiKey.Scopes is not null)
            {
                foreach (var keyScope in ApiKey.Scopes)
                {
                    if (ContainsScopeToken(keyScope, trimmedScope))
                    {
                        return true;
                    }
                }
            }
        }

        if (!IsAuthenticated)
        {
            return false;
        }

        var user = HttpContext?.User;
        if (user is not null)
        {
            bool targetIsPreAuth = trimmedScope.StartsWith("pre_auth", StringComparison.OrdinalIgnoreCase);
            if (!targetIsPreAuth && HasPreAuthConfinementClaim(user))
            {
                return false;
            }

            foreach (var claim in user.FindAll(c => c.Type is "scope" or "scp"))
            {
                if (ContainsScopeToken(claim.Value, trimmedScope))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <inheritdoc />
    public bool HasAnyScope(params string[] scopes)
    {
        if (scopes is null || scopes.Length == 0)
        {
            return false;
        }

        foreach (var scope in scopes)
        {
            if (!string.IsNullOrWhiteSpace(scope) && HasScope(scope))
            {
                return true;
            }
        }

        return false;
    }

    /// <inheritdoc />
    public bool HasAllScopes(params string[] scopes)
    {
        if (scopes is null || scopes.Length == 0)
        {
            return false;
        }

        foreach (var scope in scopes)
        {
            if (string.IsNullOrWhiteSpace(scope) || !HasScope(scope))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryGetSingleDistinctClaim(
        ClaimsPrincipal user,
        string claimType,
        out string? value,
        out bool hasConflict)
    {
        value = null;
        hasConflict = false;
        bool sawAny = false;

        foreach (var claim in user.FindAll(claimType))
        {
            sawAny = true;
            if (string.IsNullOrWhiteSpace(claim.Value))
            {
                value = null;
                hasConflict = true;
                return false;
            }

            var trimmed = claim.Value.Trim();
            if (value is not null && !string.Equals(value, trimmed, StringComparison.Ordinal))
            {
                value = null;
                hasConflict = true;
                return false;
            }

            value = trimmed;
        }

        return sawAny && value is not null;
    }

    private static bool HasPreAuthConfinementClaim(ClaimsPrincipal user)
    {
        foreach (var claim in user.FindAll("pre_auth_scope"))
        {
            return true;
        }

        foreach (var claim in user.FindAll("token_use"))
        {
            if (!string.IsNullOrWhiteSpace(claim.Value) &&
                claim.Value.Trim().StartsWith("pre_auth", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsScopeToken(string claimValue, string targetScope)
    {
        if (string.IsNullOrEmpty(claimValue))
        {
            return false;
        }

        ReadOnlySpan<char> span = claimValue.AsSpan();
        ReadOnlySpan<char> target = targetScope.AsSpan();

        while (!span.IsEmpty)
        {
            span = span.TrimStart(' ');
            if (span.IsEmpty)
            {
                break;
            }

            int nextSpace = span.IndexOf(' ');
            ReadOnlySpan<char> token = nextSpace < 0 ? span : span[..nextSpace];

            if (token.SequenceEqual(target))
            {
                return true;
            }

            if (nextSpace < 0)
            {
                break;
            }

            span = span[(nextSpace + 1)..];
        }

        return false;
    }
}
