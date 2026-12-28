// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;
using System.Collections.Generic;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authorization;

/// <summary>
/// Represents an ASP.NET Core authorization requirement evaluated by <see cref="ZeroTrustAuthorizationHandler"/>
/// using the Zero-Trust ABAC engine and optional durable token/principal revocation verification.
/// </summary>
public sealed class ZeroTrustRequirement : IAuthorizationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ZeroTrustRequirement"/> class.
    /// </summary>
    /// <param name="action">The logical action name (for example, <c>"read"</c> or <c>"approve"</c>).</param>
    /// <param name="resource">The logical resource name or identifier (for example, <c>"invoices"</c>).</param>
    /// <exception cref="ArgumentException"><paramref name="action"/> or <paramref name="resource"/> is null or whitespace.</exception>
    public ZeroTrustRequirement(string action, string resource)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            throw new ArgumentException("Action cannot be null or whitespace.", nameof(action));
        }

        if (string.IsNullOrWhiteSpace(resource))
        {
            throw new ArgumentException("Resource cannot be null or whitespace.", nameof(resource));
        }

        Action = action;
        Resource = resource;
    }

    /// <summary>
    /// Gets the requested action name.
    /// </summary>
    public string Action { get; }

    /// <summary>
    /// Gets the requested resource identifier.
    /// </summary>
    public string Resource { get; }

    /// <summary>
    /// Gets or sets optional requirement-scoped ABAC policies overriding DI-registered policies.
    /// </summary>
    public IReadOnlyList<AbacPolicy>? Policies { get; init; }

    /// <summary>
    /// Gets or sets a value indicating whether configured revocation stores (<see cref="ITokenRevocationStore"/> or
    /// <see cref="EricksonLopez.Security.Abstractions.Tokens.ITokenDenyList"/>) are queried fail-closed before ABAC evaluation.
    /// Default is <see langword="true"/>.
    /// </summary>
    public bool CheckRevocation { get; init; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether a non-empty <c>jti</c> claim is strictly mandatory when
    /// <see cref="CheckRevocation"/> is enabled. Default is <see langword="false"/>.
    /// </summary>
    public bool RequireTokenId { get; init; }

    /// <summary>
    /// Gets or sets an optional factory to customize the <see cref="AbacContext"/> passed to <see cref="IAbacPolicyEngine"/>.
    /// </summary>
    public Func<AuthorizationHandlerContext, ZeroTrustRequirement, AbacContext>? ContextFactory { get; init; }
}
