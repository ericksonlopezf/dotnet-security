// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;

/// <summary>
/// Marks a Mediator command or query that targets an explicit tenant identifier so <see cref="ZeroTrustAuthorizationBehavior{TRequest,TResponse}"/>
/// prevents cross-tenant parameter tampering.
/// </summary>
public interface ITenantScopedRequest
{
    /// <summary>
    /// Gets the target tenant identifier declared on the request payload.
    /// </summary>
    Guid TargetTenantId { get; }
}
