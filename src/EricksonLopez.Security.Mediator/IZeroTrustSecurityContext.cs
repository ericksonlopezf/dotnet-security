// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;
using System.Collections.Generic;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Provides the ambient principal, security plane, assurance level, tenant/company scope, and effective permissions
/// evaluated by <see cref="ZeroTrustAuthorizationBehavior{TRequest,TResponse}"/>.
/// </summary>
public interface IZeroTrustSecurityContext
{
    /// <summary>
    /// Gets a value indicating whether the current caller is authenticated.
    /// </summary>
    bool IsAuthenticated { get; }

    /// <summary>
    /// Gets a value indicating whether the current operation is running inside a trusted internal background job scope.
    /// </summary>
    bool IsBackgroundExecution { get; }

    /// <summary>
    /// Gets a value indicating whether the authenticated principal and membership context are currently active.
    /// </summary>
    bool IsActive { get; }

    /// <summary>
    /// Gets the caller's <see cref="SecurityPlane"/>.
    /// </summary>
    SecurityPlane Plane { get; }

    /// <summary>
    /// Gets the caller's <see cref="AuthenticationAssuranceLevel"/>.
    /// </summary>
    AuthenticationAssuranceLevel AssuranceLevel { get; }

    /// <summary>
    /// Gets the caller's active tenant identifier, if bound to a tenant.
    /// </summary>
    Guid? TenantId { get; }

    /// <summary>
    /// Gets the caller's active company identifier, if bound to a company.
    /// </summary>
    Guid? CompanyId { get; }

    /// <summary>
    /// Gets an optional restricted pre-authentication token scope (when non-null, operational requests are denied).
    /// </summary>
    string? PreAuthScope { get; }

    /// <summary>
    /// Gets the effective permission codes granted to the caller.
    /// </summary>
    IReadOnlySet<string> Permissions { get; }
}
