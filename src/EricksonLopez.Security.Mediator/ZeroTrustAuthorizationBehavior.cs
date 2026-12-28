// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Mediator;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Primitives;
using Microsoft.Extensions.Logging;

/// <summary>
/// Enforces fail-closed Zero-Trust authorization across Mediator commands and queries:
/// conflicting-policy detection, default-deny policy verification, pre-auth token confinement,
/// <see cref="SecurityPlane"/> isolation (rejecting <see cref="SecurityPlane.None"/>),
/// NIST SP 800-63B <see cref="AuthenticationAssuranceLevel"/> checks, multi-attribute RBAC permissions,
/// confined background execution rules, and <see cref="ITenantScopedRequest"/> boundary protection.
/// </summary>
/// <typeparam name="TRequest">The non-null Mediator request type.</typeparam>
/// <typeparam name="TResponse">The functional result response type implementing <see cref="IResultFactory{TSelf}"/>.</typeparam>
public sealed class ZeroTrustAuthorizationBehavior<TRequest, TResponse> : IPipelineBehavior<TRequest, TResponse>
    where TRequest : notnull
    where TResponse : IResultFactory<TResponse>
{
    private static class PolicyMetadataCache
    {
        public static readonly RequestPolicyMetadata Value = BuildMetadata(typeof(TRequest));
    }

    private readonly IZeroTrustSecurityContext _securityContext;
    private readonly ILogger<ZeroTrustAuthorizationBehavior<TRequest, TResponse>>? _logger;
    private readonly ISecurityFailureResultFactory<TResponse>? _failureFactory;
    private readonly ZeroTrustMediatorOptions _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="ZeroTrustAuthorizationBehavior{TRequest,TResponse}"/> class.
    /// </summary>
    /// <param name="securityContext">The ambient Zero-Trust security context.</param>
    /// <param name="logger">Optional diagnostic logger.</param>
    /// <param name="failureFactory">Optional custom factory converting <see cref="Error"/> into <typeparamref name="TResponse"/>.</param>
    /// <param name="options">Optional configuration controlling confined background execution bypass behavior.</param>
    /// <exception cref="ArgumentNullException"><paramref name="securityContext"/> is <see langword="null"/>.</exception>
    public ZeroTrustAuthorizationBehavior(
        IZeroTrustSecurityContext securityContext,
        ILogger<ZeroTrustAuthorizationBehavior<TRequest, TResponse>>? logger = null,
        ISecurityFailureResultFactory<TResponse>? failureFactory = null,
        ZeroTrustMediatorOptions? options = null)
    {
        _securityContext = securityContext ?? throw new ArgumentNullException(nameof(securityContext));
        _logger = logger;
        _failureFactory = failureFactory;
        _options = options ?? new ZeroTrustMediatorOptions();
    }

    /// <summary>
    /// Evaluates Zero-Trust authorization policies for <paramref name="request"/> before delegating execution to <paramref name="next"/>.
    /// </summary>
    /// <typeparam name="TNext">The value-type continuation representing the remainder of the Mediator pipeline.</typeparam>
    /// <param name="request">The incoming Mediator request.</param>
    /// <param name="next">The next pipeline continuation to invoke when authorization succeeds.</param>
    /// <param name="cancellationToken">A token checked for cancellation prior to evaluating authorization policies.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously rejected) authorization pipeline step.
    /// The result contains the downstream handler response when authorized, or a failed <typeparamref name="TResponse"/>
    /// carrying an authorization <see cref="Error"/> when policy evaluation fails closed.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is <see langword="null"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled before execution.</exception>
    public async ValueTask<TResponse> Handle<TNext>(
        TRequest request,
        TNext next,
        CancellationToken cancellationToken)
        where TNext : struct, INext<TResponse>
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        var metadata = PolicyMetadataCache.Value;

        // Inspect restrictive attributes FIRST; fail closed on [AllowAnonymousRequest] + any restrictive attribute!
        if (metadata.HasConflictingPolicy)
        {
            _logger?.LogError("Conflicting authorization attributes detected on {RequestName}.", typeof(TRequest).Name);
            return Fail(Error.Forbidden(
                "Authorization.ConflictingPolicy",
                $"Conflicting authorization attributes on '{typeof(TRequest).Name}': [AllowAnonymousRequest] cannot be combined with restrictive security attributes."));
        }

        if (metadata.HasInvalidPlanePolicy)
        {
            _logger?.LogError("Invalid [RequirePlane] declaration detected on {RequestName}.", typeof(TRequest).Name);
            return Fail(Error.Forbidden(
                "Authorization.PlaneForbidden",
                $"Request '{typeof(TRequest).Name}' declares an invalid required security plane."));
        }

        if (metadata.HasBlankPermissionPolicy)
        {
            _logger?.LogError("Blank [RequirePermission] declaration detected on {RequestName}.", typeof(TRequest).Name);
            return Fail(Error.Forbidden(
                "Authorization.MissingPolicy",
                $"Request '{typeof(TRequest).Name}' declares an empty or whitespace permission code."));
        }

        if (metadata.AllowAnonymous)
        {
            return await next.InvokeAsync().ConfigureAwait(false);
        }

        // ANTI-10: Confined background execution bypass — ONLY permitted when explicitly enabled,
        // unauthenticated, free of pre-auth token contamination, and holding a valid matching TargetTenantId when tenant-scoped.
        if (_securityContext.IsBackgroundExecution)
        {
            if (!string.IsNullOrEmpty(_securityContext.PreAuthScope))
            {
                _logger?.LogWarning("Blocked pre-authentication contaminated background context on {RequestName}.", typeof(TRequest).Name);
                return Fail(Error.Forbidden(
                    "Authorization.OperationalTokenRequired",
                    "Pre-authentication tokens cannot invoke operational or background requests."));
            }

            if (_options.AllowBackgroundExecutionBypass && !_securityContext.IsAuthenticated)
            {
                if (request is ITenantScopedRequest bgScopedRequest)
                {
                    if (bgScopedRequest.TargetTenantId == Guid.Empty ||
                        (_securityContext.TenantId.HasValue && _securityContext.TenantId.Value != bgScopedRequest.TargetTenantId))
                    {
                        _logger?.LogWarning("Blocked invalid or cross-tenant background request on {RequestName}.", typeof(TRequest).Name);
                        return Fail(Error.Forbidden(
                            "Authorization.CrossTenantForbidden",
                            "Tenant-scoped background execution requires a valid non-empty matching TargetTenantId."));
                    }
                }

                return await next.InvokeAsync().ConfigureAwait(false);
            }
        }

        if (!_securityContext.IsAuthenticated)
        {
            _logger?.LogWarning("Unauthorized access attempt on {RequestName}.", typeof(TRequest).Name);
            return Fail(Error.Unauthorized("Authorization.Unauthenticated", "Authentication is required."));
        }

        if (!_securityContext.IsActive)
        {
            _logger?.LogWarning("Inactive principal or revoked membership rejected on {RequestName}.", typeof(TRequest).Name);
            return Fail(Error.Forbidden("Authorization.PrincipalInactive", "Principal or membership context is inactive."));
        }

        if (!string.IsNullOrEmpty(_securityContext.PreAuthScope))
        {
            _logger?.LogWarning("Blocked pre-authentication token from operational request {RequestName}.", typeof(TRequest).Name);
            return Fail(Error.Forbidden("Authorization.OperationalTokenRequired", "Pre-authentication tokens cannot invoke operational requests."));
        }

        // Reject SecurityPlane.None (and any undefined enum value) for all non-anonymous requests!
        if (_securityContext.Plane is not (SecurityPlane.Control or SecurityPlane.Tenant or SecurityPlane.Service))
        {
            _logger?.LogWarning("Invalid or uninitialized security plane '{CallerPlane}' rejected on {RequestName}.", _securityContext.Plane, typeof(TRequest).Name);
            return Fail(Error.Forbidden("Authorization.PlaneForbidden", "A valid active security plane is required."));
        }

        if (metadata.RequiredPlane.HasValue && _securityContext.Plane != metadata.RequiredPlane.Value)
        {
            _logger?.LogWarning(
                "Security plane violation on {RequestName}: caller={CallerPlane}, required={RequiredPlane}.",
                typeof(TRequest).Name,
                _securityContext.Plane,
                metadata.RequiredPlane.Value);
            return Fail(Error.Forbidden("Authorization.PlaneMismatch", "Caller security plane is forbidden from executing this operation."));
        }

        if (_securityContext.Plane is SecurityPlane.Tenant or SecurityPlane.Service)
        {
            if (_securityContext.TenantId is null || _securityContext.TenantId == Guid.Empty ||
                _securityContext.CompanyId is null || _securityContext.CompanyId == Guid.Empty)
            {
                return Fail(Error.Forbidden("Authorization.MissingTenantContext", "Active TenantId and CompanyId are mandatory."));
            }
        }

        if (request is ITenantScopedRequest scopedRequest)
        {
            if (scopedRequest.TargetTenantId == Guid.Empty)
            {
                _logger?.LogWarning("Empty TargetTenantId blocked on {RequestName}.", typeof(TRequest).Name);
                return Fail(Error.Forbidden("Authorization.CrossTenantForbidden", "TargetTenantId cannot be Guid.Empty."));
            }

            if (!(metadata.RequiredPlane == SecurityPlane.Control && _securityContext.Plane == SecurityPlane.Control))
            {
                if (!_securityContext.TenantId.HasValue ||
                    _securityContext.TenantId.Value != scopedRequest.TargetTenantId)
                {
                    _logger?.LogWarning("Cross-tenant access blocked on {RequestName}.", typeof(TRequest).Name);
                    return Fail(Error.Forbidden("Authorization.CrossTenantForbidden", "Cross-tenant access is strictly forbidden."));
                }
            }
        }

        if (metadata.MinimumAal.HasValue && _securityContext.AssuranceLevel < metadata.MinimumAal.Value)
        {
            return Fail(Error.Forbidden(
                "STEP_UP_MFA_REQUIRED",
                $"Step-up authentication required. Minimum assurance level: {metadata.MinimumAal.Value}."));
        }

        if (metadata.AllowAnyAuthenticatedUser && !metadata.RequiredPlane.HasValue && _securityContext.Plane == SecurityPlane.Service)
        {
            return Fail(Error.Forbidden("Authorization.HumanPrincipalRequired", "Service principals cannot invoke human-only endpoints."));
        }

        if (metadata.Permissions.Length == 0)
        {
            if (metadata.AllowAnyAuthenticatedUser)
            {
                return await next.InvokeAsync().ConfigureAwait(false);
            }

            return Fail(Error.Forbidden(
                "Authorization.MissingPolicy",
                $"Default-deny enforced: request '{typeof(TRequest).Name}' does not declare an authorization policy."));
        }

        var grantedPermissions = _securityContext.Permissions;
        for (var i = 0; i < metadata.Permissions.Length; i++)
        {
            var perm = metadata.Permissions[i];
            if (grantedPermissions is null || !grantedPermissions.Contains(perm))
            {
                return Fail(Error.Forbidden("Authorization.MissingPermission", $"Missing required permission: {perm}."));
            }
        }

        return await next.InvokeAsync().ConfigureAwait(false);
    }

    private TResponse Fail(Error error) =>
        _failureFactory is not null
            ? _failureFactory.CreateFailure(error)
            : TResponse.CreateFailure(error);

    private static RequestPolicyMetadata BuildMetadata(Type requestType)
    {
        bool allowAnon = Attribute.IsDefined(requestType, typeof(AllowAnonymousRequestAttribute), inherit: false);
        bool allowAny = Attribute.IsDefined(requestType, typeof(AllowAnyAuthenticatedUserAttribute), inherit: true);

        var planeAttrList = new List<RequirePlaneAttribute>();
        var aalAttrList = new List<RequireAalAttribute>();
        for (Type? current = requestType; current is not null && current != typeof(object); current = current.BaseType)
        {
            var declaredPlanes = Attribute.GetCustomAttributes(current, typeof(RequirePlaneAttribute), inherit: false);
            for (int k = 0; k < declaredPlanes.Length; k++)
            {
                planeAttrList.Add((RequirePlaneAttribute)declaredPlanes[k]);
            }

            var declaredAals = Attribute.GetCustomAttributes(current, typeof(RequireAalAttribute), inherit: false);
            for (int k = 0; k < declaredAals.Length; k++)
            {
                aalAttrList.Add((RequireAalAttribute)declaredAals[k]);
            }
        }

        var permAttrs = Attribute.GetCustomAttributes(requestType, typeof(RequirePermissionAttribute), inherit: true);

        SecurityPlane? requiredPlane = null;
        bool hasConflictingPlane = false;
        bool hasInvalidPlane = false;

        for (int i = 0; i < planeAttrList.Count; i++)
        {
            var plane = planeAttrList[i].Plane;
            if (plane is not (SecurityPlane.Control or SecurityPlane.Tenant or SecurityPlane.Service))
            {
                hasInvalidPlane = true;
            }
            else if (requiredPlane.HasValue && requiredPlane.Value != plane)
            {
                hasConflictingPlane = true;
            }
            else
            {
                requiredPlane = plane;
            }
        }

        AuthenticationAssuranceLevel? minimumAal = null;
        for (int i = 0; i < aalAttrList.Count; i++)
        {
            var level = aalAttrList[i].MinimumAal;
            if (!minimumAal.HasValue || level > minimumAal.Value)
            {
                minimumAal = level;
            }
        }

        bool hasBlankPermission = false;
        var permissionsList = new List<string>();
        var seenPermissions = new HashSet<string>(StringComparer.Ordinal);

        for (int i = 0; i < permAttrs.Length; i++)
        {
            var rawPerms = ((RequirePermissionAttribute)permAttrs[i]).Permissions;
            if (rawPerms is null || rawPerms.Length == 0)
            {
                hasBlankPermission = true;
                continue;
            }

            for (int j = 0; j < rawPerms.Length; j++)
            {
                var code = rawPerms[j];
                if (string.IsNullOrWhiteSpace(code))
                {
                    hasBlankPermission = true;
                    continue;
                }

                var trimmed = code.Trim();
                if (seenPermissions.Add(trimmed))
                {
                    permissionsList.Add(trimmed);
                }
            }
        }

        bool hasRestrictiveAttributes = allowAny ||
                                        planeAttrList.Count > 0 ||
                                        aalAttrList.Count > 0 ||
                                        permAttrs.Length > 0;

        bool hasConflictingPolicy = (allowAnon && hasRestrictiveAttributes) || hasConflictingPlane;

        return new RequestPolicyMetadata(
            AllowAnonymous: allowAnon,
            AllowAnyAuthenticatedUser: allowAny,
            RequiredPlane: requiredPlane,
            MinimumAal: minimumAal,
            Permissions: permissionsList.Count == 0 ? [] : permissionsList.ToArray(),
            HasConflictingPolicy: hasConflictingPolicy,
            HasInvalidPlanePolicy: hasInvalidPlane,
            HasBlankPermissionPolicy: hasBlankPermission);
    }
}
