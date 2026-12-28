// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;

/// <summary>
/// Declares one or more atomic RBAC permission codes required to execute a Mediator command or query.
/// Multiple attributes across a request type and its base classes are combined using logical AND.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = true, Inherited = true)]
public sealed class RequirePermissionAttribute : Attribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RequirePermissionAttribute"/> class.
    /// </summary>
    /// <param name="permissions">One or more required atomic permission codes.</param>
    public RequirePermissionAttribute(params string[] permissions)
    {
        Permissions = permissions ?? [];
    }

    /// <summary>
    /// Gets the required permission codes.
    /// </summary>
    public string[] Permissions { get; }
}
