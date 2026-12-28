// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Declares the mandatory <see cref="SecurityPlane"/> required to execute a Mediator command or query.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = false, Inherited = true)]
public sealed class RequirePlaneAttribute : Attribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RequirePlaneAttribute"/> class.
    /// </summary>
    /// <param name="plane">The required security execution plane.</param>
    public RequirePlaneAttribute(SecurityPlane plane)
    {
        Plane = plane;
    }

    /// <summary>
    /// Gets the required <see cref="SecurityPlane"/>.
    /// </summary>
    public SecurityPlane Plane { get; }
}
