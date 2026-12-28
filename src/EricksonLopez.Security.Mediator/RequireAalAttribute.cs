// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Declares the minimum NIST SP 800-63B <see cref="AuthenticationAssuranceLevel"/> required to execute a Mediator request.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = false, Inherited = true)]
public sealed class RequireAalAttribute : Attribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RequireAalAttribute"/> class.
    /// </summary>
    /// <param name="minimumAal">The minimum required assurance level.</param>
    public RequireAalAttribute(AuthenticationAssuranceLevel minimumAal)
    {
        MinimumAal = minimumAal;
    }

    /// <summary>
    /// Gets the minimum required <see cref="AuthenticationAssuranceLevel"/>.
    /// </summary>
    public AuthenticationAssuranceLevel MinimumAal { get; }
}
