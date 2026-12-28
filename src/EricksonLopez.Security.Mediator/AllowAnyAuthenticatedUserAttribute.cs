// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;

/// <summary>
/// Marks a Mediator request as executable by any active authenticated human user without requiring a specific permission code.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = false, Inherited = true)]
public sealed class AllowAnyAuthenticatedUserAttribute : Attribute
{
}
