// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using System;

/// <summary>
/// Marks a concrete Mediator request as explicitly callable without authentication.
/// Cannot be inherited by derived request types and cannot be combined with restrictive authorization attributes.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = false, Inherited = false)]
public sealed class AllowAnonymousRequestAttribute : Attribute
{
}
