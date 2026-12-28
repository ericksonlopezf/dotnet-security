// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using EricksonLopez.Security.Abstractions.Primitives;
using Microsoft.AspNetCore.Authorization;

/// <summary>
/// Authorization requirement enforcing strict isolation between <see cref="SecurityPlane.Control"/>,
/// <see cref="SecurityPlane.Tenant"/>, and <see cref="SecurityPlane.Service"/> (<c>M2M</c>) execution planes.
/// </summary>
/// <param name="ExpectedPlane">The required <see cref="SecurityPlane"/> for the endpoint.</param>
/// <param name="RequireCompanyScope">When <see langword="true"/> (default), <c>Tenant</c> and <c>Service</c> planes also require a non-empty <c>company_id</c> claim in addition to <c>tenant_id</c>.</param>
public sealed record SecurityPlaneRequirement(
    SecurityPlane ExpectedPlane,
    bool RequireCompanyScope = true) : IAuthorizationRequirement;
