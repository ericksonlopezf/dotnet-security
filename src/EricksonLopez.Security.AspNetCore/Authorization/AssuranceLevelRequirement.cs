// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using EricksonLopez.Security.Abstractions.Primitives;
using Microsoft.AspNetCore.Authorization;

/// <summary>
/// Authorization requirement enforcing a minimum NIST SP 800-63B <see cref="AuthenticationAssuranceLevel"/> (for example, <c>AAL2</c> step-up MFA).
/// </summary>
/// <param name="MinimumAssuranceLevel">The minimum required <see cref="AuthenticationAssuranceLevel"/>.</param>
public sealed record AssuranceLevelRequirement(
    AuthenticationAssuranceLevel MinimumAssuranceLevel) : IAuthorizationRequirement;
