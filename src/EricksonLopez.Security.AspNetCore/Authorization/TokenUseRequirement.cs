// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using Microsoft.AspNetCore.Authorization;

/// <summary>
/// Authorization requirement enforcing that an authenticated token carries an exact <c>scope</c> or <c>token_use</c> claim
/// (for example, <c>"access"</c>, <c>"pre_auth:mfa"</c>, <c>"pre_auth:onboarding"</c>, or <c>"m2m"</c>)
/// and optionally prohibiting delegated support impersonation tokens.
/// </summary>
/// <param name="ExpectedScope">The exact ordinal <c>scope</c> or <c>token_use</c> claim value required by the endpoint.</param>
/// <param name="DisallowImpersonation">When <see langword="true"/>, rejects tokens carrying active delegation/impersonation claims (<c>act</c> or <c>imp_sid</c>).</param>
public sealed record TokenUseRequirement(
    string ExpectedScope,
    bool DisallowImpersonation = false) : IAuthorizationRequirement;
