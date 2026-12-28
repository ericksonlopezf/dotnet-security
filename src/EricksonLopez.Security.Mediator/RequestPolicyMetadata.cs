// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using EricksonLopez.Security.Abstractions.Primitives;

internal readonly record struct RequestPolicyMetadata(
    bool AllowAnonymous,
    bool AllowAnyAuthenticatedUser,
    SecurityPlane? RequiredPlane,
    AuthenticationAssuranceLevel? MinimumAal,
    string[] Permissions,
    bool HasConflictingPolicy,
    bool HasInvalidPlanePolicy,
    bool HasBlankPermissionPolicy);
