// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Mediator;

[RequirePlane(SecurityPlane.Tenant)]
[RequireAal(AuthenticationAssuranceLevel.Aal2)]
[RequirePermission("orders.cancel")]
public sealed record SampleProtectedCommand(Guid TargetTenantId) : ITenantScopedRequest;
