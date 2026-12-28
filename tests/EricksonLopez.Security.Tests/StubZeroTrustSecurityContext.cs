// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Collections.Generic;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Mediator;

public sealed class StubZeroTrustSecurityContext : IZeroTrustSecurityContext
{
    public bool IsAuthenticated { get; set; } = true;

    public bool IsBackgroundExecution { get; set; }

    public bool IsActive { get; set; } = true;

    public SecurityPlane Plane { get; set; } = SecurityPlane.Tenant;

    public AuthenticationAssuranceLevel AssuranceLevel { get; set; } = AuthenticationAssuranceLevel.Aal2;

    public Guid? TenantId { get; set; } = Guid.NewGuid();

    public Guid? CompanyId { get; set; } = Guid.NewGuid();

    public string? PreAuthScope { get; set; }

    public IReadOnlySet<string> Permissions { get; set; } = new HashSet<string>(StringComparer.Ordinal);
}
