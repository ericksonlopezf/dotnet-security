// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Mediator;
using Xunit;

public sealed class ZeroTrustAuthorizationBehaviorTests
{
    [Fact]
    public async Task Handle_DefaultDenyOnUnannotatedRequest_ReturnsMissingPolicyError()
    {
        var ctx = new StubZeroTrustSecurityContext();
        var behavior = new ZeroTrustAuthorizationBehavior<SampleUnannotatedCommand, Result>(ctx);

        var res = await behavior.Handle(new SampleUnannotatedCommand(), new TestNextContinuation(), CancellationToken.None);

        res.IsFailure.Should().BeTrue();
        res.Error.Code.Should().Be("Authorization.MissingPolicy");
    }

    [Fact]
    public async Task Handle_CrossTenantRequestOrInsufficientAal_IsBlockedFailClosed()
    {
        var callerTenant = Guid.NewGuid();
        var ctx = new StubZeroTrustSecurityContext
        {
            TenantId = callerTenant,
            CompanyId = Guid.NewGuid(),
            Plane = SecurityPlane.Tenant,
            AssuranceLevel = AuthenticationAssuranceLevel.Aal2,
            Permissions = new HashSet<string>(StringComparer.Ordinal) { "orders.cancel" }
        };

        var behavior = new ZeroTrustAuthorizationBehavior<SampleProtectedCommand, Result>(ctx);

        // Cross-tenant attempt
        var crossTenant = await behavior.Handle(new SampleProtectedCommand(Guid.NewGuid()), new TestNextContinuation(), CancellationToken.None);
        crossTenant.IsFailure.Should().BeTrue();
        crossTenant.Error.Code.Should().Be("Authorization.CrossTenantForbidden");

        // Insufficient AAL1 when AAL2 required
        ctx.AssuranceLevel = AuthenticationAssuranceLevel.Aal1;
        var lowAal = await behavior.Handle(new SampleProtectedCommand(callerTenant), new TestNextContinuation(), CancellationToken.None);
        lowAal.IsFailure.Should().BeTrue();
        lowAal.Error.Code.Should().Be("STEP_UP_MFA_REQUIRED");

        // Full AAL2 + matching tenant + permission -> succeeds
        ctx.AssuranceLevel = AuthenticationAssuranceLevel.Aal2;
        var allowed = await behavior.Handle(new SampleProtectedCommand(callerTenant), new TestNextContinuation(), CancellationToken.None);
        allowed.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Handle_AllowAnonymousRequest_BypassesAuthenticationGate()
    {
        var ctx = new StubZeroTrustSecurityContext { IsAuthenticated = false };
        var behavior = new ZeroTrustAuthorizationBehavior<SampleAnonymousCommand, Result>(ctx);

        var res = await behavior.Handle(new SampleAnonymousCommand(), new TestNextContinuation(), CancellationToken.None);

        res.IsSuccess.Should().BeTrue();
    }
}
