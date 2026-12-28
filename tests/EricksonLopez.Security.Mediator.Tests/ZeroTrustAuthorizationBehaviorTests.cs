// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator.Tests;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Mediator;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Mediator;
using EricksonLopez.Security.Testing.Logging;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class ZeroTrustAuthorizationBehaviorTests
{
    public sealed record SampleOrderDto(Guid OrderId, decimal Total);

    private sealed class ConfigurableSecurityContext : IZeroTrustSecurityContext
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

    private readonly struct ResultNextContinuation : INext<Result>
    {
        public ValueTask<Result> InvokeAsync() => ValueTask.FromResult(Result.Success());
    }

    private readonly struct TypedNextContinuation<TValue>(TValue value) : INext<Result<TValue>>
    {
        public ValueTask<Result<TValue>> InvokeAsync() => ValueTask.FromResult(Result<TValue>.Success(value));
    }

    private sealed class CustomOrderFailureFactory : ISecurityFailureResultFactory<Result<SampleOrderDto>>
    {
        public bool WasCalled { get; private set; }

        public Result<SampleOrderDto> CreateFailure(Error failureError)
        {
            WasCalled = true;
            return Result<SampleOrderDto>.Failure(Error.Forbidden("CustomFactory." + failureError.Code, failureError.Description));
        }
    }

    public sealed record UnannotatedQuery : IQuery<Result<SampleOrderDto>>;

    [AllowAnonymousRequest]
    public sealed record AnonymousHealthQuery : IQuery<Result<string>>;

    [AllowAnonymousRequest]
    public abstract record AnonymousBaseRequest;

    public sealed record DerivedFromAnonymousWithoutPolicyRequest : AnonymousBaseRequest;

    [RequirePermission("admin.nuke")]
    public sealed record DerivedFromAnonymousWithPermissionRequest : AnonymousBaseRequest;

    [AllowAnonymousRequest]
    [RequirePermission("admin.delete")]
    public sealed record ConflictingAnonymousAndPermissionCommand : ICommand<Result>;

    [AllowAnonymousRequest]
    [RequireAal(AuthenticationAssuranceLevel.Aal2)]
    public sealed record ConflictingAnonymousAndAalCommand : ICommand<Result<Guid>>;

    [AllowAnonymousRequest]
    [RequirePlane(SecurityPlane.Tenant)]
    public sealed record ConflictingAnonymousAndPlaneCommand : ICommand<Result>;

    [AllowAnonymousRequest]
    [AllowAnyAuthenticatedUser]
    public sealed record ConflictingAnonymousAndAllowAnyUserCommand : ICommand<Result>;

    [RequirePlane(SecurityPlane.Control)]
    public abstract record ControlBaseRequest;

    [RequirePlane(SecurityPlane.Tenant)]
    public sealed record ConflictingInheritedPlanesCommand : ControlBaseRequest;

    [RequirePlane(SecurityPlane.None)]
    public sealed record InvalidNonePlaneCommand : ICommand<Result>;

    [RequirePermission]
    public sealed record EmptyPermissionsArrayCommand : ICommand<Result>;

    [RequirePermission(null!)]
    public sealed record NullPermissionsArrayCommand : ICommand<Result>;

    [RequirePermission("orders.read", "   ")]
    public sealed record WhitespacePermissionElementCommand : ICommand<Result>;

    [RequirePermission("tenant.verified")]
    [RequireAal(AuthenticationAssuranceLevel.Aal2)]
    public abstract record VerifiedTenantBaseCommand;

    [RequirePlane(SecurityPlane.Tenant)]
    [RequireAal(AuthenticationAssuranceLevel.Aal3)]
    [RequirePermission("orders.approve", "orders.audit")]
    [RequirePermission("orders.write", "orders.approve")]
    public sealed record MultiAttributeHighAssuranceOrderCommand(Guid TargetTenantId)
        : VerifiedTenantBaseCommand, ITenantScopedRequest, ICommand<Result<SampleOrderDto>>;

    [AllowAnyAuthenticatedUser]
    public sealed record HumanProfileQuery : IQuery<Result<string>>;

    [AllowAnyAuthenticatedUser]
    [RequirePlane(SecurityPlane.Service)]
    public sealed record ExplicitServiceHeartbeatCommand : ICommand<Result<int>>;

    [AllowAnyAuthenticatedUser]
    [RequirePermission("profile.export")]
    public sealed record AllowAnyPlusExplicitPermissionQuery : IQuery<Result<string>>;

    [RequirePlane(SecurityPlane.Control)]
    [RequirePermission("platform.tenants.suspend")]
    public sealed record ControlPlaneSuspendTenantCommand(Guid TargetTenantId) : ITenantScopedRequest, ICommand<Result>;

    [RequirePermission("billing.reconcile")]
    public sealed record TenantBackgroundReconcileCommand(Guid TargetTenantId) : ITenantScopedRequest, ICommand<Result<Guid>>;

    [Fact]
    public async Task Constructor_And_Handle_GuardClauses_ThrowExpectedExceptions()
    {
        Assert.Throws<ArgumentNullException>("securityContext", () =>
            new ZeroTrustAuthorizationBehavior<UnannotatedQuery, Result<SampleOrderDto>>(null!));

        var ctx = new ConfigurableSecurityContext();
        var behavior = new ZeroTrustAuthorizationBehavior<UnannotatedQuery, Result<SampleOrderDto>>(ctx);

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            behavior.Handle(null!, new TypedNextContinuation<SampleOrderDto>(new SampleOrderDto(Guid.NewGuid(), 10m)), CancellationToken.None).AsTask());

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            behavior.Handle(new UnannotatedQuery(), new TypedNextContinuation<SampleOrderDto>(new SampleOrderDto(Guid.NewGuid(), 10m)), cts.Token).AsTask());
    }

    [Fact]
    public async Task Handle_GenericResultOfReferenceAndValueTypes_ReturnsTypedFailureWithoutThrowing_SEC108_SEC113()
    {
        var ctx = new ConfigurableSecurityContext();
        var logger = new FakeLogger<ZeroTrustAuthorizationBehavior<UnannotatedQuery, Result<SampleOrderDto>>>();
        var behavior = new ZeroTrustAuthorizationBehavior<UnannotatedQuery, Result<SampleOrderDto>>(ctx, logger);

        // + SEC-113: Unannotated query returning Result<SampleOrderDto> returns failed Result<SampleOrderDto> (zero UnauthorizedAccessException!)
        var dtoRes = await behavior.Handle(
            new UnannotatedQuery(),
            new TypedNextContinuation<SampleOrderDto>(new SampleOrderDto(Guid.NewGuid(), 99.5m)),
            CancellationToken.None);

        dtoRes.IsFailure.Should().BeTrue();
        dtoRes.Error.Code.Should().Be("Authorization.MissingPolicy");

        // Value-type Result<Guid> failure
        var unauthCtx = new ConfigurableSecurityContext { IsAuthenticated = false };
        var guidBehavior = new ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>(unauthCtx);
        var guidRes = await guidBehavior.Handle(
            new TenantBackgroundReconcileCommand(Guid.NewGuid()),
            new TypedNextContinuation<Guid>(Guid.NewGuid()),
            CancellationToken.None);

        guidRes.IsFailure.Should().BeTrue();
        guidRes.Error.Code.Should().Be("Authorization.Unauthenticated");
        guidRes.Error.Type.Should().Be(ErrorType.Unauthorized);

        // Custom ISecurityFailureResultFactory<TResponse> override
        var customFactory = new CustomOrderFailureFactory();
        var customBehavior = new ZeroTrustAuthorizationBehavior<UnannotatedQuery, Result<SampleOrderDto>>(ctx, logger, customFactory);
        var customRes = await customBehavior.Handle(
            new UnannotatedQuery(),
            new TypedNextContinuation<SampleOrderDto>(new SampleOrderDto(Guid.NewGuid(), 1m)),
            CancellationToken.None);

        customFactory.WasCalled.Should().BeTrue();
        customRes.IsFailure.Should().BeTrue();
        customRes.Error.Code.Should().Be("CustomFactory.Authorization.MissingPolicy");
    }

    [Fact]
    public async Task Handle_AllowAnonymousCombinedWithAnyRestrictiveAttributeOrInheritance_FailsClosed_SEC109()
    {
        var unauthCtx = new ConfigurableSecurityContext { IsAuthenticated = false };

        // 1. Valid standalone [AllowAnonymousRequest] succeeds without authentication
        var cleanAnon = new ZeroTrustAuthorizationBehavior<AnonymousHealthQuery, Result<string>>(unauthCtx);
        var okAnon = await cleanAnon.Handle(new AnonymousHealthQuery(), new TypedNextContinuation<string>("healthy"), CancellationToken.None);
        okAnon.IsSuccess.Should().BeTrue();
        okAnon.Value.Should().Be("healthy");

        // 2. [AllowAnonymousRequest] + [RequirePermission] -> Authorization.ConflictingPolicy!
        var conflictPermLogger = new FakeLogger<ZeroTrustAuthorizationBehavior<ConflictingAnonymousAndPermissionCommand, Result>>();
        var conflictPerm = new ZeroTrustAuthorizationBehavior<ConflictingAnonymousAndPermissionCommand, Result>(unauthCtx, conflictPermLogger);
        var resPerm = await conflictPerm.Handle(new ConflictingAnonymousAndPermissionCommand(), new ResultNextContinuation(), CancellationToken.None);
        resPerm.IsFailure.Should().BeTrue();
        resPerm.Error.Code.Should().Be("Authorization.ConflictingPolicy");
        conflictPermLogger.Count.Should().Be(1);
        conflictPermLogger.HasError("Conflicting").Should().BeTrue();

        // 3. [AllowAnonymousRequest] + [RequireAal] -> Authorization.ConflictingPolicy!
        var conflictAal = new ZeroTrustAuthorizationBehavior<ConflictingAnonymousAndAalCommand, Result<Guid>>(unauthCtx);
        var resAal = await conflictAal.Handle(new ConflictingAnonymousAndAalCommand(), new TypedNextContinuation<Guid>(Guid.NewGuid()), CancellationToken.None);
        resAal.IsFailure.Should().BeTrue();
        resAal.Error.Code.Should().Be("Authorization.ConflictingPolicy");

        // 4. [AllowAnonymousRequest] + [RequirePlane] -> Authorization.ConflictingPolicy!
        var conflictPlane = new ZeroTrustAuthorizationBehavior<ConflictingAnonymousAndPlaneCommand, Result>(unauthCtx);
        (await conflictPlane.Handle(new ConflictingAnonymousAndPlaneCommand(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.ConflictingPolicy");

        // 5. [AllowAnonymousRequest] + [AllowAnyAuthenticatedUser] -> Authorization.ConflictingPolicy!
        var conflictAllowAny = new ZeroTrustAuthorizationBehavior<ConflictingAnonymousAndAllowAnyUserCommand, Result>(unauthCtx);
        (await conflictAllowAny.Handle(new ConflictingAnonymousAndAllowAnyUserCommand(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.ConflictingPolicy");

        // 6. Inherited = false on [AllowAnonymousRequest]: derived types NEVER inherit anonymous bypass!
        var derivedUnannotated = new ZeroTrustAuthorizationBehavior<DerivedFromAnonymousWithoutPolicyRequest, Result>(new ConfigurableSecurityContext());
        (await derivedUnannotated.Handle(new DerivedFromAnonymousWithoutPolicyRequest(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPolicy");

        var derivedProtected = new ZeroTrustAuthorizationBehavior<DerivedFromAnonymousWithPermissionRequest, Result>(unauthCtx);
        (await derivedProtected.Handle(new DerivedFromAnonymousWithPermissionRequest(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.Unauthenticated");

        // 7. Conflicting [RequirePlane] across inheritance, [RequirePlane(None)], and blank [RequirePermission] fail closed!
        var authedCtx = new ConfigurableSecurityContext();
        (await new ZeroTrustAuthorizationBehavior<ConflictingInheritedPlanesCommand, Result>(authedCtx)
            .Handle(new ConflictingInheritedPlanesCommand(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.ConflictingPolicy");

        var badPlaneLogger = new FakeLogger<ZeroTrustAuthorizationBehavior<InvalidNonePlaneCommand, Result>>();
        (await new ZeroTrustAuthorizationBehavior<InvalidNonePlaneCommand, Result>(authedCtx, badPlaneLogger)
            .Handle(new InvalidNonePlaneCommand(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.PlaneForbidden");

        var blankPermLogger = new FakeLogger<ZeroTrustAuthorizationBehavior<WhitespacePermissionElementCommand, Result>>();
        (await new ZeroTrustAuthorizationBehavior<EmptyPermissionsArrayCommand, Result>(authedCtx)
            .Handle(new EmptyPermissionsArrayCommand(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPolicy");

        (await new ZeroTrustAuthorizationBehavior<NullPermissionsArrayCommand, Result>(authedCtx)
            .Handle(new NullPermissionsArrayCommand(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPolicy");

        (await new ZeroTrustAuthorizationBehavior<WhitespacePermissionElementCommand, Result>(authedCtx, blankPermLogger)
            .Handle(new WhitespacePermissionElementCommand(), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPolicy");
    }

    [Fact]
    public async Task Handle_MultipleStackedAndInheritedPermissions_EvaluatesAllPermissionsAndMaxAal_SEC112_SEC113()
    {
        var tenantId = Guid.NewGuid();
        var ctx = new ConfigurableSecurityContext
        {
            Plane = SecurityPlane.Tenant,
            TenantId = tenantId,
            CompanyId = Guid.NewGuid(),
            AssuranceLevel = AuthenticationAssuranceLevel.Aal3,
            Permissions = new HashSet<string>(StringComparer.Ordinal)
            {
                "tenant.verified",
                "orders.approve",
                "orders.audit"
                // Missing "orders.write"!
            }
        };

        var behavior = new ZeroTrustAuthorizationBehavior<MultiAttributeHighAssuranceOrderCommand, Result<SampleOrderDto>>(ctx);
        var expectedDto = new SampleOrderDto(Guid.NewGuid(), 420m);

        // Missing 1 of the 4 stacked/inherited permissions -> MissingPermission ("orders.write")
        var missingOne = await behavior.Handle(
            new MultiAttributeHighAssuranceOrderCommand(tenantId),
            new TypedNextContinuation<SampleOrderDto>(expectedDto),
            CancellationToken.None);
        missingOne.IsFailure.Should().BeTrue();
        missingOne.Error.Code.Should().Be("Authorization.MissingPermission");
        missingOne.Error.Description.Should().Contain("orders.write");

        // Null Permissions set on security context -> fails closed without NullReferenceException
        var savedPerms = ctx.Permissions;
        ctx.Permissions = null!;
        var nullPerms = await behavior.Handle(
            new MultiAttributeHighAssuranceOrderCommand(tenantId),
            new TypedNextContinuation<SampleOrderDto>(expectedDto),
            CancellationToken.None);
        nullPerms.IsFailure.Should().BeTrue();
        nullPerms.Error.Code.Should().Be("Authorization.MissingPermission");

        // Restore permissions including "orders.write", test AAL2 < derived AAL3 (inherited AAL2 must not weaken AAL3!)
        var fullPerms = new HashSet<string>(savedPerms, StringComparer.Ordinal) { "orders.write" };
        ctx.Permissions = fullPerms;
        ctx.AssuranceLevel = AuthenticationAssuranceLevel.Aal2;
        var aal2Denied = await behavior.Handle(
            new MultiAttributeHighAssuranceOrderCommand(tenantId),
            new TypedNextContinuation<SampleOrderDto>(expectedDto),
            CancellationToken.None);
        aal2Denied.IsFailure.Should().BeTrue();
        aal2Denied.Error.Code.Should().Be("STEP_UP_MFA_REQUIRED");

        // AAL3 + all 4 permissions + matching tenant -> succeeds!
        ctx.AssuranceLevel = AuthenticationAssuranceLevel.Aal3;
        var permitted = await behavior.Handle(
            new MultiAttributeHighAssuranceOrderCommand(tenantId),
            new TypedNextContinuation<SampleOrderDto>(expectedDto),
            CancellationToken.None);
        permitted.IsSuccess.Should().BeTrue();
        permitted.Value.Should().Be(expectedDto);
    }

    [Fact]
    public async Task Handle_PlaneIsolationPreAuthConfinementAndTenantBoundaries_EnforcedFailClosed_SEC110_SEC111_SEC112()
    {
        var tenantId = Guid.NewGuid();
        var companyId = Guid.NewGuid();
        var ctx = new ConfigurableSecurityContext
        {
            Plane = SecurityPlane.Tenant,
            TenantId = tenantId,
            CompanyId = companyId,
            AssuranceLevel = AuthenticationAssuranceLevel.Aal2,
            Permissions = new HashSet<string>(StringComparer.Ordinal) { "billing.reconcile" }
        };

        var logger = new FakeLogger<ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>>();
        var behavior = new ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>(ctx, logger);
        var next = new TypedNextContinuation<Guid>(Guid.NewGuid());

        // 1. Inactive principal -> PrincipalInactive
        ctx.IsActive = false;
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.PrincipalInactive");
        ctx.IsActive = true;

        // 2. SEC-110: Non-empty PreAuthScope -> OperationalTokenRequired
        ctx.PreAuthScope = "pre_auth:mfa";
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.OperationalTokenRequired");
        ctx.PreAuthScope = null;

        // 3. Wave 0 SecurityPlane.None -> PlaneForbidden!
        ctx.Plane = SecurityPlane.None;
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.PlaneForbidden");

        ctx.Plane = (SecurityPlane)99;
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.PlaneForbidden");
        ctx.Plane = SecurityPlane.Tenant;

        // 4. Missing or Guid.Empty TenantId / CompanyId on Tenant & Service planes -> MissingTenantContext
        ctx.TenantId = null;
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingTenantContext");
        ctx.TenantId = Guid.Empty;
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingTenantContext");
        ctx.TenantId = tenantId;

        ctx.CompanyId = null;
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingTenantContext");
        ctx.CompanyId = Guid.Empty;
        (await behavior.Handle(new TenantBackgroundReconcileCommand(tenantId), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingTenantContext");
        ctx.CompanyId = companyId;

        // 5. SEC-111: ITenantScopedRequest with TargetTenantId == Guid.Empty or mismatched TenantId -> CrossTenantForbidden
        (await behavior.Handle(new TenantBackgroundReconcileCommand(Guid.Empty), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.CrossTenantForbidden");
        (await behavior.Handle(new TenantBackgroundReconcileCommand(Guid.NewGuid()), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.CrossTenantForbidden");

        // 6. Plane mismatch: Tenant principal invoking [RequirePlane(Control)] -> PlaneMismatch
        var controlLogger = new FakeLogger<ZeroTrustAuthorizationBehavior<ControlPlaneSuspendTenantCommand, Result>>();
        var controlBehavior = new ZeroTrustAuthorizationBehavior<ControlPlaneSuspendTenantCommand, Result>(ctx, controlLogger);
        (await controlBehavior.Handle(new ControlPlaneSuspendTenantCommand(tenantId), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.PlaneMismatch");

        // Control operator on [RequirePlane(Control)] with non-empty TargetTenantId succeeds (without needing caller TenantId),
        // while TargetTenantId == Guid.Empty still fails closed!
        var controlOperatorCtx = new ConfigurableSecurityContext
        {
            Plane = SecurityPlane.Control,
            TenantId = null,
            CompanyId = null,
            Permissions = new HashSet<string>(StringComparer.Ordinal) { "platform.tenants.suspend" }
        };
        var controlOpBehavior = new ZeroTrustAuthorizationBehavior<ControlPlaneSuspendTenantCommand, Result>(controlOperatorCtx);
        (await controlOpBehavior.Handle(new ControlPlaneSuspendTenantCommand(Guid.Empty), new ResultNextContinuation(), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.CrossTenantForbidden");
        (await controlOpBehavior.Handle(new ControlPlaneSuspendTenantCommand(tenantId), new ResultNextContinuation(), CancellationToken.None))
            .IsSuccess.Should().BeTrue();

        // 7. SEC-112: [AllowAnyAuthenticatedUser] blocks Service plane unless [RequirePlane(Service)] is explicitly present
        var serviceCtx = new ConfigurableSecurityContext
        {
            Plane = SecurityPlane.Service,
            TenantId = tenantId,
            CompanyId = companyId,
            Permissions = new HashSet<string>(StringComparer.Ordinal)
        };
        (await new ZeroTrustAuthorizationBehavior<HumanProfileQuery, Result<string>>(serviceCtx)
            .Handle(new HumanProfileQuery(), new TypedNextContinuation<string>("profile"), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.HumanPrincipalRequired");

        (await new ZeroTrustAuthorizationBehavior<ExplicitServiceHeartbeatCommand, Result<int>>(serviceCtx)
            .Handle(new ExplicitServiceHeartbeatCommand(), new TypedNextContinuation<int>(200), CancellationToken.None))
            .IsSuccess.Should().BeTrue();

        var humanNoPermCtx = new ConfigurableSecurityContext
        {
            Plane = SecurityPlane.Tenant,
            TenantId = tenantId,
            CompanyId = companyId
        };
        (await new ZeroTrustAuthorizationBehavior<HumanProfileQuery, Result<string>>(humanNoPermCtx)
            .Handle(new HumanProfileQuery(), new TypedNextContinuation<string>("profile"), CancellationToken.None))
            .IsSuccess.Should().BeTrue();

        // [AllowAnyAuthenticatedUser] + [RequirePermission] MUST NOT bypass the permission check!
        (await new ZeroTrustAuthorizationBehavior<AllowAnyPlusExplicitPermissionQuery, Result<string>>(humanNoPermCtx)
            .Handle(new AllowAnyPlusExplicitPermissionQuery(), new TypedNextContinuation<string>("csv"), CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPermission");
    }

    [Fact]
    public async Task Handle_BackgroundExecutionConfinement_EnforcesOptInUnauthenticatedNoPreAuthAndTenantBounds_ANTI10()
    {
        var targetTenant = Guid.NewGuid();
        var next = new TypedNextContinuation<Guid>(Guid.NewGuid());

        // 1. Default options (AllowBackgroundExecutionBypass == false): IsBackgroundExecution = true does NOT bypass!
        var defaultBgCtx = new ConfigurableSecurityContext
        {
            IsBackgroundExecution = true,
            IsAuthenticated = false,
            TenantId = null,
            CompanyId = null
        };
        var defaultBehavior = new ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>(defaultBgCtx);
        (await defaultBehavior.Handle(new TenantBackgroundReconcileCommand(targetTenant), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.Unauthenticated");

        // 2. Enabled AllowBackgroundExecutionBypass = true, but contaminated with PreAuthScope -> blocked!
        var enabledOpts = new ZeroTrustMediatorOptions { AllowBackgroundExecutionBypass = true };
        var preAuthBgCtx = new ConfigurableSecurityContext
        {
            IsBackgroundExecution = true,
            IsAuthenticated = false,
            PreAuthScope = "pre_auth:onboarding"
        };
        var bgLogger = new FakeLogger<ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>>();
        (await new ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>(preAuthBgCtx, bgLogger, options: enabledOpts)
            .Handle(new TenantBackgroundReconcileCommand(targetTenant), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.OperationalTokenRequired");

        // 3. Enabled AllowBackgroundExecutionBypass = true, but IsAuthenticated = true (leaked interactive HTTP scope!) -> does NOT bypass permission check!
        var leakedHttpBgCtx = new ConfigurableSecurityContext
        {
            IsBackgroundExecution = true,
            IsAuthenticated = true,
            Plane = SecurityPlane.Tenant,
            TenantId = targetTenant,
            CompanyId = Guid.NewGuid(),
            Permissions = new HashSet<string>(StringComparer.Ordinal) // lacks "billing.reconcile"
        };
        (await new ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>(leakedHttpBgCtx, bgLogger, options: enabledOpts)
            .Handle(new TenantBackgroundReconcileCommand(targetTenant), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPermission");

        // 4. Clean unauthenticated background context with AllowBackgroundExecutionBypass = true still enforces TargetTenantId != Guid.Empty and cross-tenant match!
        var cleanBgCtx = new ConfigurableSecurityContext
        {
            IsBackgroundExecution = true,
            IsAuthenticated = false,
            TenantId = null,
            CompanyId = null
        };
        var enabledBgBehavior = new ZeroTrustAuthorizationBehavior<TenantBackgroundReconcileCommand, Result<Guid>>(cleanBgCtx, bgLogger, options: enabledOpts);

        (await enabledBgBehavior.Handle(new TenantBackgroundReconcileCommand(Guid.Empty), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.CrossTenantForbidden");

        cleanBgCtx.TenantId = Guid.NewGuid(); // bound to another tenant
        (await enabledBgBehavior.Handle(new TenantBackgroundReconcileCommand(targetTenant), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.CrossTenantForbidden");

        cleanBgCtx.TenantId = targetTenant; // matching tenant -> allowed!
        (await enabledBgBehavior.Handle(new TenantBackgroundReconcileCommand(targetTenant), next, CancellationToken.None))
            .IsSuccess.Should().BeTrue();

        cleanBgCtx.TenantId = null; // global worker with valid non-empty TargetTenantId -> allowed!
        (await enabledBgBehavior.Handle(new TenantBackgroundReconcileCommand(targetTenant), next, CancellationToken.None))
            .IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task AddZeroTrustMediatorAuthorization_RegistersOpenGenericBehaviorAndOptionsCleanly()
    {
        Assert.Throws<ArgumentNullException>(() =>
            SecurityMediatorServiceCollectionExtensions.AddZeroTrustMediatorAuthorization(null!));

        var services = new ServiceCollection();
        services.AddScoped<IZeroTrustSecurityContext, ConfigurableSecurityContext>();
        services.AddZeroTrustMediatorAuthorization();

        using (var sp = services.BuildServiceProvider())
        using (var scope = sp.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<ZeroTrustMediatorOptions>()
                .AllowBackgroundExecutionBypass.Should().BeFalse();

            var behaviors = scope.ServiceProvider.GetServices<IPipelineBehavior<UnannotatedQuery, Result<SampleOrderDto>>>();
            behaviors.Should().ContainSingle()
                .Which.Should().BeOfType<ZeroTrustAuthorizationBehavior<UnannotatedQuery, Result<SampleOrderDto>>>();
        }

        // Re-registering with configure callback updates singleton options
        services.AddZeroTrustMediatorAuthorization(opts => opts.AllowBackgroundExecutionBypass = true);
        using (var sp2 = services.BuildServiceProvider())
        using (var scope2 = sp2.CreateScope())
        {
            scope2.ServiceProvider.GetRequiredService<ZeroTrustMediatorOptions>()
                .AllowBackgroundExecutionBypass.Should().BeTrue();

            var behavior = scope2.ServiceProvider.GetRequiredService<IPipelineBehavior<TenantBackgroundReconcileCommand, Result<Guid>>>();
            var bgCtx = (ConfigurableSecurityContext)scope2.ServiceProvider.GetRequiredService<IZeroTrustSecurityContext>();
            bgCtx.IsBackgroundExecution = true;
            bgCtx.IsAuthenticated = false;
            bgCtx.TenantId = null;

            var res = await behavior.Handle(
                new TenantBackgroundReconcileCommand(Guid.NewGuid()),
                new TypedNextContinuation<Guid>(Guid.NewGuid()),
                CancellationToken.None);
            res.IsSuccess.Should().BeTrue();
        }
    }

    [AllowAnonymousRequest]
    private abstract record BaseAnonymousCommand;

    private sealed record DerivedFromAnonymousWithoutOwnPolicyCommand : BaseAnonymousCommand;

    [AllowAnyAuthenticatedUser]
    [RequirePlane(SecurityPlane.Tenant)]
    [RequireAal(AuthenticationAssuranceLevel.Aal3)]
    [RequirePermission("orders.approve")]
    private abstract record BaseRestrictedCommand;

    [RequireAal(AuthenticationAssuranceLevel.Aal2)]
    private sealed record DerivedInheritedRestrictionsCommand : BaseRestrictedCommand;

    [AllowAnyAuthenticatedUser]
    private sealed record UnpinnedPlaneTenantScopedCommand(Guid TargetTenantId) : ITenantScopedRequest;

    [RequirePermission]
    [RequirePermission("orders.read")]
    private sealed record EmptyPlusValidPermissionCommand;

    [RequirePermission("orders.read", "   ")]
    private sealed record ValidPlusWhitespacePermissionCommand;

    [Fact]
    public async Task Handle_AttributeInheritance_ControlPlaneWithoutRequiredControlAttribute_AndBlankPermissionArrays_EnforceStrictInvariants()
    {
        new RequirePermissionAttribute(null!).Permissions.Should().BeEmpty();

        var tenantA = Guid.NewGuid();
        var tenantB = Guid.NewGuid();
        var companyA = Guid.NewGuid();
        var next = new TypedNextContinuation<int>(42);

        // 1. [AllowAnonymousRequest] is NOT inherited by derived commands (Inherited = false -> MissingPolicy)
        var unauthCtx = new ConfigurableSecurityContext { IsAuthenticated = false };
        var derivedAnonRes = await new ZeroTrustAuthorizationBehavior<DerivedFromAnonymousWithoutOwnPolicyCommand, Result<int>>(unauthCtx)
            .Handle(new DerivedFromAnonymousWithoutOwnPolicyCommand(), next, CancellationToken.None);
        derivedAnonRes.IsFailure.Should().BeTrue();
        derivedAnonRes.Error.Code.Should().Be("Authorization.Unauthenticated");

        var authTenantCtx = new ConfigurableSecurityContext
        {
            IsAuthenticated = true,
            IsActive = true,
            Plane = SecurityPlane.Tenant,
            TenantId = tenantA,
            CompanyId = companyA,
            AssuranceLevel = AuthenticationAssuranceLevel.Aal2,
            Permissions = new HashSet<string>(StringComparer.Ordinal) { "orders.approve", "orders.read" }
        };
        var derivedAnonAuthRes = await new ZeroTrustAuthorizationBehavior<DerivedFromAnonymousWithoutOwnPolicyCommand, Result<int>>(authTenantCtx)
            .Handle(new DerivedFromAnonymousWithoutOwnPolicyCommand(), next, CancellationToken.None);
        derivedAnonAuthRes.IsFailure.Should().BeTrue();
        derivedAnonAuthRes.Error.Code.Should().Be("Authorization.MissingPolicy");

        // 2. Restrictive attributes ARE inherited, and highest [RequireAal] (Aal3 > Aal2) wins across hierarchy
        var inheritedBehavior = new ZeroTrustAuthorizationBehavior<DerivedInheritedRestrictionsCommand, Result<int>>(authTenantCtx);
        var aal2Res = await inheritedBehavior.Handle(new DerivedInheritedRestrictionsCommand(), next, CancellationToken.None);
        aal2Res.IsFailure.Should().BeTrue();
        aal2Res.Error.Code.Should().Be("STEP_UP_MFA_REQUIRED");

        authTenantCtx.AssuranceLevel = AuthenticationAssuranceLevel.Aal3;
        authTenantCtx.Permissions = new HashSet<string>(StringComparer.Ordinal);
        (await inheritedBehavior.Handle(new DerivedInheritedRestrictionsCommand(), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPermission");

        authTenantCtx.Plane = SecurityPlane.Service;
        authTenantCtx.Permissions = new HashSet<string>(StringComparer.Ordinal) { "orders.approve" };
        (await inheritedBehavior.Handle(new DerivedInheritedRestrictionsCommand(), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.PlaneMismatch");

        authTenantCtx.Plane = SecurityPlane.Tenant;
        (await inheritedBehavior.Handle(new DerivedInheritedRestrictionsCommand(), next, CancellationToken.None))
            .IsSuccess.Should().BeTrue();

        // 3. Control-plane caller CANNOT cross tenant boundaries unless endpoint explicitly declares [RequirePlane(SecurityPlane.Control)]
        var controlCallerCtx = new ConfigurableSecurityContext
        {
            IsAuthenticated = true,
            IsActive = true,
            Plane = SecurityPlane.Control,
            TenantId = tenantA,
            CompanyId = companyA,
            AssuranceLevel = AuthenticationAssuranceLevel.Aal3
        };
        var unpinnedControlRes = await new ZeroTrustAuthorizationBehavior<UnpinnedPlaneTenantScopedCommand, Result<int>>(controlCallerCtx)
            .Handle(new UnpinnedPlaneTenantScopedCommand(tenantB), next, CancellationToken.None);
        unpinnedControlRes.IsFailure.Should().BeTrue();
        unpinnedControlRes.Error.Code.Should().Be("Authorization.CrossTenantForbidden");

        // 4. Empty [RequirePermission()] or whitespace entry alongside valid permission still fails closed with MissingPolicy
        authTenantCtx.Permissions = new HashSet<string>(StringComparer.Ordinal) { "orders.read" };
        (await new ZeroTrustAuthorizationBehavior<EmptyPlusValidPermissionCommand, Result<int>>(authTenantCtx)
            .Handle(new EmptyPlusValidPermissionCommand(), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPolicy");

        (await new ZeroTrustAuthorizationBehavior<ValidPlusWhitespacePermissionCommand, Result<int>>(authTenantCtx)
            .Handle(new ValidPlusWhitespacePermissionCommand(), next, CancellationToken.None))
            .Error.Code.Should().Be("Authorization.MissingPolicy");
    }
}
