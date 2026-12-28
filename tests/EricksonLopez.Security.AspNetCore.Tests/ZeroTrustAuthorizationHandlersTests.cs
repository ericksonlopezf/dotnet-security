// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Security.Claims;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Xunit;

public sealed class ZeroTrustAuthorizationHandlersTests
{
    private static ClaimsPrincipal CreatePrincipal(bool authenticated, params Claim[] claims)
    {
        var identity = authenticated
            ? new ClaimsIdentity(claims, BoundedAuthSchemeNames.Bearer)
            : new ClaimsIdentity(claims);
        return new ClaimsPrincipal(identity);
    }

    [Fact]
    public void SchemeAndFailureConstants_ExposeCanonicalValues()
    {
        BoundedAuthSchemeNames.Bearer.Should().Be("Bearer");
        BoundedAuthSchemeNames.OnboardingBearer.Should().Be("OnboardingBearer");
        BoundedAuthSchemeNames.MfaChallengeBearer.Should().Be("MfaChallengeBearer");
        BoundedAuthSchemeNames.TenantSelectionBearer.Should().Be("TenantSelectionBearer");
        BoundedAuthSchemeNames.ApiKey.Should().Be("ApiKey");
        BoundedAuthSchemeNames.AllHumanBearerSchemes.Should().Contain("OnboardingBearer");
    }

    [Fact]
    public async Task TokenUseAuthorizationHandler_EnforcesExactScopeAndAntiImpersonation()
    {
        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
        var handler = new TokenUseAuthorizationHandler(accessor);
        var req = new TokenUseRequirement("access", DisallowImpersonation: true);

        // 1. Unauthenticated fails
        var unauthCtx = new AuthorizationHandlerContext([req], CreatePrincipal(false), null);
        await handler.HandleAsync(unauthCtx);
        unauthCtx.HasSucceeded.Should().BeFalse();

        // 2. Pre-auth MFA token rejected on operational endpoint -> INVALID_TOKEN_SCOPE
        var mfaUser = CreatePrincipal(true, new Claim("scope", "pre_auth:mfa"), new Claim("token_use", "   "));
        var wrongScopeCtx = new AuthorizationHandlerContext([req], mfaUser, accessor.HttpContext);
        await handler.HandleAsync(wrongScopeCtx);
        wrongScopeCtx.HasSucceeded.Should().BeFalse();
        accessor.HttpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey]
            .Should().Be(AuthorizationFailureConstants.InvalidTokenScope);

        // 3. Valid access scope with active impersonation rejected when DisallowImpersonation == true
        accessor.HttpContext.Items.Clear();
        var impersonatedUser = CreatePrincipal(true, new Claim("scope", "openid access"), new Claim("imp_sid", "imp-123"));
        var impCtx = new AuthorizationHandlerContext([req], impersonatedUser, null);
        await handler.HandleAsync(impCtx);
        impCtx.HasSucceeded.Should().BeFalse();
        accessor.HttpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey]
            .Should().Be(AuthorizationFailureConstants.ImpersonationForbidden);

        // 4. Valid token_use without impersonation succeeds
        var cleanUser = CreatePrincipal(true, new Claim("token_use", "access"));
        var okCtx = new AuthorizationHandlerContext([req], cleanUser, accessor.HttpContext);
        await handler.HandleAsync(okCtx);
        okCtx.HasSucceeded.Should().BeTrue();
    }

    [Fact]
    public async Task SecurityPlaneAuthorizationHandler_IsolatesControlTenantAndServicePlanes()
    {
        var httpContext = new DefaultHttpContext();
        var handler = new SecurityPlaneAuthorizationHandler(new HttpContextAccessor { HttpContext = httpContext });

        var tenantGuid = Guid.NewGuid().ToString("D");
        var companyGuid = Guid.NewGuid().ToString("D");

        // 1. Unauthenticated fails with SECURITY_PLANE_FORBIDDEN
        var unauthCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Control)], CreatePrincipal(false), httpContext);
        await handler.HandleAsync(unauthCtx);
        unauthCtx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.SecurityPlaneForbidden);

        // 2. Cross-plane mismatch (TENANT principal hitting CONTROL endpoint)
        httpContext.Items.Clear();
        var tenantUser = CreatePrincipal(
            true,
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", tenantGuid),
            new Claim("company_id", companyGuid));
        var crossPlaneCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Control)], tenantUser, httpContext);
        await handler.HandleAsync(crossPlaneCtx);
        crossPlaneCtx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.SecurityPlaneForbidden);

        // 3. Tenant plane missing company_id or having Guid.Empty tenant_id -> TENANT_CONTEXT_MISSING
        httpContext.Items.Clear();
        var emptyTenantUser = CreatePrincipal(
            true,
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", Guid.Empty.ToString("D")),
            new Claim("company_id", companyGuid));
        var missingTenantCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Tenant)], emptyTenantUser, httpContext);
        await handler.HandleAsync(missingTenantCtx);
        missingTenantCtx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.TenantContextMissing);

        // 4. Tenant plane with RequireCompanyScope = false succeeds with non-GUID tenant slug
        var tenantOnlyUser = CreatePrincipal(true, new Claim("plane", "TENANT"), new Claim("tenant_id", "tenant-slug-1"));
        var tenantOnlyCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Tenant, RequireCompanyScope: false)], tenantOnlyUser, httpContext);
        await handler.HandleAsync(tenantOnlyCtx);
        tenantOnlyCtx.HasSucceeded.Should().BeTrue();

        // 5. Control plane contaminated with tenant_id -> CONTROL_PLANE_CONTAMINATED
        httpContext.Items.Clear();
        var contaminatedControl = CreatePrincipal(true, new Claim("plane", "CONTROL"), new Claim("tenant_id", tenantGuid));
        var contaminatedCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Control)], contaminatedControl, httpContext);
        await handler.HandleAsync(contaminatedCtx);
        contaminatedCtx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.ControlPlaneContaminated);

        // 6. Clean Control plane and clean M2M Service plane succeed
        var cleanControl = CreatePrincipal(true, new Claim("plane", "CONTROL"));
        var cleanControlCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Control)], cleanControl, httpContext);
        await handler.HandleAsync(cleanControlCtx);
        cleanControlCtx.HasSucceeded.Should().BeTrue();

        var cleanM2m = CreatePrincipal(
            true,
            new Claim("plane", "M2M"),
            new Claim("tenant_id", tenantGuid),
            new Claim("company_id", companyGuid));
        var cleanM2mCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Service)], cleanM2m, httpContext);
        await handler.HandleAsync(cleanM2mCtx);
        cleanM2mCtx.HasSucceeded.Should().BeTrue();
    }

    [Fact]
    public async Task AssuranceLevelAuthorizationHandler_EnforcesStepUpMfaAssurance()
    {
        var httpContext = new DefaultHttpContext();
        var handler = new AssuranceLevelAuthorizationHandler();
        var requireAal2 = new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2);

        // Unauthenticated fails
        var unauthCtx = new AuthorizationHandlerContext([requireAal2], CreatePrincipal(false), httpContext);
        await handler.HandleAsync(unauthCtx);
        unauthCtx.HasSucceeded.Should().BeFalse();

        // Missing aal claim defaults to Aal1 -> fails Aal2 with STEP_UP_MFA_REQUIRED
        var defaultAal1User = CreatePrincipal(true);
        var defaultAal1Ctx = new AuthorizationHandlerContext([requireAal2], defaultAal1User, httpContext);
        await handler.HandleAsync(defaultAal1Ctx);
        defaultAal1Ctx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.StepUpMfaRequired);

        // Unparseable aal claim -> fails
        httpContext.Items.Clear();
        var garbageAalUser = CreatePrincipal(true, new Claim("aal", "bogus"));
        var garbageCtx = new AuthorizationHandlerContext([requireAal2], garbageAalUser, httpContext);
        await handler.HandleAsync(garbageCtx);
        garbageCtx.HasSucceeded.Should().BeFalse();

        // aal3 satisfies Aal2 requirement
        var aal3User = CreatePrincipal(true, new Claim("aal", "aal3"));
        var okCtx = new AuthorizationHandlerContext([requireAal2], aal3User, httpContext);
        await handler.HandleAsync(okCtx);
        okCtx.HasSucceeded.Should().BeTrue();
    }

    [Fact]
    public async Task AllHandlers_NullIdentityHttpContextAccessorFallbackAndImpersonationClaimVariants_BehaveDeterministically()
    {
        var accessorHttpContext = new DefaultHttpContext();
        var accessor = new HttpContextAccessor { HttpContext = accessorHttpContext };

        var tokenHandler = new TokenUseAuthorizationHandler(accessor);
        var planeHandler = new SecurityPlaneAuthorizationHandler(accessor);
        var aalHandler = new AssuranceLevelAuthorizationHandler(accessor);

        var tokenHandlerNoCtx = new TokenUseAuthorizationHandler(null);
        var planeHandlerNoCtx = new SecurityPlaneAuthorizationHandler(null);
        var aalHandlerNoCtx = new AssuranceLevelAuthorizationHandler(null);

        var reqToken = new TokenUseRequirement("access", DisallowImpersonation: true);
        var reqTokenAllowImp = new TokenUseRequirement("access", DisallowImpersonation: false);
        var reqPlane = new SecurityPlaneRequirement(SecurityPlane.Tenant);
        var reqAal = new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2);

        // 1. ClaimsPrincipal with null Identity -> fails cleanly without throwing
        var nullIdentityUser = new ClaimsPrincipal();
        await tokenHandlerNoCtx.HandleAsync(new AuthorizationHandlerContext([reqToken], nullIdentityUser, resource: null));
        await planeHandlerNoCtx.HandleAsync(new AuthorizationHandlerContext([reqPlane], nullIdentityUser, resource: null));
        await aalHandlerNoCtx.HandleAsync(new AuthorizationHandlerContext([reqAal], nullIdentityUser, resource: null));

        // 2. Non-HttpContext resource falls back to IHttpContextAccessor AND null accessor/HttpContext is safe
        var wrongScopeUser = CreatePrincipal(true, new Claim("scope", "   "), new Claim("scope", "refresh"));
        await tokenHandler.HandleAsync(new AuthorizationHandlerContext([reqToken], wrongScopeUser, resource: "non-http-resource"));
        accessorHttpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.InvalidTokenScope);
        await tokenHandlerNoCtx.HandleAsync(new AuthorizationHandlerContext([reqToken], wrongScopeUser, resource: null));

        accessorHttpContext.Items.Clear();
        var missingPlaneUser = CreatePrincipal(true);
        await planeHandler.HandleAsync(new AuthorizationHandlerContext([reqPlane], missingPlaneUser, resource: "non-http-resource"));
        accessorHttpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.SecurityPlaneForbidden);
        await planeHandlerNoCtx.HandleAsync(new AuthorizationHandlerContext([reqPlane], missingPlaneUser, resource: null));

        var unparseablePlaneUser = CreatePrincipal(true, new Claim("plane", "INVALID_PLANE"));
        await planeHandlerNoCtx.HandleAsync(new AuthorizationHandlerContext([reqPlane], unparseablePlaneUser, resource: null));

        accessorHttpContext.Items.Clear();
        var aal1User = CreatePrincipal(true, new Claim("aal", "aal1"));
        await aalHandler.HandleAsync(new AuthorizationHandlerContext([reqAal], aal1User, resource: "non-http-resource"));
        accessorHttpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.StepUpMfaRequired);
        await aalHandlerNoCtx.HandleAsync(new AuthorizationHandlerContext([reqAal], aal1User, resource: null));

        var emptyAccessor = new HttpContextAccessor { HttpContext = null };
        await new TokenUseAuthorizationHandler(emptyAccessor).HandleAsync(new AuthorizationHandlerContext([reqToken], wrongScopeUser, resource: null));
        await new SecurityPlaneAuthorizationHandler(emptyAccessor).HandleAsync(new AuthorizationHandlerContext([reqPlane], missingPlaneUser, resource: null));
        await new AssuranceLevelAuthorizationHandler(emptyAccessor).HandleAsync(new AuthorizationHandlerContext([reqAal], aal1User, resource: null));

        // 3. DisallowImpersonation = false allows impersonated tokens; DisallowImpersonation = true blocks delegator_user_id / imp_sid / impersonation_session_id
        var impAllowedUser = CreatePrincipal(true, new Claim("scope", "access"), new Claim("act", "sup-1"));
        var impAllowedCtx = new AuthorizationHandlerContext([reqTokenAllowImp], impAllowedUser, accessorHttpContext);
        await tokenHandler.HandleAsync(impAllowedCtx);
        impAllowedCtx.HasSucceeded.Should().BeTrue();

        foreach (var impClaim in new[]
        {
            new Claim("act", "sup-0"),
            new Claim("delegator_user_id", "sup-1"),
            new Claim("imp_sid", "sid-1"),
            new Claim("impersonation_session_id", "sid-2")
        })
        {
            var u = CreatePrincipal(true, new Claim("scope", "access"), impClaim);
            var c = new AuthorizationHandlerContext([reqToken], u, accessorHttpContext);
            await tokenHandler.HandleAsync(c);
            c.HasSucceeded.Should().BeFalse();
        }
    }

    [Fact]
    public async Task AllHandlers_DuplicateContradictoryClaims_FailClosedPreventingPrivilegeEscalation_SEC104()
    {
        var httpContext = new DefaultHttpContext();
        var accessor = new HttpContextAccessor { HttpContext = httpContext };

        var planeHandler = new SecurityPlaneAuthorizationHandler(accessor);
        var aalHandler = new AssuranceLevelAuthorizationHandler(accessor);
        var tokenHandler = new TokenUseAuthorizationHandler(accessor);

        var tenantA = Guid.NewGuid().ToString("D");
        var tenantB = Guid.NewGuid().ToString("D");
        var companyA = Guid.NewGuid().ToString("D");

        // 1. Contradictory [plane=CONTROL, plane=TENANT] -> rejected on BOTH Control and Tenant endpoints!
        var dualPlaneUser = CreatePrincipal(
            true,
            new Claim("plane", "CONTROL"),
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", tenantA),
            new Claim("company_id", companyA));

        var dualOnControl = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Control)], dualPlaneUser, httpContext);
        await planeHandler.HandleAsync(dualOnControl);
        dualOnControl.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.SecurityPlaneForbidden);

        var dualOnTenant = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Tenant)], dualPlaneUser, httpContext);
        await planeHandler.HandleAsync(dualOnTenant);
        dualOnTenant.HasSucceeded.Should().BeFalse();

        // 2. Control plane with [tenant_id="", tenant_id="<real-guid>"] (FindFirst bypass vector!) -> CONTROL_PLANE_CONTAMINATED!
        httpContext.Items.Clear();
        var smuggledControl = CreatePrincipal(
            true,
            new Claim("plane", "CONTROL"),
            new Claim("tenant_id", ""),
            new Claim("tenant_id", tenantA));
        var smuggledControlCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Control)], smuggledControl, httpContext);
        await planeHandler.HandleAsync(smuggledControlCtx);
        smuggledControlCtx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.ControlPlaneContaminated);

        // 3. Tenant plane with contradictory [tenant_id=tenantA, tenant_id=tenantB] -> TENANT_CONTEXT_MISSING!
        httpContext.Items.Clear();
        var dualTenantUser = CreatePrincipal(
            true,
            new Claim("plane", "TENANT"),
            new Claim("tenant_id", tenantA),
            new Claim("tenant_id", tenantB),
            new Claim("company_id", companyA));
        var dualTenantCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.Tenant)], dualTenantUser, httpContext);
        await planeHandler.HandleAsync(dualTenantCtx);
        dualTenantCtx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.TenantContextMissing);

        // 4. SecurityPlane.None requirement -> always fails closed!
        var nonePlaneCtx = new AuthorizationHandlerContext([new SecurityPlaneRequirement(SecurityPlane.None)], CreatePrincipal(true, new Claim("plane", "CONTROL")), httpContext);
        await planeHandler.HandleAsync(nonePlaneCtx);
        nonePlaneCtx.HasSucceeded.Should().BeFalse();

        // 5. Contradictory [aal=aal3, aal=aal1] -> fails closed on Aal3, Aal2, AND Aal1!
        httpContext.Items.Clear();
        var dualAalUser = CreatePrincipal(true, new Claim("aal", "aal3"), new Claim("aal", "aal1"));
        var dualAal3Ctx = new AuthorizationHandlerContext([new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal3)], dualAalUser, httpContext);
        await aalHandler.HandleAsync(dualAal3Ctx);
        dualAal3Ctx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.StepUpMfaRequired);

        var dualAal1Ctx = new AuthorizationHandlerContext([new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal1)], dualAalUser, httpContext);
        await aalHandler.HandleAsync(dualAal1Ctx);
        dualAal1Ctx.HasSucceeded.Should().BeFalse();

        // 6. Pre-auth confinement: [token_use="pre_auth:mfa", scope="access"], [pre_auth_scope="pre_auth:mfa", scope="access"], [amr="mfa_pending", scope="access"]
        var accessReq = new TokenUseRequirement("access", DisallowImpersonation: true);
        foreach (var restrictedUser in new[]
        {
            CreatePrincipal(true, new Claim("token_use", "pre_auth:mfa"), new Claim("scope", "access")),
            CreatePrincipal(true, new Claim("token_use", "pre_auth:mfa"), new Claim("token_use", "access")),
            CreatePrincipal(true, new Claim("pre_auth_scope", "pre_auth:mfa"), new Claim("scope", "access")),
            CreatePrincipal(true, new Claim("amr", "pwd mfa_pending"), new Claim("scope", "access")),
            CreatePrincipal(true, new Claim("token_use", "refresh"), new Claim("scope", "access"))
        })
        {
            httpContext.Items.Clear();
            var ctx = new AuthorizationHandlerContext([accessReq], restrictedUser, httpContext);
            await tokenHandler.HandleAsync(ctx);
            ctx.HasSucceeded.Should().BeFalse();
            httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.InvalidTokenScope);
        }

        // 7. Impersonation smuggling: [imp_sid="", imp_sid="real-imp-session"] -> IMPERSONATION_FORBIDDEN!
        httpContext.Items.Clear();
        var smuggledImpUser = CreatePrincipal(
            true,
            new Claim("scope", "access"),
            new Claim("imp_sid", ""),
            new Claim("imp_sid", "real-imp-session"));
        var smuggledImpCtx = new AuthorizationHandlerContext([accessReq], smuggledImpUser, httpContext);
        await tokenHandler.HandleAsync(smuggledImpCtx);
        smuggledImpCtx.HasSucceeded.Should().BeFalse();
        httpContext.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.ImpersonationForbidden);
    }
}
