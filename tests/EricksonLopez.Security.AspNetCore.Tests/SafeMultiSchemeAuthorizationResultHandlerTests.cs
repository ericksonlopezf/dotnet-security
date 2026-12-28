// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class SafeMultiSchemeAuthorizationResultHandlerTests
{
    private sealed class StartedResponseFeature : IHttpResponseFeature
    {
        public int StatusCode { get; set; } = 200;
        public string? ReasonPhrase { get; set; }
        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();
        public Stream Body { get; set; } = new MemoryStream();
        public bool HasStarted { get; set; }
        public void OnStarting(Func<object, Task> callback, object state) { }
        public void OnCompleted(Func<object, Task> callback, object state) { }
    }

    private sealed class FakeAuthService : IAuthenticationService
    {
        public List<string?> ChallengedSchemes { get; } = new();
        public bool StartResponseOnFirstChallenge { get; set; }

        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme) =>
            Task.FromResult(AuthenticateResult.NoResult());

        public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
        {
            ChallengedSchemes.Add(scheme);
            if (StartResponseOnFirstChallenge && context.Features.Get<IHttpResponseFeature>() is StartedResponseFeature feat)
            {
                feat.StatusCode = 401;
                feat.HasStarted = true;
            }

            return Task.CompletedTask;
        }

        public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => Task.CompletedTask;
        public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties) => Task.CompletedTask;
        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => Task.CompletedTask;
    }

    [Fact]
    public async Task HandleAsync_InfrastructureUnavailable_Writes503ProblemDetailsUnlessAlreadyStarted()
    {
        var handler = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(new SafeAuthorizationResultHandlerOptions
        {
            RetryAfterSeconds = 12
        }));

        var policy = new AuthorizationPolicyBuilder(BoundedAuthSchemeNames.Bearer).RequireAuthenticatedUser().Build();
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        context.Request.Path = "/api/v1/orders";
        context.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;

        await handler.HandleAsync(_ => Task.CompletedTask, context, policy, PolicyAuthorizationResult.Forbid());

        context.Response.StatusCode.Should().Be(503);
        context.Response.Headers["Retry-After"].ToString().Should().Be("12");
        context.Response.ContentType.Should().Be("application/problem+json");

        context.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        doc.RootElement.GetProperty("code").GetString().Should().Be(AuthorizationFailureConstants.ServiceUnavailable);
        doc.RootElement.GetProperty("extensions").GetProperty("code").GetString().Should().Be(AuthorizationFailureConstants.ServiceUnavailable);

        // Already started response must not throw or overwrite status
        var startedContext = new DefaultHttpContext();
        var startedFeature = new StartedResponseFeature { HasStarted = true, StatusCode = 200 };
        startedContext.Features.Set<IHttpResponseFeature>(startedFeature);
        startedContext.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;

        await handler.HandleAsync(_ => Task.CompletedTask, startedContext, policy, PolicyAuthorizationResult.Challenge());
        startedContext.Response.StatusCode.Should().Be(200);

        // Zero RetryAfterSeconds defaults to 5 and empty Request.Path defaults instance to "/"
        var defaultRetryHandler = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(new SafeAuthorizationResultHandlerOptions
        {
            RetryAfterSeconds = 0
        }));
        var emptyPathCtx = new DefaultHttpContext();
        emptyPathCtx.Response.Body = new MemoryStream();
        emptyPathCtx.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
        await defaultRetryHandler.HandleAsync(_ => Task.CompletedTask, emptyPathCtx, policy, PolicyAuthorizationResult.Forbid());
        emptyPathCtx.Response.Headers["Retry-After"].ToString().Should().Be("5");
    }

    [Fact]
    public async Task HandleAsync_SucceededAndForbiddenVariants_EmitExpectedRfc7807ProblemCodes()
    {
        var handler = new SafeMultiSchemeAuthorizationResultHandler(Options.Create(new SafeAuthorizationResultHandlerOptions
        {
            CustomDetailResolver = code => code == "CUSTOM_CODE" ? "Custom policy detail." : null
        }));

        var policy = new AuthorizationPolicyBuilder(BoundedAuthSchemeNames.Bearer).RequireAuthenticatedUser().Build();

        // Succeeded calls next
        bool nextCalled = false;
        await handler.HandleAsync(_ => { nextCalled = true; return Task.CompletedTask; }, new DefaultHttpContext(), policy, PolicyAuthorizationResult.Success());
        nextCalled.Should().BeTrue();

        // Test requirement-derived and explicit item codes
        var cases = new (string? ItemCode, IAuthorizationRequirement? FailedReq, string ExpectedCode)[]
        {
            (null, new AssuranceLevelRequirement(AuthenticationAssuranceLevel.Aal2), AuthorizationFailureConstants.StepUpMfaRequired),
            (null, new TokenUseRequirement("access"), AuthorizationFailureConstants.InvalidTokenScope),
            (null, new SecurityPlaneRequirement(SecurityPlane.Control), AuthorizationFailureConstants.SecurityPlaneForbidden),
            (null, null, AuthorizationFailureConstants.PermissionRevoked),
            (AuthorizationFailureConstants.ImpersonationForbidden, null, AuthorizationFailureConstants.ImpersonationForbidden),
            (AuthorizationFailureConstants.TenantContextMissing, null, AuthorizationFailureConstants.TenantContextMissing),
            (AuthorizationFailureConstants.ControlPlaneContaminated, null, AuthorizationFailureConstants.ControlPlaneContaminated),
            (AuthorizationFailureConstants.MembershipSuspended, null, AuthorizationFailureConstants.MembershipSuspended),
            (AuthorizationFailureConstants.TenantSuspended, null, AuthorizationFailureConstants.TenantSuspended),
            ("CUSTOM_CODE", null, "CUSTOM_CODE")
        };

        foreach (var (itemCode, failedReq, expectedCode) in cases)
        {
            var ctx = new DefaultHttpContext();
            ctx.Response.Body = new MemoryStream();
            if (itemCode is not null)
            {
                ctx.Items[AuthorizationFailureConstants.FailureCodeItemKey] = itemCode;
            }

            var authResult = failedReq is not null
                ? PolicyAuthorizationResult.Forbid(AuthorizationFailure.Failed([failedReq]))
                : PolicyAuthorizationResult.Forbid();

            await handler.HandleAsync(_ => Task.CompletedTask, ctx, policy, authResult);

            ctx.Response.StatusCode.Should().Be(403);
            ctx.Response.Body.Position = 0;
            using var json = await JsonDocument.ParseAsync(ctx.Response.Body);
            json.RootElement.GetProperty("code").GetString().Should().Be(expectedCode);
        }

        // Forbidden when response already started returns safely
        var startedCtx = new DefaultHttpContext();
        startedCtx.Features.Set<IHttpResponseFeature>(new StartedResponseFeature { HasStarted = true, StatusCode = 201 });
        await handler.HandleAsync(_ => Task.CompletedTask, startedCtx, policy, PolicyAuthorizationResult.Forbid());
        startedCtx.Response.StatusCode.Should().Be(201);

        // Forbidden with null CustomDetailResolver, non-matchingFailedRequirements, and non-string FailureCodeItemKey
        var plainHandler = new SafeMultiSchemeAuthorizationResultHandler(null);
        var plainCtx = new DefaultHttpContext();
        plainCtx.Request.Path = "/api/v1/items";
        plainCtx.Response.Body = new MemoryStream();
        plainCtx.Items[AuthorizationFailureConstants.FailureCodeItemKey] = "   ";
        var otherReqResult = PolicyAuthorizationResult.Forbid(AuthorizationFailure.Failed([new Microsoft.AspNetCore.Authorization.Infrastructure.DenyAnonymousAuthorizationRequirement()]));
        await plainHandler.HandleAsync(_ => Task.CompletedTask, plainCtx, policy, otherReqResult);
        plainCtx.Response.StatusCode.Should().Be(403);
    }

    [Fact]
    public async Task HandleAsync_MultiSchemeChallenge_StopsIteratingOncePrimarySchemeStartsResponse()
    {
        var handler = new SafeMultiSchemeAuthorizationResultHandler();
        var multiSchemePolicy = new AuthorizationPolicyBuilder(
                BoundedAuthSchemeNames.Bearer,
                BoundedAuthSchemeNames.OnboardingBearer,
                BoundedAuthSchemeNames.MfaChallengeBearer)
            .RequireAuthenticatedUser()
            .Build();

        var fakeAuth = new FakeAuthService { StartResponseOnFirstChallenge = true };
        var services = new ServiceCollection()
            .AddSingleton<IAuthenticationService>(fakeAuth)
            .BuildServiceProvider();

        var context = new DefaultHttpContext { RequestServices = services };
        var responseFeature = new StartedResponseFeature { HasStarted = false };
        context.Features.Set<IHttpResponseFeature>(responseFeature);

        await handler.HandleAsync(_ => Task.CompletedTask, context, multiSchemePolicy, PolicyAuthorizationResult.Challenge());

        // Only the first scheme was challenged because it started the HTTP response!
        fakeAuth.ChallengedSchemes.Should().Equal(BoundedAuthSchemeNames.Bearer);

        // Multi-scheme when none start response challenges all schemes
        var nonStartingAuth = new FakeAuthService { StartResponseOnFirstChallenge = false };
        var nonStartingCtx = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton<IAuthenticationService>(nonStartingAuth).BuildServiceProvider()
        };
        await handler.HandleAsync(_ => Task.CompletedTask, nonStartingCtx, multiSchemePolicy, PolicyAuthorizationResult.Challenge());
        nonStartingAuth.ChallengedSchemes.Should().HaveCount(3);

        // Challenge when response already started before entering challenge loop returns immediately
        var preStartedChallengeCtx = new DefaultHttpContext();
        preStartedChallengeCtx.Features.Set<IHttpResponseFeature>(new StartedResponseFeature { HasStarted = true, StatusCode = 204 });
        await handler.HandleAsync(_ => Task.CompletedTask, preStartedChallengeCtx, multiSchemePolicy, PolicyAuthorizationResult.Challenge());
        preStartedChallengeCtx.Response.StatusCode.Should().Be(204);

        // Single-scheme challenge delegates to default handler
        var singleFakeAuth = new FakeAuthService();
        var singlePolicy = new AuthorizationPolicyBuilder(BoundedAuthSchemeNames.Bearer).RequireAuthenticatedUser().Build();
        var singleCtx = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton<IAuthenticationService>(singleFakeAuth).BuildServiceProvider()
        };
        await handler.HandleAsync(_ => Task.CompletedTask, singleCtx, singlePolicy, PolicyAuthorizationResult.Challenge());
        singleFakeAuth.ChallengedSchemes.Should().Equal(BoundedAuthSchemeNames.Bearer);
    }
}
