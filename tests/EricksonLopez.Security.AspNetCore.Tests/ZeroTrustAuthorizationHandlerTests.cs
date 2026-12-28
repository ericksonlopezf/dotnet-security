// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Authorization;
using EricksonLopez.Security.ZeroTrust;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class ZeroTrustAuthorizationHandlerTests
{
    private static AbacPolicy PermitAdminsPolicy => new(
        "permit-admin-read",
        [
            AbacRule.PermitIf(
                "allow-admin",
                ctx =>
                    ctx.TryGet<string>(AbacAttributeCategory.Action, "Name", out var act) && act == "read" &&
                    ctx.TryGet<string>(AbacAttributeCategory.Resource, "Name", out var res) && res == "invoices" &&
                    ctx.TryGet<string>(AbacAttributeCategory.Subject, "role", out var role) && role == "admin")
        ]);

    [Fact]
    public async Task HandleAsync_PermittedAndNotRevoked_SucceedsRequirement()
    {
        var store = new FakeRevocationStore();
        var handler = new ZeroTrustAuthorizationHandler(
            new AbacPolicyEngine(),
            policies: [PermitAdminsPolicy],
            revocationStore: store);

        var user = CreatePrincipal(("sub", "sub-1"), ("jti", "jti-ok"), (ClaimTypes.Role, "admin"));
        var requirement = new ZeroTrustRequirement("read", "invoices");
        var ctx = new AuthorizationHandlerContext([requirement], user, new DefaultHttpContext());

        await ((IAuthorizationHandler)handler).HandleAsync(ctx);
        ctx.HasSucceeded.Should().BeTrue();
        ctx.HasFailed.Should().BeFalse();
    }

    [Fact]
    public async Task HandleAsync_RevokedTokenOrPrincipal_FailsClosed()
    {
        var store = new FakeRevocationStore(revokedTokens: ["jti-revoked"]);
        var handler = new ZeroTrustAuthorizationHandler(
            new AbacPolicyEngine(),
            policies: [PermitAdminsPolicy],
            revocationStore: store);

        var http = new DefaultHttpContext();
        var user = CreatePrincipal(("sub", "sub-1"), ("jti", "jti-revoked"), (ClaimTypes.Role, "admin"));
        var requirement = new ZeroTrustRequirement("read", "invoices");
        var ctx = new AuthorizationHandlerContext([requirement], user, http);

        await ((IAuthorizationHandler)handler).HandleAsync(ctx);
        ctx.HasFailed.Should().BeTrue();
        ctx.HasSucceeded.Should().BeFalse();
        http.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.MembershipSuspended);
    }

    [Fact]
    public async Task HandleAsync_StoreUnavailable_FailsClosedWith503InfrastructureMarker()
    {
        var store = new FakeRevocationStore(unavailable: true);
        var handler = new ZeroTrustAuthorizationHandler(
            new AbacPolicyEngine(),
            policies: [PermitAdminsPolicy],
            revocationStore: store);

        var http = new DefaultHttpContext();
        var user = CreatePrincipal(("sub", "sub-1"), ("jti", "jti-1"), (ClaimTypes.Role, "admin"));
        var requirement = new ZeroTrustRequirement("read", "invoices");
        var ctx = new AuthorizationHandlerContext([requirement], user, http);

        await ((IAuthorizationHandler)handler).HandleAsync(ctx);
        ctx.HasFailed.Should().BeTrue();
        http.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey].Should().Be(true);
        http.Items[AuthorizationFailureConstants.FailureCodeItemKey].Should().Be(AuthorizationFailureConstants.ServiceUnavailable);
    }

    [Fact]
    public async Task HandleAsync_TokenDenyListThrowsUnavailable_FailsClosedWith503InfrastructureMarker()
    {
        var denyList = new UnavailableTokenDenyList();
        var handler = new ZeroTrustAuthorizationHandler(
            new AbacPolicyEngine(),
            policies: [PermitAdminsPolicy],
            tokenDenyList: denyList);

        var http = new DefaultHttpContext();
        var user = CreatePrincipal(("sub", "sub-1"), ("jti", "jti-1"), (ClaimTypes.Role, "admin"));
        var requirement = new ZeroTrustRequirement("read", "invoices");
        var ctx = new AuthorizationHandlerContext([requirement], user, http);

        await ((IAuthorizationHandler)handler).HandleAsync(ctx);
        ctx.HasFailed.Should().BeTrue();
        http.Items[AuthorizationFailureConstants.InfrastructureUnavailableItemKey].Should().Be(true);
    }

    [Fact]
    public async Task HandleAsync_NoMatchingPolicyOrUnauthenticated_FailsClosed()
    {
        var handler = new ZeroTrustAuthorizationHandler(new AbacPolicyEngine());
        var user = CreatePrincipal(("sub", "sub-1"), ("role", "guest"));
        var requirement = new ZeroTrustRequirement("read", "invoices");
        var ctx = new AuthorizationHandlerContext([requirement], user, resource: null);

        await ((IAuthorizationHandler)handler).HandleAsync(ctx);
        ctx.HasFailed.Should().BeTrue();
        ctx.HasSucceeded.Should().BeFalse();

        var anonCtx = new AuthorizationHandlerContext([requirement], new ClaimsPrincipal(new ClaimsIdentity()), resource: null);
        await ((IAuthorizationHandler)handler).HandleAsync(anonCtx);
        anonCtx.HasFailed.Should().BeTrue();
    }

    [Fact]
    public void AddZeroTrustAuthorization_RegistersAbacEngineAndHandler()
    {
        var services = new ServiceCollection();
        services.AddZeroTrustAuthorization([PermitAdminsPolicy]);

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IAbacPolicyEngine>().Should().NotBeNull();
        provider.GetServices<IAuthorizationHandler>().Should().Contain(h => h is ZeroTrustAuthorizationHandler);
    }

    private static ClaimsPrincipal CreatePrincipal(params (string Type, string Value)[] claims)
    {
        var list = new List<Claim>(claims.Length);
        foreach (var (t, v) in claims)
        {
            list.Add(new Claim(t, v));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(list, "Bearer"));
    }

    private sealed class FakeRevocationStore(
        string[]? revokedTokens = null,
        string[]? revokedPrincipals = null,
        bool unavailable = false) : ITokenRevocationStore
    {
        private readonly HashSet<string> _tokens = new(revokedTokens ?? [], StringComparer.Ordinal);
        private readonly HashSet<string> _principals = new(revokedPrincipals ?? [], StringComparer.Ordinal);

        public ValueTask<Result> RevokeTokenAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            _tokens.Add(jti);
            return ValueTask.FromResult(Result.Success());
        }

        public ValueTask<Result<bool>> IsTokenRevokedAsync(string jti, CancellationToken cancellationToken = default) =>
            unavailable
                ? ValueTask.FromResult<Result<bool>>(Error.Failure("ZeroTrust.RevocationStoreUnavailable", "DB down"))
                : ValueTask.FromResult(Result<bool>.Success(_tokens.Contains(jti)));

        public ValueTask<Result> RevokePrincipalAsync(string principalId, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            _principals.Add(principalId);
            return ValueTask.FromResult(Result.Success());
        }

        public ValueTask<Result<bool>> IsPrincipalRevokedAsync(string principalId, CancellationToken cancellationToken = default) =>
            unavailable
                ? ValueTask.FromResult<Result<bool>>(Error.Failure("ZeroTrust.RevocationStoreUnavailable", "DB down"))
                : ValueTask.FromResult(Result<bool>.Success(_principals.Contains(principalId)));

        public ValueTask<Result<int>> PurgeExpiredAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<int>.Success(0));
    }

    private sealed class UnavailableTokenDenyList : ITokenDenyList
    {
        public Task DenyTokenAsync(string jti, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            throw new TokenRevocationStoreUnavailableException("Down");

        public Task<bool> IsTokenDeniedAsync(string jti, CancellationToken cancellationToken = default) =>
            throw new TokenRevocationStoreUnavailableException("Down");

        public Task DenyPrincipalAsync(string principalId, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            throw new TokenRevocationStoreUnavailableException("Down");

        public Task<bool> IsPrincipalDeniedAsync(string principalId, CancellationToken cancellationToken = default) =>
            throw new TokenRevocationStoreUnavailableException("Down");
    }
}
