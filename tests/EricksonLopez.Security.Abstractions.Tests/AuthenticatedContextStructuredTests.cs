// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tests;

using System;
using System.Text;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Cryptography;
using Xunit;

public sealed class AuthenticatedContextStructuredTests
{
    [Fact]
    public void ForPurpose_ValidDomainPurposeAndBindings_ProducesCanonicalUtf8Payload()
    {
        var context = AuthenticatedContext.ForPurpose(
            " platform ",
            " TOTP_SECRET ",
            (" tenant ", " t-1 "),
            (" user ", " u-9 "));

        context.IsEmpty.Should().BeFalse();
        Encoding.UTF8.GetString(context.Span).Should().Be("platform|v1|purpose:TOTP_SECRET|tenant:t-1|user:u-9");
    }

    [Fact]
    public void ForPurpose_ZeroBindings_ProducesCanonicalDomainAndPurposeOnly()
    {
        var context = AuthenticatedContext.ForPurpose("saas", "API_SECRET");
        Encoding.UTF8.GetString(context.Span).Should().Be("saas|v1|purpose:API_SECRET");
    }

    [Fact]
    public void ForPurpose_InvalidArguments_ThrowsExpectedExceptions()
    {
        Assert.Throws<ArgumentException>("domain", () => AuthenticatedContext.ForPurpose("", "PURPOSE"));
        Assert.Throws<ArgumentException>("purpose", () => AuthenticatedContext.ForPurpose("saas", "   "));
        Assert.Throws<ArgumentNullException>("bindings", () => AuthenticatedContext.ForPurpose("saas", "PURPOSE", null!));
        Assert.Throws<ArgumentException>("bindings", () => AuthenticatedContext.ForPurpose("saas", "PURPOSE", ("", "val")));
        Assert.Throws<ArgumentException>("bindings", () => AuthenticatedContext.ForPurpose("saas", "PURPOSE", ("key", " ")));

        // Delimiter injection & control character defenses
        Assert.Throws<ArgumentException>("domain", () => AuthenticatedContext.ForPurpose("saas|v1", "PURPOSE"));
        Assert.Throws<ArgumentException>("domain", () => AuthenticatedContext.ForPurpose("saas:v1", "PURPOSE"));
        Assert.Throws<ArgumentException>("purpose", () => AuthenticatedContext.ForPurpose("saas", "P|user:admin"));
        Assert.Throws<ArgumentException>("bindings", () => AuthenticatedContext.ForPurpose("saas", "PURPOSE", ("tenant|admin", "1")));
        Assert.Throws<ArgumentException>("bindings", () => AuthenticatedContext.ForPurpose("saas", "PURPOSE", ("tenant:admin", "1")));
        Assert.Throws<ArgumentException>("bindings", () => AuthenticatedContext.ForPurpose("saas", "PURPOSE", ("tenant", "t1|role:admin")));
        Assert.Throws<ArgumentException>("bindings", () => AuthenticatedContext.ForPurpose("saas", "PURPOSE", ("tenant", "t1\0admin")));
        Assert.Throws<ArgumentException>("tenantId", () => AuthenticatedContext.ForTenant("acme|role:admin"));

        // Length-prefixed collision-free FromSegments
        var segA = AuthenticatedContext.FromSegments("tenant:1|user:2", "role:guest");
        var segB = AuthenticatedContext.FromSegments("tenant:1", "user:2|role:guest");
        segA.IsEmpty.Should().BeFalse();
        segA.Equals(segB).Should().BeFalse();
        Assert.Throws<ArgumentException>(() => AuthenticatedContext.FromSegments());
        Assert.Throws<ArgumentException>(() => AuthenticatedContext.FromSegments("ok", null!));
        Assert.Throws<ArgumentException>(() => AuthenticatedContext.FromSegments(new string('x', 70000)));
    }

    [Fact]
    public void ForUserSecret_ValidAndInvalidInputs_BehaveDeterministically()
    {
        var userA = AuthenticatedContext.ForUserSecret("contosovault", "TOTP_SECRET", "user-111");
        var userB = AuthenticatedContext.ForUserSecret("contosovault", "TOTP_SECRET", "user-222");

        Encoding.UTF8.GetString(userA.Span).Should().Be("contosovault|v1|purpose:TOTP_SECRET|user:user-111");
        userA.Equals(userB).Should().BeFalse();

        Assert.Throws<ArgumentException>("userId", () => AuthenticatedContext.ForUserSecret("contosovault", "TOTP_SECRET", " "));
    }

    [Fact]
    public void ForTenantSecret_ValidAndInvalidInputs_IsolatesTenantsAndCompanies()
    {
        var ctx1 = AuthenticatedContext.ForTenantSecret("contosovault", "WEBHOOK_SECRET", "tenant-a", "comp-1");
        var ctx2 = AuthenticatedContext.ForTenantSecret("contosovault", "WEBHOOK_SECRET", "tenant-a", "comp-2");

        Encoding.UTF8.GetString(ctx1.Span).Should().Be("contosovault|v1|purpose:WEBHOOK_SECRET|tenant:tenant-a|company:comp-1");
        (ctx1 != ctx2).Should().BeTrue();

        Assert.Throws<ArgumentException>("tenantId", () => AuthenticatedContext.ForTenantSecret("contosovault", "P", "", "comp-1"));
        Assert.Throws<ArgumentException>("companyId", () => AuthenticatedContext.ForTenantSecret("contosovault", "P", "tenant-a", "  "));
    }
}
