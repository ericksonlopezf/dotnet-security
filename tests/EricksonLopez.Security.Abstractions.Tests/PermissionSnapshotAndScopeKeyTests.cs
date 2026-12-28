// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tests;

using System;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using Xunit;

public sealed class PermissionSnapshotAndScopeKeyTests
{
    [Fact]
    public void Deny_DefaultSnapshot_IsFailClosedWithImmutableEmptyPermissions()
    {
        var deny = PermissionSnapshot.Deny;
        deny.IsPrincipalActive.Should().BeFalse();
        deny.IsContextActive.Should().BeFalse();
        deny.RoleCodes.Should().BeEmpty();
        deny.Permissions.Should().BeEmpty();
        deny.StepUpPermissions.Should().BeEmpty();
        deny.PermissionsHash.Should().HaveLength(64);

        (deny.Permissions is System.Collections.Generic.HashSet<string>).Should().BeFalse();
        Assert.Throws<NotSupportedException>(() => ((System.Collections.Generic.ICollection<string>)deny.Permissions).Add("escalated:admin"));
        Assert.Throws<NotSupportedException>(() => ((System.Collections.Generic.IList<string>)deny.RoleCodes).Add("ROOT"));
    }

    [Fact]
    public void Create_InactivePrincipalOrContext_StripsPermissionsAndRoles()
    {
        var inactivePrincipal = PermissionSnapshot.Create(
            isPrincipalActive: false,
            isContextActive: true,
            roleCodes: ["ADMIN"],
            permissions: ["users:write"],
            stepUpPermissions: ["users:write"]);

        inactivePrincipal.IsPrincipalActive.Should().BeFalse();
        inactivePrincipal.IsContextActive.Should().BeTrue();
        inactivePrincipal.RoleCodes.Should().BeEmpty();
        inactivePrincipal.Permissions.Should().BeEmpty();
        inactivePrincipal.StepUpPermissions.Should().BeEmpty();

        var inactiveContext = PermissionSnapshot.Create(
            isPrincipalActive: true,
            isContextActive: false,
            roleCodes: ["ADMIN"],
            permissions: ["users:write"]);

        inactiveContext.IsPrincipalActive.Should().BeTrue();
        inactiveContext.IsContextActive.Should().BeFalse();
        inactiveContext.Permissions.Should().BeEmpty();
    }

    [Fact]
    public void Create_ActiveWithDelegationForbiddenList_NormalizesFiltersAndComputesOrderInvariantHash()
    {
        var snapA = PermissionSnapshot.Create(
            isPrincipalActive: true,
            isContextActive: true,
            roleCodes: [" ADMIN ", "", "OPERATOR", "ADMIN"],
            permissions: [" billing:read ", " security:rotate_keys ", "users:manage", " "],
            stepUpPermissions: ["users:manage", "security:rotate_keys", "ungranted:perm", ""],
            forbiddenPermissionsToStrip: [" security:rotate_keys ", ""]);

        snapA.RoleCodes.Should().Equal("ADMIN", "OPERATOR");
        snapA.Permissions.Contains("BILLING:READ").Should().BeTrue();
        snapA.Permissions.Contains("USERS:MANAGE").Should().BeTrue();
        snapA.Permissions.Contains("security:rotate_keys").Should().BeFalse();
        snapA.StepUpPermissions.Should().ContainSingle().Which.Should().Be("users:manage");

        var snapB = PermissionSnapshot.Create(
            isPrincipalActive: true,
            isContextActive: true,
            roleCodes: null,
            permissions: ["USERS:MANAGE", "billing:read"]);

        snapB.RoleCodes.Should().BeEmpty();
        snapB.PermissionsHash.Should().Be(snapA.PermissionsHash);

        // Delimiter injection collision resistance: ["a|b", "c"] != ["a", "b|c"]
        var hashLeft = PermissionSnapshot.ComputePermissionsHash(["a|b", "c"]);
        var hashRight = PermissionSnapshot.ComputePermissionsHash(["a", "b|c"]);
        hashLeft.Should().NotBe(hashRight);
    }

    [Fact]
    public void ComputePermissionsHash_NullEnumerable_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => PermissionSnapshot.ComputePermissionsHash(null!));
    }

    [Fact]
    public void PermissionScopeKey_RequiresLiveEvaluation_TrueOnlyWhenDelegationSessionPresent()
    {
        var standardKey = new PermissionScopeKey(SecurityPlane.Tenant, "user-1", "tenant-1", "comp-1");
        standardKey.Plane.Should().Be(SecurityPlane.Tenant);
        standardKey.PrincipalId.Should().Be("user-1");
        standardKey.TenantId.Should().Be("tenant-1");
        standardKey.CompanyId.Should().Be("comp-1");
        standardKey.DelegationSessionId.Should().BeNull();
        standardKey.RequiresLiveEvaluation.Should().BeFalse();

        var whitespaceDelegation = standardKey with { DelegationSessionId = "   " };
        whitespaceDelegation.RequiresLiveEvaluation.Should().BeFalse();

        var delegatedKey = standardKey with { DelegationSessionId = "imp-session-99" };
        delegatedKey.RequiresLiveEvaluation.Should().BeTrue();
        standardKey.IsValid.Should().BeTrue();
        new PermissionScopeKey(SecurityPlane.None, "user-1", "tenant-1").IsValid.Should().BeFalse();
        new PermissionScopeKey(SecurityPlane.Control, "").IsValid.Should().BeFalse();
        new PermissionScopeKey(SecurityPlane.Control, "op-1").IsValid.Should().BeTrue();
        new PermissionScopeKey(SecurityPlane.Tenant, "user-1", null).IsValid.Should().BeFalse();
        new PermissionScopeKey(SecurityPlane.Service, "sp-1", " ").IsValid.Should().BeFalse();
    }

    [Fact]
    public void ValueDtosAndDescriptors_ExposeExpectedPropertiesAndDefensiveClones()
    {
        var emptyActive = PermissionSnapshot.Create(isPrincipalActive: true, isContextActive: true, roleCodes: Array.Empty<string>(), permissions: null);
        emptyActive.IsPrincipalActive.Should().BeTrue();
        emptyActive.IsContextActive.Should().BeTrue();
        emptyActive.Permissions.Should().BeEmpty();

        var nullRolesActive = PermissionSnapshot.Create(isPrincipalActive: true, isContextActive: true, roleCodes: null, permissions: ["sales:read"]);
        nullRolesActive.RoleCodes.Should().BeEmpty();

        var env = new VersionedSecretEnvelope("v1.abc", 3);
        env.Ciphertext.Should().Be("v1.abc");
        env.KeyVersion.Should().Be(3);

        var backup = new GeneratedBackupCode("ABCD-2345-EFGH", new string('f', 64), 2);
        backup.PlaintextCode.Should().Be("ABCD-2345-EFGH");
        backup.HmacHexDigest.Should().Be(new string('f', 64));
        backup.PepperVersion.Should().Be(2);
        backup.ToString().Should().Contain("[REDACTED]").And.NotContain("ABCD-2345-EFGH").And.NotContain(new string('f', 64));

        var issued = new IssuedServiceCredential("sk_live_12345678_sec", "sk_live_12345678", new string('e', 64), 1);
        issued.PlaintextCredential.Should().Be("sk_live_12345678_sec");
        issued.KeyPrefix.Should().Be("sk_live_12345678");
        issued.SecretHmacHex.Should().Be(new string('e', 64));
        issued.PepperVersion.Should().Be(1);
        issued.ToString().Should().Contain("[REDACTED]").And.NotContain("sk_live_12345678_sec").And.NotContain(new string('e', 64));

        var now = DateTimeOffset.UtcNow;
        var record = new ServiceCredentialRecord(
            CredentialId: "cred-1",
            PrincipalId: "sp-1",
            KeyPrefix: "sk_live_12345678",
            SecretHmacHex: new string('d', 64),
            PepperVersion: 1,
            ExpiresAtUtc: now.AddDays(30),
            GraceUntilUtc: now.AddHours(6),
            IsRevoked: false,
            TenantId: "t-1",
            CompanyId: "c-1",
            Scopes: ["orders:read"],
            AllowedCidrs: ["10.0.0.0/8"]);
        record.CredentialId.Should().Be("cred-1");
        record.PrincipalId.Should().Be("sp-1");
        record.KeyPrefix.Should().Be("sk_live_12345678");
        record.SecretHmacHex.Should().Be(new string('d', 64));
        record.PepperVersion.Should().Be(1);
        record.ExpiresAtUtc.Should().Be(now.AddDays(30));
        record.GraceUntilUtc.Should().Be(now.AddHours(6));
        record.IsRevoked.Should().BeFalse();
        record.TenantId.Should().Be("t-1");
        record.CompanyId.Should().Be("c-1");
        record.Scopes.Should().ContainSingle("orders:read");
        record.AllowedCidrs.Should().ContainSingle("10.0.0.0/8");
        record.ToString().Should().Contain("[REDACTED]").And.NotContain(new string('d', 64));

        var modulus = new byte[] { 0x01, 0x02, 0x03 };
        var exponent = new byte[] { 0x01, 0x00, 0x01 };
        var rsaDesc = new RsaPublicKeyDescriptor("kid-1", modulus, exponent, "AQID", "AQAB", now, now.AddHours(1));
        modulus[0] = 0xAA;
        exponent[0] = 0xBB;
        rsaDesc.Modulus[0].Should().Be(0x01);
        rsaDesc.Exponent[0].Should().Be(0x01);
        var modCopy = rsaDesc.Modulus;
        modCopy[0] = 0xCC;
        rsaDesc.Modulus[0].Should().Be(0x01);
        var clonedDesc = rsaDesc with { Modulus = new byte[] { 0x09, 0x08 }, Exponent = new byte[] { 0x03 } };
        clonedDesc.Modulus.Should().Equal(0x09, 0x08);
        clonedDesc.Exponent.Should().Equal(0x03);
        Assert.Throws<ArgumentNullException>(() => _ = rsaDesc with { Modulus = null! });
        Assert.Throws<ArgumentNullException>(() => _ = rsaDesc with { Exponent = null! });
        rsaDesc.KeyId.Should().Be("kid-1");
        rsaDesc.Exponent.Should().Equal(0x01, 0x00, 0x01);
        rsaDesc.ModulusBase64Url.Should().Be("AQID");
        rsaDesc.ExponentBase64Url.Should().Be("AQAB");
        rsaDesc.RegisteredAtUtc.Should().Be(now);
        rsaDesc.ExpiresAtUtc.Should().Be(now.AddHours(1));
        var exportedParams = rsaDesc.ToRsaParameters();
        exportedParams.Modulus.Should().Equal(0x01, 0x02, 0x03);
        exportedParams.Modulus![0] = 0xFF;
        rsaDesc.Modulus[0].Should().Be(0x01);
    }
}
