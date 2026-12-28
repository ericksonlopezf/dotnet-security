// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.AspNetCore.Authorization;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class GenerationalPermissionCacheTests
{
    private sealed class CountingSnapshotSource : IPermissionSnapshotSource
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public bool ShouldThrow { get; set; }
        public int DelayMs { get; set; }
        public PermissionSnapshot SnapshotToReturn { get; set; } = PermissionSnapshot.Create(
            isPrincipalActive: true,
            isContextActive: true,
            roleCodes: ["TENANT_ADMIN"],
            permissions: ["sales:read", "sales:write"],
            stepUpPermissions: ["sales:write"]);

        public async ValueTask<PermissionSnapshot> ResolveSnapshotAsync(PermissionScopeKey key, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            if (DelayMs > 0)
            {
                await Task.Delay(DelayMs, cancellationToken);
            }

            if (ShouldThrow)
            {
                throw new InvalidOperationException("Database unavailable");
            }

            return SnapshotToReturn;
        }
    }

    [Fact]
    public void Constructor_NullDependencies_ThrowsArgumentNullException()
    {
        var source = new CountingSnapshotSource();
        using var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2 = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

        Assert.Throws<ArgumentNullException>("source", () => new GenerationalPermissionCache(null!, l1, l2));
        Assert.Throws<ArgumentNullException>("l1Cache", () => new GenerationalPermissionCache(source, null!, l2));
        Assert.Throws<ArgumentNullException>("l2Cache", () => new GenerationalPermissionCache(source, l1, null!));
    }

    [Fact]
    public async Task GetEffectiveSnapshotAsync_L1HitL2HitAndEpochInvalidation_CoalescesAndInvalidatesInO1()
    {
        var source = new CountingSnapshotSource();
        using var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2 = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = new GenerationalPermissionCache(source, l1, l2);

        var key = new PermissionScopeKey(SecurityPlane.Tenant, "user-10", "tenant-1", "comp-1");

        // Cold miss -> queries source once and populates L2 + L1
        var s1 = await cache.GetEffectiveSnapshotAsync(key);
        s1.IsPrincipalActive.Should().BeTrue();
        s1.Permissions.Contains("SALES:WRITE").Should().BeTrue();
        source.Calls.Should().Be(1);

        // Warm L1 hit -> source still 1
        var s2 = await cache.GetEffectiveSnapshotAsync(key);
        s2.Should().BeSameAs(s1);
        source.Calls.Should().Be(1);

        // Bump local L1 generation ONLY -> hits L2 without calling source!
        cache.InvalidateLocalGeneration();
        var s3 = await cache.GetEffectiveSnapshotAsync(key);
        s3.PermissionsHash.Should().Be(s1.PermissionsHash);
        source.Calls.Should().Be(1);

        // Invalidate principal -> bumps L1 + principal epoch in L2 -> re-queries source!
        source.SnapshotToReturn = PermissionSnapshot.Create(true, true, ["VIEWER"], ["sales:read"]);
        await cache.InvalidatePrincipalAsync("user-10");
        var s4 = await cache.GetEffectiveSnapshotAsync(key);
        s4.Permissions.Should().ContainSingle("sales:read");
        source.Calls.Should().Be(2);

        // Invalidate tenant -> bumps L1 + tenant epoch in L2 -> re-queries source!
        await cache.InvalidateTenantAsync("tenant-1");
        _ = await cache.GetEffectiveSnapshotAsync(key);
        source.Calls.Should().Be(3);

        // Batch principal invalidation + empty guards
        await cache.InvalidatePrincipalAsync(" ");
        await cache.InvalidateTenantAsync("");
        await cache.InvalidatePrincipalsAsync(["user-10", " ", "user-11"]);
        _ = await cache.GetEffectiveSnapshotAsync(key);
        source.Calls.Should().Be(4);

        await Assert.ThrowsAsync<ArgumentNullException>(() => cache.InvalidatePrincipalsAsync(null!).AsTask());
    }

    [Fact]
    public async Task GetEffectiveSnapshotAsync_StampedeDelegationBypassCorruptL2AndOutages_EnforceFailClosedSafety()
    {
        var source = new CountingSnapshotSource { DelayMs = 25 };
        using var l1 = new MemoryCache(new MemoryCacheOptions());
        var l2 = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = new GenerationalPermissionCache(source, l1, l2, Options.Create(new GenerationalPermissionCacheOptions
        {
            KeyPrefix = "   "
        }));

        // Invalid keys (including SecurityPlane.None) fail closed immediately without calling source
        (await cache.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.None, "u-1", "t-1"))).Should().BeSameAs(PermissionSnapshot.Deny);
        (await cache.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Control, ""))).Should().BeSameAs(PermissionSnapshot.Deny);
        (await cache.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Tenant, "u-1", null))).Should().BeSameAs(PermissionSnapshot.Deny);
        source.Calls.Should().Be(0);

        // Concurrent thundering herd across SEPARATE Scoped instances (16 callers) coalesces to 1 source query via shared 128-stripe lock!
        var burstKey = new PermissionScopeKey(SecurityPlane.Control, "operator-1");
        var tasks = Enumerable.Range(0, 16)
            .Select(_ =>
            {
                var scopedInstance = new GenerationalPermissionCache(source, l1, l2);
                return scopedInstance.GetEffectiveSnapshotAsync(burstKey).AsTask();
            })
            .ToArray();
        var results = await Task.WhenAll(tasks);
        results.Should().AllSatisfy(r => r.IsPrincipalActive.Should().BeTrue());
        source.Calls.Should().Be(1);

        // Corrupt L2 entry falls back to authoritative source and heals L2
        cache.InvalidateLocalGeneration();
        await l2.SetAsync(GenerationalPermissionCache.FormatL2CacheKey("sec:perms", burstKey), Encoding.UTF8.GetBytes("{corrupt-json"));
        var healed = await cache.GetEffectiveSnapshotAsync(burstKey);
        healed.IsPrincipalActive.Should().BeTrue();
        source.Calls.Should().Be(2);

        // Delegated / impersonated session ALWAYS evaluates live (bypasses L1 and L2)
        source.DelayMs = 0;
        var delegatedKey = new PermissionScopeKey(SecurityPlane.Tenant, "u-5", "t-5", "c-5", DelegationSessionId: "imp-1");
        _ = await cache.GetEffectiveSnapshotAsync(delegatedKey);
        _ = await cache.GetEffectiveSnapshotAsync(delegatedKey);
        source.Calls.Should().Be(4);

        // Source failure on both delegated and standard scopes returns Fail-Closed PermissionSnapshot.Deny
        source.ShouldThrow = true;
        (await cache.GetEffectiveSnapshotAsync(delegatedKey)).Should().BeSameAs(PermissionSnapshot.Deny);
        (await cache.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Control, "operator-fail"))).Should().BeSameAs(PermissionSnapshot.Deny);

        // Whitespace or non-string L1 generation entry falls back to "0"
        l1.Set("sec:perms:l1:generation", "   ");
        source.ShouldThrow = false;
        (await cache.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Control, "operator-gen"))).IsPrincipalActive.Should().BeTrue();
        l1.Set("sec:perms:l1:generation", 12345);
        (await cache.GetEffectiveSnapshotAsync(new PermissionScopeKey(SecurityPlane.Control, "operator-gen-int"))).IsPrincipalActive.Should().BeTrue();

        // Exercise L2 JSON edge cases through public GetEffectiveSnapshotAsync (non-object root heals via source; partial/empty JSON deserializes cleanly)
        var arrKey = new PermissionScopeKey(SecurityPlane.Control, "operator-arr");
        cache.InvalidateLocalGeneration();
        await l2.SetAsync(GenerationalPermissionCache.FormatL2CacheKey("sec:perms", arrKey), "[]"u8.ToArray());
        var healedArr = await cache.GetEffectiveSnapshotAsync(arrKey);
        healedArr.IsPrincipalActive.Should().BeTrue();

        var emptyObjKey = new PermissionScopeKey(SecurityPlane.Control, "operator-emptyobj");
        cache.InvalidateLocalGeneration();
        await l2.SetAsync(GenerationalPermissionCache.FormatL2CacheKey("sec:perms", emptyObjKey), "{}"u8.ToArray());
        var emptyObjSnap = await cache.GetEffectiveSnapshotAsync(emptyObjKey);
        emptyObjSnap.IsPrincipalActive.Should().BeFalse();
        emptyObjSnap.IsContextActive.Should().BeFalse();

        var partialKey = new PermissionScopeKey(SecurityPlane.Control, "operator-partial");
        cache.InvalidateLocalGeneration();
        var partialJson = """{"pa":false,"ca":false,"roles":123,"perms":["sales:read","  ",42]}"""u8.ToArray();
        await l2.SetAsync(GenerationalPermissionCache.FormatL2CacheKey("sec:perms", partialKey), partialJson);
        var partialSnap = await cache.GetEffectiveSnapshotAsync(partialKey);
        partialSnap.IsPrincipalActive.Should().BeFalse();
        partialSnap.IsContextActive.Should().BeFalse();
        partialSnap.RoleCodes.Should().BeEmpty();
        partialSnap.Permissions.Should().Equal("sales:read");
        partialSnap.PermissionsHash.Should().HaveLength(64);

        // Length-prefixed cache keys prevent delimiter (':', '|') and sentinel ('ctrl', '~') collisions!
        var keyA = new PermissionScopeKey(SecurityPlane.Tenant, "c1:u1", "t1", null);
        var keyB = new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1", "c1");
        var keyC = new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1", "ctrl");
        var keyD = new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1", "~");
        var keyE = new PermissionScopeKey(SecurityPlane.Tenant, "u1", "t1", null);

        var distinctKeys = new[]
        {
            GenerationalPermissionCache.FormatL2CacheKey("sec:perms", keyA),
            GenerationalPermissionCache.FormatL2CacheKey("sec:perms", keyB),
            GenerationalPermissionCache.FormatL2CacheKey("sec:perms", keyC),
            GenerationalPermissionCache.FormatL2CacheKey("sec:perms", keyD),
            GenerationalPermissionCache.FormatL2CacheKey("sec:perms", keyE)
        };
        distinctKeys.Distinct(StringComparer.Ordinal).Should().HaveCount(5);
    }
}
