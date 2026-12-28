// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Tests;

using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.AspNetCore.Revocation;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class DistributedCacheFailClosedTokenDenyListTests
{
    private sealed class ThrowingDistributedCache : IDistributedCache
    {
        public byte[]? Get(string key) => throw new InvalidOperationException("Redis down");
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("Redis down");
        public void Refresh(string key) => throw new InvalidOperationException("Redis down");
        public Task RefreshAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("Redis down");
        public void Remove(string key) => throw new InvalidOperationException("Redis down");
        public Task RemoveAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("Redis down");
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => throw new InvalidOperationException("Redis down");
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => throw new InvalidOperationException("Redis down");
    }

    [Fact]
    public void Constructor_NullCache_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>("cache", () => new DistributedCacheFailClosedTokenDenyList(null!));
    }

    [Fact]
    public async Task DenyAndCheck_TokensAndPrincipals_EnforceRevocationAndFailClosedEmptyIdentifiers()
    {
        var memoryCache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var denyList = new DistributedCacheFailClosedTokenDenyList(memoryCache, null, " ", "");

        // Empty or whitespace identifiers fail closed (return true)
        (await denyList.IsTokenDeniedAsync("")).Should().BeTrue();
        (await denyList.IsTokenDeniedAsync("   ")).Should().BeTrue();
        (await denyList.IsPrincipalDeniedAsync("")).Should().BeTrue();

        // Non-positive TTL or empty identifier on Deny is a safe no-op
        await denyList.DenyTokenAsync("", TimeSpan.FromMinutes(5));
        await denyList.DenyTokenAsync("jti-zero", TimeSpan.Zero);
        (await denyList.IsTokenDeniedAsync("jti-zero")).Should().BeFalse();

        await denyList.DenyPrincipalAsync("", TimeSpan.FromMinutes(5));
        await denyList.DenyPrincipalAsync("user-zero", TimeSpan.FromSeconds(-1));
        (await denyList.IsPrincipalDeniedAsync("user-zero")).Should().BeFalse();

        // Active revocation roundtrip
        (await denyList.IsTokenDeniedAsync("jti-active-1")).Should().BeFalse();
        await denyList.DenyTokenAsync("jti-active-1", TimeSpan.FromMinutes(15));
        (await denyList.IsTokenDeniedAsync("jti-active-1")).Should().BeTrue();

        (await denyList.IsPrincipalDeniedAsync("user-42")).Should().BeFalse();
        await denyList.DenyPrincipalAsync("user-42", TimeSpan.FromHours(1));
        (await denyList.IsPrincipalDeniedAsync("user-42")).Should().BeTrue();
    }

    [Fact]
    public async Task DistributedStoreFailure_AllOperations_ThrowTokenRevocationStoreUnavailableException()
    {
        var denyList = new DistributedCacheFailClosedTokenDenyList(new ThrowingDistributedCache());

        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.DenyTokenAsync("jti-1", TimeSpan.FromMinutes(5)));
        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.IsTokenDeniedAsync("jti-1"));
        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.DenyPrincipalAsync("u-1", TimeSpan.FromMinutes(5)));
        await Assert.ThrowsAsync<TokenRevocationStoreUnavailableException>(() => denyList.IsPrincipalDeniedAsync("u-1"));
    }
}
