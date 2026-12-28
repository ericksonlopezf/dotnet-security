// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql.Tests;

using System;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Tokens;
using Microsoft.Extensions.Options;
using Testcontainers.PostgreSql;
using Xunit;

[Trait("Category", "Integration")]
public sealed class PostgreSqlTokenRevocationStoreIntegrationTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _postgres = new PostgreSqlBuilder("postgres:17-alpine").Build();

    public async Task InitializeAsync() => await _postgres.StartAsync();

    public async Task DisposeAsync() => await _postgres.DisposeAsync();

    [Fact]
    public async Task StoreLifecycle_RevokeQueryExpireAndPurge_WorksEndToEndAgainstPostgreSql()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new ManualTimeProvider(now);
        var opts = Options.Create(new ZeroTrustPostgreSqlOptions
        {
            ConnectionString = _postgres.GetConnectionString(),
            SchemaName = "public",
            TableName = "token_revocations",
        });

        using var store = new PostgreSqlTokenRevocationStore(opts, time);
        ITokenDenyList denyList = store;

        (await store.EnsureSchemaAsync()).IsSuccess.Should().BeTrue();
        (await store.EnsureSchemaAsync()).IsSuccess.Should().BeTrue(); // Idempotent

        (await store.IsTokenRevokedAsync("jti-100")).Value.Should().BeFalse();
        (await store.RevokeTokenAsync("jti-100", now.AddMinutes(30))).IsSuccess.Should().BeTrue();
        (await store.IsTokenRevokedAsync("jti-100")).Value.Should().BeTrue();
        (await denyList.IsTokenDeniedAsync("jti-100")).Should().BeTrue();

        // Shorter expiration must NOT shorten existing revocation window (GREATEST monotonic invariant)
        (await store.RevokeTokenAsync("jti-100", now.AddMinutes(5))).IsSuccess.Should().BeTrue();
        time.Advance(TimeSpan.FromMinutes(10));
        (await store.IsTokenRevokedAsync("jti-100")).Value.Should().BeTrue();

        // Principal revocation via ITokenDenyList
        await denyList.DenyPrincipalAsync("user-42", TimeSpan.FromMinutes(15));
        (await store.IsPrincipalRevokedAsync("user-42")).Value.Should().BeTrue();

        // Advance past expiration -> immediately inactive and purged
        time.Advance(TimeSpan.FromMinutes(25));
        (await store.IsTokenRevokedAsync("jti-100")).Value.Should().BeFalse();
        (await store.IsPrincipalRevokedAsync("user-42")).Value.Should().BeFalse();

        var purged = await store.PurgeExpiredAsync();
        purged.IsSuccess.Should().BeTrue();
        purged.Value.Should().BeGreaterThanOrEqualTo(2);
    }

    [Fact]
    public async Task StoreLifecycle_ConcurrentRevocations_RemainConsistent()
    {
        var now = DateTimeOffset.UtcNow;
        var opts = Options.Create(new ZeroTrustPostgreSqlOptions
        {
            ConnectionString = _postgres.GetConnectionString(),
            SchemaName = "public",
            TableName = "concurrent_revocations",
        });

        using var store = new PostgreSqlTokenRevocationStore(opts);
        (await store.EnsureSchemaAsync()).IsSuccess.Should().BeTrue();

        var tasks = Enumerable.Range(0, 25).Select(async i =>
        {
            var jti = $"concurrent-jti-{i}";
            var res = await store.RevokeTokenAsync(jti, now.AddMinutes(10));
            res.IsSuccess.Should().BeTrue();
            var check = await store.IsTokenRevokedAsync(jti);
            check.Value.Should().BeTrue();
        });

        await Task.WhenAll(tasks);
    }

    private sealed class ManualTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
