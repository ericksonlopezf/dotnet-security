// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.ZeroTrust.PostgreSql.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Xunit;

public sealed class PostgreSqlTokenRevocationStoreTests
{
    [Theory]
    [InlineData("users; DROP TABLE token_revocations;--", "token_revocations")]
    [InlineData("Public", "token_revocations")]
    [InlineData("", "token_revocations")]
    [InlineData("public", "1bad_table")]
    [InlineData("public", "bad-table")]
    public void OptionsValidation_UnsafeSqlIdentifier_ThrowsArgumentException(string schema, string table)
    {
        var opts = Options.Create(new ZeroTrustPostgreSqlOptions
        {
            ConnectionString = "Host=localhost;Port=5432;Database=sec;Username=u;Password=p",
            SchemaName = schema,
            TableName = table,
        });

        var act = () => new PostgreSqlTokenRevocationStore(opts);
        var ex = act.Should().Throw<ArgumentException>().Which;
        ex.Message.Should().NotBeNullOrWhiteSpace();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(121)]
    public void OptionsValidation_InvalidCommandTimeout_ThrowsArgumentOutOfRangeException(int timeout)
    {
        var opts = Options.Create(new ZeroTrustPostgreSqlOptions
        {
            ConnectionString = "Host=localhost;Port=5432;Database=sec;Username=u;Password=p",
            CommandTimeoutSeconds = timeout,
        });

        var act = () => new PostgreSqlTokenRevocationStore(opts);
        var ex = act.Should().Throw<ArgumentOutOfRangeException>().Which;
        ex.Message.Should().Contain("CommandTimeoutSeconds");
    }

    [Theory]
    [InlineData(15)]
    [InlineData(4097)]
    public void OptionsValidation_InvalidMaxIdentifierLength_ThrowsArgumentOutOfRangeException(int maxLen)
    {
        var opts = Options.Create(new ZeroTrustPostgreSqlOptions
        {
            ConnectionString = "Host=localhost;Port=5432;Database=sec;Username=u;Password=p",
            MaxIdentifierLength = maxLen,
        });

        var act = () => new PostgreSqlTokenRevocationStore(opts);
        var ex = act.Should().Throw<ArgumentOutOfRangeException>().Which;
        ex.Message.Should().Contain("MaxIdentifierLength");
    }

    [Theory]
    [InlineData(1, 16)]
    [InlineData(120, 4096)]
    public void OptionsValidation_BoundaryValues_AreAccepted(int timeout, int maxLen)
    {
        var opts = Options.Create(new ZeroTrustPostgreSqlOptions
        {
            ConnectionString = "Host=localhost;Port=5432;Database=sec;Username=u;Password=p",
            CommandTimeoutSeconds = timeout,
            MaxIdentifierLength = maxLen,
        });

        using var store = new PostgreSqlTokenRevocationStore(opts);
        store.Should().NotBeNull();
    }

    [Fact]
    public void Constructor_MissingOrNullArguments_ThrowsExpectedException()
    {
        var opts = Options.Create(new ZeroTrustPostgreSqlOptions());
        ((Action)(() => _ = new PostgreSqlTokenRevocationStore(opts))).Should().Throw<InvalidOperationException>();
        ((Action)(() => _ = new PostgreSqlTokenRevocationStore((IOptions<ZeroTrustPostgreSqlOptions>)null!))).Should().Throw<ArgumentNullException>();
        ((Action)(() => _ = new PostgreSqlTokenRevocationStore((NpgsqlDataSource)null!))).Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public async Task IsTokenAndPrincipalRevokedAsync_EmptyNullByteAndLengthBoundary_EnforceValidationAndFailClosed()
    {
        var opts = new ZeroTrustPostgreSqlOptions
        {
            ConnectionString = "Host=127.0.0.1;Port=59999;Database=nonexistent;Username=u;Password=p",
            MaxIdentifierLength = 16,
        };

        using var executor = new FakeCommandExecutor();
        using var store = new PostgreSqlTokenRevocationStore(executor, opts);
        ITokenDenyList denyList = store;

        var emptyTok = await store.IsTokenRevokedAsync("");
        emptyTok.IsFailure.Should().BeTrue();
        emptyTok.Error.Code.Should().Be("ZeroTrust.InvalidIdentifier");
        emptyTok.Error.Message.Should().NotBeNullOrWhiteSpace();

        var nullByte = await store.IsTokenRevokedAsync("bad\0jti");
        nullByte.IsFailure.Should().BeTrue();
        nullByte.Error.Code.Should().Be("ZeroTrust.InvalidIdentifier");
        nullByte.Error.Message.Should().Contain("null bytes");

        var nullByteDeny = await denyList.IsTokenDeniedAsync("bad\0jti");
        nullByteDeny.Should().BeTrue();

        var nullBytePrincipalDeny = await denyList.IsPrincipalDeniedAsync("bad\0sub");
        nullBytePrincipalDeny.Should().BeTrue();

        (await store.IsPrincipalRevokedAsync("   ")).IsFailure.Should().BeTrue();
        (await store.RevokeTokenAsync("", DateTimeOffset.UtcNow.AddMinutes(5))).IsFailure.Should().BeTrue();

        var tooLong = await store.RevokePrincipalAsync(new string('a', 17), DateTimeOffset.UtcNow.AddMinutes(5));
        tooLong.IsFailure.Should().BeTrue();
        tooLong.Error.Message.Should().Contain("16");

        // Exact boundary 16 chars succeeds
        (await store.RevokePrincipalAsync(new string('a', 16), DateTimeOffset.UtcNow.AddMinutes(5))).IsSuccess.Should().BeTrue();

        (await denyList.IsTokenDeniedAsync("")).Should().BeTrue();
        (await denyList.IsPrincipalDeniedAsync("   ")).Should().BeTrue();
    }

    [Fact]
    public async Task StoreOperations_WithFakeExecutor_EmitExactSqlParametersAndHandleDenyList()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new ManualTimeProvider(now);
        var opts = new ZeroTrustPostgreSqlOptions
        {
            SchemaName = "auth",
            TableName = "revocations",
            CommandTimeoutSeconds = 12,
        };

        using var executor = new FakeCommandExecutor();
        using var store = new PostgreSqlTokenRevocationStore(executor, opts, time);
        ITokenDenyList denyList = store;

        (await store.EnsureSchemaAsync()).IsSuccess.Should().BeTrue();
        executor.LastSql.Should().Contain("CREATE TABLE IF NOT EXISTS \"auth\".\"revocations\"");
        executor.LastSql.Should().Contain("entry_kind SMALLINT NOT NULL");
        executor.LastSql.Should().Contain("CREATE INDEX IF NOT EXISTS \"ix_revocations_expires_at\" ON \"auth\".\"revocations\" (expires_at)");
        executor.LastTimeout.Should().Be(12);

        var exp = now.AddMinutes(10);
        (await store.RevokeTokenAsync("  jti-abc  ", exp)).IsSuccess.Should().BeTrue();
        executor.LastSql.Should().Contain("INSERT INTO \"auth\".\"revocations\"");
        executor.LastSql.Should().Contain("ON CONFLICT (entry_kind, entry_id) DO UPDATE SET expires_at = GREATEST(\"auth\".\"revocations\".expires_at, EXCLUDED.expires_at)");
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("kind", NpgsqlDbType.Smallint, (short)1));
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("id", NpgsqlDbType.Varchar, "jti-abc"));
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("expires_at", NpgsqlDbType.TimestampTz, exp.ToUniversalTime()));
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("revoked_at", NpgsqlDbType.TimestampTz, now.ToUniversalTime()));

        executor.ScalarResult = true;
        var tokRev = await store.IsTokenRevokedAsync("  jti-abc ");
        tokRev.IsSuccess.Should().BeTrue();
        tokRev.Value.Should().BeTrue();
        executor.LastSql.Should().Contain("SELECT EXISTS (SELECT 1 FROM \"auth\".\"revocations\" WHERE entry_kind = @kind AND entry_id = @id AND expires_at > @now);");
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("kind", NpgsqlDbType.Smallint, (short)1));
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("id", NpgsqlDbType.Varchar, "jti-abc"));
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("now", NpgsqlDbType.TimestampTz, now.ToUniversalTime()));

        executor.ScalarResult = 0; // non-bool scalar fallback
        var prinRev = await store.IsPrincipalRevokedAsync("sub-42");
        prinRev.IsSuccess.Should().BeTrue();
        prinRev.Value.Should().BeFalse();
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("kind", NpgsqlDbType.Smallint, (short)2));

        executor.NonQueryResult = 7;
        var purged = await store.PurgeExpiredAsync();
        purged.IsSuccess.Should().BeTrue();
        purged.Value.Should().Be(7);
        executor.LastSql.Should().Be("DELETE FROM \"auth\".\"revocations\" WHERE expires_at <= @now;");
        executor.LastParameters.Should().ContainEquivalentOf(new CommandParameter("now", NpgsqlDbType.TimestampTz, now.ToUniversalTime()));

        // Explicit ITokenDenyList success paths
        executor.ScalarResult = true;
        await denyList.DenyTokenAsync("jti-dl", TimeSpan.FromMinutes(5));
        (await denyList.IsTokenDeniedAsync("jti-dl")).Should().BeTrue();
        await denyList.DenyPrincipalAsync("sub-dl", TimeSpan.FromMinutes(5));
        (await denyList.IsPrincipalDeniedAsync("sub-dl")).Should().BeTrue();
    }

    [Fact]
    public async Task RevokeAndQuery_StoreFailureAndCancellation_FailClosedOrPropagateCancellation()
    {
        using var executor = new FakeCommandExecutor { ExceptionToThrow = new InvalidOperationException("connection lost") };
        using var store = new PostgreSqlTokenRevocationStore(executor, new ZeroTrustPostgreSqlOptions());
        ITokenDenyList denyList = store;

        var schemaRes = await store.EnsureSchemaAsync();
        schemaRes.IsFailure.Should().BeTrue();
        schemaRes.Error.Code.Should().Be("ZeroTrust.RevocationSchemaInitFailed");
        schemaRes.Error.Message.Should().Contain("connection lost");

        var revokeRes = await store.RevokeTokenAsync("jti-1", DateTimeOffset.UtcNow.AddMinutes(10));
        revokeRes.IsFailure.Should().BeTrue();
        revokeRes.Error.Code.Should().Be("ZeroTrust.RevocationStoreUnavailable");
        revokeRes.Error.Message.Should().Contain("token");

        var tokenCheck = await store.IsTokenRevokedAsync("jti-1");
        tokenCheck.IsFailure.Should().BeTrue();
        tokenCheck.Error.Code.Should().Be("ZeroTrust.RevocationStoreUnavailable");
        tokenCheck.Error.Message.Should().Contain("token");

        var principalCheck = await store.IsPrincipalRevokedAsync("sub-1");
        principalCheck.IsFailure.Should().BeTrue();
        principalCheck.Error.Code.Should().Be("ZeroTrust.RevocationStoreUnavailable");
        principalCheck.Error.Message.Should().Contain("principal");

        var purgeRes = await store.PurgeExpiredAsync();
        purgeRes.IsFailure.Should().BeTrue();
        purgeRes.Error.Code.Should().Be("ZeroTrust.RevocationStoreUnavailable");
        purgeRes.Error.Message.Should().Contain("connection lost");

        await ((Func<Task>)(() => denyList.DenyTokenAsync("jti-1", TimeSpan.FromMinutes(5)))).Should().ThrowAsync<TokenRevocationStoreUnavailableException>();
        await ((Func<Task>)(() => denyList.IsTokenDeniedAsync("jti-1"))).Should().ThrowAsync<TokenRevocationStoreUnavailableException>();
        await ((Func<Task>)(() => denyList.DenyPrincipalAsync("sub-1", TimeSpan.FromMinutes(5)))).Should().ThrowAsync<TokenRevocationStoreUnavailableException>();
        await ((Func<Task>)(() => denyList.IsPrincipalDeniedAsync("sub-1"))).Should().ThrowAsync<TokenRevocationStoreUnavailableException>();

        // CancellationToken propagation
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        executor.ExceptionToThrow = new OperationCanceledException(cts.Token);
        await ((Func<Task>)(() => store.EnsureSchemaAsync(cts.Token).AsTask())).Should().ThrowAsync<OperationCanceledException>();
        await ((Func<Task>)(() => store.RevokeTokenAsync("jti-1", DateTimeOffset.UtcNow.AddMinutes(5), cts.Token).AsTask())).Should().ThrowAsync<OperationCanceledException>();
        await ((Func<Task>)(() => store.IsTokenRevokedAsync("jti-1", cts.Token).AsTask())).Should().ThrowAsync<OperationCanceledException>();
        await ((Func<Task>)(() => store.PurgeExpiredAsync(cts.Token).AsTask())).Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task RevokeTokenAsync_AlreadyExpiredTimestamp_NoOpsWithoutExecution()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new ManualTimeProvider(now);
        using var executor = new FakeCommandExecutor { ExceptionToThrow = new InvalidOperationException("should not run") };
        using var store = new PostgreSqlTokenRevocationStore(executor, new ZeroTrustPostgreSqlOptions(), time);
        ITokenDenyList denyList = store;

        (await store.RevokeTokenAsync("jti-expired", now)).IsSuccess.Should().BeTrue();
        (await store.RevokeTokenAsync("jti-expired", now.AddSeconds(-1))).IsSuccess.Should().BeTrue();

        await denyList.DenyTokenAsync("jti-expired", TimeSpan.Zero);
        await denyList.DenyTokenAsync("   ", TimeSpan.FromMinutes(5));
        await denyList.DenyPrincipalAsync("sub-expired", TimeSpan.FromSeconds(-5));
        await denyList.DenyPrincipalAsync("   ", TimeSpan.FromMinutes(5));
    }

    [Fact]
    public async Task Dispose_DisposesOwnedExecutorOnlyAndGuardsSubsequentCalls()
    {
        using var ds = NpgsqlDataSource.Create("Host=127.0.0.1;Port=59999;Database=nonexistent;Username=u;Password=p");
        var unownedExec = new NpgsqlDataSourceExecutor(ds, ownsDataSource: false);
        unownedExec.Dispose(); // Must NOT dispose ds

        using var cmd = NpgsqlDataSourceExecutor.BuildCommand(
            ds,
            "SELECT 1",
            15,
            [
                new CommandParameter("k", NpgsqlDbType.Smallint, (short)1),
                new CommandParameter("i", NpgsqlDbType.Varchar, "abc"),
                new CommandParameter("t", NpgsqlDbType.TimestampTz, DateTimeOffset.UtcNow),
            ]);
        cmd.CommandText.Should().Be("SELECT 1");
        cmd.CommandTimeout.Should().Be(15);
        cmd.Parameters.Count.Should().Be(3);

        ((Action)(() => NpgsqlDataSourceExecutor.BuildCommand(ds, "SELECT 1", 5, [new CommandParameter("x", NpgsqlDbType.Integer, 1)])))
            .Should().Throw<ArgumentOutOfRangeException>();

        var fakeExec = new FakeCommandExecutor();
        var store = new PostgreSqlTokenRevocationStore(fakeExec, new ZeroTrustPostgreSqlOptions());
        store.Dispose();
        store.Dispose(); // idempotent
        fakeExec.DisposeCount.Should().Be(1);

        await ((Func<Task>)(() => store.EnsureSchemaAsync().AsTask())).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(() => store.PurgeExpiredAsync().AsTask())).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(() => store.RevokeTokenAsync("j", DateTimeOffset.UtcNow.AddMinutes(1)).AsTask())).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(() => store.IsTokenRevokedAsync("j").AsTask())).Should().ThrowAsync<ObjectDisposedException>();
    }

    [Fact]
    public void AddZeroTrustPostgreSqlRevocationStore_ConnectionStringAndExistingDataSource_RegisterBothInterfaces()
    {
        var services1 = new ServiceCollection();
        ((Action)(() => ((IServiceCollection)null!).AddZeroTrustPostgreSqlRevocationStore(_ => { }))).Should().Throw<ArgumentNullException>();
        ((Action)(() => services1.AddZeroTrustPostgreSqlRevocationStore(null!))).Should().Throw<ArgumentNullException>();

        services1.AddZeroTrustPostgreSqlRevocationStore(opt =>
        {
            opt.ConnectionString = "Host=127.0.0.1;Port=5432;Database=sec;Username=u;Password=p";
            opt.SchemaName = "security";
            opt.TableName = "token_revocations";
        });

        using var provider1 = services1.BuildServiceProvider();
        var store1 = provider1.GetRequiredService<ITokenRevocationStore>();
        var denyList1 = provider1.GetRequiredService<ITokenDenyList>();
        store1.Should().BeSameAs(denyList1);

        // Existing NpgsqlDataSource without ConnectionString
        var services2 = new ServiceCollection();
        using var ds = NpgsqlDataSource.Create("Host=127.0.0.1;Port=5432;Database=sec;Username=u;Password=p");
        services2.AddSingleton(ds);
        services2.AddZeroTrustPostgreSqlRevocationStore(opt => opt.SchemaName = "public");
        using var provider2 = services2.BuildServiceProvider();
        provider2.GetRequiredService<ITokenRevocationStore>().Should().NotBeNull();
    }

    private sealed class FakeCommandExecutor : IPostgreSqlCommandExecutor
    {
        public string? LastSql { get; private set; }
        public int LastTimeout { get; private set; }
        public IReadOnlyList<CommandParameter> LastParameters { get; private set; } = [];
        public object? ScalarResult { get; set; }
        public int NonQueryResult { get; set; }
        public Exception? ExceptionToThrow { get; set; }
        public int DisposeCount { get; private set; }

        public ValueTask<int> ExecuteNonQueryAsync(
            string sql,
            int commandTimeoutSeconds,
            IReadOnlyList<CommandParameter> parameters,
            CancellationToken cancellationToken)
        {
            LastSql = sql;
            LastTimeout = commandTimeoutSeconds;
            LastParameters = parameters.ToArray();
            if (ExceptionToThrow is not null)
            {
                throw ExceptionToThrow;
            }

            return ValueTask.FromResult(NonQueryResult);
        }

        public ValueTask<object?> ExecuteScalarAsync(
            string sql,
            int commandTimeoutSeconds,
            IReadOnlyList<CommandParameter> parameters,
            CancellationToken cancellationToken)
        {
            LastSql = sql;
            LastTimeout = commandTimeoutSeconds;
            LastParameters = parameters.ToArray();
            if (ExceptionToThrow is not null)
            {
                throw ExceptionToThrow;
            }

            return ValueTask.FromResult(ScalarResult);
        }

        public void Dispose() => DisposeCount++;
    }

    private sealed class ManualTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
