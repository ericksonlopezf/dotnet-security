// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql.Tests;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.ZeroTrust.PostgreSql.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;
using Xunit;

public sealed class ZeroTrustPostgreSqlMutationKillTests
{
    [Fact]
    public async Task NpgsqlDataSourceExecutor_AllBranches_DisposesOwnedOnlyAndBindsTypedParameters()
    {
        ((Action)(() => _ = new NpgsqlDataSourceExecutor(null!, false))).Should().Throw<ArgumentNullException>();

        // 1. Owned = true disposes dataSource; ExecuteNonQueryAsync & ExecuteScalarAsync throw ObjectDisposedException immediately
        var ownedDs = NpgsqlDataSource.Create("Host=127.0.0.1;Port=59999;Database=nonexistent;Username=u;Password=p");
        var ownedExec = new NpgsqlDataSourceExecutor(ownedDs, ownsDataSource: true);
        ownedExec.Dispose();
        await ((Func<Task>)(() => ownedDs.OpenConnectionAsync().AsTask())).Should().ThrowAsync<ObjectDisposedException>();

        await ((Func<Task>)(() => ownedExec.ExecuteNonQueryAsync("SELECT 1", 5, [], CancellationToken.None).AsTask()))
            .Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(() => ownedExec.ExecuteScalarAsync("SELECT 1", 5, [], CancellationToken.None).AsTask()))
            .Should().ThrowAsync<ObjectDisposedException>();

        // 2. Owned = false keeps dataSource alive; BuildCommand sets exact TypedValue on parameters
        using var sharedDs = NpgsqlDataSource.Create("Host=127.0.0.1;Port=59999;Database=nonexistent;Username=u;Password=p");
        var unownedExec = new NpgsqlDataSourceExecutor(sharedDs, ownsDataSource: false);
        unownedExec.Dispose();
        using var cancelNow = new CancellationTokenSource();
        cancelNow.Cancel();
        await ((Func<Task>)(() => sharedDs.OpenConnectionAsync(cancelNow.Token).AsTask())).Should().ThrowAsync<OperationCanceledException>();

        var ts = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        using var cmd = NpgsqlDataSourceExecutor.BuildCommand(
            sharedDs,
            "SELECT 1",
            15,
            [
                new CommandParameter("k", NpgsqlDbType.Smallint, (short)2),
                new CommandParameter("i", NpgsqlDbType.Varchar, "val"),
                new CommandParameter("t", NpgsqlDbType.TimestampTz, ts),
            ]);

        ((NpgsqlParameter<short>)cmd.Parameters[0]).TypedValue.Should().Be((short)2);
        ((NpgsqlParameter<string>)cmd.Parameters[1]).TypedValue.Should().Be("val");
        ((NpgsqlParameter<DateTimeOffset>)cmd.Parameters[2]).TypedValue.Should().Be(ts);

        var badEx = ((Action)(() => NpgsqlDataSourceExecutor.BuildCommand(sharedDs, "SELECT 1", 5, [new CommandParameter("x", NpgsqlDbType.Integer, 1)])))
            .Should().Throw<ArgumentOutOfRangeException>().Which;
        badEx.Message.Should().Contain("Unsupported NpgsqlDbType");
    }

    [Fact]
    public async Task OptionsAndConstructors_ExactMessagesAndUnownedDataSourceCtor_AreEnforced()
    {
        var badSchema = ((Action)(() => new ZeroTrustPostgreSqlOptions { SchemaName = "Bad" }.Validate()))
            .Should().Throw<ArgumentException>().Which;
        badSchema.Message.Should().Contain("schema identifier 'Bad'");

        var badTable = ((Action)(() => new ZeroTrustPostgreSqlOptions { TableName = "Bad" }.Validate()))
            .Should().Throw<ArgumentException>().Which;
        badTable.Message.Should().Contain("table identifier 'Bad'");

        var badTimeout = ((Action)(() => new ZeroTrustPostgreSqlOptions { CommandTimeoutSeconds = 0 }.Validate()))
            .Should().Throw<ArgumentOutOfRangeException>().Which;
        badTimeout.Message.Should().Contain("between 1 and 120 seconds");

        var badMax = ((Action)(() => new ZeroTrustPostgreSqlOptions { MaxIdentifierLength = 10 }.Validate()))
            .Should().Throw<ArgumentOutOfRangeException>().Which;
        badMax.Message.Should().Contain("between 16 and 4096 characters");

        var missingConn = ((Action)(() => _ = new PostgreSqlTokenRevocationStore(Options.Create(new ZeroTrustPostgreSqlOptions()))))
            .Should().Throw<InvalidOperationException>().Which;
        missingConn.Message.Should().Contain("ConnectionString must be provided");

        using var ds = NpgsqlDataSource.Create("Host=127.0.0.1;Port=59999;Database=nonexistent;Username=u;Password=p");
        var customOpts = Options.Create(new ZeroTrustPostgreSqlOptions { SchemaName = "sec", TableName = "rev" });
        using var store = new PostgreSqlTokenRevocationStore(ds, customOpts);
        store.Dispose();
        using var cancelProbe = new CancellationTokenSource();
        cancelProbe.Cancel();
        await ((Func<Task>)(() => ds.OpenConnectionAsync(cancelProbe.Token).AsTask())).Should().ThrowAsync<OperationCanceledException>();

        ((Action)(() => _ = new PostgreSqlTokenRevocationStore(ds, Options.Create(new ZeroTrustPostgreSqlOptions { SchemaName = "Bad" }))))
            .Should().Throw<ArgumentException>();
        ((Action)(() => _ = new PostgreSqlTokenRevocationStore(new RecordingExecutor(), new ZeroTrustPostgreSqlOptions { SchemaName = "Bad" })))
            .Should().Throw<ArgumentException>();
        var schemaFirst = ((Action)(() => _ = new PostgreSqlTokenRevocationStore(Options.Create(new ZeroTrustPostgreSqlOptions { SchemaName = "Bad", ConnectionString = "invalid" }))))
            .Should().Throw<ArgumentException>().Which;
        schemaFirst.ParamName.Should().Be("SchemaName");
    }

    [Fact]
    public async Task StoreSqlAndZeroTtlGuards_ExactSqlClausesErrorMessagesAndLogCalls_KillRemainingMutants()
    {
        var logger = new CountingLogger<PostgreSqlTokenRevocationStore>();
        var executor = new RecordingExecutor();
        using var store = new PostgreSqlTokenRevocationStore(executor, new ZeroTrustPostgreSqlOptions(), TimeProvider.System, logger);
        ITokenDenyList denyList = store;

        (await store.EnsureSchemaAsync()).IsSuccess.Should().BeTrue();
        executor.SqlHistory[0].Should().Contain("entry_id VARCHAR(512) NOT NULL");
        executor.SqlHistory[0].Should().Contain("expires_at TIMESTAMPTZ NOT NULL");
        executor.SqlHistory[0].Should().Contain("revoked_at TIMESTAMPTZ NOT NULL");
        executor.SqlHistory[0].Should().Contain("PRIMARY KEY (entry_kind, entry_id)");
        executor.SqlHistory[0].Should().Contain("); CREATE INDEX IF NOT EXISTS");

        (await store.RevokeTokenAsync("j1", DateTimeOffset.UtcNow.AddMinutes(5))).IsSuccess.Should().BeTrue();
        executor.SqlHistory[1].Should().Contain("VALUES (@kind, @id, @expires_at, @revoked_at)");
        executor.SqlHistory[1].Should().Contain("revoked_at = EXCLUDED.revoked_at;");

        // Zero TTL on ITokenDenyList MUST NOT hit executor
        var countBefore = executor.CallCount;
        await denyList.DenyTokenAsync("j-zero", TimeSpan.Zero);
        await denyList.DenyPrincipalAsync("p-zero", TimeSpan.Zero);
        executor.CallCount.Should().Be(countBefore);

        // Empty identifier message exact check
        var emptyErr = await store.IsTokenRevokedAsync("");
        emptyErr.Error.Code.Should().Be("ZeroTrust.InvalidIdentifier");
        emptyErr.Error.Message.Should().Be("Revocation identifier cannot be null or empty.");

        // Failure codes + messages + logger invocation
        executor.ExceptionToThrow = new InvalidOperationException("boom");
        var schErr = await store.EnsureSchemaAsync();
        schErr.Error.Code.Should().Be("ZeroTrust.RevocationSchemaInitFailed");
        schErr.Error.Message.Should().Contain("PostgreSQL token revocation schema");
        var purgeErr = await store.PurgeExpiredAsync();
        purgeErr.Error.Code.Should().Be("ZeroTrust.RevocationStoreUnavailable");
        purgeErr.Error.Message.Should().Contain("expired PostgreSQL token revocations");
        var qErr = await store.IsPrincipalRevokedAsync("sub-1");
        qErr.Error.Code.Should().Be("ZeroTrust.RevocationStoreUnavailable");
        qErr.Error.Message.Should().Contain("Unable to query principal revocation");
        var revPrinErr = await store.RevokePrincipalAsync("sub-1", DateTimeOffset.UtcNow.AddMinutes(5));
        revPrinErr.Error.Code.Should().Be("ZeroTrust.RevocationStoreUnavailable");
        revPrinErr.Error.Message.Should().Contain("Unable to persist principal revocation");
        logger.LogCalls.Should().Be(4);
    }

    [Fact]
    public void ServiceCollectionExtensions_AllDiFallbackBranches_WorkAsDesigned()
    {
        // 1. Options + TimeProvider + ArgumentNullException ParamName + ConnectionString
        var services1 = new ServiceCollection();
        var exSvc = ((Action)(() => ((IServiceCollection)null!).AddZeroTrustPostgreSqlRevocationStore(_ => { })))
            .Should().Throw<ArgumentNullException>().Which;
        exSvc.ParamName.Should().Be("services");
        var exCfg = ((Action)(() => services1.AddZeroTrustPostgreSqlRevocationStore(null!)))
            .Should().Throw<ArgumentNullException>().Which;
        exCfg.ParamName.Should().Be("configure");

        services1.AddZeroTrustPostgreSqlRevocationStore(o =>
        {
            o.ConnectionString = "Host=127.0.0.1;Port=5432;Database=sec;Username=u;Password=p";
            o.SchemaName = "custom_s";
        });
        using var sp1 = services1.BuildServiceProvider();
        sp1.GetRequiredService<IOptions<ZeroTrustPostgreSqlOptions>>().Value.SchemaName.Should().Be("custom_s");
        sp1.GetRequiredService<TimeProvider>().Should().Be(TimeProvider.System);
        sp1.GetRequiredService<ITokenRevocationStore>().Should().NotBeNull();

        // 2. Whitespace ConnectionString WITH NpgsqlDataSource -> uses existingDataSource
        var services2 = new ServiceCollection();
        using var ds = NpgsqlDataSource.Create("Host=127.0.0.1;Port=5432;Database=sec;Username=u;Password=p");
        services2.AddSingleton(ds);
        services2.AddZeroTrustPostgreSqlRevocationStore(o => o.ConnectionString = "   ");
        using var sp2 = services2.BuildServiceProvider();
        var s2 = sp2.GetRequiredService<PostgreSqlTokenRevocationStore>();
        s2.Dispose();
        using var c = ds.CreateConnection(); // Was unowned -> still usable!
        c.Should().NotBeNull();

        // 3. Explicit ConnectionString WITH NpgsqlDataSource -> uses ConnectionString (owned)
        var services3 = new ServiceCollection();
        services3.AddSingleton(ds);
        services3.AddZeroTrustPostgreSqlRevocationStore(o => o.ConnectionString = "Host=127.0.0.2;Port=5432;Database=other;Username=u;Password=p");
        using var sp3 = services3.BuildServiceProvider();
        sp3.GetRequiredService<PostgreSqlTokenRevocationStore>().Should().NotBeNull();

        // 4. Empty ConnectionString WITHOUT NpgsqlDataSource -> throws InvalidOperationException
        var services4 = new ServiceCollection();
        services4.AddZeroTrustPostgreSqlRevocationStore(_ => { });
        using var sp4 = services4.BuildServiceProvider();
        ((Action)(() => _ = sp4.GetRequiredService<ITokenRevocationStore>())).Should().Throw<InvalidOperationException>();
    }

    private sealed class RecordingExecutor : IPostgreSqlCommandExecutor
    {
        public List<string> SqlHistory { get; } = [];
        public int CallCount { get; private set; }
        public Exception? ExceptionToThrow { get; set; }

        public ValueTask<int> ExecuteNonQueryAsync(string sql, int commandTimeoutSeconds, IReadOnlyList<CommandParameter> parameters, CancellationToken cancellationToken)
        {
            CallCount++;
            SqlHistory.Add(sql);
            if (ExceptionToThrow is not null) throw ExceptionToThrow;
            return ValueTask.FromResult(0);
        }

        public ValueTask<object?> ExecuteScalarAsync(string sql, int commandTimeoutSeconds, IReadOnlyList<CommandParameter> parameters, CancellationToken cancellationToken)
        {
            CallCount++;
            SqlHistory.Add(sql);
            if (ExceptionToThrow is not null) throw ExceptionToThrow;
            return ValueTask.FromResult<object?>(false);
        }

        public void Dispose()
        {
        }
    }

    private sealed class CountingLogger<T> : ILogger<T>
    {
        public int LogCalls { get; private set; }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => LogCalls++;
    }
}
