// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql.Internal;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Npgsql;
using NpgsqlTypes;

internal sealed class NpgsqlDataSourceExecutor : IPostgreSqlCommandExecutor
{
    private readonly NpgsqlDataSource _dataSource;
    private readonly bool _ownsDataSource;

    internal NpgsqlDataSourceExecutor(NpgsqlDataSource dataSource, bool ownsDataSource)
    {
        _dataSource = dataSource ?? throw new ArgumentNullException(nameof(dataSource));
        _ownsDataSource = ownsDataSource;
    }

    public async ValueTask<int> ExecuteNonQueryAsync(
        string sql,
        int commandTimeoutSeconds,
        IReadOnlyList<CommandParameter> parameters,
        CancellationToken cancellationToken)
    {
        await using var cmd = BuildCommand(_dataSource, sql, commandTimeoutSeconds, parameters);
        return await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<object?> ExecuteScalarAsync(
        string sql,
        int commandTimeoutSeconds,
        IReadOnlyList<CommandParameter> parameters,
        CancellationToken cancellationToken)
    {
        await using var cmd = BuildCommand(_dataSource, sql, commandTimeoutSeconds, parameters);
        return await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
    }

    internal static NpgsqlCommand BuildCommand(
        NpgsqlDataSource dataSource,
        string sql,
        int commandTimeoutSeconds,
        IReadOnlyList<CommandParameter> parameters)
    {
        var cmd = dataSource.CreateCommand(sql);
        cmd.CommandTimeout = commandTimeoutSeconds;
        for (var i = 0; i < parameters.Count; i++)
        {
            var p = parameters[i];
            NpgsqlParameter np = p.DbType switch
            {
                NpgsqlDbType.Smallint => new NpgsqlParameter<short>(p.Name, NpgsqlDbType.Smallint) { TypedValue = (short)p.Value },
                NpgsqlDbType.Varchar => new NpgsqlParameter<string>(p.Name, NpgsqlDbType.Varchar) { TypedValue = (string)p.Value },
                NpgsqlDbType.TimestampTz => new NpgsqlParameter<DateTimeOffset>(p.Name, NpgsqlDbType.TimestampTz) { TypedValue = (DateTimeOffset)p.Value },
                _ => throw new ArgumentOutOfRangeException(nameof(parameters), p.DbType, "Unsupported NpgsqlDbType."),
            };
            cmd.Parameters.Add(np);
        }

        return cmd;
    }

    public void Dispose()
    {
        if (_ownsDataSource)
        {
            _dataSource.Dispose();
        }
    }
}
