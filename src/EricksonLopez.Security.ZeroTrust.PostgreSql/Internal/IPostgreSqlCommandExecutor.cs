// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql.Internal;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using NpgsqlTypes;

internal interface IPostgreSqlCommandExecutor : IDisposable
{
    ValueTask<int> ExecuteNonQueryAsync(
        string sql,
        int commandTimeoutSeconds,
        IReadOnlyList<CommandParameter> parameters,
        CancellationToken cancellationToken);

    ValueTask<object?> ExecuteScalarAsync(
        string sql,
        int commandTimeoutSeconds,
        IReadOnlyList<CommandParameter> parameters,
        CancellationToken cancellationToken);
}
