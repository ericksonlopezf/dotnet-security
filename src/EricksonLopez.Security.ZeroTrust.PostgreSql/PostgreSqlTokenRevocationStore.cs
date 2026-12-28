// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql;

using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.ZeroTrust.PostgreSql.Internal;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using NpgsqlTypes;

/// <summary>
/// Implements a fail-closed, Native AOT-compatible <see cref="ITokenRevocationStore"/> and
/// <see cref="ITokenDenyList"/> backed by PostgreSQL via <see cref="NpgsqlDataSource"/>.
/// </summary>
public sealed partial class PostgreSqlTokenRevocationStore : ITokenRevocationStore, ITokenDenyList, IDisposable
{
    private const short EntryKindToken = 1;
    private const short EntryKindPrincipal = 2;

    private readonly IPostgreSqlCommandExecutor _executor;
    private readonly ZeroTrustPostgreSqlOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<PostgreSqlTokenRevocationStore> _logger;

    private readonly string _ensureSchemaSql;
    private readonly string _upsertSql;
    private readonly string _existsSql;
    private readonly string _purgeSql;
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="PostgreSqlTokenRevocationStore"/> class using an externally managed <see cref="NpgsqlDataSource"/>.
    /// </summary>
    /// <param name="dataSource">The PostgreSQL data source.</param>
    /// <param name="options">Optional PostgreSQL revocation store options.</param>
    /// <param name="timeProvider">Optional <see cref="TimeProvider"/> used for expiration checks.</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <exception cref="ArgumentNullException"><paramref name="dataSource"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <see cref="ZeroTrustPostgreSqlOptions.SchemaName"/> or <see cref="ZeroTrustPostgreSqlOptions.TableName"/> is not a valid SQL identifier.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <see cref="ZeroTrustPostgreSqlOptions.CommandTimeoutSeconds"/> or <see cref="ZeroTrustPostgreSqlOptions.MaxIdentifierLength"/> is out of range.
    /// </exception>
    public PostgreSqlTokenRevocationStore(
        NpgsqlDataSource dataSource,
        IOptions<ZeroTrustPostgreSqlOptions>? options = null,
        TimeProvider? timeProvider = null,
        ILogger<PostgreSqlTokenRevocationStore>? logger = null)
        : this(
            new NpgsqlDataSourceExecutor(dataSource ?? throw new ArgumentNullException(nameof(dataSource)), ownsDataSource: false),
            options?.Value ?? new ZeroTrustPostgreSqlOptions(),
            timeProvider,
            logger)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="PostgreSqlTokenRevocationStore"/> class creating an owned <see cref="NpgsqlDataSource"/> from configured options.
    /// </summary>
    /// <param name="options">PostgreSQL revocation store options containing a valid <see cref="ZeroTrustPostgreSqlOptions.ConnectionString"/>.</param>
    /// <param name="timeProvider">Optional <see cref="TimeProvider"/> used for expiration checks.</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException"><see cref="ZeroTrustPostgreSqlOptions.ConnectionString"/> is <see langword="null"/> or whitespace.</exception>
    /// <exception cref="ArgumentException">
    /// <see cref="ZeroTrustPostgreSqlOptions.SchemaName"/> or <see cref="ZeroTrustPostgreSqlOptions.TableName"/> is not a valid SQL identifier.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <see cref="ZeroTrustPostgreSqlOptions.CommandTimeoutSeconds"/> or <see cref="ZeroTrustPostgreSqlOptions.MaxIdentifierLength"/> is out of range.
    /// </exception>
    public PostgreSqlTokenRevocationStore(
        IOptions<ZeroTrustPostgreSqlOptions> options,
        TimeProvider? timeProvider = null,
        ILogger<PostgreSqlTokenRevocationStore>? logger = null)
        : this(
            new NpgsqlDataSourceExecutor(CreateDataSource(options?.Value ?? throw new ArgumentNullException(nameof(options))), ownsDataSource: true),
            options.Value,
            timeProvider,
            logger)
    {
    }

    internal PostgreSqlTokenRevocationStore(
        IPostgreSqlCommandExecutor executor,
        ZeroTrustPostgreSqlOptions options,
        TimeProvider? timeProvider = null,
        ILogger<PostgreSqlTokenRevocationStore>? logger = null)
    {
        options.Validate();
        _executor = executor;
        _options = options;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<PostgreSqlTokenRevocationStore>.Instance;

        var qualifiedTable = $"\"{options.SchemaName}\".\"{options.TableName}\"";
        var indexName = $"\"ix_{options.TableName}_expires_at\"";

        _ensureSchemaSql =
            $"CREATE TABLE IF NOT EXISTS {qualifiedTable} (" +
            "entry_kind SMALLINT NOT NULL, " +
            "entry_id VARCHAR(512) NOT NULL, " +
            "expires_at TIMESTAMPTZ NOT NULL, " +
            "revoked_at TIMESTAMPTZ NOT NULL, " +
            "PRIMARY KEY (entry_kind, entry_id)" +
            "); " +
            $"CREATE INDEX IF NOT EXISTS {indexName} ON {qualifiedTable} (expires_at);";

        _upsertSql =
            $"INSERT INTO {qualifiedTable} (entry_kind, entry_id, expires_at, revoked_at) " +
            "VALUES (@kind, @id, @expires_at, @revoked_at) " +
            "ON CONFLICT (entry_kind, entry_id) DO UPDATE SET " +
            $"expires_at = GREATEST({qualifiedTable}.expires_at, EXCLUDED.expires_at), " +
            "revoked_at = EXCLUDED.revoked_at;";

        _existsSql =
            $"SELECT EXISTS (SELECT 1 FROM {qualifiedTable} WHERE entry_kind = @kind AND entry_id = @id AND expires_at > @now);";

        _purgeSql =
            $"DELETE FROM {qualifiedTable} WHERE expires_at <= @now;";
    }

    /// <summary>
    /// Creates the configured revocation table and expiration index idempotently in PostgreSQL.
    /// </summary>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous schema initialization operation.
    /// The result indicates success or contains a storage <see cref="Error"/> if PostgreSQL is unreachable.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The store instance has been disposed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    public async ValueTask<Result> EnsureSchemaAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        try
        {
            await _executor.ExecuteNonQueryAsync(_ensureSchemaSql, _options.CommandTimeoutSeconds, [], cancellationToken).ConfigureAwait(false);
            return Result.Success();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogSchemaInitFailed(_logger, _options.SchemaName, _options.TableName, ex);
            return Error.Failure(
                "ZeroTrust.RevocationSchemaInitFailed",
                $"Failed to initialize PostgreSQL token revocation schema: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public ValueTask<Result> RevokeTokenAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
        RevokeInternalAsync(EntryKindToken, jti, expiresAt, "token", cancellationToken);

    /// <inheritdoc />
    public ValueTask<Result<bool>> IsTokenRevokedAsync(string jti, CancellationToken cancellationToken = default) =>
        IsRevokedInternalAsync(EntryKindToken, jti, "token", cancellationToken);

    /// <inheritdoc />
    public ValueTask<Result> RevokePrincipalAsync(string principalId, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
        RevokeInternalAsync(EntryKindPrincipal, principalId, expiresAt, "principal", cancellationToken);

    /// <inheritdoc />
    public ValueTask<Result<bool>> IsPrincipalRevokedAsync(string principalId, CancellationToken cancellationToken = default) =>
        IsRevokedInternalAsync(EntryKindPrincipal, principalId, "principal", cancellationToken);

    /// <inheritdoc />
    public async ValueTask<Result<int>> PurgeExpiredAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        try
        {
            CommandParameter[] parameters =
            [
                new("now", NpgsqlDbType.TimestampTz, _timeProvider.GetUtcNow().ToUniversalTime()),
            ];

            var deleted = await _executor.ExecuteNonQueryAsync(_purgeSql, _options.CommandTimeoutSeconds, parameters, cancellationToken).ConfigureAwait(false);
            return Result<int>.Success(deleted);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogPurgeFailed(_logger, ex);
            return Error.Failure(
                "ZeroTrust.RevocationStoreUnavailable",
                $"Failed to purge expired PostgreSQL token revocations: {ex.Message}");
        }
    }

    /// <inheritdoc />
    async Task ITokenDenyList.DenyTokenAsync(string jti, TimeSpan ttl, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(jti) || ttl <= TimeSpan.Zero)
        {
            return;
        }

        var res = await RevokeTokenAsync(jti, _timeProvider.GetUtcNow().Add(ttl), cancellationToken).ConfigureAwait(false);
        if (res.IsFailure)
        {
            throw new TokenRevocationStoreUnavailableException(res.Error.Message);
        }
    }

    /// <inheritdoc />
    async Task<bool> ITokenDenyList.IsTokenDeniedAsync(string jti, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(jti))
        {
            return true;
        }

        var res = await IsTokenRevokedAsync(jti, cancellationToken).ConfigureAwait(false);
        if (res.IsFailure)
        {
            if (string.Equals(res.Error.Code, "ZeroTrust.InvalidIdentifier", StringComparison.Ordinal))
            {
                return true;
            }

            throw new TokenRevocationStoreUnavailableException(res.Error.Message);
        }

        return res.Value;
    }

    /// <inheritdoc />
    async Task ITokenDenyList.DenyPrincipalAsync(string principalId, TimeSpan ttl, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(principalId) || ttl <= TimeSpan.Zero)
        {
            return;
        }

        var res = await RevokePrincipalAsync(principalId, _timeProvider.GetUtcNow().Add(ttl), cancellationToken).ConfigureAwait(false);
        if (res.IsFailure)
        {
            throw new TokenRevocationStoreUnavailableException(res.Error.Message);
        }
    }

    /// <inheritdoc />
    async Task<bool> ITokenDenyList.IsPrincipalDeniedAsync(string principalId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(principalId))
        {
            return true;
        }

        var res = await IsPrincipalRevokedAsync(principalId, cancellationToken).ConfigureAwait(false);
        if (res.IsFailure)
        {
            if (string.Equals(res.Error.Code, "ZeroTrust.InvalidIdentifier", StringComparison.Ordinal))
            {
                return true;
            }

            throw new TokenRevocationStoreUnavailableException(res.Error.Message);
        }

        return res.Value;
    }

    /// <summary>
    /// Releases the underlying PostgreSQL command executor and any owned <see cref="NpgsqlDataSource"/>.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Externally provided <see cref="NpgsqlDataSource"/> instances are not disposed.
    /// </remarks>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _executor.Dispose();
    }

    private async ValueTask<Result> RevokeInternalAsync(
        short kind,
        string identifier,
        DateTimeOffset expiresAt,
        string kindLabel,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!TryNormalizeIdentifier(identifier, out var normalized, out var validationError))
        {
            return validationError!;
        }

        var now = _timeProvider.GetUtcNow();
        if (expiresAt <= now)
        {
            return Result.Success();
        }

        try
        {
            CommandParameter[] parameters =
            [
                new("kind", NpgsqlDbType.Smallint, kind),
                new("id", NpgsqlDbType.Varchar, normalized),
                new("expires_at", NpgsqlDbType.TimestampTz, expiresAt.ToUniversalTime()),
                new("revoked_at", NpgsqlDbType.TimestampTz, now.ToUniversalTime()),
            ];

            await _executor.ExecuteNonQueryAsync(_upsertSql, _options.CommandTimeoutSeconds, parameters, cancellationToken).ConfigureAwait(false);
            return Result.Success();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogWriteFailed(_logger, kindLabel, ex);
            return Error.Failure(
                "ZeroTrust.RevocationStoreUnavailable",
                $"Unable to persist {kindLabel} revocation into PostgreSQL store: {ex.Message}");
        }
    }

    private async ValueTask<Result<bool>> IsRevokedInternalAsync(
        short kind,
        string identifier,
        string kindLabel,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!TryNormalizeIdentifier(identifier, out var normalized, out var validationError))
        {
            return validationError!;
        }

        try
        {
            CommandParameter[] parameters =
            [
                new("kind", NpgsqlDbType.Smallint, kind),
                new("id", NpgsqlDbType.Varchar, normalized),
                new("now", NpgsqlDbType.TimestampTz, _timeProvider.GetUtcNow().ToUniversalTime()),
            ];

            var scalar = await _executor.ExecuteScalarAsync(_existsSql, _options.CommandTimeoutSeconds, parameters, cancellationToken).ConfigureAwait(false);
            var exists = scalar is bool flag ? flag : Convert.ToBoolean(scalar, CultureInfo.InvariantCulture);
            return Result<bool>.Success(exists);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogLookupFailed(_logger, kindLabel, ex);
            return Error.Failure(
                "ZeroTrust.RevocationStoreUnavailable",
                $"Unable to query {kindLabel} revocation status from PostgreSQL store: {ex.Message}");
        }
    }

    private bool TryNormalizeIdentifier(string? raw, out string normalized, out Error? error)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = string.Empty;
            error = Error.Validation("ZeroTrust.InvalidIdentifier", "Revocation identifier cannot be null or empty.");
            return false;
        }

        normalized = raw.Trim();
        if (normalized.Length > _options.MaxIdentifierLength)
        {
            error = Error.Validation(
                "ZeroTrust.InvalidIdentifier",
                $"Revocation identifier exceeds maximum length of {_options.MaxIdentifierLength} characters.");
            return false;
        }

        if (normalized.Contains('\0', StringComparison.Ordinal))
        {
            error = Error.Validation("ZeroTrust.InvalidIdentifier", "Revocation identifier must not contain null bytes.");
            return false;
        }

        error = null;
        return true;
    }

    private static NpgsqlDataSource CreateDataSource(ZeroTrustPostgreSqlOptions options)
    {
        options.Validate();
        if (string.IsNullOrWhiteSpace(options.ConnectionString))
        {
            throw new InvalidOperationException(
                "ZeroTrustPostgreSqlOptions.ConnectionString must be provided when no NpgsqlDataSource is supplied.");
        }

        return NpgsqlDataSource.Create(options.ConnectionString);
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to initialize PostgreSQL token revocation schema {SchemaName}.{TableName}.")]
    private static partial void LogSchemaInitFailed(ILogger logger, string schemaName, string tableName, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to write {KindLabel} revocation entry into PostgreSQL store.")]
    private static partial void LogWriteFailed(ILogger logger, string kindLabel, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to query {KindLabel} revocation status in PostgreSQL store.")]
    private static partial void LogLookupFailed(ILogger logger, string kindLabel, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to purge expired revocation entries in PostgreSQL store.")]
    private static partial void LogPurgeFailed(ILogger logger, Exception exception);
}
