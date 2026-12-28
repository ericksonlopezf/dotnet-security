// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql;

using System;
using System.Text.RegularExpressions;

/// <summary>
/// Configures the PostgreSQL-backed Zero-Trust token and principal revocation store.
/// </summary>
public sealed partial class ZeroTrustPostgreSqlOptions
{
    private static readonly Regex SafeIdentifierRegex = CreateSafeIdentifierRegex();

    /// <summary>
    /// Gets or sets the PostgreSQL connection string.
    /// </summary>
    /// <value>
    /// The PostgreSQL connection string, or <see langword="null"/> when an <see cref="Npgsql.NpgsqlDataSource"/> is supplied directly
    /// or registered in the dependency injection container. The default value is <see langword="null"/>.
    /// </value>
    public string? ConnectionString { get; set; }

    /// <summary>
    /// Gets or sets the target PostgreSQL schema name.
    /// </summary>
    /// <value>
    /// A lowercase SQL identifier matching <c>^[a-z_][a-z0-9_]{0,62}$</c>. The default value is <c>"public"</c>.
    /// </value>
    public string SchemaName { get; set; } = "public";

    /// <summary>
    /// Gets or sets the target PostgreSQL table name for revocation entries.
    /// </summary>
    /// <value>
    /// A lowercase SQL identifier matching <c>^[a-z_][a-z0-9_]{0,62}$</c>. The default value is <c>"token_revocations"</c>.
    /// </value>
    public string TableName { get; set; } = "token_revocations";

    /// <summary>
    /// Gets or sets the PostgreSQL command execution timeout, in seconds.
    /// </summary>
    /// <value>
    /// An integer duration in seconds within the valid range <c>1</c> through <c>120</c>. The default value is <c>5</c>.
    /// </value>
    public int CommandTimeoutSeconds { get; set; } = 5;

    /// <summary>
    /// Gets or sets the maximum permitted character length for <c>jti</c> and <c>principalId</c> identifiers.
    /// </summary>
    /// <value>
    /// An integer character limit within the valid range <c>16</c> through <c>4096</c>. The default value is <c>512</c>.
    /// </value>
    public int MaxIdentifierLength { get; set; } = 512;

    internal void Validate()
    {
        if (!IsSafeSqlIdentifier(SchemaName))
        {
            throw new ArgumentException(
                $"Invalid PostgreSQL schema identifier '{SchemaName}'. Must match ^[a-z_][a-z0-9_]{{0,62}}$.",
                nameof(SchemaName));
        }

        if (!IsSafeSqlIdentifier(TableName))
        {
            throw new ArgumentException(
                $"Invalid PostgreSQL table identifier '{TableName}'. Must match ^[a-z_][a-z0-9_]{{0,62}}$.",
                nameof(TableName));
        }

        if (CommandTimeoutSeconds is < 1 or > 120)
        {
            throw new ArgumentOutOfRangeException(
                nameof(CommandTimeoutSeconds),
                CommandTimeoutSeconds,
                "CommandTimeoutSeconds must be between 1 and 120 seconds.");
        }

        if (MaxIdentifierLength is < 16 or > 4096)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxIdentifierLength),
                MaxIdentifierLength,
                "MaxIdentifierLength must be between 16 and 4096 characters.");
        }
    }

    internal static bool IsSafeSqlIdentifier(string? identifier) =>
        !string.IsNullOrWhiteSpace(identifier) && SafeIdentifierRegex.IsMatch(identifier);

    [GeneratedRegex("^[a-z_][a-z0-9_]{0,62}$", RegexOptions.CultureInvariant)]
    private static partial Regex CreateSafeIdentifierRegex();
}
