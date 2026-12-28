// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.ZeroTrust.PostgreSql.Internal;

using NpgsqlTypes;

internal readonly record struct CommandParameter(string Name, NpgsqlDbType DbType, object Value);
