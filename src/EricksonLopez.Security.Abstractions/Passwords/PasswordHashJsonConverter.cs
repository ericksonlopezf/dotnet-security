// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Passwords;

using System;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Redacts <see cref="PasswordHash"/> values during JSON serialization so stored password hashes never leak into structured logs or API responses.
/// </summary>
internal sealed class PasswordHashJsonConverter : JsonConverter<PasswordHash>
{
    private const string RedactedMarker = "[REDACTED PASSWORD HASH]";

    /// <inheritdoc />
    public override PasswordHash Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var raw = reader.GetString();
        if (string.IsNullOrWhiteSpace(raw) || string.Equals(raw, RedactedMarker, StringComparison.Ordinal))
        {
            throw new JsonException("Cannot deserialize an empty or redacted PasswordHash value.");
        }

        return new PasswordHash(raw);
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, PasswordHash value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStringValue(RedactedMarker);
    }
}
