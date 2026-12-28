// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Primitives;

using System;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Redacts <see cref="OpaqueToken"/> values during JSON serialization so raw tokens never leak into structured logs or payloads.
/// </summary>
internal sealed class OpaqueTokenJsonConverter : JsonConverter<OpaqueToken>
{
    private const string RedactedMarker = "[REDACTED TOKEN]";

    /// <inheritdoc />
    public override OpaqueToken Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var raw = reader.GetString();
        if (string.IsNullOrWhiteSpace(raw) || string.Equals(raw, RedactedMarker, StringComparison.Ordinal))
        {
            throw new JsonException("Cannot deserialize an empty or redacted OpaqueToken value.");
        }

        return new OpaqueToken(raw);
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, OpaqueToken value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStringValue(RedactedMarker);
    }
}
