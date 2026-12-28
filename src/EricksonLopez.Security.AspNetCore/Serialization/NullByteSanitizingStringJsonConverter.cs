// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Serialization;

using System;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Guards JSON string values and dictionary property keys against embedded NUL bytes (<c>\u0000</c> / <c>0x00</c>)
/// at the HTTP deserialization and serialization perimeter with a zero-allocation fast path for clean strings.
/// Defaults to <see cref="NullByteHandling.Reject"/> (<see cref="JsonException"/>) to defeat identifier smuggling (<c>ANTI-17</c>).
/// </summary>
public sealed class NullByteSanitizingStringJsonConverter : JsonConverter<string>
{
    /// <summary>
    /// Initializes a new instance of the <see cref="NullByteSanitizingStringJsonConverter"/> class
    /// using fail-closed <see cref="NullByteHandling.Reject"/> semantics.
    /// </summary>
    public NullByteSanitizingStringJsonConverter()
        : this(NullByteHandling.Reject)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="NullByteSanitizingStringJsonConverter"/> class
    /// with the specified <see cref="NullByteHandling"/> behavior.
    /// </summary>
    /// <param name="handling">The NUL-byte handling policy (<see cref="NullByteHandling.Reject"/> or <see cref="NullByteHandling.Strip"/>).</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="handling"/> is not a defined <see cref="NullByteHandling"/> value.</exception>
    public NullByteSanitizingStringJsonConverter(NullByteHandling handling)
    {
        if (!Enum.IsDefined(handling))
        {
            throw new ArgumentOutOfRangeException(nameof(handling), handling, "Unsupported NullByteHandling policy.");
        }

        Handling = handling;
    }

    /// <summary>
    /// Gets the configured NUL-byte handling mode.
    /// </summary>
    public NullByteHandling Handling { get; }

    /// <inheritdoc />
    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        SanitizeOrReject(reader.GetString());

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        if (value is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStringValue(SanitizeOrReject(value));
    }

    /// <inheritdoc />
    public override string ReadAsPropertyName(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var propertyName = reader.GetString() ?? throw new JsonException("JSON dictionary property name cannot be null.");
        return SanitizeOrReject(propertyName)!;
    }

    /// <inheritdoc />
    public override void WriteAsPropertyName(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(value);

        writer.WritePropertyName(SanitizeOrReject(value)!);
    }

    private string? SanitizeOrReject(string? value)
    {
        if (value is null || !value.Contains('\0', StringComparison.Ordinal))
        {
            return value;
        }

        if (Handling == NullByteHandling.Strip)
        {
            return value.Replace("\0", string.Empty, StringComparison.Ordinal);
        }

        throw new JsonException("JSON string or property key contains a prohibited embedded NUL byte (\\u0000).");
    }
}
