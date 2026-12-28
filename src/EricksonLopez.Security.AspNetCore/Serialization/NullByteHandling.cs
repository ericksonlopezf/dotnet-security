// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Serialization;

/// <summary>
/// Specifies how <see cref="NullByteSanitizingStringJsonConverter"/> handles embedded NUL bytes (<c>\u0000</c> / <c>0x00</c>)
/// encountered in JSON string values and dictionary property names.
/// </summary>
public enum NullByteHandling
{
    /// <summary>
    /// Specifies the fail-closed default that throws a <see cref="System.Text.Json.JsonException"/> when any embedded NUL byte is encountered,
    /// preventing identifier smuggling (such as <c>"ad\u0000min"</c> collapsing into <c>"admin"</c>) and PostgreSQL <c>22021</c> encoding crashes.
    /// </summary>
    Reject = 0,

    /// <summary>
    /// Specifies the explicit opt-in mode that removes embedded NUL bytes from JSON string values and dictionary property names.
    /// </summary>
    Strip = 1
}
