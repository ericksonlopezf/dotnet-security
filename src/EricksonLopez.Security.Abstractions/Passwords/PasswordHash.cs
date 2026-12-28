// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Passwords;

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

/// <summary>
/// Represents a strongly-typed immutable container for a stored, self-describing password hash string.
/// </summary>
/// <remarks>
/// <c>default(PasswordHash)</c> is uninitialized and exposes <see cref="string.Empty"/> via <see cref="Value"/>.
/// Always construct instances using <see cref="PasswordHash(string)"/>.
/// </remarks>
[DebuggerDisplay("[REDACTED PASSWORD HASH]")]
[JsonConverter(typeof(PasswordHashJsonConverter))]
public readonly record struct PasswordHash : IEquatable<PasswordHash>
{
    private readonly string? _value;

    /// <summary>
    /// Gets the raw formatted hash string (e.g. "$pbkdf2-sha512$i=210000$...").
    /// </summary>
    [JsonIgnore]
    public string Value => _value ?? string.Empty;

    /// <summary>
    /// Initializes a new instance of the <see cref="PasswordHash"/> struct.
    /// </summary>
    /// <param name="value">The hash string.</param>
    /// <exception cref="ArgumentException"><paramref name="value"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public PasswordHash(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Password hash string cannot be null, empty, or whitespace.", nameof(value));
        }

        _value = value.Trim();
    }

    /// <summary>
    /// Compares two <see cref="PasswordHash"/> instances for equality in constant time.
    /// </summary>
    /// <param name="other">The other <see cref="PasswordHash"/> instance to compare with.</param>
    /// <returns><see langword="true"/> if both password hashes are identical; otherwise, <see langword="false"/>.</returns>
    public bool Equals(PasswordHash other)
    {
        if (_value is null && other._value is null)
        {
            return true;
        }

        if (_value is null || other._value is null)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            MemoryMarshal.AsBytes(_value.AsSpan()),
            MemoryMarshal.AsBytes(other._value.AsSpan()));
    }

    /// <inheritdoc />
    public override int GetHashCode() => _value is not null ? string.GetHashCode(_value, StringComparison.Ordinal) : 0;

    /// <summary>
    /// Returns a redacted marker to prevent hash leakage in logs.
    /// </summary>
    /// <returns>A redacted string marker.</returns>
    public override string ToString() => "[REDACTED PASSWORD HASH]";

    /// <summary>
    /// Implicitly converts a string to a <see cref="PasswordHash"/>.
    /// </summary>
    /// <param name="value">The hash string to convert.</param>
    /// <returns>A new <see cref="PasswordHash"/> wrapping <paramref name="value"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="value"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public static implicit operator PasswordHash(string value) => new(value);

    /// <summary>
    /// Implicitly converts a <see cref="PasswordHash"/> to a string.
    /// </summary>
    /// <param name="hash">The <see cref="PasswordHash"/> instance to convert.</param>
    /// <returns>The underlying password hash string.</returns>
    public static implicit operator string(PasswordHash hash) => hash.Value;
}
