// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Primitives;

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

/// <summary>
/// Represents a strongly-typed immutable security stamp that invalidates user sessions, refresh tokens,
/// and authorization caches when security-critical state changes.
/// </summary>
/// <remarks>
/// <c>default(SecurityStamp)</c> is uninitialized (<see cref="Value"/> is <see langword="null"/> and <see cref="ToString"/> returns <see cref="string.Empty"/>).
/// Construct instances via <see cref="SecurityStamp(string)"/>, <see cref="New"/>, or <see cref="TryCreate"/>.
/// </remarks>
[DebuggerDisplay("[REDACTED SECURITY STAMP]")]
public readonly record struct SecurityStamp : IEquatable<SecurityStamp>
{
    /// <summary>
    /// Gets the raw string representation of the security stamp.
    /// </summary>
    public string Value { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityStamp"/> struct with the specified value.
    /// </summary>
    /// <param name="value">The security stamp value.</param>
    /// <exception cref="ArgumentException"><paramref name="value"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public SecurityStamp(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Security stamp cannot be null, empty, or whitespace.", nameof(value));
        }

        Value = value.Trim();
    }

    /// <summary>
    /// Generates a new cryptographically random, unique security stamp backed by 128 bits (32 lowercase hex characters) from <see cref="RandomNumberGenerator"/>.
    /// </summary>
    /// <returns>A new <see cref="SecurityStamp"/> backed by CSPRNG entropy.</returns>
    public static SecurityStamp New()
    {
        Span<byte> randomBytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(randomBytes);
        return new(Convert.ToHexString(randomBytes).ToLowerInvariant());
    }

    /// <summary>
    /// Attempts to parse a string into a <see cref="SecurityStamp"/>.
    /// </summary>
    /// <param name="value">The raw string.</param>
    /// <param name="stamp">When successful, the created <see cref="SecurityStamp"/>.</param>
    /// <returns><see langword="true"/> if valid; otherwise, <see langword="false"/>.</returns>
    public static bool TryCreate(string? value, out SecurityStamp stamp)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            stamp = default;
            return false;
        }

        stamp = new SecurityStamp(value);
        return true;
    }

    /// <summary>
    /// Compares two <see cref="SecurityStamp"/> instances for equality in constant time.
    /// </summary>
    /// <param name="other">The other <see cref="SecurityStamp"/> instance to compare with.</param>
    /// <returns><see langword="true"/> if both security stamps are identical; otherwise, <see langword="false"/>.</returns>
    public bool Equals(SecurityStamp other)
    {
        if (Value is null && other.Value is null)
        {
            return true;
        }

        if (Value is null || other.Value is null)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            MemoryMarshal.AsBytes(Value.AsSpan()),
            MemoryMarshal.AsBytes(other.Value.AsSpan()));
    }

    /// <inheritdoc />
    public override int GetHashCode() => Value is not null ? string.GetHashCode(Value, StringComparison.Ordinal) : 0;

    /// <inheritdoc />
    public override string ToString() => Value ?? string.Empty;

    /// <summary>
    /// Implicitly converts a string to a <see cref="SecurityStamp"/>.
    /// </summary>
    /// <param name="value">The string value to convert.</param>
    /// <returns>A new <see cref="SecurityStamp"/> wrapping <paramref name="value"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="value"/> is <see langword="null"/>, empty, or consists only of white-space characters.</exception>
    public static implicit operator SecurityStamp(string value) => new(value);

    /// <summary>
    /// Implicitly converts a <see cref="SecurityStamp"/> to a string.
    /// </summary>
    /// <param name="stamp">The <see cref="SecurityStamp"/> instance to convert.</param>
    /// <returns>The underlying security stamp string value.</returns>
    public static implicit operator string(SecurityStamp stamp) => stamp.Value;
}
