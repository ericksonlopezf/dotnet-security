// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Primitives;

using System;

/// <summary>
/// Provides canonical wire-claim formatting and parsing helpers for <see cref="AuthenticationAssuranceLevel"/>.
/// </summary>
public static class AuthenticationAssuranceLevelWireFormat
{
    /// <summary>
    /// Converts an <see cref="AuthenticationAssuranceLevel"/> value to its canonical lowercase JWT claim string (<c>"none"</c>, <c>"aal1"</c>, <c>"aal2"</c>, or <c>"aal3"</c>).
    /// </summary>
    /// <param name="level">The assurance level to format.</param>
    /// <returns>The canonical lowercase wire claim value.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="level"/> is not a defined <see cref="AuthenticationAssuranceLevel"/> value.</exception>
    public static string ToWireCode(this AuthenticationAssuranceLevel level) => level switch
    {
        AuthenticationAssuranceLevel.None => "none",
        AuthenticationAssuranceLevel.Aal1 => "aal1",
        AuthenticationAssuranceLevel.Aal2 => "aal2",
        AuthenticationAssuranceLevel.Aal3 => "aal3",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unsupported authentication assurance level.")
    };

    /// <summary>
    /// Attempts to parse a JWT <c>aal</c> claim value into an <see cref="AuthenticationAssuranceLevel"/>.
    /// </summary>
    /// <param name="raw">The raw claim value.</param>
    /// <param name="level">When this method returns, contains the parsed <see cref="AuthenticationAssuranceLevel"/> if successful.</param>
    /// <returns><see langword="true"/> if <paramref name="raw"/> was recognized; otherwise, <see langword="false"/>.</returns>
    public static bool TryParseWireCode(string? raw, out AuthenticationAssuranceLevel level)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            level = AuthenticationAssuranceLevel.None;
            return false;
        }

        var trimmed = raw.AsSpan().Trim();
        if (trimmed.Equals("aal3", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("3", StringComparison.Ordinal))
        {
            level = AuthenticationAssuranceLevel.Aal3;
            return true;
        }

        if (trimmed.Equals("aal2", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("2", StringComparison.Ordinal))
        {
            level = AuthenticationAssuranceLevel.Aal2;
            return true;
        }

        if (trimmed.Equals("aal1", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("1", StringComparison.Ordinal))
        {
            level = AuthenticationAssuranceLevel.Aal1;
            return true;
        }

        if (trimmed.Equals("none", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("0", StringComparison.Ordinal))
        {
            level = AuthenticationAssuranceLevel.None;
            return true;
        }

        level = AuthenticationAssuranceLevel.None;
        return false;
    }
}
