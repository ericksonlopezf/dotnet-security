// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Passwords;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Text;

/// <summary>
/// Provides safe, exception-free Unicode normalization utilities for password processing,
/// enforcing pre-normalization length ceilings, null-byte rejection, and unpaired UTF-16 surrogate checks.
/// </summary>
internal static class PasswordNormalization
{
    /// <summary>
    /// Maximum character length accepted by Unicode normalization before rejecting input to prevent CPU/memory DoS.
    /// </summary>
    public const int MaxPasswordLengthChars = 1024;

    /// <summary>
    /// Validates that a character span contains well-formed UTF-16 code units with no unpaired surrogates.
    /// </summary>
    /// <param name="chars">The character span to inspect for surrogate validity.</param>
    /// <returns><see langword="true"/> if the character span contains well-formed UTF-16 code units; otherwise, <see langword="false"/>.</returns>
    public static bool IsValidUtf16(ReadOnlySpan<char> chars)
    {
        for (int i = 0; i < chars.Length; i++)
        {
            char c = chars[i];
            if (char.IsSurrogate(c))
            {
                if (char.IsHighSurrogate(c))
                {
                    if (i + 1 >= chars.Length || !char.IsLowSurrogate(chars[i + 1]))
                    {
                        return false;
                    }

                    i++;
                }
                else
                {
                    return false;
                }
            }
        }

        return true;
    }

    /// <summary>
    /// Determines whether the character span contains an embedded NUL (<c>'\0'</c>) character.
    /// </summary>
    /// <param name="chars">The character span to inspect.</param>
    /// <returns><see langword="true"/> if an embedded NUL character is present; otherwise, <see langword="false"/>.</returns>
    public static bool ContainsEmbeddedNull(ReadOnlySpan<char> chars) => chars.IndexOf('\0') >= 0;

    /// <summary>
    /// Attempts to normalize the password to Unicode Normalization Form C (NFC per NIST SP 800-63B).
    /// Rejects inputs exceeding <see cref="MaxPasswordLengthChars"/>, containing embedded <c>'\0'</c> characters,
    /// or containing malformed UTF-16 surrogates prior to allocating managed strings.
    /// </summary>
    /// <param name="password">The password character span to normalize.</param>
    /// <param name="normalized">When this method returns, contains the normalized Form C string if successful; otherwise, <see langword="null"/>.</param>
    /// <returns><see langword="true"/> if normalization succeeded; otherwise, <see langword="false"/>.</returns>
    public static bool TryNormalizeToFormC(ReadOnlySpan<char> password, [NotNullWhen(true)] out string? normalized)
    {
        normalized = null;

        if (password.Length > MaxPasswordLengthChars || ContainsEmbeddedNull(password) || !IsValidUtf16(password))
        {
            return false;
        }

        try
        {
            string str = password.ToString();
            normalized = str.IsNormalized(NormalizationForm.FormC) ? str : str.Normalize(NormalizationForm.FormC);
            return true;
        }
        catch (ArgumentException)
        {
            normalized = null;
            return false;
        }
    }
}
