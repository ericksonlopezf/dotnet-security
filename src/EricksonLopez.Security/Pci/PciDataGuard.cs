// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pci;

using System;
using System.Text;
using EricksonLopez.Result;

/// <summary>
/// Provides linear-time (<c>O(n)</c>, zero-ReDoS, zero-reflection) PCI-DSS SAQ-A/A-EP cardholder data guards that detect,
/// reject, and redact 13-to-19 digit Luhn-valid Primary Account Numbers (PAN) across multi-space, dot, hyphen, Unicode dash,
/// and fullwidth digit obfuscations, as well as all magnetic stripe Track 1/Track 2 occurrences and raw CVV/CVC values.
/// </summary>
public static class PciDataGuard
{
    /// <summary>
    /// Specifies the default maximum length permitted for opaque payment gateway tokens.
    /// </summary>
    public const int DefaultMaxTokenLength = 255;

    private const int MaxConsecutiveIntraPanSeparators = 6;

    /// <summary>
    /// Validates that <paramref name="input"/> contains neither a Luhn-valid 13-19 digit PAN nor magnetic stripe Track 1/2 data.
    /// </summary>
    /// <param name="input">The text or metadata payload to inspect.</param>
    /// <returns>A successful <see cref="Result"/> if clean; otherwise, a validation error describing the PCI violation.</returns>
    public static Result ValidateNoCardholderData(ReadOnlySpan<char> input)
    {
        if (input.IsEmpty)
        {
            return Result.Success();
        }

        if (ContainsTrackData(input))
        {
            return Error.Validation("Pci.TrackDataProhibited", "Magnetic stripe Track 1 or Track 2 cardholder data is prohibited.");
        }

        if (ContainsLuhnPan(input))
        {
            return Error.Validation("Pci.RawPanProhibited", "Raw Luhn-valid Primary Account Number (PAN) is prohibited under PCI-DSS SAQ-A.");
        }

        return Result.Success();
    }

    /// <summary>
    /// Validates an opaque PSP hosted-fields token, rejecting null/empty tokens, control bytes, raw 3-4 digit CVVs, and raw PAN/track sequences.
    /// </summary>
    /// <param name="token">The candidate payment token.</param>
    /// <param name="maxLength">The maximum permitted token length. Defaults to 255.</param>
    /// <returns>A successful <see cref="Result"/> when the token is safe; otherwise, a validation error.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxLength"/> is less than or equal to zero.</exception>
    public static Result ValidatePaymentToken(string? token, int maxLength = DefaultMaxTokenLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxLength);

        if (string.IsNullOrWhiteSpace(token))
        {
            return Error.Validation("Pci.TokenRequired", "A valid payment gateway token is required.");
        }

        var trimmed = token.AsSpan().Trim();
        if (trimmed.Length > maxLength)
        {
            return Error.Validation("Pci.TokenTooLong", $"Payment token exceeds maximum allowed length of {maxLength} characters.");
        }

        for (var i = 0; i < trimmed.Length; i++)
        {
            if (char.IsControl(trimmed[i]))
            {
                return Error.Validation("Pci.InvalidControlCharacters", "Payment token contains illegal control characters or null bytes.");
            }
        }

        if (IsAllPanDigits(trimmed) && trimmed.Length is >= 3 and <= 4)
        {
            return Error.Validation("Pci.RawCvvProhibited", "Direct transmission of raw CVV/CVC digits as a token is prohibited.");
        }

        if (IsAllPanDigits(trimmed) && trimmed.Length is >= 13 and <= 19)
        {
            return Error.Validation("Pci.RawPanProhibited", "Direct transmission of raw 13-19 digit card numbers is prohibited.");
        }

        return ValidateNoCardholderData(trimmed);
    }

    /// <summary>
    /// Determines whether <paramref name="input"/> contains a 13-to-19 digit sequence (allowing runs of spaces, tabs, dots, hyphens,
    /// Unicode dashes/whitespace, and ASCII or Unicode fullwidth digits) that passes the Luhn check.
    /// </summary>
    /// <param name="input">The character span to scan.</param>
    /// <returns><see langword="true"/> if a Luhn-valid PAN sequence is detected; otherwise, <see langword="false"/>.</returns>
    public static bool ContainsLuhnPan(ReadOnlySpan<char> input)
    {
        Span<byte> digits = stackalloc byte[20];
        int i = 0;

        while (i < input.Length)
        {
            if (!TryGetPanDigit(input[i], out _))
            {
                i++;
                continue;
            }

            if (i > 0 && IsAlphaOrPanDigit(input[i - 1]))
            {
                i++;
                continue;
            }

            bool matched = TryScanPanCandidate(input, i, digits, out int lastDigitEnd, out int scanAdvance);
            if (matched)
            {
                return true;
            }

            i = Math.Max(i + 1, Math.Max(lastDigitEnd, scanAdvance));
        }

        return false;
    }

    /// <summary>
    /// Determines whether <paramref name="input"/> contains any ISO/IEC 7813 magnetic stripe Track 1 (<c>%B...^</c>)
    /// or Track 2 (<c>;...=</c>) records across the entire span.
    /// </summary>
    /// <param name="input">The character span to scan.</param>
    /// <returns><see langword="true"/> if magnetic track data is detected; otherwise, <see langword="false"/>.</returns>
    public static bool ContainsTrackData(ReadOnlySpan<char> input)
    {
        // Scan ALL Track 1 (%B / %b) occurrences across the entire input
        int searchFrom = 0;
        while (searchFrom + 15 <= input.Length)
        {
            int relIdx = input[searchFrom..].IndexOf('%');
            if (relIdx < 0)
            {
                break;
            }

            int pctPos = searchFrom + relIdx;
            if (pctPos + 2 < input.Length && (input[pctPos + 1] is 'B' or 'b'))
            {
                if (TryMatchTrack1At(input, pctPos, out _))
                {
                    return true;
                }
            }

            searchFrom = pctPos + 1;
        }

        // Scan ALL Track 2 (;...= or ;...D) occurrences across the entire input
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] is not (';' or '\uFF1B'))
            {
                continue;
            }

            if (TryMatchTrack2At(input, i, out _))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Redacts any magnetic track data or Luhn-valid 13-to-19 digit PAN sequences inside <paramref name="input"/> to <c>[REDACTED-PAN]</c>.
    /// </summary>
    /// <param name="input">The text to scrub.</param>
    /// <returns>The scrubbed string, or the original string reference when no cardholder data is present.</returns>
    public static string RedactPanSequences(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        ReadOnlySpan<char> span = input.AsSpan();
        if (!ContainsLuhnPan(span) && !ContainsTrackData(span))
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        Span<byte> digits = stackalloc byte[20];
        int i = 0;

        while (i < span.Length)
        {
            if (span[i] == '%' && i + 2 < span.Length && (span[i + 1] is 'B' or 'b') && TryMatchTrack1At(span, i, out int track1End))
            {
                sb.Append("[REDACTED-PAN]");
                i = track1End;
                continue;
            }

            if (span[i] is ';' or '\uFF1B' && TryMatchTrack2At(span, i, out int track2End))
            {
                sb.Append("[REDACTED-PAN]");
                i = track2End;
                continue;
            }

            if (!TryGetPanDigit(span[i], out _) || (i > 0 && IsAlphaOrPanDigit(span[i - 1])))
            {
                sb.Append(span[i]);
                i++;
                continue;
            }

            if (TryScanPanCandidate(span, i, digits, out int lastDigitEnd, out int scanAdvance))
            {
                sb.Append("[REDACTED-PAN]");
                i = lastDigitEnd;
            }
            else
            {
                int copyEnd = Math.Max(i + 1, Math.Max(lastDigitEnd, scanAdvance));
                sb.Append(span.Slice(i, copyEnd - i));
                i = copyEnd;
            }
        }

        return sb.ToString();
    }

    private static bool TryScanPanCandidate(
        ReadOnlySpan<char> span,
        int startIndex,
        Span<byte> digitsBuffer,
        out int lastDigitEnd,
        out int scanAdvance)
    {
        int digitCount = 0;
        int cursor = startIndex;
        lastDigitEnd = startIndex;
        bool overflowed = false;

        while (cursor < span.Length)
        {
            char ch = span[cursor];
            if (TryGetPanDigit(ch, out byte d))
            {
                if (digitCount >= 19)
                {
                    overflowed = true;
                    cursor++;
                    while (cursor < span.Length && (TryGetPanDigit(span[cursor], out _) || IsPanSeparator(span[cursor])))
                    {
                        cursor++;
                    }

                    lastDigitEnd = cursor;
                    break;
                }

                digitsBuffer[digitCount++] = d;
                cursor++;
                lastDigitEnd = cursor;
            }
            else if (IsPanSeparator(ch))
            {
                int lookahead = cursor;
                int sepCount = 0;
                while (lookahead < span.Length && IsPanSeparator(span[lookahead]) && sepCount < MaxConsecutiveIntraPanSeparators)
                {
                    lookahead++;
                    sepCount++;
                }

                if (lookahead < span.Length && TryGetPanDigit(span[lookahead], out _))
                {
                    cursor = lookahead;
                }
                else
                {
                    break;
                }
            }
            else
            {
                break;
            }
        }

        scanAdvance = Math.Max(lastDigitEnd, startIndex + 1);

        if (overflowed || digitCount is < 13 or > 19)
        {
            return false;
        }

        if (lastDigitEnd < span.Length && IsAlphaOrPanDigit(span[lastDigitEnd]))
        {
            return false;
        }

        return PassesLuhn(digitsBuffer[..digitCount]);
    }

    private static bool TryMatchTrack1At(ReadOnlySpan<char> input, int pctIndex, out int recordEnd)
    {
        recordEnd = pctIndex;
        int cursor = pctIndex + 2;
        int digitCount = 0;

        while (cursor < input.Length && input[cursor] != '^')
        {
            char c = input[cursor];
            if (TryGetPanDigit(c, out _))
            {
                digitCount++;
                if (digitCount > 19)
                {
                    return false;
                }
            }
            else if (c is ' ' or '-')
            {
            }
            else
            {
                return false;
            }

            cursor++;
        }

        if (cursor >= input.Length || input[cursor] != '^' || digitCount < 12)
        {
            return false;
        }

        int endCursor = cursor + 1;
        while (endCursor < input.Length && input[endCursor] is not ('?' or '\r' or '\n'))
        {
            endCursor++;
        }

        if (endCursor < input.Length && input[endCursor] == '?')
        {
            endCursor++;
        }

        recordEnd = endCursor;
        return true;
    }

    private static bool TryMatchTrack2At(ReadOnlySpan<char> input, int semiIndex, out int recordEnd)
    {
        recordEnd = semiIndex;
        int digitRun = 0;
        int j = semiIndex + 1;
        while (j < input.Length && TryGetPanDigit(input[j], out _))
        {
            digitRun++;
            if (digitRun > 19)
            {
                return false;
            }

            j++;
        }

        if (digitRun is < 12 or > 19 || j >= input.Length || input[j] is not ('=' or 'D' or 'd' or '\uFF1D'))
        {
            return false;
        }

        int endCursor = j + 1;
        while (endCursor < input.Length && (TryGetPanDigit(input[endCursor], out _) || input[endCursor] == '?'))
        {
            bool wasEndSentinel = input[endCursor] == '?';
            endCursor++;
            if (wasEndSentinel)
            {
                break;
            }
        }

        recordEnd = endCursor;
        return true;
    }

    private static bool TryGetPanDigit(char ch, out byte digit)
    {
        if (ch is >= '0' and <= '9')
        {
            digit = (byte)(ch - '0');
            return true;
        }

        if (ch is >= '\uFF10' and <= '\uFF19')
        {
            digit = (byte)(ch - '\uFF10');
            return true;
        }

        digit = 0;
        return false;
    }

    private static bool IsPanSeparator(char ch) =>
        ch is ' ' or '\t' or '-' or '.' or '\u00A0' or '\u1680' or '\u202F' or '\u205F' or '\u3000' or '\uFEFF'
            or '\u2212' or '\uFF0D' or '\uFF0E'
            or (>= '\u2000' and <= '\u200B')
            or (>= '\u2010' and <= '\u2015');

    private static bool IsAlphaOrPanDigit(char ch) =>
        char.IsLetter(ch) || TryGetPanDigit(ch, out _);

    private static bool IsAllPanDigits(ReadOnlySpan<char> span)
    {
        if (span.IsEmpty)
        {
            return false;
        }

        for (var i = 0; i < span.Length; i++)
        {
            if (!TryGetPanDigit(span[i], out _))
            {
                return false;
            }
        }

        return true;
    }

    private static bool PassesLuhn(ReadOnlySpan<byte> digits)
    {
        var sum = 0;
        var alternate = false;

        for (var i = digits.Length - 1; i >= 0; i--)
        {
            int d = digits[i];
            if (alternate)
            {
                d = d >= 5 ? (d * 2) - 9 : d * 2;
            }

            sum += d;
            alternate = !alternate;
        }

        return sum > 0 && sum % 10 == 0;
    }
}
