// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa;

using System;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Provides RFC 4648 Base32 encoding and canonical decoding methods for TOTP secret keys.
/// </summary>
public static class Base32Encoding
{
    private const string Base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const int MaxBase32InputLength = 2048;

    /// <summary>
    /// Encodes a byte array into an unpadded Base32 string.
    /// </summary>
    /// <param name="data">The raw bytes to encode.</param>
    /// <returns>The Base32 string representation without trailing <c>'='</c> padding.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is <see langword="null"/>.</exception>
    public static string ToBase32String(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return ToBase32String(data.AsSpan(), includePadding: false);
    }

    /// <summary>
    /// Encodes a byte span into an RFC 4648 Base32 string.
    /// </summary>
    /// <param name="data">The raw bytes to encode.</param>
    /// <param name="includePadding">If <see langword="true"/>, appends RFC 4648 <c>'='</c> quantum padding.</param>
    /// <returns>The Base32 string representation.</returns>
    public static string ToBase32String(ReadOnlySpan<byte> data, bool includePadding = false)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        var unpaddedLen = (data.Length * 8 + 4) / 5;
        var totalLen = includePadding ? ((unpaddedLen + 7) / 8) * 8 : unpaddedLen;
        var sb = new StringBuilder(totalLen);
        uint buffer = 0;
        var bitsLeft = 0;

        for (var i = 0; i < data.Length; i++)
        {
            buffer = (buffer << 8) | data[i];
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                sb.Append(Base32Chars[(int)((buffer >> bitsLeft) & 0x1Fu)]);
            }
        }

        if (bitsLeft > 0)
        {
            sb.Append(Base32Chars[(int)((buffer << (5 - bitsLeft)) & 0x1Fu)]);
        }

        while (sb.Length < totalLen)
        {
            sb.Append('=');
        }

        return sb.ToString();
    }

    /// <summary>
    /// Decodes an RFC 4648 canonical Base32 string (padded or unpadded) back into its original raw bytes.
    /// </summary>
    /// <param name="base32">The Base32 encoded string.</param>
    /// <returns>The decoded byte array.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="base32"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="base32"/> exceeds the maximum allowed length of 2048 characters.</exception>
    /// <exception cref="FormatException"><paramref name="base32"/> violates RFC 4648 §6 alphabet, quantum padding, or canonical pad-bit rules.</exception>
    public static byte[] FromBase32String(string base32)
    {
        ArgumentNullException.ThrowIfNull(base32);

        if (base32.Length > MaxBase32InputLength)
        {
            throw new ArgumentException(
                "Input exceeds the maximum allowed length of 2048 characters.",
                nameof(base32));
        }

        var stripped = StripWhitespace(base32);
        if (stripped.Length == 0)
        {
            return Array.Empty<byte>();
        }

        if (!TryDecodeNormalized(stripped, ignorePaddingBits: false, out var result, out var failureReason))
        {
            throw new FormatException(failureReason);
        }

        return result;
    }

    /// <summary>
    /// Attempts to decode a Base32 string without throwing exceptions.
    /// </summary>
    /// <param name="base32">The Base32 encoded string.</param>
    /// <param name="bytes">When this method returns, contains the decoded bytes, or an empty array if decoding failed.</param>
    /// <param name="ignorePaddingBits">If <see langword="true"/>, tolerates non-zero trailing padding bits while still enforcing valid Base32 characters and pad placement.</param>
    /// <returns><see langword="true"/> if the input was decoded; otherwise, <see langword="false"/>.</returns>
    public static bool TryDecode(string? base32, out byte[] bytes, bool ignorePaddingBits = false)
    {
        if (string.IsNullOrWhiteSpace(base32) || base32.Length > MaxBase32InputLength)
        {
            bytes = Array.Empty<byte>();
            return false;
        }

        var stripped = StripWhitespace(base32);
        return TryDecodeNormalized(stripped, ignorePaddingBits, out bytes, out _);
    }

    /// <summary>
    /// Decodes a Base32 string tolerating interior spaces, lowercase letters, and non-zero trailing padding bits,
    /// returning an empty array on invalid or empty input instead of throwing exceptions.
    /// </summary>
    /// <param name="base32">The Base32 encoded string.</param>
    /// <returns>The decoded byte array, or an empty array if the input is null, empty, or invalid.</returns>
    public static byte[] DecodeLenient(string? base32)
    {
        return TryDecode(base32, out var bytes, ignorePaddingBits: true)
            ? bytes
            : Array.Empty<byte>();
    }

    private static string StripWhitespace(string input)
    {
        var hasWhitespaceOrLower = false;
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (char.IsWhiteSpace(ch) || ch is >= 'a' and <= 'z')
            {
                hasWhitespaceOrLower = true;
                break;
            }
        }

        if (!hasWhitespaceOrLower)
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (char.IsWhiteSpace(ch))
            {
                continue;
            }

            sb.Append(ch is >= 'a' and <= 'z' ? (char)(ch - 32) : ch);
        }

        return sb.ToString();
    }

    private static bool TryDecodeNormalized(
        string stripped,
        bool ignorePaddingBits,
        out byte[] bytes,
        out string failureReason)
    {
        var firstPad = stripped.IndexOf('=', StringComparison.Ordinal);
        int dataLength;

        if (firstPad == 0)
        {
            bytes = Array.Empty<byte>();
            failureReason = "Invalid Base32 padding: input cannot consist solely of '=' padding characters.";
            return false;
        }
        else if (firstPad > 0)
        {
            for (var i = firstPad + 1; i < stripped.Length; i++)
            {
                if (stripped[i] != '=')
                {
                    bytes = Array.Empty<byte>();
                    failureReason = "Invalid Base32 padding: '=' character found inside encoded body.";
                    return false;
                }
            }

            var padCount = stripped.Length - firstPad;
            if (!ignorePaddingBits && (stripped.Length % 8 != 0 || padCount is not (1 or 3 or 4 or 6)))
            {
                bytes = Array.Empty<byte>();
                failureReason = $"Invalid Base32 padding length '{padCount}' for total quantum length '{stripped.Length}' (RFC 4648 Section 6 violation).";
                return false;
            }

            dataLength = firstPad;
        }
        else
        {
            dataLength = stripped.Length;
        }

        var remainder = dataLength % 8;
        if (!ignorePaddingBits && remainder is 1 or 3 or 6)
        {
            bytes = Array.Empty<byte>();
            failureReason = $"Invalid Base32 string length '{dataLength}' (RFC 4648 prohibits unpadded quantum lengths mod 8 of 1, 3, or 6).";
            return false;
        }

        var byteCount = dataLength * 5 / 8;
        if (byteCount == 0)
        {
            bytes = Array.Empty<byte>();
            failureReason = $"Invalid Base32 string length '{dataLength}' (RFC 4648 prohibits unpadded quantum lengths mod 8 of 1, 3, or 6).";
            return false;
        }

        var result = new byte[byteCount];
        uint buffer = 0;
        var bitsLeft = 0;
        var index = 0;

        for (var i = 0; i < dataLength; i++)
        {
            var c = stripped[i];
            var charIndex = c switch
            {
                >= 'A' and <= 'Z' => c - 'A',
                >= '2' and <= '7' => c - '2' + 26,
                _ => -1
            };

            if (charIndex < 0)
            {
                CryptographicOperations.ZeroMemory(result);
                bytes = Array.Empty<byte>();
                failureReason = $"Invalid Base32 character '{c}'.";
                return false;
            }

            buffer = (buffer << 5) | (uint)charIndex;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                result[index++] = (byte)((buffer >> bitsLeft) & 0xFFu);
                buffer &= (1u << bitsLeft) - 1u;
            }
        }

        if (!ignorePaddingBits && bitsLeft != 0 && (buffer & ((1u << bitsLeft) - 1u)) != 0)
        {
            CryptographicOperations.ZeroMemory(result);
            bytes = Array.Empty<byte>();
            failureReason = "Non-zero padding bits detected in Base32 string (RFC 4648 Section 3.5 violation).";
            return false;
        }

        bytes = result;
        failureReason = string.Empty;
        return true;
    }
}
