// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Secrets;

using System;

/// <summary>
/// Provides RFC 4648 §5 Base64Url encoding and strict RFC 4648 §3.5 canonical non-zero trailing padding-bit validation
/// to eliminate ciphertext envelope malleability and embedded whitespace bypasses.
/// </summary>
public static class CanonicalBase64Url
{
    /// <summary>
    /// Encodes <paramref name="bytes"/> as unpadded Base64Url.
    /// </summary>
    /// <param name="bytes">The binary payload to encode.</param>
    /// <returns>The canonical unpadded Base64Url string.</returns>
    public static string Encode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return string.Empty;
        }

        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>
    /// Determines whether an unpadded Base64Url character span has non-zero trailing unused padding bits
    /// (RFC 4648 §3.5) or any character outside the strict <c>[A-Za-z0-9\-_]</c> Base64Url alphabet.
    /// </summary>
    /// <param name="base64Url">The Base64Url span to inspect.</param>
    /// <returns><see langword="true"/> if non-canonical trailing bits or invalid characters are present; otherwise, <see langword="false"/>.</returns>
    public static bool HasNonCanonicalPaddingBits(ReadOnlySpan<char> base64Url)
    {
        if (base64Url.IsEmpty)
        {
            return false;
        }

        int mod = base64Url.Length & 3;
        if (mod == 1)
        {
            return true;
        }

        for (int i = 0; i < base64Url.Length; i++)
        {
            if (DecodeSextet(base64Url[i]) < 0)
            {
                return true;
            }
        }

        if (mod is not (2 or 3))
        {
            return false;
        }

        int lastSextet = DecodeSextet(base64Url[^1]);
        int unusedMask = mod == 2 ? 0x0F : 0x03;
        return (lastSextet & unusedMask) != 0;
    }

    /// <summary>
    /// Decodes a canonical unpadded Base64Url span into bytes, throwing <see cref="FormatException"/> on any character
    /// outside <c>[A-Za-z0-9\-_]</c> (including embedded whitespace, <c>'+'</c>, <c>'/'</c>, or <c>'='</c>),
    /// invalid length (<c>4n+1</c>), or non-zero RFC 4648 §3.5 trailing padding bits.
    /// </summary>
    /// <param name="chars">The unpadded Base64Url character span.</param>
    /// <returns>The decoded byte array.</returns>
    /// <exception cref="FormatException">The input is not strictly canonical Base64Url.</exception>
    public static byte[] DecodeStrict(ReadOnlySpan<char> chars)
    {
        if (chars.IsEmpty)
        {
            return [];
        }

        int mod = chars.Length & 3;
        if (mod == 1)
        {
            throw new FormatException("Invalid Base64Url character length.");
        }

        for (int i = 0; i < chars.Length; i++)
        {
            if (DecodeSextet(chars[i]) < 0)
            {
                throw new FormatException("Input contains characters outside the strict RFC 4648 §5 Base64Url alphabet.");
            }
        }

        if (mod is 2 or 3)
        {
            int lastSextet = DecodeSextet(chars[^1]);
            int unusedMask = mod == 2 ? 0x0F : 0x03;
            if ((lastSextet & unusedMask) != 0)
            {
                throw new FormatException("Base64Url payload contains non-canonical RFC 4648 §3.5 trailing padding bits.");
            }
        }

        int fullGroups = chars.Length >> 2;
        int extraBytes = mod == 0 ? 0 : mod - 1;
        var output = new byte[(fullGroups * 3) + extraBytes];

        int inIdx = 0;
        int outIdx = 0;

        for (int g = 0; g < fullGroups; g++)
        {
            int s0 = DecodeSextet(chars[inIdx++]);
            int s1 = DecodeSextet(chars[inIdx++]);
            int s2 = DecodeSextet(chars[inIdx++]);
            int s3 = DecodeSextet(chars[inIdx++]);

            output[outIdx++] = (byte)((s0 << 2) | (s1 >> 4));
            output[outIdx++] = (byte)((s1 << 4) | (s2 >> 2));
            output[outIdx++] = (byte)((s2 << 6) | s3);
        }

        if (mod == 2)
        {
            int s0 = DecodeSextet(chars[inIdx++]);
            int s1 = DecodeSextet(chars[inIdx]);
            output[outIdx] = (byte)((s0 << 2) | (s1 >> 4));
        }
        else if (mod == 3)
        {
            int s0 = DecodeSextet(chars[inIdx++]);
            int s1 = DecodeSextet(chars[inIdx++]);
            int s2 = DecodeSextet(chars[inIdx]);
            output[outIdx++] = (byte)((s0 << 2) | (s1 >> 4));
            output[outIdx] = (byte)((s1 << 4) | (s2 >> 2));
        }

        return output;
    }

    private static int DecodeSextet(char c) => c switch
    {
        >= 'A' and <= 'Z' => c - 'A',
        >= 'a' and <= 'z' => c - 'a' + 26,
        >= '0' and <= '9' => c - '0' + 52,
        '-' => 62,
        '_' => 63,
        _ => -1
    };
}
