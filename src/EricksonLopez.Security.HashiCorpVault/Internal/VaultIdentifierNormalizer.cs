// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault.Internal;

using System;
using System.Security.Cryptography;
using System.Text;

internal static class VaultIdentifierNormalizer
{
    private const int MaxSlugLengthBeforeSuffix = 64;

    public static string NormalizeSegment(string rawSegment)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawSegment);

        var trimmed = rawSegment.Trim();
        if (IsCanonicalLowercaseSlug(trimmed))
        {
            return trimmed;
        }

        var sb = new StringBuilder(Math.Min(trimmed.Length, MaxSlugLengthBeforeSuffix));
        var previousWasHyphen = true;

        for (var i = 0; i < trimmed.Length && sb.Length < MaxSlugLengthBeforeSuffix; i++)
        {
            var c = trimmed[i];
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            {
                sb.Append(c);
                previousWasHyphen = false;
            }
            else if (c >= 'A' && c <= 'Z')
            {
                sb.Append((char)(c + ('a' - 'A')));
                previousWasHyphen = false;
            }
            else if (!previousWasHyphen)
            {
                sb.Append('-');
                previousWasHyphen = true;
            }
        }

        while (sb.Length > 0 && sb[^1] == '-')
        {
            sb.Length--;
        }

        if (sb.Length == 0)
        {
            sb.Append("id");
        }

        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        var utf8Bytes = Encoding.UTF8.GetBytes(trimmed);
        SHA256.HashData(utf8Bytes, hash);
        var suffix = Convert.ToHexString(hash[..6]).ToLowerInvariant();

        return $"{sb}--{suffix}";
    }

    public static string NormalizeSecretPath(string validatedSecretPath)
    {
        var segments = validatedSecretPath.Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            segments[i] = NormalizeSegment(segments[i]);
        }

        return string.Join('/', segments);
    }

    private static bool IsCanonicalLowercaseSlug(string value)
    {
        if (value.Length == 0 || value.Length > MaxSlugLengthBeforeSuffix || value[0] == '-' || value[^1] == '-')
        {
            return false;
        }

        var previousWasHyphen = false;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c == '-')
            {
                if (previousWasHyphen)
                {
                    return false;
                }

                previousWasHyphen = true;
            }
            else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            {
                previousWasHyphen = false;
            }
            else
            {
                return false;
            }
        }

        return true;
    }
}
