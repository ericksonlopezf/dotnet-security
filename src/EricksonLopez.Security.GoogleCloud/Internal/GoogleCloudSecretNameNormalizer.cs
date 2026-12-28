// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud.Internal;

using System;
using System.Security.Cryptography;
using System.Text;

internal static class GoogleCloudSecretNameNormalizer
{
    private const int MaxSlugLengthBeforeSuffix = 64;
    private const int MaxGcpLabelValueLength = 63;

    public static string NormalizeIdentifier(string rawIdentifier)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawIdentifier);

        var trimmed = rawIdentifier.Trim();
        if (IsCanonicalLowercaseSlug(trimmed, MaxSlugLengthBeforeSuffix))
        {
            return trimmed;
        }

        return BuildDisambiguatedSlug(trimmed, MaxSlugLengthBeforeSuffix);
    }

    public static string NormalizeLabelValue(string rawValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawValue);

        var trimmed = rawValue.Trim();
        if (IsCanonicalLowercaseSlug(trimmed, MaxGcpLabelValueLength))
        {
            return trimmed;
        }

        // 49 + 2 ("--") + 12 (hex) = 63 max GCP label length
        return BuildDisambiguatedSlug(trimmed, maxSlugLength: 49);
    }

    private static string BuildDisambiguatedSlug(string trimmed, int maxSlugLength)
    {
        var sb = new StringBuilder(Math.Min(trimmed.Length, maxSlugLength));
        var previousWasHyphen = true;

        for (var i = 0; i < trimmed.Length && sb.Length < maxSlugLength; i++)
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

    private static bool IsCanonicalLowercaseSlug(string value, int maxLength)
    {
        if (value.Length == 0 || value.Length > maxLength || value[0] == '-' || value[^1] == '-')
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
