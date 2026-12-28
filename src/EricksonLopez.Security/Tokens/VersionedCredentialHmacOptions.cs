// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tokens;

using System;
using System.Collections.Generic;
using System.Text;

/// <summary>
/// Configures versioned server HMAC pepper keys and HKDF domain separation for <see cref="VersionedCredentialHmacService"/>.
/// </summary>
public sealed class VersionedCredentialHmacOptions
{
    /// <summary>
    /// Gets the versioned server pepper keys (minimum 32 bytes each) indexed by positive version (<c>&gt;= 1</c>).
    /// </summary>
    /// <value>A dictionary mapping positive pepper versions to key byte arrays. The default value is an empty dictionary.</value>
    public IDictionary<int, byte[]> PepperKeys { get; } = new Dictionary<int, byte[]>();

    /// <summary>
    /// Gets or sets the active pepper version used when issuing or hashing new credentials.
    /// </summary>
    /// <value>
    /// A registered pepper version in <see cref="PepperKeys"/>, or <see langword="null"/> to select the highest registered version automatically.
    /// The default value is <see langword="null"/>.
    /// </value>
    public int? ActivePepperVersion { get; set; }

    /// <summary>
    /// Gets or sets the HKDF <c>info</c> domain-separation prefix (<c>{HkdfDomainPrefix}:{domainPurpose}</c>).
    /// </summary>
    /// <value>A non-empty domain-separation prefix string. The default value is <c>"ericksonlopez.hmac.v1"</c>.</value>
    public string HkdfDomainPrefix { get; set; } = "ericksonlopez.hmac.v1";

    /// <summary>
    /// Decodes and registers a server HMAC pepper key for <paramref name="version"/> from Base64 or UTF-8 material (minimum 32 bytes).
    /// </summary>
    /// <param name="version">The positive pepper key version (<c>&gt;= 1</c>).</param>
    /// <param name="encodedPepper">The Base64 or high-entropy UTF-8 pepper material.</param>
    /// <returns>This <see cref="VersionedCredentialHmacOptions"/> instance for fluent configuration.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="version"/> is less than 1.</exception>
    /// <exception cref="ArgumentException"><paramref name="encodedPepper"/> is null, whitespace, or contains fewer than 32 bytes.</exception>
    public VersionedCredentialHmacOptions AddPepperKeyFromEncoded(int version, string encodedPepper)
    {
        if (version < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(version), version, "Pepper version must be at least 1.");
        }

        if (string.IsNullOrWhiteSpace(encodedPepper))
        {
            throw new ArgumentException("Credential HMAC pepper cannot be null or whitespace.", nameof(encodedPepper));
        }

        PepperKeys[version] = DecodePepperKey(encodedPepper);
        return this;
    }

    private static byte[] DecodePepperKey(string raw)
    {
        var trimmed = raw.Trim();
        try
        {
            var decoded = Convert.FromBase64String(trimmed);
            if (decoded.Length >= 32)
            {
                return decoded;
            }
        }
        catch (FormatException)
        {
            // Fall back to UTF-8 encoding
        }

        var bytes = Encoding.UTF8.GetBytes(trimmed);
        if (bytes.Length < 32)
        {
            throw new ArgumentException("Credential HMAC pepper must contain at least 32 bytes (256 bits) of material.", nameof(raw));
        }

        return bytes;
    }
}
