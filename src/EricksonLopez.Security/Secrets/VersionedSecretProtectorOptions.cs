// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Secrets;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Configures master encryption key versions, anti-rollback version floors, mandatory AAD enforcement,
/// and HKDF domain separation for <see cref="VersionedAesGcmSecretProtector"/>.
/// </summary>
public sealed class VersionedSecretProtectorOptions
{
    /// <summary>
    /// Gets the versioned 256-bit (32-byte) master encryption keys indexed by version (<c>1..65535</c>).
    /// </summary>
    /// <value>A dictionary mapping key versions (<c>1..65535</c>) to 32-byte master keys. The default value is an empty dictionary.</value>
    public IDictionary<int, byte[]> MasterKeys { get; } = new Dictionary<int, byte[]>();

    /// <summary>
    /// Gets or sets the active key version used for new encryption operations.
    /// </summary>
    /// <value>
    /// A registered key version in <see cref="MasterKeys"/>, or <see langword="null"/> to select the highest registered version automatically.
    /// The default value is <see langword="null"/>.
    /// </value>
    public int? ActiveKeyVersion { get; set; }

    /// <summary>
    /// Gets or sets the minimum permitted key version for decryption operations (<c>1..65535</c>).
    /// Envelopes encrypted under a version lower than <see cref="MinimumDecryptionKeyVersion"/> are rejected
    /// with <c>Security.KeyVersionMismatch</c> to prevent rollback to retired or compromised versions.
    /// </summary>
    /// <value>An integer between <c>1</c> and <see cref="ActiveKeyVersion"/>. The default value is <c>1</c>.</value>
    public int MinimumDecryptionKeyVersion { get; set; } = 1;

    /// <summary>
    /// Gets or sets the HKDF <c>info</c> domain-separation prefix (<c>{HkdfDomainPrefix}:{PURPOSE}</c>).
    /// </summary>
    /// <value>A non-empty domain-separation prefix string. The default value is <c>"ericksonlopez.aead.v1"</c>.</value>
    public string HkdfDomainPrefix { get; set; } = "ericksonlopez.aead.v1";

    /// <summary>
    /// Gets or sets a value indicating whether non-empty associated data (AAD) is mandatory for all protect and unprotect operations.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to reject empty AAD fail-closed; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool RequireAssociatedData { get; set; } = true;

    /// <summary>
    /// Decodes and registers a 256-bit master key for <paramref name="version"/> from a 64-character hexadecimal string,
    /// a Base64 string (at least 32 decoded bytes), or a high-entropy UTF-8 string (at least 32 UTF-8 bytes, hashed via SHA-256 into 32 bytes).
    /// </summary>
    /// <param name="version">The positive key version (<c>1..65535</c>).</param>
    /// <param name="encodedMaterial">The hex, Base64, or high-entropy passphrase material.</param>
    /// <returns>This <see cref="VersionedSecretProtectorOptions"/> instance for fluent configuration.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="version"/> is outside <c>1..65535</c>.</exception>
    /// <exception cref="ArgumentException"><paramref name="encodedMaterial"/> is null, whitespace, or contains fewer than 32 bytes of material.</exception>
    public VersionedSecretProtectorOptions AddMasterKeyFromEncoded(int version, string encodedMaterial)
    {
        if (version is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(version), version, "Master key version must be between 1 and 65535.");
        }

        if (string.IsNullOrWhiteSpace(encodedMaterial))
        {
            throw new ArgumentException("Master encryption key material cannot be null or whitespace.", nameof(encodedMaterial));
        }

        MasterKeys[version] = DecodeMasterKey(encodedMaterial);
        return this;
    }

    private static byte[] DecodeMasterKey(string raw)
    {
        var trimmed = raw.Trim();

        if (trimmed.Length == 64 && IsHexString(trimmed))
        {
            return Convert.FromHexString(trimmed);
        }

        try
        {
            var decoded = Convert.FromBase64String(trimmed);
            if (decoded.Length >= 32)
            {
                var key32 = decoded[..32];
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(decoded);
                return key32;
            }

            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(decoded);
        }
        catch (FormatException)
        {
            // Fall back to UTF-8 SHA-256 derivation when not Base64
        }

        var utf8 = Encoding.UTF8.GetBytes(trimmed);
        try
        {
            if (utf8.Length < 32)
            {
                throw new ArgumentException("Master encryption key must contain at least 256 bits (32 bytes) of material.", nameof(raw));
            }

            return SHA256.HashData(utf8);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
        // Stryker restore all
    }

    private static bool IsHexString(ReadOnlySpan<char> chars)
    {
        for (int i = 0; i < chars.Length; i++)
        {
            if (!Uri.IsHexDigit(chars[i]))
            {
                return false;
            }
        }

        return true;
    }
}
