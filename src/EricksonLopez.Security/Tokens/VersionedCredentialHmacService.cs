// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tokens;

using System;
using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Security.Abstractions.Tokens;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides versioned, domain-separated HKDF-SHA256 + HMAC-SHA256 hashing, constant-time verification,
/// single-use <c>XXXX-XXXX-XXXX</c> emergency backup code generation, and structured M2M service API key issuance.
/// </summary>
public sealed class VersionedCredentialHmacService : IVersionedCredentialHmacService, IDisposable
{
    private const string BackupAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string PrefixIdAlphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string BackupCodePurpose = "backup-code";
    private const string ServiceCredentialPurpose = "service-credential";
    private const string DummyZeroDigest = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly FrozenDictionary<int, byte[]> _pepperRing;
    private readonly int _activePepperVersion;
    private readonly string _hkdfDomainPrefix;
    private volatile bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="VersionedCredentialHmacService"/> class from <see cref="IOptions{TOptions}"/>.
    /// </summary>
    /// <param name="options">The configured <see cref="VersionedCredentialHmacOptions"/> wrapper.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    public VersionedCredentialHmacService(IOptions<VersionedCredentialHmacOptions> options)
        : this((options ?? throw new ArgumentNullException(nameof(options))).Value)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="VersionedCredentialHmacService"/> class.
    /// </summary>
    /// <param name="options">The configured <see cref="VersionedCredentialHmacOptions"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Options contain invalid versions, short keys, missing active version, or empty domain prefix.</exception>
    public VersionedCredentialHmacService(VersionedCredentialHmacOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(options.HkdfDomainPrefix))
        {
            throw new ArgumentException("HkdfDomainPrefix cannot be null or whitespace.", nameof(options));
        }

        if (options.PepperKeys.Count == 0)
        {
            throw new ArgumentException("At least one 256-bit HMAC pepper key must be configured.", nameof(options));
        }

        var copiedRing = new Dictionary<int, byte[]>(options.PepperKeys.Count);
        int maxVersion = 0;

        foreach (var kvp in options.PepperKeys)
        {
            if (kvp.Key < 1)
            {
                throw new ArgumentException($"Pepper key version '{kvp.Key}' must be at least 1.", nameof(options));
            }

            if (kvp.Value is null || kvp.Value.Length < 32)
            {
                throw new ArgumentException($"Pepper key version '{kvp.Key}' must contain at least 32 bytes.", nameof(options));
            }

            copiedRing[kvp.Key] = (byte[])kvp.Value.Clone();
            if (kvp.Key > maxVersion)
            {
                maxVersion = kvp.Key;
            }
        }

        if (options.ActivePepperVersion.HasValue && !copiedRing.ContainsKey(options.ActivePepperVersion.Value))
        {
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        foreach (var keyBytes in copiedRing.Values)
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
        // Stryker restore all

            throw new ArgumentException(
                $"Configured ActivePepperVersion '{options.ActivePepperVersion.Value}' does not exist in PepperKeys.",
                nameof(options));
        }

        _pepperRing = copiedRing.ToFrozenDictionary();
        _activePepperVersion = options.ActivePepperVersion ?? maxVersion;
        _hkdfDomainPrefix = options.HkdfDomainPrefix.Trim();
    }

    /// <inheritdoc />
    public int ActivePepperVersion => _activePepperVersion;

    /// <summary>
    /// Gets a value indicating whether this instance has been disposed.
    /// </summary>
    public bool IsDisposed => _disposed;

    /// <inheritdoc />
    public string ComputeHmac(string domainPurpose, ReadOnlySpan<char> credential, int? pepperVersion = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(domainPurpose))
        {
            throw new ArgumentException("Domain purpose cannot be null or whitespace.", nameof(domainPurpose));
        }

        var trimmed = credential.Trim();
        if (trimmed.IsEmpty)
        {
            return DummyZeroDigest;
        }

        int resolvedVersion = ResolvePepperVersion(pepperVersion);
        return ComputeDomainSeparatedHmacHex(resolvedVersion, domainPurpose.Trim(), trimmed);
    }

    /// <inheritdoc />
    public bool VerifyHmac(
        string domainPurpose,
        ReadOnlySpan<char> credential,
        ReadOnlySpan<char> expectedHexDigest,
        int? pepperVersion = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(domainPurpose))
        {
            throw new ArgumentException("Domain purpose cannot be null or whitespace.", nameof(domainPurpose));
        }

        var trimmedCredential = credential.Trim();
        var trimmedExpected = expectedHexDigest.Trim();

        if (trimmedCredential.IsEmpty || trimmedExpected.Length != 64)
        {
            // Equalize timing against dummy input before returning false
            _ = ComputeDomainSeparatedHmacHex(_activePepperVersion, domainPurpose.Trim(), "timing-equalization-probe");
            return false;
        }

        if (pepperVersion.HasValue && !_pepperRing.ContainsKey(pepperVersion.Value))
        {
            _ = ComputeDomainSeparatedHmacHex(_activePepperVersion, domainPurpose.Trim(), trimmedCredential);
            return false;
        }

        int resolvedVersion = pepperVersion ?? _activePepperVersion;
        var computedHex = ComputeDomainSeparatedHmacHex(resolvedVersion, domainPurpose.Trim(), trimmedCredential);

        Span<byte> computedAscii = stackalloc byte[64];
        Span<byte> expectedAscii = stackalloc byte[64];
        for (int i = 0; i < 64; i++)
        {
            computedAscii[i] = (byte)computedHex[i];
            char expChar = trimmedExpected[i];
            if (!Uri.IsHexDigit(expChar))
            {
                return false;
            }

            expectedAscii[i] = (byte)char.ToLowerInvariant(expChar);
        }

        return CryptographicOperations.FixedTimeEquals(computedAscii, expectedAscii);
    }

    /// <inheritdoc />
    public IReadOnlyList<GeneratedBackupCode> GenerateBackupCodes(int count = 8)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (count is <= 0 or > 256)
        {
            throw new ArgumentOutOfRangeException(nameof(count), count, "Backup code count must be between 1 and 256.");
        }

        int version = _activePepperVersion;
        var results = new List<GeneratedBackupCode>(count);

        Span<char> chars = stackalloc char[12];
        Span<char> formattedBuffer = stackalloc char[14];
        for (int n = 0; n < count; n++)
        {
            for (int i = 0; i < 12; i++)
            {
                chars[i] = BackupAlphabet[RandomNumberGenerator.GetInt32(BackupAlphabet.Length)];
            }

            chars[..4].CopyTo(formattedBuffer[..4]);
            formattedBuffer[4] = '-';
            chars.Slice(4, 4).CopyTo(formattedBuffer.Slice(5, 4));
            formattedBuffer[9] = '-';
            chars.Slice(8, 4).CopyTo(formattedBuffer.Slice(10, 4));

            var formatted = new string(formattedBuffer);
            var digest = ComputeDomainSeparatedHmacHex(version, BackupCodePurpose, chars);
            results.Add(new GeneratedBackupCode(formatted, digest, version));
        }

        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(chars));
        CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(formattedBuffer));
        // Stryker restore all
        return results;
    }

    /// <inheritdoc />
    public string ComputeBackupCodeHmac(ReadOnlySpan<char> rawBackupCode, int? pepperVersion = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var normalized = NormalizeAlphanumericUpper(rawBackupCode);
        if (normalized.Length == 0)
        {
            return DummyZeroDigest;
        }

        int resolvedVersion = ResolvePepperVersion(pepperVersion);
        return ComputeDomainSeparatedHmacHex(resolvedVersion, BackupCodePurpose, normalized);
    }

    /// <inheritdoc />
    public bool VerifyBackupCode(
        ReadOnlySpan<char> rawBackupCode,
        ReadOnlySpan<char> expectedHexDigest,
        int? pepperVersion = null)
    {
        var normalized = NormalizeAlphanumericUpper(rawBackupCode);
        if (normalized.Length == 0)
        {
            _ = VerifyHmac(BackupCodePurpose, "000000000000", DummyZeroDigest, null);
            return false;
        }

        return VerifyHmac(BackupCodePurpose, normalized, expectedHexDigest, pepperVersion);
    }

    /// <inheritdoc />
    public IssuedServiceCredential IssueServiceCredential(string prefixTag = "sk_live")
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(prefixTag))
        {
            throw new ArgumentException("Prefix tag cannot be null or whitespace.", nameof(prefixTag));
        }

        var cleanTag = prefixTag.Trim().Trim('_');
        if (!IsValidPrefixTag(cleanTag))
        {
            throw new ArgumentException("Prefix tag may contain only ASCII letters, digits, and single internal underscores.", nameof(prefixTag));
        }

        int version = _activePepperVersion;
        Span<char> randomId = stackalloc char[8];
        for (int i = 0; i < 8; i++)
        {
            randomId[i] = PrefixIdAlphabet[RandomNumberGenerator.GetInt32(PrefixIdAlphabet.Length)];
        }

        var keyPrefix = string.Concat(cleanTag, "_", randomId);

        Span<byte> secretBytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(secretBytes);
        try
        {
            var encodedSecret = Convert.ToBase64String(secretBytes)
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');

            var fullCredential = string.Concat(keyPrefix, "_", encodedSecret);
            var digest = ComputeDomainSeparatedHmacHex(version, ServiceCredentialPurpose, fullCredential);
            return new IssuedServiceCredential(fullCredential, keyPrefix, digest, version);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public string ComputeServiceCredentialHmac(ReadOnlySpan<char> rawApiKey, int? pepperVersion = null) =>
        ComputeHmac(ServiceCredentialPurpose, rawApiKey, pepperVersion);

    /// <summary>
    /// Scrubs all server pepper keys from memory and marks this service instance as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Subsequent calls to compute or verify credentials
    /// throw <see cref="ObjectDisposedException"/>.
    /// </remarks>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (var keyBytes in _pepperRing.Values)
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    private int ResolvePepperVersion(int? requestedVersion) =>
        requestedVersion.HasValue && _pepperRing.ContainsKey(requestedVersion.Value)
            ? requestedVersion.Value
            : _activePepperVersion;

    private string ComputeDomainSeparatedHmacHex(int version, string domainPurpose, ReadOnlySpan<char> value)
    {
        var masterPepper = _pepperRing[version];
        Span<byte> salt = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(salt, version);
        var info = Encoding.UTF8.GetBytes($"{_hkdfDomainPrefix}:{domainPurpose}");

        Span<byte> subKey = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterPepper, subKey, salt, info);
            int byteCount = Encoding.UTF8.GetByteCount(value);
            var inputBytes = new byte[byteCount];
            try
            {
                Encoding.UTF8.GetBytes(value, inputBytes);
                Span<byte> mac = stackalloc byte[32];
                HMACSHA256.HashData(subKey, inputBytes, mac);
                return FormatHexLower(mac);
            }
            // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
            finally
            {
                CryptographicOperations.ZeroMemory(inputBytes);
            }
            // Stryker restore all
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(subKey);
        }
        // Stryker restore all
    }

    private static string NormalizeAlphanumericUpper(ReadOnlySpan<char> raw)
    {
        if (raw.IsEmpty)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            char ch = raw[i];
            if (char.IsAsciiLetterOrDigit(ch))
            {
                sb.Append(char.ToUpperInvariant(ch));
            }
        }

        return sb.ToString();
    }

    private static bool IsValidPrefixTag(string cleanTag)
    {
        if (cleanTag.Length == 0)
        {
            return false;
        }

        bool prevUnderscore = false;
        for (int i = 0; i < cleanTag.Length; i++)
        {
            char c = cleanTag[i];
            if (c == '_')
            {
                if (prevUnderscore)
                {
                    return false;
                }

                prevUnderscore = true;
            }
            else if (char.IsAsciiLetterOrDigit(c))
            {
                prevUnderscore = false;
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    private static string FormatHexLower(ReadOnlySpan<byte> bytes)
    {
        const string hexAlphabet = "0123456789abcdef";
        Span<char> chars = stackalloc char[bytes.Length * 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            byte b = bytes[i];
            chars[i * 2] = hexAlphabet[b >> 4];
            chars[i * 2 + 1] = hexAlphabet[b & 0x0F];
        }

        return new string(chars);
    }
}
