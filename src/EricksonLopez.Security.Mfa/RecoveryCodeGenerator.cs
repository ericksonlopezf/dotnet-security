// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

/// <summary>
/// Generates cryptographically secure, high-entropy emergency recovery backup codes and provides
/// constant-time verification and single-use consumption semantics.
/// </summary>
/// <remarks>
/// <para>
/// By default, <see cref="GenerateCodes"/> produces 16-character unambiguous Base32 codes
/// (<c>XXXX-XXXX-XXXX-XXXX</c>, 80 bits of CSPRNG entropy per code). For persistence, prefer
/// <see cref="HashCode(string, ReadOnlySpan{byte})"/> (or constructing <see cref="RecoveryCodeGenerator"/>
/// with a server-side HMAC-SHA256 pepper key) so leaked database hashes cannot be brute-forced without the server key.
/// </para>
/// </remarks>
public sealed class RecoveryCodeGenerator : IRecoveryCodeGenerator, IDisposable
{
    /// <summary>
    /// Default recovery code length in Base32 characters (80 bits of entropy).
    /// </summary>
    public const int DefaultCodeLength = 16;

    /// <summary>
    /// Minimum permitted custom recovery code length in Base32 characters (60 bits of entropy).
    /// </summary>
    public const int MinCodeLength = 12;

    /// <summary>
    /// Maximum permitted custom recovery code length in Base32 characters.
    /// </summary>
    public const int MaxCodeLength = 64;

    /// <summary>
    /// Maximum number of recovery codes generated in a single batch.
    /// </summary>
    public const int MaxBatchCount = 1000;

    private const string CodeChars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // 32-char unambiguous Base32 alphabet (5 bits/char)
    private const int MaxInputCodeLength = 256;

    private readonly byte[]? _pepperKey;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="RecoveryCodeGenerator"/> class without an instance pepper key.
    /// </summary>
    public RecoveryCodeGenerator()
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RecoveryCodeGenerator"/> class configured with a server-side HMAC-SHA256 pepper key.
    /// </summary>
    /// <param name="pepperKey">The server-side secret pepper key used for keyed HMAC-SHA256 recovery code hashing.</param>
    /// <exception cref="ArgumentException"><paramref name="pepperKey"/> is empty.</exception>
    public RecoveryCodeGenerator(ReadOnlySpan<byte> pepperKey)
    {
        if (pepperKey.IsEmpty)
        {
            throw new ArgumentException("Pepper key cannot be empty when keyed HMAC-SHA256 mode is used.", nameof(pepperKey));
        }

        _pepperKey = pepperKey.ToArray();
    }

    /// <summary>
    /// Gets a value indicating whether this instance is configured with an HMAC-SHA256 server pepper key.
    /// </summary>
    public bool IsKeyed => _pepperKey is not null;

    /// <summary>
    /// Generates a collection of unique, formatted recovery codes.
    /// </summary>
    /// <param name="count">The number of recovery codes to generate (default is 10).</param>
    /// <param name="codeLength">The length of each code before formatting (default is 16 characters / 80 bits; minimum 12).</param>
    /// <returns>An array of unique formatted recovery codes (e.g. <c>XXXX-XXXX-XXXX-XXXX</c>).</returns>
    /// <exception cref="ObjectDisposedException">The generator instance has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="count"/> is not in [1, 1000], or <paramref name="codeLength"/> is not in [12, 64].</exception>
    public string[] GenerateCodes(int count = 10, int codeLength = DefaultCodeLength)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (count <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count), "Count must be greater than zero.");
        }

        if (count > MaxBatchCount)
        {
            throw new ArgumentOutOfRangeException(nameof(count), "Count must not exceed 1000 codes per batch.");
        }

        if (codeLength < MinCodeLength)
        {
            throw new ArgumentOutOfRangeException(nameof(codeLength), "Code length must be at least 12 characters.");
        }

        if (codeLength > MaxCodeLength)
        {
            throw new ArgumentOutOfRangeException(nameof(codeLength), "Code length must not exceed 64 characters.");
        }

        var codes = new string[count];
        var seen = new HashSet<string>(count, StringComparer.Ordinal);
        var bytes = new byte[codeLength];
        var sb = new StringBuilder();

        try
        {
            var generated = 0;
            while (generated < count)
            {
                RandomNumberGenerator.Fill(bytes);
                sb.Clear();

                for (var j = 0; j < codeLength; j++)
                {
                    if (j > 0 && j % 4 == 0)
                    {
                        sb.Append('-');
                    }

                    // 256 is an exact multiple of 32 (CodeChars.Length), yielding zero modulo bias
                    var charIndex = bytes[j] & 0x1F;
                    sb.Append(CodeChars[charIndex]);
                }

                var candidate = sb.ToString();
                if (seen.Add(candidate))
                {
                    codes[generated++] = candidate;
                }
            }

            return codes;
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Computes a storage hash for a recovery code using this instance's configured HMAC-SHA256 pepper key (if keyed) or SHA-256.
    /// </summary>
    /// <param name="plaintextCode">The plaintext recovery code to hash.</param>
    /// <returns>A 64-character lowercase hexadecimal digest.</returns>
    /// <exception cref="ObjectDisposedException">The generator instance has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="plaintextCode"/> is <see langword="null"/>, empty, whitespace, or exceeds maximum length.</exception>
    public string ComputeCodeHash(string plaintextCode)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        return _pepperKey is not null
            ? HashCode(plaintextCode, _pepperKey)
            : HashCode(plaintextCode);
    }

    /// <summary>
    /// Verifies a recovery code against a stored hash in constant time using this instance's configured HMAC-SHA256 pepper key (if keyed) or SHA-256.
    /// </summary>
    /// <param name="plaintextCode">The recovery code entered by the user.</param>
    /// <param name="storedHash">The 64-character hexadecimal hash previously persisted.</param>
    /// <returns><see langword="true"/> if the recovery code matches; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">The generator instance has been disposed.</exception>
    public bool VerifyRecoveryCode(string plaintextCode, string storedHash)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        return _pepperKey is not null
            ? VerifyCode(plaintextCode, storedHash, _pepperKey)
            : VerifyCode(plaintextCode, storedHash);
    }

    /// <summary>
    /// Verifies a recovery code in constant time against all remaining stored hashes for a user and atomically removes
    /// the matched hash to enforce single-use consumption.
    /// </summary>
    /// <param name="plaintextCode">The recovery code entered by the user.</param>
    /// <param name="remainingStoredHashes">The mutable collection of unconsumed recovery code hashes for the user.</param>
    /// <returns><see langword="true"/> if the code matched and was consumed; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">The generator instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="remainingStoredHashes"/> is <see langword="null"/>.</exception>
    public bool TryConsumeRecoveryCode(string plaintextCode, ICollection<string> remainingStoredHashes)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        return _pepperKey is not null
            ? TryConsumeCode(plaintextCode, remainingStoredHashes, _pepperKey)
            : TryConsumeCode(plaintextCode, remainingStoredHashes);
    }

    /// <summary>
    /// Computes an unkeyed SHA-256 hash of the normalized recovery code for storage.
    /// Prefer <see cref="HashCode(string, ReadOnlySpan{byte})"/> with a server pepper key whenever possible.
    /// </summary>
    /// <param name="plaintextCode">The plaintext recovery code to hash.</param>
    /// <returns>A lowercase hex string of the SHA-256 hash (64 characters).</returns>
    /// <exception cref="ArgumentException"><paramref name="plaintextCode"/> is <see langword="null"/>, whitespace, or contains no alphanumeric characters.</exception>
    public static string HashCode(string plaintextCode)
    {
        Span<byte> digest = stackalloc byte[32];
        try
        {
            ComputeDigestOrThrow(plaintextCode, ReadOnlySpan<byte>.Empty, useKeyedHmac: false, digest);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    /// <summary>
    /// Computes a keyed HMAC-SHA256 digest of the normalized recovery code using a server-side pepper key.
    /// </summary>
    /// <param name="plaintextCode">The plaintext recovery code to hash.</param>
    /// <param name="pepperKey">The non-empty server-side pepper key.</param>
    /// <returns>A lowercase hex string of the HMAC-SHA256 digest (64 characters).</returns>
    /// <exception cref="ArgumentException"><paramref name="plaintextCode"/> is <see langword="null"/> or whitespace, or <paramref name="pepperKey"/> is empty.</exception>
    public static string HashCode(string plaintextCode, ReadOnlySpan<byte> pepperKey)
    {
        if (pepperKey.IsEmpty)
        {
            throw new ArgumentException("Pepper key cannot be empty when keyed HMAC-SHA256 mode is used.", nameof(pepperKey));
        }

        Span<byte> digest = stackalloc byte[32];
        try
        {
            ComputeDigestOrThrow(plaintextCode, pepperKey, useKeyedHmac: true, digest);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    /// <summary>
    /// Verifies a user-supplied recovery code against a stored SHA-256 hex hash in constant time.
    /// </summary>
    /// <param name="plaintextCode">The recovery code entered by the user.</param>
    /// <param name="storedHash">The 64-character hex SHA-256 hash previously stored via <see cref="HashCode(string)"/>.</param>
    /// <returns><see langword="true"/> if the code matches the stored hash; otherwise, <see langword="false"/>.</returns>
    public static bool VerifyCode(string plaintextCode, string storedHash) =>
        VerifyCodeCore(plaintextCode, storedHash, ReadOnlySpan<byte>.Empty, useKeyedHmac: false);

    /// <summary>
    /// Verifies a user-supplied recovery code against a stored HMAC-SHA256 hex hash in constant time using a server pepper key.
    /// </summary>
    /// <param name="plaintextCode">The recovery code entered by the user.</param>
    /// <param name="storedHash">The 64-character hex HMAC-SHA256 hash previously stored via <see cref="HashCode(string, ReadOnlySpan{byte})"/>.</param>
    /// <param name="pepperKey">The non-empty server-side pepper key.</param>
    /// <returns><see langword="true"/> if the code matches the stored hash; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="pepperKey"/> is empty.</exception>
    public static bool VerifyCode(string plaintextCode, string storedHash, ReadOnlySpan<byte> pepperKey)
    {
        if (pepperKey.IsEmpty)
        {
            throw new ArgumentException("Pepper key cannot be empty when keyed HMAC-SHA256 mode is used.", nameof(pepperKey));
        }

        return VerifyCodeCore(plaintextCode, storedHash, pepperKey, useKeyedHmac: true);
    }

    /// <summary>
    /// Evaluates a candidate recovery code against all remaining stored SHA-256 hashes in constant time and removes
    /// the matched hash so it cannot be replayed.
    /// </summary>
    /// <param name="plaintextCode">The recovery code entered by the user.</param>
    /// <param name="remainingStoredHashes">The mutable collection of unconsumed stored hashes.</param>
    /// <returns><see langword="true"/> if a matching hash was found and consumed; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="remainingStoredHashes"/> is <see langword="null"/>.</exception>
    public static bool TryConsumeCode(string plaintextCode, ICollection<string> remainingStoredHashes)
    {
        ArgumentNullException.ThrowIfNull(remainingStoredHashes);
        return TryConsumeCodeCore(plaintextCode, remainingStoredHashes, ReadOnlySpan<byte>.Empty, useKeyedHmac: false);
    }

    /// <summary>
    /// Evaluates a candidate recovery code against all remaining stored HMAC-SHA256 hashes in constant time using a server pepper key
    /// and removes the matched hash so it cannot be replayed.
    /// </summary>
    /// <param name="plaintextCode">The recovery code entered by the user.</param>
    /// <param name="remainingStoredHashes">The mutable collection of unconsumed stored hashes.</param>
    /// <param name="pepperKey">The non-empty server-side pepper key.</param>
    /// <returns><see langword="true"/> if a matching hash was found and consumed; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="remainingStoredHashes"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="pepperKey"/> is empty.</exception>
    public static bool TryConsumeCode(string plaintextCode, ICollection<string> remainingStoredHashes, ReadOnlySpan<byte> pepperKey)
    {
        ArgumentNullException.ThrowIfNull(remainingStoredHashes);
        if (pepperKey.IsEmpty)
        {
            throw new ArgumentException("Pepper key cannot be empty when keyed HMAC-SHA256 mode is used.", nameof(pepperKey));
        }

        return TryConsumeCodeCore(plaintextCode, remainingStoredHashes, pepperKey, useKeyedHmac: true);
    }

    /// <summary>
    /// Zeroes any stored HMAC pepper key material in memory and marks this instance as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _pepperKey is not null)
        {
            CryptographicOperations.ZeroMemory(_pepperKey);
        }
    }

    private static bool VerifyCodeCore(
        string plaintextCode,
        string storedHash,
        ReadOnlySpan<byte> pepperKey,
        bool useKeyedHmac)
    {
        if (string.IsNullOrWhiteSpace(plaintextCode) ||
            plaintextCode.Length > MaxInputCodeLength ||
            string.IsNullOrWhiteSpace(storedHash) ||
            storedHash.Length != 64)
        {
            return false;
        }

        Span<byte> actualDigest = stackalloc byte[32];
        Span<byte> expectedDigest = stackalloc byte[32];

        try
        {
            if (!TryComputeDigest(plaintextCode, pepperKey, useKeyedHmac, actualDigest))
            {
                return false;
            }

            var validHex = TryDecodeHexConstantTime(storedHash.AsSpan(), expectedDigest);
            var digestMatches = CryptographicOperations.FixedTimeEquals(actualDigest, expectedDigest);
            return validHex & digestMatches;
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(actualDigest);
            CryptographicOperations.ZeroMemory(expectedDigest);
        }
    }

    private static bool TryConsumeCodeCore(
        string plaintextCode,
        ICollection<string> remainingStoredHashes,
        ReadOnlySpan<byte> pepperKey,
        bool useKeyedHmac)
    {
        if (remainingStoredHashes.Count == 0 ||
            string.IsNullOrWhiteSpace(plaintextCode) ||
            plaintextCode.Length > MaxInputCodeLength)
        {
            return false;
        }

        Span<byte> actualDigest = stackalloc byte[32];
        Span<byte> candidateDigest = stackalloc byte[32];

        try
        {
            if (!TryComputeDigest(plaintextCode, pepperKey, useKeyedHmac, actualDigest))
            {
                return false;
            }

            string? matchedHash = null;
            foreach (var storedHash in remainingStoredHashes)
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(candidateDigest);
                var isValidEntry = storedHash is { Length: 64 } &&
                                   TryDecodeHexConstantTime(storedHash.AsSpan(), candidateDigest);
                var isMatch = CryptographicOperations.FixedTimeEquals(actualDigest, candidateDigest) & isValidEntry;
                if (isMatch && matchedHash is null)
                {
                    matchedHash = storedHash;
                }
            }

            return matchedHash is not null && remainingStoredHashes.Remove(matchedHash);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(actualDigest);
            CryptographicOperations.ZeroMemory(candidateDigest);
        }
    }

    private static void ComputeDigestOrThrow(
        string plaintextCode,
        ReadOnlySpan<byte> pepperKey,
        bool useKeyedHmac,
        Span<byte> destination)
    {
        if (string.IsNullOrWhiteSpace(plaintextCode))
        {
            throw new ArgumentException("Recovery code cannot be null or whitespace.", nameof(plaintextCode));
        }

        if (plaintextCode.Length > MaxInputCodeLength)
        {
            throw new ArgumentException("Recovery code exceeds the maximum allowed length.", nameof(plaintextCode));
        }

        if (!TryComputeDigest(plaintextCode, pepperKey, useKeyedHmac, destination))
        {
            throw new ArgumentException("Recovery code contains no valid characters after formatting normalization.", nameof(plaintextCode));
        }
    }

    private static bool TryComputeDigest(
        string plaintextCode,
        ReadOnlySpan<byte> pepperKey,
        bool useKeyedHmac,
        Span<byte> destination)
    {
        Span<char> normalizedChars = stackalloc char[MaxInputCodeLength];
        var normalizedLen = 0;

        for (var i = 0; i < plaintextCode.Length; i++)
        {
            var ch = plaintextCode[i];
            if (ch == '-' || char.IsWhiteSpace(ch))
            {
                continue;
            }

            normalizedChars[normalizedLen++] = char.ToUpperInvariant(ch);
        }

        if (normalizedLen == 0)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(normalizedChars));
            return false;
        }

        var maxUtf8Bytes = Encoding.UTF8.GetMaxByteCount(normalizedLen);
        var utf8Buffer = new byte[maxUtf8Bytes];

        try
        {
            var written = Encoding.UTF8.GetBytes(normalizedChars[..normalizedLen], utf8Buffer);
            var payload = utf8Buffer.AsSpan(0, written);

            if (useKeyedHmac)
            {
                HMACSHA256.HashData(pepperKey, payload, destination);
            }
            else
            {
                SHA256.HashData(payload, destination);
            }

            return true;
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(normalizedChars));
            CryptographicOperations.ZeroMemory(utf8Buffer);
        }
    }

    private static bool TryDecodeHexConstantTime(ReadOnlySpan<char> hex, Span<byte> destination)
    {
        var invalidMask = 0;
        for (var i = 0; i < 32; i++)
        {
            var hi = ParseHexNibbleConstantTime(hex[i * 2]);
            var lo = ParseHexNibbleConstantTime(hex[(i * 2) + 1]);
            invalidMask |= hi | lo;
            destination[i] = (byte)(((hi & 0x0F) << 4) | (lo & 0x0F));
        }

        return (invalidMask & ~0x0F) == 0;
    }

    private static int ParseHexNibbleConstantTime(char c)
    {
        int ch = c;
        var ge0 = ~((ch - '0') >> 31);
        var le9 = ~(('9' - ch) >> 31);
        var maskDigit = ge0 & le9;

        var upper = ch & ~0x20;
        var geA = ~((upper - 'A') >> 31);
        var leF = ~(('F' - upper) >> 31);
        var maskHexAlpha = geA & leF;

        var validMask = maskDigit | maskHexAlpha;
        var digitVal = (ch - '0') & maskDigit;
        var alphaVal = (upper - 'A' + 10) & maskHexAlpha;
        return (digitVal | alphaVal) | (~validMask & -1);
    }
}
