// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Passwords;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Cryptography.Passwords;
using EricksonLopez.Security.Diagnostics;

/// <summary>
/// Provides a PBKDF2-HMAC-SHA512 password hasher that emits hashes using the
/// <c>$legacy-pbkdf2$</c> modular crypt prefix (native) and can also verify
/// hashes in the legacy <c>$argon2id$</c> format produced by earlier versions
/// of this hasher (see ADR-024).
/// </summary>
public sealed class LegacyPbkdf2PasswordHasher : IPasswordHasher
{
    private const string ModularCryptPrefix = "$legacy-pbkdf2$";
    private const string LegacySpoofedArgon2idPrefix = "$argon2id$";

    /// <summary>
    /// Specifies the minimum allowed time cost parameter (<c>t</c>) accepted by this hasher.
    /// </summary>
    public const int MinAllowedTimeCost = 1;

    /// <summary>
    /// Specifies the maximum time-cost multiplier accepted from a stored hash during verification.
    /// Effective PBKDF2 iterations = storedTimeCost × 70,000; a cap of 10 limits
    /// computation to 700,000 PBKDF2 iterations.
    /// </summary>
    public const int MaxAllowedTimeCost = 10;

    private readonly int _memorySizeKb;
    private readonly int _iterations;
    private readonly int _parallelism;
    private readonly int _saltSizeBytes;

    /// <summary>
    /// Gets the default singleton instance configured with 64 MiB memory header, 3 time-cost iterations
    /// (effective PBKDF2 iterations: 210,000), and 4 parallelism lanes.
    /// </summary>
    public static readonly LegacyPbkdf2PasswordHasher Default = new();

    /// <inheritdoc />
    public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Pbkdf2HmacSha512;

    /// <summary>
    /// Gets a value indicating whether the underlying key derivation function is memory-hard.
    /// </summary>
    public static bool IsMemoryHard => false;

    /// <summary>
    /// Gets the cryptographic substrate name backing this hasher.
    /// </summary>
    public static string SubstrateDescription => "PBKDF2-HMAC-SHA512 (ADR-024)";

    /// <summary>
    /// Initializes a new instance of the <see cref="LegacyPbkdf2PasswordHasher"/> class.
    /// </summary>
    /// <param name="memorySizeKb">Memory cost in kibibytes stored in the hash format header (e.g. <c>m=65536</c>).</param>
    /// <param name="iterations">Time-cost iteration multiplier where effective PBKDF2 iterations equal <c>iterations × 70,000</c>.</param>
    /// <param name="parallelism">Degree of parallelism stored in the hash format header (e.g. <c>p=4</c>).</param>
    /// <param name="saltSizeBytes">The length of the generated cryptographic salt in bytes, defaulting to 16.</param>
    /// <exception cref="ArgumentOutOfRangeException">Any parameter is outside its permitted range.</exception>
    public LegacyPbkdf2PasswordHasher(
        int memorySizeKb = 65536,
        int iterations = 3,
        int parallelism = 4,
        int saltSizeBytes = 16)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, MinAllowedTimeCost);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(iterations, MaxAllowedTimeCost);
        ArgumentOutOfRangeException.ThrowIfLessThan(memorySizeKb, 1024);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(memorySizeKb, 65536);
        ArgumentOutOfRangeException.ThrowIfLessThan(parallelism, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(parallelism, 16);
        ArgumentOutOfRangeException.ThrowIfLessThan(saltSizeBytes, 8);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(saltSizeBytes, 64);

        _memorySizeKb = memorySizeKb;
        _iterations = iterations;
        _parallelism = parallelism;
        _saltSizeBytes = saltSizeBytes;
    }

    /// <inheritdoc />
    public string HashPassword(ReadOnlySpan<char> password)
    {
        if (password.Length > 256)
        {
            throw new ArgumentOutOfRangeException(nameof(password), "Password length cannot exceed 256 characters.");
        }

        if (!PasswordNormalization.TryNormalizeToFormC(password, out string? normalizedPassword))
        {
            throw new ArgumentException("Password contains invalid Unicode characters.", nameof(password));
        }

        using var activity = SecurityActivitySource.Instance
            .StartActivity(SecurityActivitySource.HashPasswordOperation, ActivityKind.Internal);
        activity?.SetTag(SecurityActivitySource.TagHashAlgorithm, "pbkdf2-sha512");

        long startTimestamp = Stopwatch.GetTimestamp();

        Span<byte> salt = stackalloc byte[_saltSizeBytes];
        Span<byte> derivedKey = stackalloc byte[32];
        try
        {
            RandomNumberGenerator.Fill(salt);

            Rfc2898DeriveBytes.Pbkdf2(
                password: normalizedPassword.AsSpan(),
                salt: salt,
                destination: derivedKey,
                iterations: _iterations * 70_000,
                hashAlgorithm: HashAlgorithmName.SHA512);

            string saltBase64 = Convert.ToBase64String(salt);
            string hashBase64 = Convert.ToBase64String(derivedKey);

            double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;
            SecurityMeter.LegacyPbkdf2HashingDurationMs.Record(elapsedMs);
            activity?.SetTag(SecurityActivitySource.TagResult, "success");

            return $"{ModularCryptPrefix}v=19$m={_memorySizeKb},t={_iterations},p={_parallelism}${saltBase64}${hashBase64}";
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(derivedKey);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        using var activity = SecurityActivitySource.Instance
            .StartActivity(SecurityActivitySource.VerifyPasswordOperation, ActivityKind.Internal);
        var result = VerifyPasswordCore(password, hashedPassword);

        string algoTag = hashedPassword?.StartsWith(LegacySpoofedArgon2idPrefix, StringComparison.Ordinal) == true
            ? "argon2id"
            : "legacy-pbkdf2";

        string resultTag = result switch
        {
            PasswordVerificationResult.Success => "success",
            PasswordVerificationResult.SuccessRehashNeeded => "rehash_needed",
            _ => "failure"
        };

        SecurityMeter.PasswordVerificationsTotal.Add(
            1,
            new KeyValuePair<string, object?>(SecurityActivitySource.TagResult, resultTag),
            new KeyValuePair<string, object?>(SecurityActivitySource.TagHashAlgorithm, algoTag));
        activity?.SetTag(SecurityActivitySource.TagResult, resultTag);

        return result;
    }

    private PasswordVerificationResult VerifyPasswordCore(ReadOnlySpan<char> password, string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(hashedPassword) || password.Length > 256 || hashedPassword.Length > 512)
        {
            return PasswordVerificationResult.Failed;
        }

        if (!PasswordNormalization.TryNormalizeToFormC(password, out string? normalizedPassword))
        {
            Span<byte> dummy1 = stackalloc byte[32];
            Span<byte> dummy2 = stackalloc byte[32];
            CryptographicOperations.FixedTimeEquals(dummy1, dummy2);
            return PasswordVerificationResult.Failed;
        }

        bool isNativeFormat = hashedPassword.StartsWith(ModularCryptPrefix, StringComparison.Ordinal);
        bool isSpoofedFormat = hashedPassword.StartsWith(LegacySpoofedArgon2idPrefix, StringComparison.Ordinal);

        if (!isNativeFormat && !isSpoofedFormat)
        {
            return PasswordVerificationResult.Failed;
        }

        var parts = hashedPassword.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5)
        {
            return PasswordVerificationResult.Failed;
        }

        int storedIterations = -1;
        var paramPairs = parts[2].Split(',', StringSplitOptions.RemoveEmptyEntries);
        foreach (var pair in paramPairs)
        {
            if (pair.StartsWith("t=", StringComparison.Ordinal))
            {
                if (!int.TryParse(pair.AsSpan(2), out int parsedT) ||
                    parsedT < MinAllowedTimeCost ||
                    (parsedT > MaxAllowedTimeCost && !(isSpoofedFormat && parsedT == 120_000)))
                {
                    return PasswordVerificationResult.Failed;
                }

                storedIterations = parsedT;
            }
        }

        if (storedIterations < MinAllowedTimeCost)
        {
            return PasswordVerificationResult.Failed;
        }

        if (parts[3].Length < 8 || parts[3].Length > 128 || parts[4].Length < 16 || parts[4].Length > 128)
        {
            return PasswordVerificationResult.Failed;
        }

        Span<byte> salt = stackalloc byte[64];
        if (!Convert.TryFromBase64Chars(parts[3], salt, out int saltBytesWritten) || saltBytesWritten < 8 || saltBytesWritten > 64)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            return PasswordVerificationResult.Failed;
        }

        Span<byte> expectedHash = stackalloc byte[64];
        if (!Convert.TryFromBase64Chars(parts[4], expectedHash, out int hashBytesWritten) || hashBytesWritten < 16 || hashBytesWritten > 64)
        {
            // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(expectedHash);
            // Stryker restore all
            return PasswordVerificationResult.Failed;
        }

        int effectiveIterations = storedIterations == 120_000 ? 120_000 : storedIterations * 70_000;
        Span<byte> computedHash = stackalloc byte[hashBytesWritten];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(
                password: normalizedPassword.AsSpan(),
                salt: salt[..saltBytesWritten],
                destination: computedHash,
                iterations: effectiveIterations,
                hashAlgorithm: HashAlgorithmName.SHA512);

            bool matches = CryptographicOperations.FixedTimeEquals(computedHash, expectedHash[..hashBytesWritten]);
            if (!matches)
            {
                return PasswordVerificationResult.Failed;
            }

            return NeedsRehash(hashedPassword)
                ? PasswordVerificationResult.SuccessRehashNeeded
                : PasswordVerificationResult.Success;
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(computedHash);
            CryptographicOperations.ZeroMemory(expectedHash);
            CryptographicOperations.ZeroMemory(salt);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public bool NeedsRehash(string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(hashedPassword))
        {
            return true;
        }

        if (!hashedPassword.StartsWith(ModularCryptPrefix, StringComparison.Ordinal))
        {
            return true;
        }

        var parts = hashedPassword.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5)
        {
            return true;
        }

        var paramPairs = parts[2].Split(',', StringSplitOptions.RemoveEmptyEntries);
        int storedMemory = 0;
        int storedIterations = 0;
        int storedParallelism = 0;

        foreach (var pair in paramPairs)
        {
            if (pair.StartsWith("m=", StringComparison.Ordinal) && int.TryParse(pair.AsSpan(2), out int m))
            {
                storedMemory = m;
            }
            else if (pair.StartsWith("t=", StringComparison.Ordinal) && int.TryParse(pair.AsSpan(2), out int t))
            {
                storedIterations = t;
            }
            else if (pair.StartsWith("p=", StringComparison.Ordinal) && int.TryParse(pair.AsSpan(2), out int p))
            {
                storedParallelism = p;
            }
        }

        return storedMemory != _memorySizeKb || storedIterations != _iterations || storedParallelism != _parallelism;
    }
}
