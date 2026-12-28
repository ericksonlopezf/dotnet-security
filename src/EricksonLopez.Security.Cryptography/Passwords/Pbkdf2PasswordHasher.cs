// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Passwords;

using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Randomness;

/// <summary>
/// Provides password hashing using PBKDF2 (HMAC-SHA512) per format <c>PBKDF2.V1$&lt;iterations&gt;$&lt;salt&gt;$&lt;hash&gt;</c>, compatible with Native AOT and zero dependencies.
/// </summary>
public sealed class Pbkdf2PasswordHasher : IPasswordHasher
{
    /// <summary>
    /// Defines the default number of PBKDF2 iterations (600,000) recommended by OWASP for SHA-512 password hashing.
    /// </summary>
    public const int DefaultIterations = 600_000;

    private const int MaxStoredIterations = 600_000;
    private const int SaltSizeBytes = 16;
    private const int HashSizeBytes = 32;
    private const string FormatPrefix = "PBKDF2.V1";
    private const char Delimiter = '$';

    private readonly int _iterations;
    private readonly IConstantTimeComparer _comparer;
    private readonly ICryptographicRandomNumberGenerator _random;

    /// <summary>
    /// Initializes a new instance of the <see cref="Pbkdf2PasswordHasher"/> class with default iterations (600,000).
    /// </summary>
    /// <param name="comparer">The comparer for constant-time hash verification.</param>
    /// <param name="random">The cryptographic random number generator for generating cryptographic salts.</param>
    /// <exception cref="ArgumentNullException"><paramref name="comparer"/> or <paramref name="random"/> is <see langword="null"/>.</exception>
    public Pbkdf2PasswordHasher(IConstantTimeComparer comparer, ICryptographicRandomNumberGenerator random)
        : this(comparer, random, DefaultIterations)
    {
    }

    internal Pbkdf2PasswordHasher(IConstantTimeComparer comparer, ICryptographicRandomNumberGenerator random, int iterations)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1000);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(iterations, MaxStoredIterations);

        _comparer = comparer ?? throw new ArgumentNullException(nameof(comparer));
        _random = random ?? throw new ArgumentNullException(nameof(random));
        _iterations = iterations;
    }

    /// <summary>
    /// Gets the password hashing algorithm implemented by this hasher (<see cref="PasswordHashAlgorithm.Pbkdf2HmacSha512"/>).
    /// </summary>
    public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Pbkdf2HmacSha512;

    /// <summary>
    /// Computes a cryptographically salted PBKDF2-HMAC-SHA512 password hash for the specified password.
    /// </summary>
    /// <param name="password">The plaintext password character span. Must not exceed 256 characters.</param>
    /// <returns>A standardized <c>PBKDF2.V1$&lt;iterations&gt;$&lt;salt&gt;$&lt;hash&gt;</c> password hash string.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="password"/> length exceeds 256 characters.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains invalid Unicode characters or embedded NUL characters.</exception>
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

        Span<byte> salt = stackalloc byte[SaltSizeBytes];
        Span<byte> hash = stackalloc byte[HashSizeBytes];
        try
        {
            _random.Fill(salt);
            Rfc2898DeriveBytes.Pbkdf2(normalizedPassword.AsSpan(), salt, hash, _iterations, HashAlgorithmName.SHA512);
            return $"{FormatPrefix}{Delimiter}{_iterations}{Delimiter}{Convert.ToBase64String(salt)}{Delimiter}{Convert.ToBase64String(hash)}";
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    /// <inheritdoc/>
    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(hashedPassword) || hashedPassword.Length > 512 || password.Length > 256)
        {
            return PasswordVerificationResult.Failed;
        }

        if (!PasswordNormalization.TryNormalizeToFormC(password, out string? normalizedPassword))
        {
            Span<byte> dummy1 = stackalloc byte[32];
            Span<byte> dummy2 = stackalloc byte[32];
            _comparer.FixedTimeEquals(dummy1, dummy2);
            return PasswordVerificationResult.Failed;
        }

        ReadOnlySpan<char> normalizedSpan = normalizedPassword.AsSpan();

        if (hashedPassword.StartsWith("$pbkdf2-sha512$", StringComparison.Ordinal))
        {
            return VerifyTier2Pbkdf2Format(normalizedSpan, hashedPassword);
        }

        var parts = hashedPassword.Split(Delimiter);
        if (parts.Length != 4 || parts[0] != FormatPrefix)
        {
            return PasswordVerificationResult.Failed;
        }

        if (!int.TryParse(parts[1], out var iterations) || iterations <= 0 || iterations > MaxStoredIterations)
        {
            return PasswordVerificationResult.Failed;
        }

        if (parts[2].Length < 11 || parts[2].Length > 128 || parts[3].Length < 22 || parts[3].Length > 128)
        {
            return PasswordVerificationResult.Failed;
        }

        Span<byte> salt = stackalloc byte[64];
        Span<byte> expectedHash = stackalloc byte[64];

        if (!Convert.TryFromBase64Chars(parts[2].AsSpan(), salt, out int saltBytesWritten) ||
            !Convert.TryFromBase64Chars(parts[3].AsSpan(), expectedHash, out int hashBytesWritten))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(expectedHash);
            return PasswordVerificationResult.Failed;
        }

        if (saltBytesWritten < 8 || saltBytesWritten > 64 || hashBytesWritten < 16 || hashBytesWritten > 64)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(expectedHash);
            return PasswordVerificationResult.Failed;
        }

        var actualSalt = salt[..saltBytesWritten];
        var actualExpectedHash = expectedHash[..hashBytesWritten];

        Span<byte> actualHash = stackalloc byte[hashBytesWritten];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(normalizedSpan, actualSalt, actualHash, iterations, HashAlgorithmName.SHA512);

            if (!_comparer.FixedTimeEquals(actualHash, actualExpectedHash))
            {
                return PasswordVerificationResult.Failed;
            }

            return NeedsRehash(hashedPassword)
                ? PasswordVerificationResult.SuccessRehashNeeded
                : PasswordVerificationResult.Success;
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(actualHash);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(expectedHash);
        }
    }

    private PasswordVerificationResult VerifyTier2Pbkdf2Format(ReadOnlySpan<char> password, string hashedPassword)
    {
        var parts = hashedPassword.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 4 || !parts[1].StartsWith("i=", StringComparison.Ordinal) || !parts[2].StartsWith("s=", StringComparison.Ordinal))
        {
            return PasswordVerificationResult.Failed;
        }

        if (!int.TryParse(parts[1].AsSpan(2), out int iterations) || iterations <= 0 || iterations > MaxStoredIterations)
        {
            return PasswordVerificationResult.Failed;
        }

        if (parts[2].Length < 13 || parts[2].Length > 130 || parts[3].Length < 22 || parts[3].Length > 128)
        {
            return PasswordVerificationResult.Failed;
        }

        Span<byte> salt = stackalloc byte[64];
        Span<byte> expectedHash = stackalloc byte[64];

        if (!Convert.TryFromBase64Chars(parts[2].AsSpan(2), salt, out int saltBytesWritten) ||
            !Convert.TryFromBase64Chars(parts[3].AsSpan(), expectedHash, out int hashBytesWritten))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(expectedHash);
            return PasswordVerificationResult.Failed;
        }

        if (saltBytesWritten < 8 || saltBytesWritten > 64 || hashBytesWritten < 16 || hashBytesWritten > 64)
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(expectedHash);
            return PasswordVerificationResult.Failed;
        }

        Span<byte> actualHash = stackalloc byte[hashBytesWritten];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(password, salt[..saltBytesWritten], actualHash, iterations, HashAlgorithmName.SHA512);

            if (!_comparer.FixedTimeEquals(actualHash, expectedHash[..hashBytesWritten]))
            {
                return PasswordVerificationResult.Failed;
            }

            return PasswordVerificationResult.SuccessRehashNeeded;
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(actualHash);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(expectedHash);
        }
    }

    /// <inheritdoc/>
    public bool NeedsRehash(string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(hashedPassword))
        {
            return true;
        }

        if (hashedPassword.StartsWith("$pbkdf2-sha512$", StringComparison.Ordinal))
        {
            return true;
        }

        var parts = hashedPassword.Split(Delimiter);
        if (parts.Length != 4 || parts[0] != FormatPrefix)
        {
            return true;
        }

        if (int.TryParse(parts[1], out var iterations))
        {
            return iterations < _iterations;
        }

        return true;
    }
}
