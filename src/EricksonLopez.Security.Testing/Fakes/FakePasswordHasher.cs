// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Fakes;

using System;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Security.Abstractions.Passwords;

/// <summary>
/// Provides a deterministic test double implementation of <see cref="IPasswordHasher"/> designed
/// for high-speed unit testing without computational PBKDF2 or Argon2id hashing overhead.
/// </summary>
/// <remarks>
/// <c>WARNING — NEVER USE IN PRODUCTION (INV-24):</c> <see cref="FakePasswordHasher"/> applies zero
/// cryptographic key stretching or salting and exists solely for fast deterministic unit tests.
/// </remarks>
public sealed class FakePasswordHasher : IPasswordHasher
{
    private const string Prefix = "$fake_test_hash$";
    private const int MaxPasswordLength = 256;

    /// <summary>
    /// Gets or sets a value indicating whether <see cref="NeedsRehash"/> should return <see langword="true"/>.
    /// </summary>
    public bool SimulateNeedsRehash { get; set; }

    /// <summary>
    /// Gets the simulated password hash algorithm.
    /// </summary>
    public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Pbkdf2HmacSha512;

    /// <inheritdoc />
    public string HashPassword(ReadOnlySpan<char> password)
    {
        if (password.IsEmpty)
        {
            throw new ArgumentException("Password cannot be empty.", nameof(password));
        }

        if (password.Length > MaxPasswordLength)
        {
            throw new ArgumentOutOfRangeException(nameof(password), "Password length cannot exceed 256 characters.");
        }

        return $"{Prefix}{new string(password)}";
    }

    /// <inheritdoc />
    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        if (password.IsEmpty ||
            password.Length > MaxPasswordLength ||
            string.IsNullOrWhiteSpace(hashedPassword) ||
            !hashedPassword.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return PasswordVerificationResult.Failed;
        }

        var expectedPlaintext = hashedPassword[Prefix.Length..];
        var actualBytes = Encoding.UTF8.GetBytes(password.ToArray());
        var expectedBytes = Encoding.UTF8.GetBytes(expectedPlaintext);
        var matches = CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);

        if (!matches)
        {
            return PasswordVerificationResult.Failed;
        }

        return SimulateNeedsRehash ? PasswordVerificationResult.SuccessRehashNeeded : PasswordVerificationResult.Success;
    }

    /// <inheritdoc />
    public bool NeedsRehash(string hashedPassword) =>
        SimulateNeedsRehash ||
        string.IsNullOrWhiteSpace(hashedPassword) ||
        !hashedPassword.StartsWith(Prefix, StringComparison.Ordinal);
}
