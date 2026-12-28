// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Passwords;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Cryptography.Passwords;

/// <summary>
/// Provides a composite password hasher and verifier that inspects modular crypt hash prefixes,
/// delegates verification strictly to the matching algorithm engine without cross-KDF amplification,
/// performs constant-cost dummy verification for unrecognized prefixes, and signals transparent rehashing.
/// </summary>
public sealed class CompositePasswordHasher : IPasswordHasher, ISimplePasswordHasher
{
    private readonly IPasswordHasher _primaryHasher;
    private readonly Dictionary<string, IPasswordHasher> _registeredHashers = new(StringComparer.OrdinalIgnoreCase);
    private string? _dummyPrimaryHash;

    /// <inheritdoc />
    public PasswordHashAlgorithm Algorithm => _primaryHasher.Algorithm;

    /// <summary>
    /// Initializes a new instance of the <see cref="CompositePasswordHasher"/> class.
    /// </summary>
    /// <param name="primaryHasher">The primary password hasher for new hash generation.</param>
    /// <param name="additionalHashers">The optional collection of legacy or additional password hashers.</param>
    public CompositePasswordHasher(
        IPasswordHasher? primaryHasher = null,
        IEnumerable<IPasswordHasher>? additionalHashers = null)
    {
        _primaryHasher = primaryHasher ?? Pbkdf2PasswordHasher.Default;
        RegisterHasher(_primaryHasher);

        if (additionalHashers is not null)
        {
            foreach (var hasher in additionalHashers)
            {
                RegisterHasher(hasher);
            }
        }

        if (!_registeredHashers.ContainsKey("$pbkdf2-sha512$"))
        {
            RegisterHasher(Pbkdf2PasswordHasher.Default);
        }

        if (!_registeredHashers.ContainsKey("$argon2id$"))
        {
            RegisterHasher(Argon2idPasswordHasher.Default);
        }

        if (!_registeredHashers.ContainsKey("$legacy-pbkdf2$"))
        {
            RegisterHasher(LegacyPbkdf2PasswordHasher.Default);
        }
    }

    private void RegisterHasher(IPasswordHasher hasher)
    {
        if (hasher.Algorithm == PasswordHashAlgorithm.BCrypt)
        {
            _registeredHashers["$2a$"] = hasher;
            _registeredHashers["$2b$"] = hasher;
            _registeredHashers["$2y$"] = hasher;
        }
        else if (hasher is LegacyPbkdf2PasswordHasher)
        {
            _registeredHashers["$legacy-pbkdf2$"] = hasher;
        }
        else if (hasher.Algorithm == PasswordHashAlgorithm.Argon2id)
        {
            _registeredHashers["$argon2id$"] = hasher;
        }
        else
        {
            var prefix = hasher.Algorithm switch
            {
                PasswordHashAlgorithm.Pbkdf2HmacSha512 => "$pbkdf2-sha512$",
                _ => $"${hasher.Algorithm.ToString().ToLowerInvariant()}$"
            };

            _registeredHashers[prefix] = hasher;
        }
    }

    /// <inheritdoc />
    public string HashPassword(ReadOnlySpan<char> password) => _primaryHasher.HashPassword(password);

    /// <inheritdoc />
    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(hashedPassword) || password.Length > 256 || hashedPassword.Length > 512)
        {
            return PasswordVerificationResult.Failed;
        }

        string lookupHash = hashedPassword;
        if (hashedPassword.StartsWith("$2y$", StringComparison.OrdinalIgnoreCase) ||
            hashedPassword.StartsWith("$2b$", StringComparison.OrdinalIgnoreCase))
        {
            lookupHash = string.Concat("$2a$", hashedPassword.AsSpan(4));
        }

        if (hashedPassword.StartsWith("PBKDF2.V1$", StringComparison.OrdinalIgnoreCase))
        {
            return VerifyCrossTierPbkdf2V1(password, hashedPassword);
        }

        foreach (var (prefix, hasher) in _registeredHashers)
        {
            if (hashedPassword.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                lookupHash.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                var targetHash = lookupHash;
                var result = hasher.VerifyPassword(password, targetHash);

                // Only attempt v1 spoofed-$argon2id$ migration when the hash carries v1 legacy markers
                // ('='-padded 32-byte Base64 digest or t=120000). Modern RFC 9106 unpadded Argon2id hashes
                // never fall through to PBKDF2, eliminating the 2x CPU amplification vector.
                if (result == PasswordVerificationResult.Failed &&
                    string.Equals(prefix, "$argon2id$", StringComparison.OrdinalIgnoreCase) &&
                    IsPotentialLegacySpoofedArgon2idHash(targetHash))
                {
                    var legacyResult = LegacyPbkdf2PasswordHasher.Default.VerifyPassword(password, targetHash);
                    if (legacyResult is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded)
                    {
                        return PasswordVerificationResult.SuccessRehashNeeded;
                    }
                }

                if (result == PasswordVerificationResult.Failed)
                {
                    return PasswordVerificationResult.Failed;
                }

                if (!ReferenceEquals(hasher, _primaryHasher) || result == PasswordVerificationResult.SuccessRehashNeeded)
                {
                    return PasswordVerificationResult.SuccessRehashNeeded;
                }

                return PasswordVerificationResult.Success;
            }
        }

        // Unrecognized hash prefix: execute constant-cost dummy verification using the primary policy
        // instead of fast-returning on prefix mismatch.
        VerifyAgainstDummyPrimaryHash(password);
        return PasswordVerificationResult.Failed;
    }

    /// <inheritdoc />
    public bool NeedsRehash(string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(hashedPassword))
        {
            return true;
        }

        return _primaryHasher.NeedsRehash(hashedPassword);
    }

    /// <inheritdoc />
    string ISimplePasswordHasher.Hash(string password) => HashPassword(password.AsSpan());

    /// <inheritdoc />
    bool ISimplePasswordHasher.Verify(string password, string hash)
    {
        var result = VerifyPassword(password.AsSpan(), hash);
        return result is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded;
    }

    /// <inheritdoc />
    bool ISimplePasswordHasher.NeedsRehash(string hash) => NeedsRehash(hash);

    private static PasswordVerificationResult VerifyCrossTierPbkdf2V1(ReadOnlySpan<char> password, string hashedPassword)
    {
        if (!PasswordNormalization.TryNormalizeToFormC(password, out string? normalizedPassword))
        {
            Span<byte> dummy1 = stackalloc byte[32];
            Span<byte> dummy2 = stackalloc byte[32];
            CryptographicOperations.FixedTimeEquals(dummy1, dummy2);
            return PasswordVerificationResult.Failed;
        }

        var parts = hashedPassword.Split('$');
        if (parts.Length != 4 || !int.TryParse(parts[1], CultureInfo.InvariantCulture, out var iters))
        {
            return PasswordVerificationResult.Failed;
        }

        if (iters is < 1000 or > 600_000 || parts[2].Length is < 8 or > 128 || parts[3].Length is < 16 or > 128)
        {
            return PasswordVerificationResult.Failed;
        }

        Span<byte> salt = stackalloc byte[96];
        Span<byte> expectedHash = stackalloc byte[96];
        try
        {
            if (!Convert.TryFromBase64Chars(parts[2].AsSpan(), salt, out int saltBytesWritten) ||
                !Convert.TryFromBase64Chars(parts[3].AsSpan(), expectedHash, out int hashBytesWritten))
            {
                return PasswordVerificationResult.Failed;
            }

            if (saltBytesWritten is < 8 or > 64 || hashBytesWritten is < 16 or > 64)
            {
                return PasswordVerificationResult.Failed;
            }

            Span<byte> derived = stackalloc byte[hashBytesWritten];
            try
            {
                Rfc2898DeriveBytes.Pbkdf2(
                    normalizedPassword.AsSpan(),
                    salt[..saltBytesWritten],
                    derived,
                    iters,
                    HashAlgorithmName.SHA512);

                if (CryptographicOperations.FixedTimeEquals(derived, expectedHash[..hashBytesWritten]))
                {
                    return PasswordVerificationResult.SuccessRehashNeeded;
                }
            }
            // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
            }
            // Stryker restore all
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or CryptographicException)
        {
            return PasswordVerificationResult.Failed;
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(expectedHash);
        }
        // Stryker restore all

        return PasswordVerificationResult.Failed;
    }

    private static bool IsPotentialLegacySpoofedArgon2idHash(string targetHash) =>
        targetHash.EndsWith('=') ||
        targetHash.Contains(",t=120000,", StringComparison.Ordinal);

    private void VerifyAgainstDummyPrimaryHash(ReadOnlySpan<char> password)
    {
        string dummyHash = LazyInitializer.EnsureInitialized(
            ref _dummyPrimaryHash,
            () =>
            {
                Span<byte> randomSecret = stackalloc byte[32];
                Span<char> hexSecret = stackalloc char[64];
                try
                {
                    const string hexAlphabet = "0123456789abcdef";
                    RandomNumberGenerator.Fill(randomSecret);
                    for (int i = 0; i < randomSecret.Length; i++)
                    {
                        byte b = randomSecret[i];
                        hexSecret[i * 2] = hexAlphabet[b >> 4];
                        hexSecret[i * 2 + 1] = hexAlphabet[b & 0x0F];
                    }

                    return _primaryHasher.HashPassword(hexSecret);
                }
                // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
                finally
                {
                    CryptographicOperations.ZeroMemory(randomSecret);
                    CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(hexSecret));
                }
                // Stryker restore all
            });

        _ = _primaryHasher.VerifyPassword(password, dummyHash);
    }
}
