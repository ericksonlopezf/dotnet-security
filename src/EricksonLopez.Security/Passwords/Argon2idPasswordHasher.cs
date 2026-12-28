// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Passwords;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Diagnostics;

/// <summary>
/// Provides password hashing that produces and verifies hashes encoded in the RFC 9106 Argon2id modular crypt format
/// (<c>$argon2id$v=19$m=&lt;mem&gt;,t=&lt;iters&gt;,p=&lt;parallelism&gt;$&lt;salt&gt;$&lt;hash&gt;</c>) using unpadded Base64.
/// </summary>
public sealed class Argon2idPasswordHasher : IPasswordHasher, IDisposable
{
    private readonly EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher _underlying;

    /// <summary>
    /// Gets the default singleton instance configured with 64 MiB memory, 3 time-cost iterations, and 4 parallelism lanes.
    /// </summary>
    public static readonly Argon2idPasswordHasher Default = new();

    /// <inheritdoc />
    public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Argon2id;

    /// <summary>
    /// Gets a value indicating whether the underlying key derivation function is memory-hard.
    /// </summary>
    public static bool IsMemoryHard => true;

    /// <summary>
    /// Gets the cryptographic substrate name backing this hasher.
    /// </summary>
    public static string SubstrateDescription => "Argon2id (RFC 9106)";

    /// <summary>Specifies the minimum time-cost iterations parameter accepted in verification.</summary>
    public const int MinAllowedTimeCost = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.MinAllowedTimeCost;

    /// <summary>Specifies the maximum time-cost iterations parameter accepted in verification.</summary>
    public const int MaxAllowedTimeCost = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.MaxAllowedTimeCost;

    /// <summary>Specifies the minimum memory-cost parameter (in KiB) accepted in verification (1 MiB).</summary>
    public const int MinAllowedMemoryCost = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.MinAllowedMemoryCost;

    /// <summary>Specifies the maximum memory-cost parameter (in KiB) accepted in verification (64 MiB) to prevent memory exhaustion DoS.</summary>
    public const int MaxAllowedMemoryCost = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.DefaultMaxAllowedMemoryCost;

    /// <summary>Specifies the minimum degree of parallelism accepted in verification.</summary>
    public const int MinAllowedParallelism = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.MinAllowedParallelism;

    /// <summary>Specifies the maximum degree of parallelism accepted in verification.</summary>
    public const int MaxAllowedParallelism = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.MaxAllowedParallelism;

    /// <summary>Specifies the maximum salt length in bytes accepted in verification.</summary>
    public const int MaxSaltBytes = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.MaxSaltBytes;

    /// <summary>Specifies the maximum derived tag length in bytes accepted in verification.</summary>
    public const int MaxHashBytes = EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher.MaxHashBytes;

    /// <summary>
    /// Initializes a new instance of the <see cref="Argon2idPasswordHasher"/> class with the specified cost parameters.
    /// </summary>
    /// <param name="memorySizeKb">The memory cost in kibibytes (KiB). Must be between 1024 and 65536.</param>
    /// <param name="iterations">The time cost in iterations. Must be between 1 and 10.</param>
    /// <param name="parallelism">The degree of parallelism. Must be between 1 and 16.</param>
    /// <param name="saltSizeBytes">The size of the random salt in bytes. Must be between 8 and 64.</param>
    /// <exception cref="ArgumentOutOfRangeException">Any parameter is outside its permitted range.</exception>
    public Argon2idPasswordHasher(
        int memorySizeKb = 65536,
        int iterations = 3,
        int parallelism = 4,
        int saltSizeBytes = 16)
    {
        _underlying = new EricksonLopez.Security.Cryptography.Passwords.Argon2idPasswordHasher(
            memorySizeKb: memorySizeKb,
            iterations: iterations,
            parallelism: parallelism,
            saltSizeBytes: saltSizeBytes,
            maxAllowedMemoryCost: MaxAllowedMemoryCost);
    }

    /// <inheritdoc />
    public string HashPassword(ReadOnlySpan<char> password)
    {
        using var activity = SecurityActivitySource.Instance
            .StartActivity(SecurityActivitySource.HashPasswordOperation, ActivityKind.Internal);
        activity?.SetTag(SecurityActivitySource.TagHashAlgorithm, "argon2id");

        long startTimestamp = Stopwatch.GetTimestamp();
        string hash = _underlying.HashPassword(password);
        double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;

        SecurityMeter.Argon2idHashingDurationMs.Record(elapsedMs);
        activity?.SetTag(SecurityActivitySource.TagResult, "success");

        return hash;
    }

    /// <inheritdoc />
    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        using var activity = SecurityActivitySource.Instance
            .StartActivity(SecurityActivitySource.VerifyPasswordOperation, ActivityKind.Internal);
        activity?.SetTag(SecurityActivitySource.TagHashAlgorithm, "argon2id");

        var result = _underlying.VerifyPassword(password, hashedPassword);
        if (result == PasswordVerificationResult.Failed &&
            hashedPassword is not null &&
            hashedPassword.StartsWith("$argon2id$v=19$m=65536,t=120000,p=4$", StringComparison.Ordinal))
        {
            var legacyResult = LegacyPbkdf2PasswordHasher.Default.VerifyPassword(password, hashedPassword);
            if (legacyResult is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded)
            {
                result = PasswordVerificationResult.SuccessRehashNeeded;
            }
        }

        string resultTag = result switch
        {
            PasswordVerificationResult.Success => "success",
            PasswordVerificationResult.SuccessRehashNeeded => "rehash_needed",
            _ => "failure"
        };

        SecurityMeter.PasswordVerificationsTotal.Add(
            1,
            new KeyValuePair<string, object?>(SecurityActivitySource.TagResult, resultTag),
            new KeyValuePair<string, object?>(SecurityActivitySource.TagHashAlgorithm, "argon2id"));
        activity?.SetTag(SecurityActivitySource.TagResult, resultTag);

        return result;
    }

    /// <inheritdoc />
    public bool NeedsRehash(string hashedPassword) => _underlying.NeedsRehash(hashedPassword);

    /// <summary>
    /// Disposes the underlying Argon2id password hasher resources.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose() => _underlying.Dispose();
}
