// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests.Passwords;

using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Cryptography.Passwords;
using Xunit;

public sealed class Argon2idAndNormalizationTests
{
    [Fact]
    public void Argon2id_EmitsUnpaddedRfc9106PhcFormat_AndSignalsRehashForLegacyPaddedHashes_SEC035()
    {
        using var hasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        string hash = hasher.HashPassword("CorrectHorseBatteryStaple!");

        hash.Should().StartWith("$argon2id$v=19$m=1024,t=1,p=1$");
        string[] parts = hash.Split('$');
        parts.Should().HaveCount(6);
        parts[4].Should().NotContain("=", "RFC 9106 PHC format requires unpadded Base64 salt");
        parts[5].Should().NotContain("=", "RFC 9106 PHC format requires unpadded Base64 tag");
        hasher.NeedsRehash(hash).Should().BeFalse();
        hasher.VerifyPassword("CorrectHorseBatteryStaple!", hash).Should().Be(PasswordVerificationResult.Success);

        // Reconstruct legacy '='-padded representation of the exact same salt and tag
        string paddedSalt = PadStandardBase64(parts[4]);
        string paddedTag = PadStandardBase64(parts[5]);
        string legacyPaddedHash = $"$argon2id$v=19$m=1024,t=1,p=1${paddedSalt}${paddedTag}";

        legacyPaddedHash.Should().Contain("=");
        hasher.NeedsRehash(legacyPaddedHash).Should().BeTrue();
        hasher.VerifyPassword("CorrectHorseBatteryStaple!", legacyPaddedHash)
            .Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
    }

    [Fact]
    public void Argon2id_RejectsMalformedPhcGrammarAndNonCanonicalBase64BeforeExecution_SEC036_SEC038()
    {
        using var hasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        string valid = hasher.HashPassword("TestPassword!");
        string[] parts = valid.Split('$');
        string salt = parts[4];
        string tag = parts[5];

        // Double-$ empty segments previously accepted by StringSplitOptions.RemoveEmptyEntries
        hasher.VerifyPassword("TestPassword!", $"$$argon2id$$v=19$$m=1024,t=1,p=1$${salt}$${tag}")
            .Should().Be(PasswordVerificationResult.Failed);

        // Duplicate / reordered / leading-zero / unknown PHC parameters
        hasher.VerifyPassword("TestPassword!", $"$argon2id$v=19$m=1024,t=999999,t=1,p=1${salt}${tag}")
            .Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("TestPassword!", $"$argon2id$v=19$t=1,m=1024,p=1${salt}${tag}")
            .Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("TestPassword!", $"$argon2id$v=19$m=01024,t=1,p=1${salt}${tag}")
            .Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("TestPassword!", $"$argon2id$v=19$m=1024,t=1,p=1,x=2${salt}${tag}")
            .Should().Be(PasswordVerificationResult.Failed);

        // Embedded whitespace in Base64
        hasher.VerifyPassword("TestPassword!", $"$argon2id$v=19$m=1024,t=1,p=1$ {salt}${tag}")
            .Should().Be(PasswordVerificationResult.Failed);

        // NeedsRehash null/empty safety
        hasher.NeedsRehash(null!).Should().BeTrue();
        hasher.NeedsRehash("").Should().BeTrue();
    }

    [Fact]
    public void PasswordNormalization_Enforces1024CharCeilingAndRejectsEmbeddedNullCharacters_SEC040()
    {
        PasswordNormalization.MaxPasswordLengthChars.Should().Be(1024);

        string exact1024 = new('A', 1024);
        PasswordNormalization.TryNormalizeToFormC(exact1024, out string? norm1024).Should().BeTrue();
        norm1024.Should().HaveLength(1024);

        string over1024 = new('A', 1025);
        PasswordNormalization.TryNormalizeToFormC(over1024, out _).Should().BeFalse();

        // Embedded NUL ('\0') rejected fail-closed
        PasswordNormalization.TryNormalizeToFormC("pass\0word", out _).Should().BeFalse();

        using var hasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        Assert.Throws<ArgumentException>(() => hasher.HashPassword("pass\0word"));
        string validHash = hasher.HashPassword("password");
        hasher.VerifyPassword("pass\0word", validHash).Should().Be(PasswordVerificationResult.Failed);
    }

    [Fact]
    public async Task BoundedPasswordHasher_ConcurrentDisposeDuringInFlightExecution_NeverThrowsOnGateRelease_SEC041()
    {
        var enteredInner = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowInnerExit = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var gatedInner = new GatedInnerHasher(enteredInner, allowInnerExit);
        var bounded = new BoundedPasswordHasher(
            gatedInner,
            new BoundedPasswordHasherOptions
            {
                MaxConcurrency = 2,
                AcquireTimeout = TimeSpan.FromSeconds(5)
            });

        Task<string> inFlight = bounded.HashPasswordAsync("in-flight-secret").AsTask();
        await enteredInner.Task;

        // Dispose while worker holds semaphore slot and has not called _gate.Release() yet!
        bounded.Dispose();

        // New callers after Dispose immediately receive ObjectDisposedException
        await Assert.ThrowsAsync<ObjectDisposedException>(() => bounded.HashPasswordAsync("after-dispose").AsTask());

        // Let the in-flight worker finish and release the gate cleanly without ObjectDisposedException
        allowInnerExit.SetResult();
        string hash = await inFlight;
        hash.Should().Be("$dummy$ok");
    }

    private static string PadStandardBase64(string unpadded)
    {
        int rem = unpadded.Length % 4;
        return rem == 0 ? unpadded : unpadded.PadRight(unpadded.Length + (4 - rem), '=');
    }

    private sealed class GatedInnerHasher(TaskCompletionSource entered, TaskCompletionSource allowExit) : IPasswordHasher
    {
        public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Argon2id;

        public string HashPassword(ReadOnlySpan<char> password)
        {
            entered.TrySetResult();
            allowExit.Task.GetAwaiter().GetResult();
            return "$dummy$ok";
        }

        public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword) =>
            PasswordVerificationResult.Success;

        public bool NeedsRehash(string hashedPassword) => false;
    }
}
