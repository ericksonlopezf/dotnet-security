// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa.Tests;

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

public sealed class Wave2CoverageCompletionTests
{
    [Fact]
    public async Task DelegateTotpReplayStore_SingleArgConstructor_InvokesAsyncDelegateForSyncAndAsyncCalls()
    {
        var calls = 0;
        var store = new DelegateTotpReplayStore((key, _, _) =>
        {
            calls++;
            key.Should().NotBeNullOrWhiteSpace();
            return ValueTask.FromResult(true);
        });

        var expires = DateTimeOffset.UtcNow.AddMinutes(5);
        store.TryAdd("key-sync", expires).Should().BeTrue();
        (await store.TryAddAsync("key-async", expires)).Should().BeTrue();
        calls.Should().Be(2);

        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.TryAddAsync("key-cancelled", expires, cts.Token).AsTask());
    }

    [Fact]
    public void RecoveryCodeGenerator_EdgeCases_HyphenOnlyAndOversizedInputs_AreRejectedSafely()
    {
        var validStoredHash = RecoveryCodeGenerator.HashCode("ABCD-EFGH-IJKL");
        var oversized = new string('A', 257);

        // VerifyCode with hyphen-only input (passes IsNullOrWhiteSpace, fails TryComputeDigest)
        RecoveryCodeGenerator.VerifyCode("----", validStoredHash).Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode(" - - ", validStoredHash, "pepper-secret-key"u8).Should().BeFalse();

        // TryConsumeCode with empty collection, whitespace, oversized, and hyphen-only inputs
        var emptyList = new List<string>();
        RecoveryCodeGenerator.TryConsumeCode("ABCD-EFGH-IJKL", emptyList).Should().BeFalse();

        var hashes = new List<string> { validStoredHash };
        RecoveryCodeGenerator.TryConsumeCode("   ", hashes).Should().BeFalse();
        RecoveryCodeGenerator.TryConsumeCode(oversized, hashes).Should().BeFalse();
        RecoveryCodeGenerator.TryConsumeCode("----", hashes).Should().BeFalse();
        hashes.Should().ContainSingle();

        // HashCode with oversized and hyphen-only inputs
        Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.HashCode(oversized));
        Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.HashCode("----"));
        RecoveryCodeGenerator.VerifyCode(oversized, validStoredHash).Should().BeFalse();

        // Unkeyed RecoveryCodeGenerator instance methods + Base32 > 'z' character branch
        using var unkeyedGen = new RecoveryCodeGenerator();
        var instanceHash = unkeyedGen.ComputeCodeHash("ABCD-EFGH-IJKL");
        unkeyedGen.VerifyRecoveryCode("ABCD-EFGH-IJKL", instanceHash).Should().BeTrue();
        var consumeList = new List<string> { null!, "short", instanceHash };
        unkeyedGen.TryConsumeRecoveryCode("ABCD-EFGH-IJKL", consumeList).Should().BeTrue();

        Base32Encoding.TryDecode("ab{~", out _).Should().BeFalse();
    }

    [Fact]
    public async Task TotpService_ValidationGuards_Algorithms_And_CancellationPropagation_AreCovered()
    {
        var service = new TotpService();

        // GenerateSecretKey > MaxSecretLengthBytes
        Assert.Throws<ArgumentOutOfRangeException>(() => service.GenerateSecretKey(TotpService.MaxSecretLengthBytes + 1));

        // GenerateSetupInfo with Sha256 and Sha512
        var sha256Setup = service.GenerateSetupInfo("EricksonLopez", "alice@example.com", options: new TotpOptions { Algorithm = TotpHashAlgorithm.Sha256 });
        sha256Setup.AuthenticatorUri.Should().Contain("algorithm=SHA256");

        var sha512Setup = service.GenerateSetupInfo("EricksonLopez", "alice@example.com", options: new TotpOptions { Algorithm = TotpHashAlgorithm.Sha512 });
        sha512Setup.AuthenticatorUri.Should().Contain("algorithm=SHA512");

        // Defense-in-depth ValidateOptionsOrThrow & IsValidOptions guards against corrupted/bypassed TotpOptions state
        static TotpOptions CreateMutatedOptions(string fieldName, object badValue)
        {
            var opt = new TotpOptions();
            typeof(TotpOptions).GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic)!
                .SetValue(opt, badValue);
            return opt;
        }

        var optPeriodLow = CreateMutatedOptions("_periodSeconds", 10);
        var optPeriodHigh = CreateMutatedOptions("_periodSeconds", 500);
        var optBadDigits = CreateMutatedOptions("_digits", 7);
        var optDriftLow = CreateMutatedOptions("_allowedDriftSteps", -1);
        var optDriftHigh = CreateMutatedOptions("_allowedDriftSteps", 99);
        var optBadAlg = CreateMutatedOptions("_algorithm", (TotpHashAlgorithm)999);

        foreach (var badOpt in new[] { optPeriodLow, optPeriodHigh, optBadDigits, optDriftLow, optDriftHigh, optBadAlg })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => service.GenerateSetupInfo("Issuer", "Acct", options: badOpt));
        }

        // ComputeHotpCode invalid digits and invalid algorithm
        var rawKey = service.GenerateSecretKey();
        Assert.Throws<ArgumentOutOfRangeException>(() => TotpService.ComputeHotpCode(rawKey, 1, digits: 7));
        Assert.Throws<ArgumentOutOfRangeException>(() => TotpService.ComputeHotpCode(rawKey, 1, digits: 6, algorithm: (TotpHashAlgorithm)999));

        // VerifyCode & VerifyCodeAsync invalid options & non-digit 6-char code
        var secretBase32 = Base32Encoding.ToBase32String(rawKey);
        var now = DateTimeOffset.UtcNow;
        var validCode = service.ComputeCode(secretBase32, now);

        foreach (var badOpt in new[] { optPeriodLow, optPeriodHigh, optBadDigits, optDriftLow, optDriftHigh, optBadAlg })
        {
            service.VerifyCode(secretBase32, validCode, now, badOpt).Should().BeFalse();
            (await service.VerifyCodeAsync(secretBase32, validCode, now, badOpt)).Should().BeFalse();
        }

        service.VerifyCode(secretBase32, "12A456", now).Should().BeFalse();

        // VerifyCodeAsync pre-cancelled token
        using var preCancelled = new CancellationTokenSource();
        await preCancelled.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            service.VerifyCodeAsync(secretBase32, validCode, now, cancellationToken: preCancelled.Token).AsTask());

        // VerifyCodeAsync when replay store throws OperationCanceledException while token is cancelled (rethrows) vs uncancelled (returns false)
        using var storeCts = new CancellationTokenSource();
        var cancellingStore = new DelegateTotpReplayStore((_, _, ct) =>
        {
            storeCts.Cancel();
            throw new OperationCanceledException(ct);
        });
        var serviceWithCancellingStore = new TotpService(replayStore: cancellingStore);
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            serviceWithCancellingStore.VerifyCodeAsync(secretBase32, validCode, now, cancellationToken: storeCts.Token).AsTask());

        var unexpectedOceStore = new DelegateTotpReplayStore((_, _, _) => throw new OperationCanceledException());
        var serviceWithUnexpectedOce = new TotpService(replayStore: unexpectedOceStore);
        (await serviceWithUnexpectedOce.VerifyCodeAsync(secretBase32, validCode, now, cancellationToken: CancellationToken.None)).Should().BeFalse();
    }
}
