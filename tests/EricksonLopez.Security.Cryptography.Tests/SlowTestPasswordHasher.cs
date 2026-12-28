// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests;

using System;
using System.Threading;
using EricksonLopez.Security.Abstractions.Passwords;

public sealed class SlowTestPasswordHasher : IPasswordHasher
{
    private readonly TimeSpan _delay;
    private int _activeCalls;
    private int _peakConcurrency;

    public SlowTestPasswordHasher(TimeSpan delay)
    {
        _delay = delay;
    }

    public int PeakConcurrency => Volatile.Read(ref _peakConcurrency);

    public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Argon2id;

    public string HashPassword(ReadOnlySpan<char> password)
    {
        EnterGate();
        try
        {
            Thread.Sleep(_delay);
            return $"$argon2id$v=19$hash:{password.ToString()}";
        }
        finally
        {
            ExitGate();
        }
    }

    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        EnterGate();
        try
        {
            Thread.Sleep(_delay);
            var expected = $"$argon2id$v=19$hash:{password.ToString()}";
            return string.Equals(expected, hashedPassword, StringComparison.Ordinal)
                ? PasswordVerificationResult.Success
                : PasswordVerificationResult.Failed;
        }
        finally
        {
            ExitGate();
        }
    }

    public bool NeedsRehash(string hashedPassword) => false;

    private void EnterGate()
    {
        var current = Interlocked.Increment(ref _activeCalls);
        while (true)
        {
            var observedPeak = Volatile.Read(ref _peakConcurrency);
            if (current <= observedPeak ||
                Interlocked.CompareExchange(ref _peakConcurrency, current, observedPeak) == observedPeak)
            {
                break;
            }
        }
    }

    private void ExitGate() => Interlocked.Decrement(ref _activeCalls);
}
