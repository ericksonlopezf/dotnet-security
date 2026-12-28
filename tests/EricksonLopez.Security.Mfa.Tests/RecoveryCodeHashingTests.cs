// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa.Tests;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using AwesomeAssertions;
using Xunit;

public sealed class RecoveryCodeHashingTests : IDisposable
{
    private readonly RecoveryCodeGenerator _generator = new();

    public void Dispose() => _generator.Dispose();

    [Fact]
    public void HashCode_ReturnsExactly64LowercaseHexChars()
    {
        const string code = "ABCD-EFGH-JKLM-NPQR";
        var hash = RecoveryCodeGenerator.HashCode(code);

        hash.Length.Should().Be(64);
        hash.Should().MatchRegex("^[0-9a-f]{64}$");
    }

    [Fact]
    public void HashCode_SameCode_ProducesSameHash()
    {
        const string code = "2345-6789-ABCD-EFGH";
        var hash1 = RecoveryCodeGenerator.HashCode(code);
        var hash2 = RecoveryCodeGenerator.HashCode(code);

        hash1.Should().Be(hash2);
    }

    [Fact]
    public void HashCode_NormalizesFormattingDashesAndSpaces()
    {
        var withDashes = RecoveryCodeGenerator.HashCode("ABCD-EFGH-JKLM-NPQR");
        var withSpaces = RecoveryCodeGenerator.HashCode("abcd efgh jklm npqr");
        var raw = RecoveryCodeGenerator.HashCode("ABCDEFGHJKLMNPQR");

        withDashes.Should().Be(raw);
        withSpaces.Should().Be(raw);
    }

    [Fact]
    public void HashCode_DifferentCodes_ProduceDifferentHashes()
    {
        var hash1 = RecoveryCodeGenerator.HashCode("ABCD-EFGH-JKLM-NPQR");
        var hash2 = RecoveryCodeGenerator.HashCode("ABCD-EFGH-JKLM-NPQS");

        hash1.Should().NotBe(hash2);
    }

    [Fact]
    public void HashCode_NullOrWhitespaceOrDashesOnly_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>("plaintextCode", () => RecoveryCodeGenerator.HashCode(null!));
        Assert.Throws<ArgumentException>("plaintextCode", () => RecoveryCodeGenerator.HashCode(""));
        Assert.Throws<ArgumentException>("plaintextCode", () => RecoveryCodeGenerator.HashCode("   "));
        Assert.Throws<ArgumentException>("plaintextCode", () => RecoveryCodeGenerator.HashCode("----"));
    }

    [Fact]
    public void KeyedHmacMode_EmptyPepper_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => new RecoveryCodeGenerator(ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.HashCode("ABCD-EFGH-JKLM-NPQR", ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.VerifyCode("ABCD-EFGH-JKLM-NPQR", new string('a', 64), ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => RecoveryCodeGenerator.TryConsumeCode("ABCD-EFGH-JKLM-NPQR", new List<string>(), ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void KeyedHmacMode_ProducesDomainSeparatedMac_AndRejectsWrongPepper()
    {
        var pepperA = RandomNumberGenerator.GetBytes(32);
        var pepperB = RandomNumberGenerator.GetBytes(32);
        const string code = "2345-6789-ABCD-EFGH";

        var unpeppered = RecoveryCodeGenerator.HashCode(code);
        var macA = RecoveryCodeGenerator.HashCode(code, pepperA);
        var macB = RecoveryCodeGenerator.HashCode(code, pepperB);

        macA.Should().NotBe(unpeppered);
        macA.Should().NotBe(macB);

        RecoveryCodeGenerator.VerifyCode(code, macA, pepperA).Should().BeTrue();
        RecoveryCodeGenerator.VerifyCode(code, macA.ToUpperInvariant(), pepperA).Should().BeTrue("uppercase hex stored hash must verify in constant time");
        RecoveryCodeGenerator.VerifyCode(code, macA, pepperB).Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode(code, unpeppered, pepperA).Should().BeFalse();
    }

    [Fact]
    public void InstanceKeyedGenerator_SingleUseConsumption_And_DisposalSemantics()
    {
        var pepper = RandomNumberGenerator.GetBytes(32);
        var generator = new RecoveryCodeGenerator(pepper);
        generator.IsKeyed.Should().BeTrue();

        var codes = generator.GenerateCodes(count: 5, codeLength: 16);
        var remainingHashes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var code in codes)
        {
            remainingHashes.Add(generator.ComputeCodeHash(code));
        }

        remainingHashes.Count.Should().Be(5);
        generator.VerifyRecoveryCode(codes[2], generator.ComputeCodeHash(codes[2])).Should().BeTrue();

        // First consumption succeeds and atomically removes the hash
        generator.TryConsumeRecoveryCode(codes[2], remainingHashes).Should().BeTrue();
        remainingHashes.Count.Should().Be(4);

        // Second presentation of the consumed recovery code MUST fail (single-use enforcement)
        generator.TryConsumeRecoveryCode(codes[2], remainingHashes).Should().BeFalse();
        remainingHashes.Count.Should().Be(4);

        // Dispose scrubs pepper and rejects subsequent calls
        generator.Dispose();
        generator.Dispose(); // idempotent
        Assert.Throws<ObjectDisposedException>(() => generator.GenerateCodes());
        Assert.Throws<ObjectDisposedException>(() => generator.ComputeCodeHash(codes[0]));
        Assert.Throws<ObjectDisposedException>(() => generator.VerifyRecoveryCode(codes[0], "abcd"));
        Assert.Throws<ObjectDisposedException>(() => generator.TryConsumeRecoveryCode(codes[0], remainingHashes));
    }

    [Fact]
    public void VerifyCode_InvalidHexOrMalformedStoredHash_ReturnsFalseSafely()
    {
        const string plaintextCode = "2345-6789-ABCD-EFGH";
        var storedHash = RecoveryCodeGenerator.HashCode(plaintextCode);

        RecoveryCodeGenerator.VerifyCode(plaintextCode, storedHash).Should().BeTrue();
        RecoveryCodeGenerator.VerifyCode(plaintextCode, storedHash.ToUpperInvariant()).Should().BeTrue();
        RecoveryCodeGenerator.VerifyCode("AAAA-AAAA-AAAA-AAAA", storedHash).Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode(null!, storedHash).Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode("", storedHash).Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode(plaintextCode, null!).Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode(plaintextCode, "").Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode(plaintextCode, "short").Should().BeFalse();
        RecoveryCodeGenerator.VerifyCode(plaintextCode, new string('z', 64)).Should().BeFalse();
    }

    [Fact]
    public void VerifyCode_GeneratedCodeRoundtrip_And_UnpepperedSingleUseConsume()
    {
        var codes = _generator.GenerateCodes(5, 16);
        var hashes = Array.ConvertAll(codes, RecoveryCodeGenerator.HashCode);

        for (var i = 0; i < codes.Length; i++)
        {
            RecoveryCodeGenerator.VerifyCode(codes[i], hashes[i]).Should().BeTrue();
            for (var j = 0; j < codes.Length; j++)
            {
                if (i != j)
                {
                    RecoveryCodeGenerator.VerifyCode(codes[i], hashes[j]).Should().BeFalse();
                }
            }
        }

        var remaining = new List<string>(hashes);
        RecoveryCodeGenerator.TryConsumeCode(codes[0], remaining).Should().BeTrue();
        RecoveryCodeGenerator.TryConsumeCode(codes[0], remaining).Should().BeFalse();
        remaining.Count.Should().Be(4);
    }
}
