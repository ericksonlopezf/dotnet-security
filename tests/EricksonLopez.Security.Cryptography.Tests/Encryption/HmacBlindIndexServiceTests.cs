// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests.Encryption;

using System;
using System.Security.Cryptography;
using AwesomeAssertions;
using EricksonLopez.Security.Cryptography.Encryption;
using Xunit;

public sealed class HmacBlindIndexServiceTests
{
    [Fact]
    public void ComputeBlindIndex_TrimsNormalizesNfcAndCaseFoldsWithoutCollapsingPunctuation_SEC010()
    {
        var masterKey = RandomNumberGenerator.GetBytes(32);
        using var sut = new HmacBlindIndexService(masterKey, "ContosoVault.PII.BlindIndex");

        var idx1 = sut.ComputeBlindIndex("alice@example.com");
        var idx2 = sut.ComputeBlindIndex("  ALICE@EXAMPLE.COM  ");
        var idxNfd = sut.ComputeBlindIndex("  e\u0301ric@example.com ");
        var idxNfc = sut.ComputeBlindIndex("\u00E9RIC@EXAMPLE.COM");

        idx1.Should().HaveLength(64);
        idx1.Should().Be(idx2);
        idxNfd.Should().Be(idxNfc);

        // Distinct hyphen/space placements MUST NOT collide ("12-34" != "1-234")
        var hyphenA = sut.ComputeBlindIndex("12-34");
        var hyphenB = sut.ComputeBlindIndex("1-234");
        var noHyphen = sut.ComputeBlindIndex("1234");
        hyphenA.Should().NotBe(hyphenB);
        hyphenA.Should().NotBe(noHyphen);
    }

    [Fact]
    public void ComputeBlindIndex_WithExplicitDomainContext_IsolatesCrossColumnIndexes_SEC010()
    {
        var masterKey = RandomNumberGenerator.GetBytes(32);
        using var sut = new HmacBlindIndexService(masterKey);

        var userEmailIdx = sut.ComputeBlindIndex("alice@example.com", "users.email");
        var leadEmailIdx = sut.ComputeBlindIndex("alice@example.com", "leads.email");
        var sameContextIdx = sut.ComputeBlindIndex("  ALICE@example.com ", "users.email");

        userEmailIdx.Should().HaveLength(64);
        userEmailIdx.Should().Be(sameContextIdx);
        userEmailIdx.Should().NotBe(leadEmailIdx);

        Assert.Throws<ArgumentException>(() => sut.ComputeBlindIndex("alice@example.com", ""));
        Assert.Throws<ArgumentException>(() => sut.ComputeBlindIndex("alice@example.com", "   "));
    }

    [Fact]
    public void Dispose_ZeroesDerivedKeyAndThrowsObjectDisposedException()
    {
        var masterKey = RandomNumberGenerator.GetBytes(32);
        var sut = new HmacBlindIndexService(masterKey);
        _ = sut.ComputeBlindIndex("value");

        sut.Dispose();
        sut.Dispose(); // idempotent

        Assert.Throws<ObjectDisposedException>(() => sut.ComputeBlindIndex("value"));
        Assert.Throws<ObjectDisposedException>(() => sut.ComputeBlindIndex("value", "users.email"));
        Assert.Throws<ObjectDisposedException>(() => sut.ComputeExactBlindIndex("value"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void ComputeBlindIndex_EmptyOrWhitespace_ReturnsEmptyString(string? input)
    {
        var masterKey = RandomNumberGenerator.GetBytes(32);
        using var sut = new HmacBlindIndexService(masterKey);

        sut.ComputeBlindIndex(input).Should().BeEmpty();
        sut.ComputeBlindIndex(input, "users.email").Should().BeEmpty();
    }

    [Fact]
    public void Constructor_InvalidKeySize_ThrowsArgumentException()
    {
        Action act = () => _ = new HmacBlindIndexService(new byte[16]);
        act.Should().Throw<ArgumentException>();
    }
}
