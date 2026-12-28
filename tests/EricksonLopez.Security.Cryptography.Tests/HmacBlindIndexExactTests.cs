// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests;

using AwesomeAssertions;
using EricksonLopez.Security.Cryptography.Encryption;
using Xunit;

public sealed class HmacBlindIndexExactTests
{
    [Fact]
    public void ComputeExactBlindIndex_NullOrWhitespace_ReturnsEmptyString()
    {
        var masterKey = new byte[32];
        masterKey[0] = 0x42;
        var service = new HmacBlindIndexService(masterKey);

        service.ComputeExactBlindIndex(null).Should().BeEmpty();
        service.ComputeExactBlindIndex("").Should().BeEmpty();
        service.ComputeExactBlindIndex("   ").Should().BeEmpty();
    }

    [Fact]
    public void ComputeExactBlindIndex_EmailAddresses_PreservesHyphensAndProducesLowercase64Hex()
    {
        var masterKey = new byte[32];
        for (int i = 0; i < masterKey.Length; i++)
        {
            masterKey[i] = (byte)(i + 1);
        }

        var emailIndexer = new HmacBlindIndexService(masterKey, "EricksonLopez.Security.PII.EmailBlindIndex");
        var otherDomainIndexer = new HmacBlindIndexService(masterKey, "EricksonLopez.Security.PII.PhoneBlindIndex");

        var hashHyphen = emailIndexer.ComputeExactBlindIndex("  john-doe@example.com  ");
        var hashNoHyphen = emailIndexer.ComputeExactBlindIndex("johndoe@example.com");
        var hashSame = emailIndexer.ComputeExactBlindIndex("john-doe@example.com");
        var hashOtherDomain = otherDomainIndexer.ComputeExactBlindIndex("john-doe@example.com");

        hashHyphen.Should().HaveLength(64);
        hashHyphen.Should().MatchRegex("^[0-9a-f]{64}$");
        hashHyphen.Should().Be(hashSame);
        hashHyphen.Should().NotBe(hashNoHyphen);
        hashHyphen.Should().NotBe(hashOtherDomain);
    }
}
