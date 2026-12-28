// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.Tokens;

using System;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;
using Xunit;

public sealed class ServiceCredentialEvaluatorTests
{
    private sealed class MutableTimeProvider : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 11, 21, 16, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    private static VersionedCredentialHmacService CreateHmacService()
    {
        var options = new VersionedCredentialHmacOptions();
        var key1 = new byte[32];
        var key2 = new byte[32];
        key1[0] = 0x11;
        key2[0] = 0x22;
        options.PepperKeys[1] = key1;
        options.PepperKeys[2] = key2;
        options.ActivePepperVersion = 2;
        return new VersionedCredentialHmacService(options);
    }

    [Fact]
    public void Constructor_NullHmacService_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>("hmacService", () => new ServiceCredentialEvaluator(null!));
    }

    [Theory]
    [InlineData("ohk_live_A1b2C3d4_0123456789abcdef_WITH_UNDERSCORE_3456789012", "ohk_live_A1b2C3d4")]
    [InlineData("sk_test_99887766_abcdefghijklmnopqrstuvwxyz0123456789-_ABCD", "sk_test_99887766")]
    [InlineData("ek_prod_AbCdEf12_abcdefghijklmnopqrstuvwxyz0123456789", "ek_prod_AbCdEf12")]
    [InlineData("api_dev_AbCdEf12_abcdefghijklmnopqrstuvwxyz0123456789", "api_dev_AbCdEf12")]
    [InlineData("m2m_stg_AbCdEf12_abcdefghijklmnopqrstuvwxyz0123456789", "m2m_stg_AbCdEf12")]
    [InlineData("app_sandbox_AbCdEf12_abcdefghijklmnopqrstuvwxyz0123456789", "app_sandbox_AbCdEf12")]
    [InlineData("sk_A1b2C3d4_0123456789_secret_with_underscores_abcdef", "sk_A1b2C3d4")]
    public void TryExtractKeyPrefix_ValidTwoAndThreeSegmentKeysWithEmbeddedUnderscores_ExtractsExactPrefix(string raw, string expectedPrefix)
    {
        using var hmac = CreateHmacService();
        var evaluator = new ServiceCredentialEvaluator(hmac);

        evaluator.TryExtractKeyPrefix(raw, out var prefix).Should().BeTrue();
        prefix.Should().Be(expectedPrefix);
    }

    [Theory]
    [InlineData("")]
    [InlineData("short_key")]
    [InlineData("a_12345678_0123456789abcdefghijklmnopqrstuvwxyz")] // first segment < 2 chars
    [InlineData("bad!_live_12345678_0123456789abcdefghijklmnopqrstuvwxyz")] // invalid char in first segment
    [InlineData("ohk__12345678_0123456789abcdefghijklmnopqrstuvwxyz012345")] // empty second segment
    [InlineData("ohk_l!ve_12345678_0123456789abcdefghijklmnopqrstuvwxyz")] // invalid second segment
    [InlineData("ohk_live_123_0123456789abcdefghijklmnopqrstuvwxyz0123456789")] // id != 8 chars
    [InlineData("sk_12345678_invalid$char$in$secret$0123456789abcdef")] // invalid secret char
    [InlineData("sk_12345678_0123456789012345678901234567890123456789012345678901234567890123456789")] // secret > 64 chars
    public void TryExtractKeyPrefix_MalformedKeys_ReturnsFalse(string raw)
    {
        using var hmac = CreateHmacService();
        var evaluator = new ServiceCredentialEvaluator(hmac);

        evaluator.TryExtractKeyPrefix(raw, out var prefix).Should().BeFalse();
        prefix.Should().BeEmpty();
    }

    [Fact]
    public void Evaluate_ProofOfPossessionGraceWindowRevocationAndCidrAllowlist_EnforcedInStrictOrder()
    {
        using var hmac = CreateHmacService();
        var clock = new MutableTimeProvider();
        var evaluator = new ServiceCredentialEvaluator(hmac, clock);

        // Issue key using historical pepper v1 to verify cross-version rotation support
        var rawKey = "ohk_live_Ab12Cd34_0123456789abcdefghijklmnopqrstuvwxyzABCD_12";
        var v1Hmac = hmac.ComputeServiceCredentialHmac(rawKey, pepperVersion: 1);

        var record = new ServiceCredentialRecord(
            CredentialId: "cred-10",
            PrincipalId: "sp-10",
            KeyPrefix: "ohk_live_Ab12Cd34",
            SecretHmacHex: v1Hmac,
            PepperVersion: 1,
            ExpiresAtUtc: clock.UtcNow.AddDays(90),
            GraceUntilUtc: clock.UtcNow.AddHours(24),
            IsRevoked: false,
            AllowedCidrs: ["198.51.100.0/24", "2001:db8:10::/48"]);

        // 1. Valid key + valid IPv4 + within grace window
        var okResult = evaluator.Evaluate(rawKey, record, "198.51.100.42");
        okResult.IsSuccess.Should().BeTrue();
        okResult.Value.CredentialId.Should().Be("cred-10");

        // 2. Valid key + valid IPv6
        evaluator.Evaluate(rawKey, record, "2001:db8:10::1").IsSuccess.Should().BeTrue();

        // 3. Invalid format
        evaluator.Evaluate("malformed", record, "198.51.100.42").Error.Code.Should().Be("Security.InvalidToken");

        // 4. Null candidate (lookup miss)
        evaluator.Evaluate(rawKey, null, "198.51.100.42").Error.Code.Should().Be("Security.InvalidToken");

        // 5. Wrong secret on revoked credential MUST return InvalidToken (not TokenRevoked!) to defeat status oracle
        var revokedRecord = record with { IsRevoked = true };
        var wrongKey = "ohk_live_Ab12Cd34_9999999999abcdefghijklmnopqrstuvwxyzABCD_12";
        evaluator.Evaluate(wrongKey, revokedRecord, "198.51.100.42").Error.Code.Should().Be("Security.InvalidToken");

        // 6. Correct secret on revoked credential -> TokenRevoked
        evaluator.Evaluate(rawKey, revokedRecord, "198.51.100.42").Error.Code.Should().Be("Security.TokenRevoked");

        // 7. Advance clock past GraceUntilUtc while ExpiresAtUtc is still 89 days away -> TokenExpired!
        clock.UtcNow = clock.UtcNow.AddHours(24);
        evaluator.Evaluate(rawKey, record, "198.51.100.42").Error.Code.Should().Be("Security.TokenExpired");

        // 8. Absolute ExpiresAtUtc elapsed without GraceUntilUtc -> TokenExpired
        var expiredAbsolute = record with { GraceUntilUtc = null, ExpiresAtUtc = clock.UtcNow };
        evaluator.Evaluate(rawKey, expiredAbsolute, "198.51.100.42").Error.Code.Should().Be("Security.TokenExpired");

        // 9. CIDR checks when credential is active (including empty CIDR list and malformed/whitespace CIDR entries)
        var activeEmptyCidrs = record with { GraceUntilUtc = clock.UtcNow.AddHours(1), AllowedCidrs = Array.Empty<string>() };
        evaluator.Evaluate(rawKey, activeEmptyCidrs, null).IsSuccess.Should().BeTrue();

        var activeWithMixedCidrs = record with
        {
            GraceUntilUtc = clock.UtcNow.AddHours(1),
            AllowedCidrs = ["   ", "not-a-valid-cidr", "198.51.100.0/24"]
        };
        evaluator.Evaluate(rawKey, activeWithMixedCidrs, "198.51.100.42").IsSuccess.Should().BeTrue();
        evaluator.Evaluate(rawKey, activeWithMixedCidrs, null).Error.Code.Should().Be("Security.ClientIpRejected");
        evaluator.Evaluate(rawKey, activeWithMixedCidrs, "not-an-ip").Error.Code.Should().Be("Security.ClientIpRejected");
        evaluator.Evaluate(rawKey, activeWithMixedCidrs, "203.0.113.99").Error.Code.Should().Be("Security.ClientIpNotAllowed");

        // 10. 3-segment candidate edge cases (short secret after 8-char ID, non-qualifier 2nd segment, and >16-char first segment)
        evaluator.TryExtractKeyPrefix("ohk_live_Ab12Cd34_" + new string('a', 25), out _).Should().BeFalse();
        evaluator.TryExtractKeyPrefix("ohk_customtag_Ab12Cd34_0123456789abcdefghijklmnopqrstuvwxyzABCD_12", out _).Should().BeFalse();
        evaluator.TryExtractKeyPrefix("abcdefghijklmnopq_live_Ab12Cd34_0123456789abcdefghijklmnopqrstuvwxyzABCD_12", out _).Should().BeFalse();
    }
}
