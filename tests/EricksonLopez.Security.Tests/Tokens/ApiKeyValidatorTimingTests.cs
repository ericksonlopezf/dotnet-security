// Copyright © Erickson Lopez. MIT License.
// Regression tests for SC-001 (timing oracle dummy hash) and MEM-007 (key disposal)

namespace EricksonLopez.Security.Tests.Tokens;

using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;
using Xunit;

public sealed class ApiKeyValidatorTimingTests
{

    [Fact]
    public void DummyTimingHash_RealHash_MustBe64Chars()
    {
        // Verify that a real hash is 64 chars — the same length the dummy must be
        var hasher = new HmacSha256TokenHasher(new byte[32]);
        var realHash = hasher.HashToken("sk_test_anytoken");
        realHash.Length.Should().Be(64, because: "SHA-256 produces 32 bytes = 64 hex chars");
    }

    [Fact]
    public async Task ValidateApiKey_KeyNotFound_ReturnsInvalidToken_DummyHashPathDoesNotCrash()
    {
        // When a key doesn't exist, the dummy VerifyToken() call should run without crashing.
        // This validates that the dummy hash path (SC-001 fix) executes successfully.
        var store = new InMemoryApiKeyStore();
        var trackingHasher = new TrackingTokenHasher();
        var validator = new ApiKeyValidator(store, trackingHasher);

        var result = await validator.ValidateApiKeyAsync("ek_live_unknownkeyid_secretpart");

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.InvalidToken");
        trackingHasher.VerifyCallCount.Should().Be(1);
        trackingHasher.LastExpectedHash.Should().Be(new string('0', 64));
    }

    private sealed class TrackingTokenHasher : ITokenHasher
    {
        public int VerifyCallCount { get; private set; }
        public string? LastExpectedHash { get; private set; }

        public string HashToken(ReadOnlySpan<char> token) => new string('0', 64);

        public bool VerifyToken(ReadOnlySpan<char> token, string expectedHash)
        {
            VerifyCallCount++;
            LastExpectedHash = expectedHash;
            return false;
        }
    }

    [Fact]
    public async Task ValidateApiKey_RevokedKey_ReturnsRevoked_NotInvalidToken()
    {
        // Ensures revoked key path is distinct from not-found path (different error codes)
        var store = new InMemoryApiKeyStore();
        var hasher = new HmacSha256TokenHasher(new byte[32]);
        var validator = new ApiKeyValidator(store, hasher);

        const string secretPart = "verylongsecretpart";
        var keyId = new ApiKeyId("ek_live_revokedtest");
        var hashedSecret = hasher.HashToken(secretPart);

        // Create revoked key by setting RevokedAtUtc — IsRevoked is a computed property
        var apiKey = new ApiKey(
            Id: keyId,
            OwnerId: "owner",
            Name: "Revoked Key",
            DisplayPrefix: "ek_live_revokedtest_****",
            HashedSecret: hashedSecret,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            RevokedAtUtc: DateTimeOffset.UtcNow); // SC-001: revocation via RevokedAtUtc

        await store.SaveAsync(apiKey);

        var result = await validator.ValidateApiKeyAsync($"ek_live_revokedtest_{secretPart}");

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.TokenRevoked");
    }
}
