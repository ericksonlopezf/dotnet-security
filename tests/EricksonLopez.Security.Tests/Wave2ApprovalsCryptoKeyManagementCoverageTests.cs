// Copyright © Erickson Lopez. MIT License.

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Secrets;
using Xunit;

namespace EricksonLopez.Security.Tests;

public sealed class Wave2ApprovalsCryptoKeyManagementCoverageTests
{
    private static readonly string ValidSha256Hex = new('a', 64);

    [Fact]
    public void InMemoryMakerCheckerReplayStore_ValidationSaturationAndExpiration_PrunesAndEnforcesCapacity()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new InMemoryMakerCheckerReplayStore(maxCapacity: 2, timeProvider: clock);

        Assert.Equal(0, store.Count);
        Assert.False(store.TryConsumeGrant("", clock.GetUtcNow().AddMinutes(5)));
        Assert.False(store.TryConsumeGrant("   ", clock.GetUtcNow().AddMinutes(5)));
        Assert.False(store.TryConsumeGrant("expired-grant", clock.GetUtcNow().AddSeconds(-1)));

        // Fill capacity with two unexpired grants -> third must fail closed (no expired keys to prune)
        Assert.True(store.TryConsumeGrant("g-1", clock.GetUtcNow().AddMinutes(2)));
        Assert.True(store.TryConsumeGrant("g-2", clock.GetUtcNow().AddMinutes(3)));
        Assert.Equal(2, store.Count);
        Assert.False(store.TryConsumeGrant("g-3", clock.GetUtcNow().AddMinutes(5)));

        // Advance past both expirations -> pruning removes multiple expired entries and admits new grant
        clock.Advance(TimeSpan.FromMinutes(4));
        Assert.True(store.TryConsumeGrant("g-3", clock.GetUtcNow().AddMinutes(5)));
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public void VerifiedApprovalGrant_PositionalConstructionAndEmptyPrincipals_ExposesExpectedProperties()
    {
        var grantId = Guid.NewGuid();
        var companyId = Guid.NewGuid();
        var approverId = Guid.NewGuid();
        var actorId = Guid.NewGuid();
        var issued = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var expires = issued.AddMinutes(5);

        var grant = new VerifiedApprovalGrant(grantId, companyId, approverId, actorId, "wire:transfer", issued, expires);
        Assert.Equal(grantId, grant.GrantId);
        Assert.Equal(companyId, grant.CompanyId);
        Assert.Equal(approverId, grant.ApproverId);
        Assert.Equal(actorId, grant.ActorId);
        Assert.Equal("wire:transfer", grant.Scope);
        Assert.Equal(issued, grant.IssuedAtUtc);
        Assert.Equal(expires, grant.ExpiresAtUtc);
        Assert.Equal(actorId.ToString("N"), grant.MakerId);
        Assert.Equal(approverId.ToString("N"), grant.CheckerId);
        Assert.Equal("*", grant.TargetResourceId);
        Assert.Equal("*", grant.PayloadSha256Hex);

        var emptyPrincipals = new VerifiedApprovalGrant(grantId, Guid.Empty, Guid.Empty, Guid.Empty, "read", issued, expires);
        Assert.Equal(string.Empty, emptyPrincipals.MakerId);
        Assert.Equal(string.Empty, emptyPrincipals.CheckerId);
    }

    [Fact]
    public async Task MakerCheckerGrantValidator_IssuanceAndSyncAsyncValidation_EnforcesAllContractBranches()
    {
        Assert.Throws<ArgumentException>(() => new MakerCheckerGrantValidator(new byte[16]));

        byte[] signingKey = RandomNumberGenerator.GetBytes(32);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var validator = new MakerCheckerGrantValidator(signingKey, clock);

        Guid approver = Guid.NewGuid();
        Guid actor = Guid.NewGuid();
        Guid otherActor = Guid.NewGuid();
        Guid company = Guid.NewGuid();

        // GUID principal validation errors on resource-bound IssueGrant
        Assert.Equal("MakerChecker.InvalidApprover", validator.IssueGrant(Guid.Empty, actor, company, "pay", "res-1", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.InvalidActor", validator.IssueGrant(approver, Guid.Empty, company, "pay", "res-1", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.SelfApprovalForbidden", validator.IssueGrant(actor, actor, company, "pay", "res-1", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.InvalidCompany", validator.IssueGrant(approver, actor, Guid.Empty, "pay", "res-1", ValidSha256Hex).Error.Code);

        // String principal IssueCore errors
        Assert.Equal("MakerChecker.InvalidActor", validator.IssueGrant("", "checker-1", "pay").Error.Code);
        Assert.Equal("MakerChecker.InvalidActor", validator.IssueGrant(new string('m', 260), "checker-1", "pay").Error.Code);
        Assert.Equal("MakerChecker.InvalidApprover", validator.IssueGrant("maker-1", "bad|pipe", "pay").Error.Code);
        Assert.Equal("MakerChecker.SelfApprovalForbidden", validator.IssueGrant("maker-1", "maker-1", "pay").Error.Code);
        Assert.Equal("MakerChecker.SelfApprovalForbidden", validator.IssueGrant("maker-1", "MAKER-1", "pay").Error.Code);
        Assert.Equal("MakerChecker.InvalidScope", validator.IssueGrant("maker-1", "checker-1", "   ").Error.Code);
        Assert.Equal("MakerChecker.InvalidTargetResource", validator.IssueGrant("maker-1", "checker-1", "pay", "*", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.InvalidPayloadHash", validator.IssueGrant("maker-1", "checker-1", "pay", "res-1", "").Error.Code);
        Assert.Equal("MakerChecker.InvalidPayloadHash", validator.IssueGrant("maker-1", "checker-1", "pay", "res-1", "abcd").Error.Code);
        Assert.Equal("MakerChecker.InvalidPayloadHash", validator.IssueGrant("maker-1", "checker-1", "pay", "res-1", new string('g', 64)).Error.Code);
        Assert.Equal("MakerChecker.InvalidTtl", validator.IssueGrant("maker-1", "checker-1", "pay", TimeSpan.Zero).Error.Code);
        Assert.Equal("MakerChecker.InvalidTtl", validator.IssueGrant("maker-1", "checker-1", "pay", TimeSpan.FromMinutes(31)).Error.Code);

        // Valid resource-bound & unbound GUID tokens
        var boundToken1 = validator.IssueGrant(approver, actor, company, "pay", "res-1", ValidSha256Hex);
        Assert.True(boundToken1.IsSuccess);
        var boundToken2 = validator.IssueGrant(approver, actor, company, "pay", "res-1", ValidSha256Hex);
        Assert.True(boundToken2.IsSuccess);
        var unboundGuid1 = validator.IssueGrant(approver, actor, company, "pay");
        Assert.True(unboundGuid1.IsSuccess);
        var unboundGuid2 = validator.IssueGrant(approver, actor, company, "pay");
        Assert.True(unboundGuid2.IsSuccess);

        // Sync Validate (unbound) context errors & replay
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(unboundGuid1.Value.AsSpan(), Guid.Empty, company, "pay").Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(unboundGuid1.Value.AsSpan(), actor, Guid.Empty, "pay").Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(unboundGuid1.Value.AsSpan(), actor, company, "").Error.Code);
        Assert.Equal("MakerChecker.ActorMismatch", validator.Validate(unboundGuid1.Value.AsSpan(), otherActor, company, "pay").Error.Code);
        Assert.Equal("MakerChecker.ResourceBindingRequired", validator.Validate(unboundGuid1.Value.AsSpan(), actor, company, "pay", "res-1", ValidSha256Hex).Error.Code);

        var syncUnboundOk = validator.Validate(unboundGuid1.Value.AsSpan(), actor, company, "pay");
        Assert.True(syncUnboundOk.IsSuccess);
        var syncUnboundReplay = validator.Validate(unboundGuid1.Value.AsSpan(), actor, company, "pay");
        Assert.Equal("MakerChecker.GrantReplayed", syncUnboundReplay.Error.Code);

        // Sync Validate (resource-bound) context errors & success
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(boundToken1.Value.AsSpan(), Guid.Empty, company, "pay", "res-1", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(boundToken1.Value.AsSpan(), actor, Guid.Empty, "pay", "res-1", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(boundToken1.Value.AsSpan(), actor, company, "", "res-1", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(boundToken1.Value.AsSpan(), actor, company, "pay", "*", ValidSha256Hex).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", validator.Validate(boundToken1.Value.AsSpan(), actor, company, "pay", "res-1", "bad").Error.Code);

        var syncBoundOk = validator.Validate(boundToken1.Value.AsSpan(), actor, company, "pay", "res-1", ValidSha256Hex);
        Assert.True(syncBoundOk.IsSuccess);
        Assert.Equal("res-1", syncBoundOk.Value.TargetResourceId);

        // Async Validate (GUID unbound)
        Assert.Equal("MakerChecker.MalformedToken", (await validator.ValidateAsync("   ", actor, company, "pay")).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(unboundGuid2.Value, Guid.Empty, company, "pay")).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(unboundGuid2.Value, actor, Guid.Empty, "pay")).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(unboundGuid2.Value, actor, company, "")).Error.Code);
        // Company-scoped grant validated via string non-company overload -> CompanyMismatch
        Assert.Equal("MakerChecker.CompanyMismatch", (await validator.ValidateAsync(unboundGuid2.Value, actor.ToString("N"), "pay")).Error.Code);
        Assert.True((await validator.ValidateAsync(unboundGuid2.Value, actor, company, "pay")).IsSuccess);

        // Async Validate (GUID resource-bound)
        Assert.Equal("MakerChecker.MalformedToken", (await validator.ValidateAsync("   ", actor, company, "pay", "res-1", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(boundToken2.Value, Guid.Empty, company, "pay", "res-1", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(boundToken2.Value, actor, Guid.Empty, "pay", "res-1", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(boundToken2.Value, actor, company, "", "res-1", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(boundToken2.Value, actor, company, "pay", "*", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(boundToken2.Value, actor, company, "pay", "res-1", "bad")).Error.Code);
        Assert.True((await validator.ValidateAsync(boundToken2.Value, actor, company, "pay", "res-1", ValidSha256Hex)).IsSuccess);

        // String ValidateAsync & ValidateGrantAsync context errors, actor mismatch, and expiration
        var strToken = validator.IssueGrant("maker-alpha", "checker-beta", "pay");
        Assert.True(strToken.IsSuccess);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(strToken.Value, "", "pay")).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateAsync(strToken.Value, "maker-alpha", "")).Error.Code);
        Assert.Equal("MakerChecker.ActorMismatch", (await validator.ValidateAsync(strToken.Value, "maker-gamma", "pay")).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateGrantAsync(strToken.Value, "", "pay", "res-1", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateGrantAsync(strToken.Value, "maker-alpha", "", "res-1", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateGrantAsync(strToken.Value, "maker-alpha", "pay", "*", ValidSha256Hex)).Error.Code);
        Assert.Equal("MakerChecker.InvalidContext", (await validator.ValidateGrantAsync(strToken.Value, "maker-alpha", "pay", "res-1", "bad")).Error.Code);

        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal("MakerChecker.GrantExpired", (await validator.ValidateAsync(strToken.Value, "maker-alpha", "pay")).Error.Code);

        validator.Dispose();
        validator.Dispose();
    }

    [Fact]
    public void MakerCheckerGrantValidator_MalformedAndForgedTokens_RejectsWithSpecificErrors()
    {
        byte[] signingKey = RandomNumberGenerator.GetBytes(32);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        using var validator = new MakerCheckerGrantValidator(signingKey, clock);

        Guid approver = Guid.NewGuid();
        Guid actor = Guid.NewGuid();
        Guid company = Guid.NewGuid();
        long nowUnix = clock.GetUtcNow().ToUnixTimeSeconds();

        // Wire syntax edge cases
        Assert.Equal("MakerChecker.MalformedToken", validator.Validate("   ".AsSpan(), actor, company, "pay").Error.Code);
        Assert.Equal("MakerChecker.MalformedToken", validator.Validate("nodots".AsSpan(), actor, company, "pay").Error.Code);
        Assert.Equal("MakerChecker.MalformedToken", validator.Validate("mcg2.a.b.c".AsSpan(), actor, company, "pay").Error.Code);
        Assert.Equal("MakerChecker.UnsupportedVersion", validator.Validate("mcg1.aaaa.bbbb".AsSpan(), actor, company, "pay").Error.Code);
        Assert.Equal("MakerChecker.MalformedToken", validator.Validate("mcg2.%%%bad%%%.%%%bad%%%".AsSpan(), actor, company, "pay").Error.Code);

        string shortMacToken = $"mcg2.{CanonicalBase64Url.Encode(new byte[16])}.{CanonicalBase64Url.Encode(new byte[16])}";
        Assert.Equal("MakerChecker.InvalidSignature", validator.Validate(shortMacToken.AsSpan(), actor, company, "pay").Error.Code);

        string wrongMacToken = $"mcg2.{CanonicalBase64Url.Encode(new byte[110])}.{CanonicalBase64Url.Encode(new byte[32])}";
        Assert.Equal("MakerChecker.InvalidSignature", validator.Validate(wrongMacToken.AsSpan(), actor, company, "pay").Error.Code);

        // Validly-signed forged binary payloads hitting every deserializer & post-MAC invariant
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, new byte[20]).AsSpan(), actor, company, "pay").Error.Code);

        byte[] badVersion = BuildRawMcg2Payload(99, Guid.NewGuid(), company, approver, actor, nowUnix, nowUnix + 300, 0,
            actor.ToString("N"), approver.ToString("N"), "pay", "*", "*");
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, badVersion).AsSpan(), actor, company, "pay").Error.Code);

        byte[] badBoundByte = BuildRawMcg2Payload(2, Guid.NewGuid(), company, approver, actor, nowUnix, nowUnix + 300, 2,
            actor.ToString("N"), approver.ToString("N"), "pay", "*", "*");
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, badBoundByte).AsSpan(), actor, company, "pay").Error.Code);

        // Truncated 5th string length header (< 4 bytes left, total length >= 102)
        byte[] validBase = BuildRawMcg2Payload(2, Guid.NewGuid(), company, approver, actor, nowUnix, nowUnix + 300, 0,
            actor.ToString("N"), approver.ToString("N"), "pay", "*", "*");
        byte[] truncated5thHeader = validBase[..^3];
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, truncated5thHeader).AsSpan(), actor, company, "pay").Error.Code);

        // Out-of-bounds string byteLen (0)
        byte[] zeroLenStr = (byte[])validBase.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(zeroLenStr.AsSpan(82, 4), 0);
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, zeroLenStr).AsSpan(), actor, company, "pay").Error.Code);

        // Invalid UTF-8 bytes inside makerId segment
        byte[] invalidUtf8Payload = BuildRawMcg2PayloadBytes(2, Guid.NewGuid(), company, approver, actor, nowUnix, nowUnix + 300, 0,
            [0xFF, 0xFE, 0xFD], Encoding.UTF8.GetBytes(approver.ToString("N")), "pay"u8.ToArray(), "*"u8.ToArray(), "*"u8.ToArray());
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, invalidUtf8Payload).AsSpan(), actor, company, "pay").Error.Code);

        // Invalid field token ('|' in makerId)
        byte[] pipeInMaker = BuildRawMcg2Payload(2, Guid.NewGuid(), company, approver, actor, nowUnix, nowUnix + 300, 0,
            "bad|maker", approver.ToString("N"), "pay", "*", "*");
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, pipeInMaker).AsSpan(), actor, company, "pay").Error.Code);

        // Bound flag = 1 with wildcard '*' target resource
        byte[] boundWithWildcard = BuildRawMcg2Payload(2, Guid.NewGuid(), company, approver, actor, nowUnix, nowUnix + 300, 1,
            actor.ToString("N"), approver.ToString("N"), "pay", "*", ValidSha256Hex);
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, boundWithWildcard).AsSpan(), actor, company, "pay").Error.Code);

        // Bound flag = 0 with non-wildcard target resource
        byte[] unboundWithTarget = BuildRawMcg2Payload(2, Guid.NewGuid(), company, approver, actor, nowUnix, nowUnix + 300, 0,
            actor.ToString("N"), approver.ToString("N"), "pay", "res-1", "*");
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, unboundWithTarget).AsSpan(), actor, company, "pay").Error.Code);

        // Forged self-approval inside signed payload
        byte[] selfApproved = BuildRawMcg2Payload(2, Guid.NewGuid(), company, actor, actor, nowUnix, nowUnix + 300, 0,
            actor.ToString("N"), actor.ToString("N"), "pay", "*", "*");
        Assert.Equal("MakerChecker.SelfApprovalForbidden", validator.Validate(SignForgedMcg2(signingKey, selfApproved).AsSpan(), actor, company, "pay").Error.Code);

        // Out-of-range IssuedUnix (< DateTimeOffset.MinValue) while ExpiresUnix > nowUnix and ExpiresUnix >= IssuedUnix
        byte[] outOfRangeTimestamp = BuildRawMcg2Payload(2, Guid.NewGuid(), company, approver, actor, -99_999_999_999_999L, nowUnix + 300, 0,
            actor.ToString("N"), approver.ToString("N"), "pay", "*", "*");
        Assert.Equal("MakerChecker.MalformedPayload", validator.Validate(SignForgedMcg2(signingKey, outOfRangeTimestamp).AsSpan(), actor, company, "pay").Error.Code);
    }

    [Fact]
    public void CoreAeadEnginesAndEnvelopeSerializer_OverlapOversizedAndInvalidInputs_EnforcesGuards()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] shortKey = [1, 2, 3];
        byte[] buf = new byte[80];

        // AesGcmEncryptionEngine PurgeCurrentThreadCache on fresh thread (null slot -> populated slot)
        Exception? threadEx = null;
        var thread = new Thread(() =>
        {
            try
            {
                AesGcmEncryptionEngine.PurgeCurrentThreadCache();
                var enc = AesGcmEncryptionEngine.Shared.Encrypt("hello"u8, key);
                Assert.True(enc.IsSuccess);
                AesGcmEncryptionEngine.PurgeCurrentThreadCache();
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });
        thread.Start();
        thread.Join();
        Assert.Null(threadEx);

        // AesGcmEncryptionEngine buffer aliasing overlap guards
        Assert.Equal("Security.PolicyViolation", AesGcmEncryptionEngine.Shared.Encrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(30, 4), buf.AsSpan(6, 16), "aad"u8).Error.Code);
        Assert.Equal("Security.PolicyViolation", AesGcmEncryptionEngine.Shared.Encrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(20, 4), buf.AsSpan(22, 16), "aad"u8).Error.Code);
        Assert.Equal("Security.PolicyViolation", AesGcmEncryptionEngine.Shared.Encrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(40, 4), buf.AsSpan(12, 16), buf.AsSpan(42, 4)).Error.Code);
        Assert.Equal("Security.PolicyViolation", AesGcmEncryptionEngine.Shared.Decrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(20, 16), "aad"u8, buf.AsSpan(4, 4), out _).Error.Code);

        // ChaCha20Poly1305EncryptionEngine buffer aliasing overlap guards
        if (ChaCha20Poly1305EncryptionEngine.IsSupported)
        {
            Assert.Equal("Security.PolicyViolation", ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(
                "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(20, 4), buf.AsSpan(22, 16), "aad"u8).Error.Code);
            Assert.Equal("Security.PolicyViolation", ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(
                "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(40, 4), buf.AsSpan(12, 16), buf.AsSpan(42, 4)).Error.Code);
            Assert.Equal("Security.PolicyViolation", ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(
                "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(20, 16), "aad"u8, buf.AsSpan(4, 4), out _).Error.Code);
        }

        // HkdfAesGcmEncryptionEngine buffer aliasing & oversized / error propagation branches
        var hkdf = HkdfAesGcmEncryptionEngine.Shared;
        Assert.Equal("Security.PolicyViolation", hkdf.Encrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(30, 4), buf.AsSpan(6, 16), "aad"u8).Error.Code);
        Assert.Equal("Security.PolicyViolation", hkdf.Encrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(20, 4), buf.AsSpan(22, 16), "aad"u8).Error.Code);
        Assert.Equal("Security.PolicyViolation", hkdf.Encrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(40, 4), buf.AsSpan(12, 16), buf.AsSpan(42, 4)).Error.Code);
        Assert.Equal("Security.PolicyViolation", hkdf.Decrypt(
            "abcd"u8, key, buf.AsSpan(0, 12), buf.AsSpan(20, 16), "aad"u8, buf.AsSpan(4, 4), out _).Error.Code);

        Assert.Equal("Security.InvalidKey", hkdf.EncryptWithAssociatedData("hello"u8, shortKey, "aad"u8).Error.Code);
        Assert.Equal("Security.AssociatedDataMismatch", hkdf.DecryptWithAssociatedData(new byte[32], key, ReadOnlySpan<byte>.Empty).Error.Code);
        Assert.Equal("Security.InvalidKey", hkdf.EncryptStringWithAssociatedData("hello", shortKey, "aad"u8).Error.Code);

        var validEncStr = hkdf.EncryptStringWithAssociatedData("hello", key, "ctx-1");
        Assert.True(validEncStr.IsSuccess);
        Assert.Equal("Security.AssociatedDataMismatch", hkdf.DecryptStringWithAssociatedData(validEncStr.Value, key, ReadOnlySpan<byte>.Empty).Error.Code);
        Assert.Equal("Security.AssociatedDataMismatch", hkdf.DecryptStringWithAssociatedData(validEncStr.Value, key, "   ").Error.Code);

        int oversizedPlain = HkdfAesGcmEncryptionEngine.MaxRecommendedPayloadBytes + 1;
        int oversizedPacked = 12 + 16 + oversizedPlain;
        byte[] rented = ArrayPool<byte>.Shared.Rent(oversizedPacked + 16);
        try
        {
            Assert.Equal("Security.PayloadTooLarge", hkdf.EncryptWithAssociatedData(rented.AsSpan(0, oversizedPlain), key, "aad"u8).Error.Code);
            Assert.Equal("Security.PayloadTooLarge", hkdf.DecryptWithAssociatedData(rented.AsSpan(0, oversizedPacked), key, "aad"u8).Error.Code);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }

        // BinarySecurityEnvelopeSerializer edge cases
        var serializer = BinarySecurityEnvelopeSerializer.Shared;
        var baseEnvelope = new SecurityEnvelope(1, AeadAlgorithm.Aes256Gcm, new KeyIdentifier("valid-kid"), KeyVersion.Initial, new byte[12], new byte[16], new byte[] { 1, 2 });

        Assert.Throws<InvalidOperationException>(() => serializer.Serialize(baseEnvelope with { KeyId = default }));
        Assert.False(serializer.TrySerialize(baseEnvelope with { KeyId = new KeyIdentifier(new string(['k', '\uD800'])) }, new byte[128], out _));
        Assert.False(serializer.TrySerialize(baseEnvelope with { KeyId = new KeyIdentifier(new string('k', 70_000)) }, new byte[80_000], out _));

        byte[] serializedSlashKid = serializer.Serialize(baseEnvelope with { KeyId = new KeyIdentifier("bad/kid") });
        Assert.Equal("Security.InvalidCiphertext", serializer.Deserialize(serializedSlashKid).Error.Code);
    }

    [Fact]
    public async Task KeyStoreNotifierAndKeyRing_LifecycleInvalidationAndPruning_MaintainsInvariants()
    {
        var store = new InMemoryKeyStore();
        var missingId = new KeyIdentifier("missing-k");
        Assert.True(store.AreStoredKeyBytesZeroedForTesting(missingId, KeyVersion.Initial));

        var keyId = new KeyIdentifier("enc-key-1");
        var metaActive = new KeyMetadata(keyId, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        using (var activeKey = new CryptographicKey(metaActive, SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))))
        {
            Assert.True((await store.SaveKeyAsync(activeKey)).IsSuccess);
        }

        Assert.False(store.AreStoredKeyBytesZeroedForTesting(keyId, KeyVersion.Initial));

        // Transition to Destroyed, then attempt invalid transition Destroyed -> Active
        Assert.True((await store.UpdateStatusAsync(keyId, KeyVersion.Initial, KeyStatus.Destroyed)).IsSuccess);
        Assert.True(store.AreStoredKeyBytesZeroedForTesting(keyId, KeyVersion.Initial));
        var destroyedTransition = await store.UpdateStatusAsync(keyId, KeyVersion.Initial, KeyStatus.Active);
        Assert.Equal("Security.InvalidKeyTransition", destroyedTransition.Error.Code);

        // Save key with undefined KeyStatus enum value -> attempt transition hits default switch arm
        var unknownId = new KeyIdentifier("unknown-status-k");
        var metaUnknown = new KeyMetadata(unknownId, KeyVersion.Initial, KeyPurpose.Encryption, (KeyStatus)999, "AES-256-GCM", DateTimeOffset.UtcNow);
        using (var unknownKey = new CryptographicKey(metaUnknown, SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))))
        {
            Assert.True((await store.SaveKeyAsync(unknownKey)).IsSuccess);
        }

        var unknownTransition = await store.UpdateStatusAsync(unknownId, KeyVersion.Initial, KeyStatus.Retired);
        Assert.Equal("Security.InvalidKeyTransition", unknownTransition.Error.Code);

        // InProcessKeyRevocationNotifier isolates throwing subscriber
        var notifier = new InProcessKeyRevocationNotifier();
        bool secondNotified = false;
        using var sub1 = notifier.Subscribe((_, _, _) => throw new InvalidOperationException("subscriber failure"));
        using var sub2 = notifier.Subscribe((_, _, _) => secondNotified = true);
        await notifier.NotifyRevokedAsync(keyId, KeyVersion.Initial, KeyPurpose.Encryption);
        Assert.True(secondNotified);

        // KeyLifecycleManager RotateKeyAsync with failOnAuditFailure: true when publisher succeeds
        var cleanStore = new InMemoryKeyStore();
        int eventsPublished = 0;
        using var manager = new KeyLifecycleManager(cleanStore, _ => eventsPublished++, failOnAuditFailure: true);
        using var rotatedKey = (await manager.RotateKeyAsync(KeyPurpose.Encryption)).Value;
        Assert.Equal(1, eventsPublished);

        // Generate a second purpose key (Signing) so KeyRing has multiple active & key cache entries
        using var signingKey = (await manager.GenerateAndActivateKeyAsync(KeyPurpose.Signing)).Value;

        var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);
        using var ring = new KeyRing(cleanStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) }, notifier, clock);

        // Populate both _activeKeyCache and _keyCache with Encryption and Signing keys
        using (var k1 = (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value)
        using (var k2 = (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value)
        {
            Assert.Equal(rotatedKey.Metadata.KeyId, k1.Metadata.KeyId);
            Assert.Equal(signingKey.Metadata.KeyId, k2.Metadata.KeyId);
        }

        // InvalidateKey(KeyIdentifier, KeyVersion?) with non-null version and with null version
        ring.InvalidateKey(rotatedKey.Metadata.KeyId, (KeyVersion?)rotatedKey.Metadata.Version);
        // Re-populate Encryption in caches, then InvalidateKey(keyId, version: null) while Signing is also cached
        using (var _ = (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value)
        {
        }

        ring.InvalidateKey(rotatedKey.Metadata.KeyId, version: null);
        // Also call InvalidateKey(..., null) when empty of matching entries
        ring.InvalidateKey(new KeyIdentifier("absent-id"), version: null);

        // InvalidateActiveKey(KeyIdentifier) with populated multi-purpose cache and non-matching / matching keys
        using (var _ = (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value)
        using (var __ = (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value)
        {
        }

        ring.InvalidateActiveKey(new KeyIdentifier("absent-id"));
        ring.InvalidateActiveKey(rotatedKey.Metadata.KeyId);

        // PruneKeyCache tombstone overflow (> MaxCacheCapacity)
        ring.MaxCacheCapacity = 5;
        for (int i = 0; i < 7; i++)
        {
            await notifier.NotifyRevokedAsync(new KeyIdentifier($"tomb-{i}"), KeyVersion.Initial, KeyPurpose.Encryption);
        }

        ring.PruneKeyCache(clock.GetUtcNow());

        // StoreRingRegistry weak reference dead-entry pruning (SnapshotAliveRings & PruneDeadUnderLock)
        var weakStore = new InMemoryKeyStore();
        AllocateUnreferencedKeyRing(weakStore);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        KeyRing.NotifyStoreActiveKeyChanged(weakStore, KeyPurpose.Encryption);

        AllocateUnreferencedKeyRing(weakStore);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        using var survivingRing = new KeyRing(weakStore);
        Assert.NotNull(survivingRing);
    }

    [Fact]
    public async Task KeyRing_MidFlightRevocationDuringFetch_FailsClosedWithKeyRevoked()
    {
        var store = new InMemoryKeyStore();
        var keyId = new KeyIdentifier("race-key");
        var meta = new KeyMetadata(keyId, KeyVersion.Initial, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        using (var key = new CryptographicKey(meta, SecretBuffer.FromSpan(RandomNumberGenerator.GetBytes(32))))
        {
            Assert.True((await store.SaveKeyAsync(key)).IsSuccess);
        }

        // Case 1: Mid-flight revocation triggered right before GetKeyAsync returns (on 2nd GetUtcNow call inside GetKeyAsync)
        var notifier1 = new InProcessKeyRevocationNotifier();
        int calls1 = 0;
        KeyRing? ring1 = null;
        var clock1 = new CallbackTimeProvider(() =>
        {
            int c = Interlocked.Increment(ref calls1);
            if (c == 2 && ring1 is not null)
            {
                notifier1.NotifyRevokedAsync(keyId, KeyVersion.Initial, KeyPurpose.Encryption).AsTask().GetAwaiter().GetResult();
            }

            return DateTimeOffset.UtcNow;
        });

        ring1 = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(1) }, notifier1, clock1);
        using (ring1)
        {
            var res1 = await ring1.GetKeyAsync(keyId, KeyVersion.Initial);
            Assert.True(res1.IsFailure);
            Assert.Equal("Security.KeyRevoked", res1.Error.Code);
        }

        // Case 2: Mid-flight revocation triggered inside FetchAndCacheActiveKeyAsync AFTER GetKeyAsync succeeded
        var notifier2 = new InProcessKeyRevocationNotifier();
        int calls2 = 0;
        KeyRing? ring2 = null;
        var clock2 = new CallbackTimeProvider(() =>
        {
            int c = Interlocked.Increment(ref calls2);
            // Call 1: GetActiveKeyAsync pre-check; Call 2: GetActiveKeyAsync post-semaphore;
            // Call 3: FetchAndCacheActiveKeyAsync now; Call 4: GetKeyAsync pre-check; Call 5: GetKeyAsync cacheExpiry;
            // Call 6: FetchAndCacheActiveKeyAsync effectiveNow -> trigger revocation here!
            if (c == 6 && ring2 is not null)
            {
                notifier2.NotifyRevokedAsync(keyId, KeyVersion.Initial, KeyPurpose.Encryption).AsTask().GetAwaiter().GetResult();
            }

            return DateTimeOffset.UtcNow;
        });

        ring2 = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(1) }, notifier2, clock2);
        using (ring2)
        {
            var res2 = await ring2.GetActiveKeyAsync(KeyPurpose.Encryption);
            Assert.True(res2.IsFailure);
            Assert.Equal("Security.KeyRevoked", res2.Error.Code);
        }
    }

    [Fact]
    public async Task RsaKeyEnvelopeProtectorAndProvider_WrappingUnwrappingAndConcurrentRotation_EnforcesContracts()
    {
        var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
        Assert.Throws<ArgumentException>(() => kms.RotateKek(new byte[16]));

        var protector = new RsaKeyEnvelopeProtector(kms);
        Assert.Throws<ArgumentException>(() => protector.BuildKeyBindingAssociatedData("   "));
        Assert.Throws<ArgumentException>(() => protector.BuildKeyBindingAssociatedData("kid-1", new byte[70_000]));

        // WrapExistingKeyAsync validation & error branches
        using var rsa2048 = RSA.Create(2048);
        Assert.Equal("Security.InvalidKey", (await protector.WrapExistingKeyAsync("   ", rsa2048)).Error.Code);

        using var rsa1024 = RSA.Create(1024);
        Assert.Equal("Security.InvalidKey", (await protector.WrapExistingKeyAsync("kid-1024", rsa1024)).Error.Code);
        Assert.Equal("Security.PayloadTooLarge", (await protector.WrapExistingKeyAsync("kid-1", rsa2048, new byte[70_000])).Error.Code);

        // Public-only RSA fails private PKCS#8 export with CryptographicException
        using var publicOnlyRsa = RSA.Create();
        publicOnlyRsa.ImportParameters(rsa2048.ExportParameters(includePrivateParameters: false));
        Assert.Equal("Security.InvalidKey", (await protector.WrapExistingKeyAsync("kid-pub", publicOnlyRsa)).Error.Code);

        // Custom RSA where TryExportPkcs8PrivateKey returns false, exercising ExportPkcs8PrivateKey fallback
        using var fallbackRsa = new FallbackPkcs8ExportRsa(rsa2048);
        var wrappedFallback = await protector.WrapExistingKeyAsync("kid-fallback", fallbackRsa);
        Assert.True(wrappedFallback.IsSuccess);
        Assert.Equal("kid-fallback", wrappedFallback.Value.PublicKeyDescriptor.KeyId);

        // Wrapping provider failure propagation
        var failingProtector = new RsaKeyEnvelopeProtector(new FailingKmsKeyWrappingProvider());
        Assert.Equal("Security.EncryptionFailed", (await failingProtector.WrapExistingKeyAsync("kid-fail", rsa2048)).Error.Code);

        // UnwrapToRsaParametersAsync validation & ASN.1 / key-size / trailing-bytes error branches
        Assert.Equal("Security.InvalidKey", (await protector.UnwrapToRsaParametersAsync("   ", new byte[] { 1 })).Error.Code);
        Assert.Equal("Security.InvalidCiphertext", (await protector.UnwrapToRsaParametersAsync("kid-1", ReadOnlyMemory<byte>.Empty)).Error.Code);
        Assert.Equal("Security.PayloadTooLarge", (await protector.UnwrapToRsaParametersAsync("kid-1", new byte[] { 1 }, new byte[70_000])).Error.Code);

        byte[] aadTrailing = protector.BuildKeyBindingAssociatedData("kid-trailing");
        byte[] realPkcs8 = rsa2048.ExportPkcs8PrivateKey();
        byte[] pkcs8WithTrailing = [.. realPkcs8, 0x00, 0x00, 0x00, 0x00];
        CryptographicOperations.ZeroMemory(realPkcs8);
        byte[] wrappedTrailing = (await kms.WrapKeyAsync(pkcs8WithTrailing, aadTrailing)).Value;
        CryptographicOperations.ZeroMemory(pkcs8WithTrailing);
        Assert.Equal("Security.InvalidKey", (await protector.UnwrapToRsaParametersAsync("kid-trailing", wrappedTrailing)).Error.Code);

        byte[] aad1024 = protector.BuildKeyBindingAssociatedData("kid-small");
        byte[] pkcs8Small = rsa1024.ExportPkcs8PrivateKey();
        byte[] wrappedSmall = (await kms.WrapKeyAsync(pkcs8Small, aad1024)).Value;
        CryptographicOperations.ZeroMemory(pkcs8Small);
        Assert.Equal("Security.InvalidKey", (await protector.UnwrapToRsaParametersAsync("kid-small", wrappedSmall)).Error.Code);

        byte[] aadGarbage = protector.BuildKeyBindingAssociatedData("kid-garbage");
        byte[] wrappedGarbage = (await kms.WrapKeyAsync("not-a-pkcs8-key"u8.ToArray(), aadGarbage)).Value;
        Assert.Equal("Security.InvalidKey", (await protector.UnwrapToRsaParametersAsync("kid-garbage", wrappedGarbage)).Error.Code);

        using var targetRing = RsaKeyRing.CreateEphemeral("init-kid", 2048);
        Assert.Equal("Security.InvalidKey", (await protector.UnwrapAndActivateInKeyRingAsync(targetRing, "   ", ReadOnlyMemory<byte>.Empty)).Error.Code);
        Assert.Equal("Security.InvalidKey", (await protector.CreateKeyRingFromWrappedAsync("   ", ReadOnlyMemory<byte>.Empty)).Error.Code);

        kms.Dispose();
        kms.Dispose();

        // RsaKeyRingProvider properties, signing overloads, concurrent rotation lease retirement, and disposal
        var backingRing = RsaKeyRing.CreateEphemeral("prov-k1", 2048);
        var provider = new RsaKeyRingProvider(backingRing);
        Assert.Same(backingRing, provider.KeyRing);
        Assert.Equal(0, provider.CachedSigningHandleCount);

        byte[] sig1 = provider.SignDataSha256("payload-1"u8);
        Assert.Equal(1, provider.CachedSigningHandleCount);
        Assert.True(backingRing.VerifyDataSha256("payload-1"u8, sig1, "prov-k1", RSASignaturePadding.Pkcs1));

        var (pssKid, pssSig) = provider.SignDataWithActiveKeySha256("payload-2"u8, RSASignaturePadding.Pss);
        Assert.Equal("prov-k1", pssKid);
        Assert.True(backingRing.VerifyDataSha256("payload-2"u8, pssSig, "prov-k1", RSASignaturePadding.Pss));

        // Concurrent signing while rotating active key exercises active lease deferred disposal
        RSAParameters rotatedParams1 = rsa2048.ExportParameters(includePrivateParameters: true);
        using var anotherRsa = RSA.Create(2048);
        RSAParameters rotatedParams2 = anotherRsa.ExportParameters(includePrivateParameters: true);
        try
        {
            using var startSigners = new ManualResetEventSlim(false);
            Task[] signerTasks = new Task[4];
            for (int t = 0; t < signerTasks.Length; t++)
            {
                signerTasks[t] = Task.Factory.StartNew(() =>
                {
                    startSigners.Wait();
                    for (int iter = 0; iter < 40; iter++)
                    {
                        var (k, s) = provider.SignDataWithActiveKeySha256("concurrent-data"u8);
                        Assert.False(string.IsNullOrEmpty(k));
                        Assert.NotEmpty(s);
                    }
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }

            startSigners.Set();
            Thread.Sleep(2);
            provider.RotateSigningKey("prov-k2", rotatedParams1);
            Thread.Sleep(2);
            provider.RotateSigningKey("prov-k3", rotatedParams2);
            await Task.WhenAll(signerTasks);
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref rotatedParams1);
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref rotatedParams2);
        }

        // Ensure an active cached handle exists, then Dispose twice
        _ = provider.GetActiveSigningKey();
        provider.Dispose();
        provider.Dispose();
        Assert.Throws<ObjectDisposedException>(() => provider.SignDataWithActiveKeySha256("after-dispose"u8));
    }

    [Fact]
    public async Task CryptoEnginesAndRsaKeyRing_ConcurrentRotationAndMetrics_BehavesSafely()
    {
        // 1) ChaCha20Poly1305EncryptionEngine metrics recording when MeterListener enables instruments
        if (ChaCha20Poly1305EncryptionEngine.IsSupported)
        {
            long observedCounterTotal = 0;
            using var listener = new MeterListener();
            listener.InstrumentPublished = (instrument, meterListener) =>
            {
                if (instrument.Meter.Name.StartsWith("EricksonLopez.Security", StringComparison.Ordinal))
                {
                    meterListener.EnableMeasurementEvents(instrument);
                }
            };
            listener.SetMeasurementEventCallback<long>((_, measurement, _, _) =>
                Interlocked.Add(ref observedCounterTotal, measurement));
            listener.Start();

            byte[] chachaKey = RandomNumberGenerator.GetBytes(32);
            var enc = ChaCha20Poly1305EncryptionEngine.Shared.Encrypt("meter-payload"u8, chachaKey, "aad"u8);
            Assert.True(enc.IsSuccess);
            Span<byte> chachaNonce = stackalloc byte[12];
            Span<byte> chachaCipher = stackalloc byte[13];
            Span<byte> chachaTag = stackalloc byte[16];
            Assert.True(ChaCha20Poly1305EncryptionEngine.Shared.Encrypt("meter-payload"u8, chachaKey, chachaNonce, chachaCipher, chachaTag, "aad"u8).IsSuccess);
            Assert.True(AesGcmEncryptionEngine.Shared.Encrypt("meter-payload"u8, chachaKey, chachaNonce, chachaCipher, chachaTag, "aad"u8).IsSuccess);
            byte[] decBuf = new byte[enc.Value.Ciphertext.Length];
            var dec = ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(
                enc.Value.Ciphertext.Span,
                chachaKey,
                enc.Value.Nonce.Span,
                enc.Value.Tag.Span,
                "aad"u8,
                decBuf,
                out int written);
            Assert.True(dec.IsSuccess);
            Assert.Equal("meter-payload"u8.Length, written);
            Assert.True(Volatile.Read(ref observedCounterTotal) >= 2);
        }

        // 2) RsaKeyRingProvider active lease held across RotateSigningKey using 16 MiB SHA-256 payload
        using var rsaA = RSA.Create(3072);
        using var rsaB = RSA.Create(2048);
        RSAParameters paramsA = rsaA.ExportParameters(includePrivateParameters: true);
        RSAParameters paramsB = rsaB.ExportParameters(includePrivateParameters: true);
        byte[] largeSignData = ArrayPool<byte>.Shared.Rent(16 * 1024 * 1024);
        try
        {
            var ring = new RsaKeyRing("lease-k1", paramsA);
            using var provider = new RsaKeyRingProvider(ring);
            _ = provider.GetActiveSigningKey(); // Pre-warm lease-k1 handle in cache

            using var aboutToSign = new ManualResetEventSlim(false);
            Task signer = Task.Factory.StartNew(() =>
            {
                aboutToSign.Set();
                var (_, sig) = provider.SignDataWithActiveKeySha256(largeSignData.AsSpan(0, 16 * 1024 * 1024));
                Assert.NotEmpty(sig);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            aboutToSign.Wait();
            Thread.Sleep(3);
            provider.RotateSigningKey("lease-k2", paramsB);
            await signer;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(largeSignData);
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref paramsA);
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref paramsB);
        }

        // 3) RsaKeyRing concurrent RegisterRotatedKey + Dispose with 4096-bit import window
        using var rsaRotate = RSA.Create(4096);
        RSAParameters rotParams = rsaRotate.ExportParameters(includePrivateParameters: true);
        try
        {
            for (int i = 0; i < 25; i++)
            {
                var ring = new RsaKeyRing("init-k", rotParams);
                using var enteringRegister = new ManualResetEventSlim(false);
                Task rotateTask = Task.Factory.StartNew(() =>
                {
                    enteringRegister.Set();
                    try
                    {
                        ring.RegisterRotatedKey("next-k", rotParams);
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                enteringRegister.Wait();
                Thread.SpinWait(800);
                ring.Dispose();
                await rotateTask;
            }
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref rotParams);
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void AllocateUnreferencedKeyRing(IKeyStore store)
    {
        var ring = new KeyRing(store);
        GC.KeepAlive(ring.KeyCacheCount);
    }

    private static string SignForgedMcg2(byte[] signingKey, byte[] payloadBytes)
    {
        ReadOnlySpan<byte> header = "EL.MCG.V2"u8;
        byte[] framed = new byte[header.Length + 4 + payloadBytes.Length];
        header.CopyTo(framed);
        BinaryPrimitives.WriteInt32LittleEndian(framed.AsSpan(header.Length, 4), payloadBytes.Length);
        payloadBytes.CopyTo(framed.AsSpan(header.Length + 4));
        byte[] mac = HMACSHA256.HashData(signingKey, framed);
        return $"mcg2.{CanonicalBase64Url.Encode(payloadBytes)}.{CanonicalBase64Url.Encode(mac)}";
    }

    private static byte[] BuildRawMcg2Payload(
        byte version,
        Guid grantId,
        Guid companyId,
        Guid approverGuid,
        Guid actorGuid,
        long issuedUnix,
        long expiresUnix,
        byte boundByte,
        string makerId,
        string checkerId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex) =>
        BuildRawMcg2PayloadBytes(
            version,
            grantId,
            companyId,
            approverGuid,
            actorGuid,
            issuedUnix,
            expiresUnix,
            boundByte,
            Encoding.UTF8.GetBytes(makerId),
            Encoding.UTF8.GetBytes(checkerId),
            Encoding.UTF8.GetBytes(scope),
            Encoding.UTF8.GetBytes(targetResourceId),
            Encoding.UTF8.GetBytes(payloadSha256Hex));

    private static byte[] BuildRawMcg2PayloadBytes(
        byte version,
        Guid grantId,
        Guid companyId,
        Guid approverGuid,
        Guid actorGuid,
        long issuedUnix,
        long expiresUnix,
        byte boundByte,
        byte[] makerBytes,
        byte[] checkerBytes,
        byte[] scopeBytes,
        byte[] targetBytes,
        byte[] digestBytes)
    {
        int totalLen = 82 + 20 + makerBytes.Length + checkerBytes.Length + scopeBytes.Length + targetBytes.Length + digestBytes.Length;
        byte[] buffer = new byte[totalLen];
        Span<byte> span = buffer;
        int offset = 0;
        span[offset++] = version;
        grantId.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        companyId.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        approverGuid.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        actorGuid.TryWriteBytes(span.Slice(offset, 16));
        offset += 16;
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(offset, 8), issuedUnix);
        offset += 8;
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(offset, 8), expiresUnix);
        offset += 8;
        span[offset++] = boundByte;

        foreach (byte[] seg in new[] { makerBytes, checkerBytes, scopeBytes, targetBytes, digestBytes })
        {
            BinaryPrimitives.WriteInt32LittleEndian(span.Slice(offset, 4), seg.Length);
            offset += 4;
            seg.CopyTo(span.Slice(offset, seg.Length));
            offset += seg.Length;
        }

        return buffer;
    }

    private sealed class ManualTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _now = initialUtc;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class CallbackTimeProvider(Func<DateTimeOffset> callback) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => callback();
    }

    private sealed class FailingKmsKeyWrappingProvider : IKmsKeyWrappingProvider
    {
        public ValueTask<Result<byte[]>> WrapKeyAsync(
            ReadOnlyMemory<byte> plaintextKey,
            ReadOnlyMemory<byte> associatedData = default,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<byte[]>.Failure(SecurityError.EncryptionFailed("kms unavailable")));

        public ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(
            ReadOnlyMemory<byte> wrappedKey,
            ReadOnlyMemory<byte> associatedData = default,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<ISecretBuffer>.Failure(SecurityError.DecryptionFailed("kms unavailable")));
    }

    private sealed class FallbackPkcs8ExportRsa : RSA
    {
        private readonly RSA _inner;

        public FallbackPkcs8ExportRsa(RSA inner)
        {
            _inner = inner;
            KeySizeValue = inner.KeySize;
            LegalKeySizesValue = inner.LegalKeySizes;
        }

        public override bool TryExportPkcs8PrivateKey(Span<byte> destination, out int bytesWritten)
        {
            bytesWritten = 0;
            return false;
        }

        public override byte[] ExportPkcs8PrivateKey() => _inner.ExportPkcs8PrivateKey();

        public override RSAParameters ExportParameters(bool includePrivateParameters) =>
            _inner.ExportParameters(includePrivateParameters);

        public override void ImportParameters(RSAParameters parameters) =>
            _inner.ImportParameters(parameters);
    }
}
