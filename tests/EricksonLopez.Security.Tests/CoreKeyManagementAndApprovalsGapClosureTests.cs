// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Events;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Secrets;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreKeyManagementAndApprovalsGapClosureTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;
        public ManualTimeProvider(DateTimeOffset initial) => _utcNow = initial;
        public void SetUtcNow(DateTimeOffset value) => _utcNow = value;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
        public override DateTimeOffset GetUtcNow() => _utcNow;
    }

    private sealed class TestRevocationNotifier : IKeyRevocationNotifier
    {
        public readonly List<Action<KeyIdentifier, KeyVersion, KeyPurpose>> Handlers = [];
        public bool ThrowOnNotify { get; set; }
        public int SubscribeDisposeCount { get; private set; }

        public ValueTask NotifyRevokedAsync(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose, CancellationToken cancellationToken = default)
        {
            if (ThrowOnNotify)
            {
                throw new InvalidOperationException("Notifier offline");
            }

            foreach (var h in Handlers.ToArray())
            {
                h(keyId, version, purpose);
            }

            return ValueTask.CompletedTask;
        }

        public IDisposable Subscribe(Action<KeyIdentifier, KeyVersion, KeyPurpose> handler)
        {
            Handlers.Add(handler);
            return new ActionDisposable(() => SubscribeDisposeCount++);
        }

        private sealed class ActionDisposable(Action onDispose) : IDisposable
        {
            public void Dispose() => onDispose();
        }
    }

    private sealed class InterceptingKeyStore : IKeyStore
    {
        private readonly InMemoryKeyStore _inner = new();
        public bool FailNextSave { get; set; }
        public bool FailNextUpdateStatus { get; set; }
        public int GetKeyCalls { get; private set; }
        public int ListMetadataCalls { get; private set; }
        public CryptographicKey? LastSavedKey { get; private set; }
        public CryptographicKey? LastReturnedKey { get; private set; }
        public Func<KeyIdentifier, KeyVersion, Task>? OnBeforeGetKeyReturn { get; set; }

        public async ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default)
        {
            LastSavedKey = key;
            if (FailNextSave)
            {
                FailNextSave = false;
                return Error.Failure("Store.SaveFailed", "Simulated store write error");
            }

            return await _inner.SaveKeyAsync(key, cancellationToken);
        }

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
        {
            GetKeyCalls++;
            var res = await _inner.GetKeyAsync(keyId, version, cancellationToken);
            if (res.IsSuccess)
            {
                LastReturnedKey = res.Value;
            }

            if (OnBeforeGetKeyReturn is not null)
            {
                await OnBeforeGetKeyReturn(keyId, version);
            }

            return res;
        }

        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
        {
            ListMetadataCalls++;
            return _inner.ListMetadataAsync(purpose, cancellationToken);
        }

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken = default)
        {
            if (FailNextUpdateStatus)
            {
                FailNextUpdateStatus = false;
                return ValueTask.FromResult(Result.Failure(Error.Failure("Store.UpdateFailed", "Simulated status update error")));
            }

            return _inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
        }
    }

    private static string ForgeMakerCheckerToken(
        byte[] signingKey,
        Guid grantId,
        Guid companyId,
        Guid approverGuid,
        Guid actorGuid,
        long issuedUnix,
        long expiresUnix,
        bool isResourceBound,
        string makerId,
        string checkerId,
        string scope,
        string targetResourceId,
        string payloadSha256Hex,
        byte[]? overrideRawPayload = null)
    {
        byte[] payloadBytes;
        if (overrideRawPayload is not null)
        {
            payloadBytes = overrideRawPayload;
        }
        else
        {
            byte[] m = Encoding.UTF8.GetBytes(makerId);
            byte[] c = Encoding.UTF8.GetBytes(checkerId);
            byte[] s = Encoding.UTF8.GetBytes(scope);
            byte[] t = Encoding.UTF8.GetBytes(targetResourceId);
            byte[] d = Encoding.UTF8.GetBytes(payloadSha256Hex);
            payloadBytes = new byte[82 + 20 + m.Length + c.Length + s.Length + t.Length + d.Length];
            int o = 0;
            payloadBytes[o++] = 2;
            grantId.TryWriteBytes(payloadBytes.AsSpan(o, 16)); o += 16;
            companyId.TryWriteBytes(payloadBytes.AsSpan(o, 16)); o += 16;
            approverGuid.TryWriteBytes(payloadBytes.AsSpan(o, 16)); o += 16;
            actorGuid.TryWriteBytes(payloadBytes.AsSpan(o, 16)); o += 16;
            BinaryPrimitives.WriteInt64LittleEndian(payloadBytes.AsSpan(o, 8), issuedUnix); o += 8;
            BinaryPrimitives.WriteInt64LittleEndian(payloadBytes.AsSpan(o, 8), expiresUnix); o += 8;
            payloadBytes[o++] = isResourceBound ? (byte)1 : (byte)0;
            foreach (var seg in new[] { m, c, s, t, d })
            {
                BinaryPrimitives.WriteInt32LittleEndian(payloadBytes.AsSpan(o, 4), seg.Length); o += 4;
                seg.CopyTo(payloadBytes.AsSpan(o)); o += seg.Length;
            }
        }

        byte[] framed = new byte[9 + 4 + payloadBytes.Length];
        "EL.MCG.V2"u8.CopyTo(framed);
        BinaryPrimitives.WriteInt32LittleEndian(framed.AsSpan(9, 4), payloadBytes.Length);
        payloadBytes.CopyTo(framed.AsSpan(13));
        byte[] mac = HMACSHA256.HashData(signingKey, framed);
        return $"mcg2.{CanonicalBase64Url.Encode(payloadBytes)}.{CanonicalBase64Url.Encode(mac)}";
    }

    [Fact]
    public async Task InMemoryMakerCheckerReplayStore_ExactBoundariesPruningAndCancellation_KillsAllGaps()
    {
        Action actZero = () => _ = new InMemoryMakerCheckerReplayStore(maxCapacity: 0);
        actZero.Should().Throw<ArgumentOutOfRangeException>();

        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(t0);
        var store = new InMemoryMakerCheckerReplayStore(maxCapacity: 1, timeProvider: clock);

        // Exact boundary expiresAtUtc == now MUST succeed (expiresAtUtc < now rejects only strictly past)
        store.TryConsumeGrant("g1", t0).Should().BeTrue();
        store.Count.Should().Be(1);

        // While g1 expiresAtUtc == now, g1 is NOT expired yet -> PruneExpiredLocked must NOT prune g1!
        store.TryConsumeGrant("g2", t0.AddMinutes(5)).Should().BeFalse();

        // Advance by 1 tick so g1.expiresAtUtc < now -> PruneExpiredLocked prunes g1 and allows g2!
        clock.Advance(TimeSpan.FromTicks(1));
        store.TryConsumeGrant("g2", t0.AddMinutes(5)).Should().BeTrue();

        var largeCapStore = new InMemoryMakerCheckerReplayStore(maxCapacity: 500, timeProvider: clock);
        (await largeCapStore.TryConsumeGrantAsync("g3", clock.GetUtcNow().AddMinutes(1))).Should().BeTrue();

        Func<Task> actCancel = async () => await store.TryConsumeGrantAsync("g4", clock.GetUtcNow().AddMinutes(1), new CancellationToken(canceled: true));
        await actCancel.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task MakerCheckerGrantValidator_FramingSelfApprovalDigestAndBoundaries_KillsAllGaps()
    {
        byte[] key = new byte[32];
        RandomNumberGenerator.Fill(key);

        Action actShortKey = () => _ = new MakerCheckerGrantValidator(new byte[31]);
        actShortKey.Should().Throw<ArgumentException>().WithMessage("*Maker-Checker signing key must be at least 32 bytes (256 bits).*");

        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(t0);
        using var validator = new MakerCheckerGrantValidator(key, clock);

        var approver = Guid.NewGuid();
        var actor = Guid.NewGuid();
        var company = Guid.NewGuid();

        // TTL boundaries: 0 rejected, exact 30 min accepted, 30 min + 1 tick rejected
        validator.IssueGrant(approver, actor, company, "op", TimeSpan.Zero).IsFailure.Should().BeTrue();
        validator.IssueGrant(approver, actor, company, "op", TimeSpan.FromMinutes(30).Add(TimeSpan.FromTicks(1))).IsFailure.Should().BeTrue();

        var maxTtlGrant = validator.IssueGrant(approver, actor, company, "op", TimeSpan.FromMinutes(30));
        maxTtlGrant.IsSuccess.Should().BeTrue();
        clock.SetUtcNow(t0.AddMinutes(30));
        // Exact expiration boundary nowUnix == parsed.ExpiresUnix succeeds (replayable check consumes it)
        validator.Validate(maxTtlGrant.Value, actor, company, "op").IsSuccess.Should().BeTrue();
        // Now past expiry fails
        var grant2 = validator.IssueGrant(approver, actor, company, "op", TimeSpan.FromMinutes(1)).Value;
        clock.Advance(TimeSpan.FromMinutes(1).Add(TimeSpan.FromSeconds(1)));
        validator.Validate(grant2, actor, company, "op").Error.Code.Should().Be("MakerChecker.GrantExpired");

        // Scope with space (0x20 allowed), exact 256 chars allowed vs 257 rejected, control char (0x7F) rejected
        var spaceGrant = validator.IssueGrant("maker-1", "checker-1", "scope with space", TimeSpan.FromMinutes(5));
        spaceGrant.IsSuccess.Should().BeTrue();
        (await validator.ValidateAsync(spaceGrant.Value, "maker-1", "scope with space")).IsSuccess.Should().BeTrue();

        string scope256 = new('s', 256);
        var maxScopeGrant = validator.IssueGrant("maker-1", "checker-1", scope256, TimeSpan.FromMinutes(5));
        maxScopeGrant.IsSuccess.Should().BeTrue();
        (await validator.ValidateAsync(maxScopeGrant.Value, "maker-1", scope256)).IsSuccess.Should().BeTrue();
        validator.IssueGrant("maker-1", "checker-1", new string('s', 257)).IsFailure.Should().BeTrue();
        validator.IssueGrant("maker-1", "checker-1", "bad\x7Fscope").IsFailure.Should().BeTrue();

        // Hex digest case boundaries: 'A' and 'F' (uppercase valid), '@' / '`' / 'G' invalid
        string upperHexDigest = new string('A', 32) + new string('F', 32);
        var hexGrant = validator.IssueGrant("maker-1", "checker-1", "op", "res-1", upperHexDigest, TimeSpan.FromMinutes(5));
        hexGrant.IsSuccess.Should().BeTrue();
        (await validator.ValidateGrantAsync(hexGrant.Value, "maker-1", "op", "res-1", upperHexDigest.ToLowerInvariant())).IsSuccess.Should().BeTrue();
        validator.IssueGrant("maker-1", "checker-1", "op", "res-1", new string('@', 64)).IsFailure.Should().BeTrue();
        validator.IssueGrant("maker-1", "checker-1", "op", "res-1", new string('G', 64)).IsFailure.Should().BeTrue();

        // Self-approval cross-checks in Validate
        var stringToken = validator.IssueGrant("alice", "bob", "op").Value;
        (await validator.ValidateAsync(stringToken, "bob", "op")).Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");
        var caseToken = validator.IssueGrant("alice", "BOB", "op").Value;
        (await validator.ValidateAsync(caseToken, "bob", "op")).Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");
        var guidToken = validator.IssueGrant(approver, actor, company, "op").Value;
        validator.Validate(guidToken, approver, company, "op").Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");
        validator.Validate(guidToken, Guid.NewGuid(), company, "op").Error.Code.Should().Be("MakerChecker.ActorMismatch");

        // Token shape errors: length == 2048 vs 2049, dot indices, wrong prefix
        (await validator.ValidateAsync(new string('a', 2049), "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        var exactly2048 = "mcg2." + new string('A', 2048 - 10) + ".AAAA";
        (await validator.ValidateAsync(exactly2048, "alice", "op")).Error.Code.Should().NotBeNull(); // exercises length == 2048 pass-through to decode
        (await validator.ValidateAsync(" .a.b", "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await validator.ValidateAsync("mcg2..b", "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await validator.ValidateAsync("mcg2.a.", "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await validator.ValidateAsync("mcg2.a.b.c", "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await validator.ValidateAsync("mcg1.AA.AA", "alice", "op")).Error.Code.Should().Be("MakerChecker.UnsupportedVersion");

        // Forged tokens covering payload validation & binary deserialization edge cases
        long nowUnix = clock.GetUtcNow().ToUnixTimeSeconds();
        // expiresUnix < issuedUnix rejected
        var invertedTimes = ForgeMakerCheckerToken(key, Guid.NewGuid(), Guid.Empty, Guid.Empty, Guid.Empty, nowUnix + 100, nowUnix + 50, false, "alice", "bob", "op", "*", "*");
        (await validator.ValidateAsync(invertedTimes, "alice", "op")).Error.Code.Should().Be("MakerChecker.GrantExpired");

        // Payload < 102 bytes -> MalformedPayload
        var shortPayloadToken = ForgeMakerCheckerToken(key, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, 0, 0, false, "", "", "", "", "", overrideRawPayload: new byte[101]);
        (await validator.ValidateAsync(shortPayloadToken, "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Binary payload with invalid UTF-8 string
        byte[] badUtf8Payload = new byte[120];
        badUtf8Payload[0] = 2;
        Guid.NewGuid().TryWriteBytes(badUtf8Payload.AsSpan(1, 16));
        BinaryPrimitives.WriteInt32LittleEndian(badUtf8Payload.AsSpan(82, 4), 2);
        badUtf8Payload[86] = 0xFF;
        badUtf8Payload[87] = 0xFE;
        var badUtf8Token = ForgeMakerCheckerToken(key, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, 0, 0, false, "", "", "", "", "", overrideRawPayload: badUtf8Payload);
        (await validator.ValidateAsync(badUtf8Token, "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Async Validate cancellation & disposed guards
        using (var cancelValidator = new MakerCheckerGrantValidator(key, clock))
        {
            var cts = new CancellationToken(canceled: true);
            Func<Task> c1 = async () => await cancelValidator.ValidateAsync(guidToken, actor, company, "op", cts);
            Func<Task> c2 = async () => await cancelValidator.ValidateAsync(guidToken, actor, company, "op", "r", upperHexDigest, cts);
            Func<Task> c3 = async () => await cancelValidator.ValidateAsync(stringToken, "alice", "op", cts);
            Func<Task> c4 = async () => await cancelValidator.ValidateGrantAsync(stringToken, "alice", "op", "r", upperHexDigest, cts);
            // Async Validate cancellation BEFORE token validation (`""` token)
            var emptyToken = "";
            Func<Task> c1b = async () => await cancelValidator.ValidateAsync(emptyToken, actor, company, "op", cts);
            Func<Task> c3b = async () => await cancelValidator.ValidateAsync(emptyToken, "alice", "op", cts);
            foreach (var c in new[] { c1, c2, c3, c4, c1b, c3b })
            {
                await c.Should().ThrowAsync<OperationCanceledException>();
            }
        }

        // Exact CheckerId + CompanyMismatch + same-second issued==expires + binary length edges
        var gIssued = validator.Validate(guidToken, actor, company, "op");
        gIssued.IsSuccess.Should().BeTrue();
        gIssued.Value.CheckerId.Should().Be(approver.ToString("N"));
        var boundGuidToken = validator.IssueGrant(approver, actor, company, "op", "res-1", upperHexDigest).Value;
        var bIssued = validator.Validate(boundGuidToken, actor, company, "op", "res-1", upperHexDigest);
        bIssued.IsSuccess.Should().BeTrue();
        bIssued.Value.CheckerId.Should().Be(approver.ToString("N"));

        var cmpMismatch = validator.Validate(guidToken, actor, Guid.NewGuid(), "op");
        cmpMismatch.Error.Code.Should().Be("MakerChecker.CompanyMismatch");

        long curUnix = clock.GetUtcNow().ToUnixTimeSeconds();
        var equalTsToken = ForgeMakerCheckerToken(key, Guid.NewGuid(), Guid.Empty, Guid.Empty, Guid.Empty, curUnix, curUnix, false, "alice", "bob", "op", "*", "*");
        (await validator.ValidateAsync(equalTsToken, "alice", "op")).IsSuccess.Should().BeTrue();

        var len102Token = ForgeMakerCheckerToken(key, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, 0, 0, false, "", "", "", "", "", overrideRawPayload: new byte[102]);
        (await validator.ValidateAsync(len102Token, "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        byte[] truncStrPayload = new byte[105];
        truncStrPayload[0] = 2;
        Guid.NewGuid().TryWriteBytes(truncStrPayload.AsSpan(1, 16));
        BinaryPrimitives.WriteInt32LittleEndian(truncStrPayload.AsSpan(82, 4), 1025);
        var tooBigFieldTok = ForgeMakerCheckerToken(key, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, 0, 0, false, "", "", "", "", "", overrideRawPayload: truncStrPayload);
        (await validator.ValidateAsync(tooBigFieldTok, "alice", "op")).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        var disposedVal = new MakerCheckerGrantValidator(key, clock);
        disposedVal.Dispose();
        disposedVal.Dispose();
        Action d1 = () => disposedVal.IssueGrant(approver, actor, company, "op");
        Action d2 = () => disposedVal.Validate(guidToken, actor, company, "op");
        Action d3 = () => disposedVal.Validate(guidToken, actor, company, "op", "r", upperHexDigest);
        Action d4 = () => _ = disposedVal.ValidateAsync(guidToken, actor, company, "op").AsTask().GetAwaiter().GetResult();
        Action d5 = () => _ = disposedVal.ValidateAsync(guidToken, actor, company, "op", "r", upperHexDigest).AsTask().GetAwaiter().GetResult();
        Action d6 = () => _ = disposedVal.ValidateAsync(stringToken, "alice", "op").AsTask().GetAwaiter().GetResult();
        Action d7 = () => _ = disposedVal.ValidateGrantAsync(stringToken, "alice", "op", "r", upperHexDigest).AsTask().GetAwaiter().GetResult();
        foreach (var d in new[] { d1, d2, d3, d4, d5, d6, d7 })
        {
            d.Should().Throw<ObjectDisposedException>();
        }
    }

    [Fact]
    public async Task KeyStoreLifecycleAndKeyRing_CachingExpirationRevocationPruningAndTelemetry_KillsAllGaps()
    {
        var actBadOpt = () => new KeyRingOptions { CacheTtl = TimeSpan.FromTicks(-1) };
        actBadOpt.Should().Throw<ArgumentOutOfRangeException>();

        // InMemoryKeyStore overwrite, capacity, idempotent transition, zeroization
        var memStore = new InMemoryKeyStore { MaxKeysCapacity = 2 };
        var kId1 = new KeyIdentifier("k-1");
        var meta1 = new KeyMetadata(kId1, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow);
        using (var k1a = new CryptographicKey(meta1, SecretBuffer.FromSpan(new byte[32])))
        using (var k1b = new CryptographicKey(meta1, SecretBuffer.FromSpan(new byte[32])))
        {
            (await memStore.SaveKeyAsync(k1a)).IsSuccess.Should().BeTrue();
            (await memStore.SaveKeyAsync(k1b)).IsSuccess.Should().BeTrue(); // overwrite existing key path
        }

        // Idempotent Active -> Active returns true; Revoked -> Revoked preserves original RevokedAtUtc
        (await memStore.UpdateStatusAsync(kId1, new KeyVersion(1), KeyStatus.Active)).IsSuccess.Should().BeTrue();
        (await memStore.UpdateStatusAsync(kId1, new KeyVersion(1), KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        var revMeta1 = (await memStore.ListMetadataAsync()).Value[0].RevokedAtUtc;
        await Task.Delay(15);
        (await memStore.UpdateStatusAsync(kId1, new KeyVersion(1), KeyStatus.Revoked)).IsSuccess.Should().BeTrue();
        (await memStore.ListMetadataAsync()).Value[0].RevokedAtUtc.Should().Be(revMeta1);
        memStore.AreStoredKeyBytesZeroedForTesting(kId1, new KeyVersion(1)).Should().BeTrue();

        // Save already-revoked key zeroes stored bytes
        var kRevId = new KeyIdentifier("k-rev");
        var revBytes = new byte[32];
        RandomNumberGenerator.Fill(revBytes);
        using (var kRev = new CryptographicKey(new KeyMetadata(kRevId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Revoked, "AES-256-GCM", DateTimeOffset.UtcNow), SecretBuffer.FromSpan(revBytes)))
        {
            (await memStore.SaveKeyAsync(kRev)).IsSuccess.Should().BeTrue();
        }
        memStore.AreStoredKeyBytesZeroedForTesting(kRevId, new KeyVersion(1)).Should().BeTrue();

        // Exceed MaxKeysCapacity fails cleanly
        using (var k3 = new CryptographicKey(new KeyMetadata(new KeyIdentifier("k-3"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow), SecretBuffer.FromSpan(new byte[32])))
        {
            (await memStore.SaveKeyAsync(k3)).IsFailure.Should().BeTrue();
        }

        // KeyLifecycleManager + KeyRing + Notifier + Sibling Ring + Activities
        var activities = new List<Activity>();
        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => activities.Add(activity)
        };
        ActivitySource.AddActivityListener(activityListener);

        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(t0);
        var store = new InterceptingKeyStore();
        var notifier = new TestRevocationNotifier();
        var opts = new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(10), TimeProvider = clock };
        using var ring1 = new KeyRing(store, opts, notifier, clock);
        using var ring2 = new KeyRing(store, opts, null, clock);

        using var lifecycle = new KeyLifecycleManager(
            store,
            ev => { if (ev is KeyRotatedEvent or KeyRevokedEvent) throw new InvalidOperationException("Audit sink down"); },
            failOnAuditFailure: true,
            notifier,
            ring1,
            clock);

        // Save failure disposes generated key
        store.FailNextSave = true;
        (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption)).IsFailure.Should().BeTrue();
        store.LastSavedKey!.IsDisposed.Should().BeTrue();

        // Valid initial key with different purpose + expired active key -> generates next version
        using var otherPurposeKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Signing)).Value;
        using var expiredInitial = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption, validityPeriod: TimeSpan.FromSeconds(5))).Value;
        // Duplicate active key for same purpose returns exact KeyLifecycle.ActiveKeyExists policy error
        var dupErr = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        dupErr.IsFailure.Should().BeTrue();
        dupErr.Error.Code.Should().Be("Security.PolicyViolation");
        dupErr.Error.Message.Should().Contain("KeyLifecycle.ActiveKeyExists").And.Contain("Encryption").And.Contain(expiredInitial.Metadata.KeyId.Value);

        // Check active cache expiry clamp to key ExpiresAtUtc (< CacheTtl) and exact boundary == now
        using (var fetched = (await ring1.GetActiveKeyAsync(KeyPurpose.Encryption)).Value)
        {
            ring1.ActiveKeyCacheCount.Should().Be(1);
            ring2.GetActiveKey(KeyPurpose.Encryption).Value.Dispose();
        }
        clock.SetUtcNow(t0.AddSeconds(5)); // exact key ExpiresAtUtc -> expired!
        var expiredRes = await ring1.GetActiveKeyAsync(KeyPurpose.Encryption);
        expiredRes.IsFailure.Should().BeTrue();
        expiredRes.Error.Code.Should().Be("Security.KeyExpired");

        // Now GenerateAndActivateKeyAsync succeeds because v1 is expired, and bumps version to 2
        using var v2Key = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption, validityPeriod: TimeSpan.FromMinutes(10))).Value;
        v2Key.Metadata.Version.Value.Should().Be(2);

        // Fail-stop audit on RotateKeyAsync emits "KeyLifecycleEventFailed" and rolls back new key
        var failRot = await lifecycle.RotateKeyAsync(KeyPurpose.Encryption);
        failRot.IsFailure.Should().BeTrue();
        activities.Should().Contain(a => a.OperationName == "KeyLifecycleEventFailed");

        // Non-fail-stop lifecycle manager succeeds rotation & emits degraded telemetry on publisher failure + notifier failure
        notifier.ThrowOnNotify = true;
        using var degradedLifecycle = new KeyLifecycleManager(
            store,
            _ => throw new InvalidOperationException("Degraded audit down"),
            failOnAuditFailure: false,
            notifier,
            ring1,
            clock);
        using var rotatedKey = (await degradedLifecycle.RotateKeyAsync(KeyPurpose.Encryption)).Value;
        // Cache key by id+version in both rings
        using (var kFetch = ring2.GetKey(rotatedKey.Metadata.KeyId, rotatedKey.Metadata.Version).Value)
        {
            ring2.KeyCacheCount.Should().BeGreaterThan(0);
        }

        // RevokeKeyAsync with fail-stop manager -> emits KeyRevocationNotificationFailed and KeyLifecycleEventFailed, invalidates ring1 & ring2
        var revokeAuditFail = await lifecycle.RevokeKeyAsync(rotatedKey.Metadata.KeyId, rotatedKey.Metadata.Version, "compromised");
        revokeAuditFail.IsFailure.Should().BeTrue();
        activities.Should().Contain(a => a.OperationName == "KeyRevocationNotificationFailed");
        (await ring2.GetKeyAsync(rotatedKey.Metadata.KeyId, rotatedKey.Metadata.Version)).IsFailure.Should().BeTrue();

        // Tombstone TTL check: CacheTtl=10s -> tombstone TTL=20s; at +15s still tombstone-blocked; at +20s PruneKeyCache clears it
        notifier.ThrowOnNotify = false;
        await notifier.NotifyRevokedAsync(v2Key.Metadata.KeyId, v2Key.Metadata.Version, KeyPurpose.Encryption);
        clock.Advance(TimeSpan.FromSeconds(15));
        ring1.PruneKeyCache(clock.GetUtcNow());
        (await ring1.GetKeyAsync(v2Key.Metadata.KeyId, v2Key.Metadata.Version)).IsFailure.Should().BeTrue();
        clock.Advance(TimeSpan.FromSeconds(6));
        ring1.PruneKeyCache(clock.GetUtcNow());

        // KeyRing MaxCacheCapacity pruning for both keyCache and tombstones
        ring1.MaxCacheCapacity = 5;
        for (int i = 0; i < 7; i++)
        {
            var id = new KeyIdentifier($"prune-{i}");
            var ver = new KeyVersion(1);
            await store.SaveKeyAsync(new CryptographicKey(new KeyMetadata(id, ver, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow()), SecretBuffer.FromSpan(new byte[32])));
            using var _ = (await ring1.GetKeyAsync(id, ver)).Value;
            await notifier.NotifyRevokedAsync(id, ver, KeyPurpose.Encryption);
        }
        ring1.PruneKeyCache(clock.GetUtcNow());

        // InvalidateKey with null version & InvalidateAll
        ring2.InvalidateKey(v2Key.Metadata.KeyId, (KeyVersion?)null);
        ring2.InvalidateAll();

        // Store-to-ring WeakReference cleanup
        static void CreateAndDropTransientRing(IKeyStore s) { _ = new KeyRing(s); }
        CreateAndDropTransientRing(store);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        using var finalRing = new KeyRing(store);
        KeyRing.NotifyStoreActiveKeyChanged(store, KeyPurpose.Encryption);
        KeyRing.NotifyStoreKeyRevoked(store, new KeyIdentifier("none"), new KeyVersion(1), KeyPurpose.Encryption);
    }

    [Fact]
    public async Task LocalKmsAndRsaKeyManagement_BoundariesScrubbingLeaseConcurrencyAndDisposal_KillsAllGaps()
    {
        // LocalAesGcmKmsKeyWrappingProvider exact messages, rotation, truncation, unsupported version, disposal
        Action actBadKms = () => _ = new LocalAesGcmKmsKeyWrappingProvider(new byte[31]);
        actBadKms.Should().Throw<ArgumentException>().WithMessage("*Local KMS Key Encryption Key (KEK) must be exactly 32 bytes (256 bits). Received 31 bytes.*");

        using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
        Action actBadRot = () => kms.RotateKek(new byte[16]);
        actBadRot.Should().Throw<ArgumentException>().WithMessage("*Local KMS Key Encryption Key (KEK) must be exactly 32 bytes (256 bits). Received 16 bytes.*");

        var dek = new byte[32];
        RandomNumberGenerator.Fill(dek);
        var aad = "kek-aad"u8.ToArray();
        var wrapped = (await kms.WrapKeyAsync(dek, aad)).Value;

        // Rotate KEK -> old wrapped key fails tag verification, new KEK succeeds
        var kek2 = new byte[32];
        RandomNumberGenerator.Fill(kek2);
        kms.RotateKek(kek2);
        (await kms.UnwrapKeyAsync(wrapped, aad)).IsFailure.Should().BeTrue();
        var wrapped2 = (await kms.WrapKeyAsync(dek, aad)).Value;
        using (var unwrapped = (await kms.UnwrapKeyAsync(wrapped2, aad)).Value)
        {
            unwrapped.Span.SequenceEqual(dek).Should().BeTrue();
        }

        // Exact 29-byte truncation check (1 + 12 + 16)
        (await kms.UnwrapKeyAsync(new byte[29], aad)).Error.Code.Should().Be("Security.InvalidCiphertext");
        var badVerWrapped = (byte[])wrapped2.Clone();
        badVerWrapped[0] = 0x02;
        var verErr = await kms.UnwrapKeyAsync(badVerWrapped, aad);
        verErr.Error.Code.Should().Be("Security.UnsupportedAlgorithm");
        verErr.Error.Message.Should().Contain("0x02");

        // Caller-visible KEK scrub & disposed throws BEFORE validation on Kms
        var kekField = typeof(LocalAesGcmKmsKeyWrappingProvider).GetField("_kek", BindingFlags.Instance | BindingFlags.NonPublic)!;
        byte[] internalKek = (byte[])kekField.GetValue(kms)!;
        kms.Dispose();
        kms.Dispose();
        internalKek.Should().AllSatisfy(b => b.Should().Be(0));
        Action kDisposedRot = () => kms.RotateKek(kek2);
        Action kDisposedWrap = () => _ = kms.WrapKeyAsync(ReadOnlyMemory<byte>.Empty, default).AsTask().GetAwaiter().GetResult();
        Action kDisposedUnwrap = () => _ = kms.UnwrapKeyAsync(ReadOnlyMemory<byte>.Empty, default).AsTask().GetAwaiter().GetResult();
        kDisposedRot.Should().Throw<ObjectDisposedException>();
        kDisposedWrap.Should().Throw<ObjectDisposedException>();
        kDisposedUnwrap.Should().Throw<ObjectDisposedException>();

        // RsaKeyEnvelopeProtector, RsaKeyRing, RsaKeyRingProvider (use 2048-bit keys for sub-second speed)
        using var rsaKms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(t0);

        Action actBadDomain = () => _ = new RsaKeyEnvelopeProtector(rsaKms, clock, " ");
        actBadDomain.Should().Throw<ArgumentException>().WithMessage("*AAD domain prefix cannot be null or whitespace.*");
        var rsaEnv = new RsaKeyEnvelopeProtector(rsaKms, clock, "dom");

        Action actBadKid = () => rsaEnv.BuildKeyBindingAssociatedData(" ");
        actBadKid.Should().Throw<ArgumentException>().WithMessage("*Key identifier cannot be null or whitespace.*");
        // Verify exact EL.RSAKEK.V2 length-prefixed AAD bytes
        byte[] builtAad = rsaEnv.BuildKeyBindingAssociatedData("kid-1", "extra"u8);
        byte[] expectedRsaAad = new byte[12 + 4 + 3 + 4 + 5 + 4 + 5];
        int ro = 0;
        "EL.RSAKEK.V2"u8.CopyTo(expectedRsaAad.AsSpan(ro)); ro += 12;
        BinaryPrimitives.WriteInt32LittleEndian(expectedRsaAad.AsSpan(ro, 4), 3); ro += 4;
        "dom"u8.CopyTo(expectedRsaAad.AsSpan(ro)); ro += 3;
        BinaryPrimitives.WriteInt32LittleEndian(expectedRsaAad.AsSpan(ro, 4), 5); ro += 4;
        "kid-1"u8.CopyTo(expectedRsaAad.AsSpan(ro)); ro += 5;
        BinaryPrimitives.WriteInt32LittleEndian(expectedRsaAad.AsSpan(ro, 4), 5); ro += 4;
        "extra"u8.CopyTo(expectedRsaAad.AsSpan(ro));
        builtAad.Should().Equal(expectedRsaAad);

        // Exact 65536 AAD limit vs 65537
        int overhead = 12 + 4 + 3 + 4 + 2 + 4; // magic(12) + domLen(4)+"dom"(3) + kidLen(4)+"k1"(2) + ctxLen(4) = 29
        byte[] aadExact = rsaEnv.BuildKeyBindingAssociatedData("k1", new byte[65536 - overhead]);
        aadExact.Length.Should().Be(65536);
        Action actOverAad = () => rsaEnv.BuildKeyBindingAssociatedData("k1", new byte[65536 - overhead + 1]);
        actOverAad.Should().Throw<ArgumentException>().WithMessage("*exceeds maximum 65,536-byte limit*");

        // Wrap & unwrap + ScrubPrivateParameters caller-visible zeroization
        var wrappedRsa = (await rsaEnv.GenerateAndWrapKeyAsync("rsa-k1", 2048, "ctx"u8.ToArray())).Value;
        (await rsaEnv.GenerateAndWrapKeyAsync("rsa-bad", 1024)).IsFailure.Should().BeTrue();
        (await rsaEnv.GenerateAndWrapKeyAsync("rsa-bad", 8193)).IsFailure.Should().BeTrue();

        // Cancelled token, null guards, and invalid RSA key sizes in WrapExistingKeyAsync / UnwrapToRsaParametersAsync
        var canceledToken = new CancellationToken(canceled: true);
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await rsaEnv.GenerateAndWrapKeyAsync("k", cancellationToken: canceledToken));
        using (var r1024 = RSA.Create(1024))
        {
            await Assert.ThrowsAsync<OperationCanceledException>(async () => await rsaEnv.WrapExistingKeyAsync("k", r1024, cancellationToken: canceledToken));
            (await rsaEnv.WrapExistingKeyAsync("k", r1024)).Error.Code.Should().Be("Security.InvalidKey");
        }
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await rsaEnv.UnwrapToRsaParametersAsync("k", wrappedRsa.WrappedPrivateKeyPkcs8, cancellationToken: canceledToken));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await rsaEnv.WrapExistingKeyAsync("k", null!));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await rsaEnv.UnwrapAndActivateInKeyRingAsync(null!, "k", wrappedRsa.WrappedPrivateKeyPkcs8));

        // UnwrapAndActivateInKeyRingAsync scrubs transient fullParams via spy IRsaKeyRing
        using var spyRsaRing = new CapturingRsaKeyRing();
        (await rsaEnv.UnwrapAndActivateInKeyRingAsync(spyRsaRing, "rsa-k1", wrappedRsa.WrappedPrivateKeyPkcs8, null, "ctx"u8.ToArray())).IsSuccess.Should().BeTrue();
        spyRsaRing.CapturedD!.Should().AllSatisfy(b => b.Should().Be(0));

        var rawParams = (await rsaEnv.UnwrapToRsaParametersAsync("rsa-k1", wrappedRsa.WrappedPrivateKeyPkcs8, "ctx"u8.ToArray())).Value;
        RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref rawParams);
        rawParams.D.Should().BeNull();
        rawParams.P.Should().BeNull();
        rawParams.Q.Should().BeNull();
        rawParams.DP.Should().BeNull();
        rawParams.DQ.Should().BeNull();
        rawParams.InverseQ.Should().BeNull();

        using var ring = (RsaKeyRing)(await rsaEnv.CreateKeyRingFromWrappedAsync("rsa-k1", wrappedRsa.WrappedPrivateKeyPkcs8, "ctx"u8.ToArray())).Value;
        // RsaKeyRing validation, PSS signing, rotation overlap, public PEM validation, pruning, disposal
        var wrappedRsa2 = (await rsaEnv.GenerateAndWrapKeyAsync("rsa-k2", 2048)).Value;
        (await rsaEnv.UnwrapAndActivateInKeyRingAsync(ring, "rsa-k2", wrappedRsa2.WrappedPrivateKeyPkcs8, TimeSpan.FromMinutes(1))).IsSuccess.Should().BeTrue();

        var sigPss = ring.SignDataSha256("msg"u8, RSASignaturePadding.Pss);
        ring.VerifyDataSha256("msg"u8, sigPss, "rsa-k2", RSASignaturePadding.Pss).Should().BeTrue();
        ring.VerifyDataSha256("msg"u8, sigPss, null, RSASignaturePadding.Pss).Should().BeTrue();

        // Register public validation key with expiry + exact expiry pruning (`<= now`)
        Action actOverwriteActive = () => ring.RegisterPublicValidationKeyPem("rsa-k2", wrappedRsa.PublicKeyPem);
        actOverwriteActive.Should().Throw<InvalidOperationException>().WithMessage("*Cannot overwrite active signing key 'rsa-k2'*");
        Action actBadPem = () => ring.RegisterPublicValidationKeyPem("ext", "not-a-pem");
        actBadPem.Should().Throw<ArgumentException>().WithMessage("*Provided PEM does not contain a valid RSA public key.*");
        ring.RegisterPublicValidationKeyPem("ext-1", wrappedRsa.PublicKeyPem, clock.GetUtcNow().AddSeconds(10));
        ring.GetValidationKeys().Should().Contain(k => k.KeyId == "ext-1");
        clock.Advance(TimeSpan.FromSeconds(10)); // exact ExpiresAtUtc == now -> pruned
        ring.GetValidationKeys().Should().NotContain(k => k.KeyId == "ext-1");
        ring.VerifyDataSha256("msg"u8, sigPss, "ext-1").Should().BeFalse();

        ring.RegisterPublicValidationKeyPem("ext-rem", wrappedRsa.PublicKeyPem);
        ring.RemoveValidationKey("ext-rem").Should().BeTrue();
        ring.RemoveValidationKey("rsa-k2").Should().BeFalse();

        // Rotate with overlap == TimeSpan.Zero immediately drops previous key
        var (activeKid, activeParams) = ring.ExportActiveSigningParameters();
        try
        {
            ring.RegisterRotatedKey("rsa-k3", activeParams, TimeSpan.Zero);
            ring.GetValidationKeys().Should().NotContain(k => k.KeyId == activeKid);
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref activeParams);
        }

        // RsaKeyRingProvider active lease & retirement during rotation + Dispose
        using var provRing = RsaKeyRing.CreateEphemeral("prov-1", 2048, clock);
        using var provider = new RsaKeyRingProvider(provRing);
        var (pKid, pSig) = provider.SignDataWithActiveKeySha256("hello"u8, RSASignaturePadding.Pss);
        pKid.Should().Be("prov-1");
        provRing.VerifyDataSha256("hello"u8, pSig, pKid, RSASignaturePadding.Pss).Should().BeTrue();
        var (cachedKid, cachedRsa) = provider.GetActiveSigningKey();
        cachedKid.Should().Be("prov-1");
        cachedRsa.Should().NotBeNull();

        using var rotRsa = RSA.Create(2048);
        var rotParams = rotRsa.ExportParameters(true);
        try
        {
            provider.RotateSigningKey("prov-2", rotParams);
            provider.SignDataSha256("hello2"u8).Length.Should().BeGreaterThan(0);
            // Rotate same kid to exercise retiringSameKid?.Dispose()
            provider.RotateSigningKey("prov-2", rotParams);
        }
        finally
        {
            RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref rotParams);
        }
        provider.Dispose();
        provider.Dispose();
        provRing.IsDisposed.Should().BeTrue();
        Action actProvDisposed1 = () => _ = provider.GetActiveSigningKey();
        Action actProvDisposed2 = () => provider.SignDataSha256("x"u8);
        Action actProvDisposed3 = () => provider.RotateSigningKey("prov-3", rotParams);
        actProvDisposed1.Should().Throw<ObjectDisposedException>();
        actProvDisposed2.Should().Throw<ObjectDisposedException>();
        actProvDisposed3.Should().Throw<ObjectDisposedException>();

        // RsaKeyRing CreateEphemeral / Ctor / Methods guards + ordering + disposal across EVERY member
        Action rBad1 = () => _ = new RsaKeyRing(" ", rotParams);
        Action rBad2 = () => _ = RsaKeyRing.CreateEphemeral(" ", 2048);
        Action rBad3 = () => _ = RsaKeyRing.CreateEphemeral("k", 2047);
        Action rBad4 = () => _ = RsaKeyRing.CreateEphemeral("k", 8193);
        rBad1.Should().Throw<ArgumentException>().WithMessage("*Active key identifier cannot be null or whitespace.*");
        rBad2.Should().Throw<ArgumentException>().WithMessage("*Active key identifier cannot be null or whitespace.*");
        rBad3.Should().Throw<ArgumentOutOfRangeException>();
        rBad4.Should().Throw<ArgumentOutOfRangeException>();

        using var orderRing = RsaKeyRing.CreateEphemeral("ord-1", 2048, clock);
        clock.Advance(TimeSpan.FromSeconds(5));
        orderRing.GenerateAndActivateKey("ord-2", 2048, TimeSpan.FromMinutes(10));
        var orderedKeys = orderRing.GetValidationKeys();
        orderedKeys[0].KeyId.Should().Be("ord-2");
        orderedKeys[1].KeyId.Should().Be("ord-1");
        orderRing.Dispose();
        orderRing.Dispose();
        Action[] dAll =
        [
            () => _ = orderRing.ExportActiveSigningParameters(),
            () => _ = orderRing.ExportActivePublicKey(),
            () => _ = orderRing.GetValidationKeys(),
            () => _ = orderRing.SignDataSha256("a"u8),
            () => _ = orderRing.VerifyDataSha256("a"u8, [1]),
            () => _ = orderRing.GenerateAndActivateKey("x"),
            () => _ = orderRing.RegisterRotatedKey("x", rotParams),
            () => _ = orderRing.RegisterPublicValidationKeyPem("x", wrappedRsa.PublicKeyPem),
            () => _ = orderRing.RemoveValidationKey("x")
        ];
        foreach (var act in dAll) act.Should().Throw<ObjectDisposedException>();
    }

    private sealed class CapturingRsaKeyRing : IRsaKeyRing
    {
        private readonly RsaKeyRing _inner = RsaKeyRing.CreateEphemeral("cap-1", 2048);
        public byte[]? CapturedD;
        public byte[]? CapturedP;
        public byte[]? CapturedQ;
        public byte[]? CapturedDP;
        public byte[]? CapturedDQ;
        public byte[]? CapturedInverseQ;

        public string ActiveKeyId => _inner.ActiveKeyId;
        public (string KeyId, RSAParameters Parameters) ExportActiveSigningParameters()
        {
            var res = _inner.ExportActiveSigningParameters();
            CapturedD = res.Parameters.D;
            CapturedP = res.Parameters.P;
            CapturedQ = res.Parameters.Q;
            CapturedDP = res.Parameters.DP;
            CapturedDQ = res.Parameters.DQ;
            CapturedInverseQ = res.Parameters.InverseQ;
            return res;
        }
        public RsaPublicKeyDescriptor ExportActivePublicKey() => _inner.ExportActivePublicKey();
        public IReadOnlyList<RsaPublicKeyDescriptor> GetValidationKeys() => _inner.GetValidationKeys();
        public byte[] SignDataSha256(ReadOnlySpan<byte> data, RSASignaturePadding? padding = null) => _inner.SignDataSha256(data, padding);
        public bool VerifyDataSha256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, string? keyId = null, RSASignaturePadding? padding = null) => _inner.VerifyDataSha256(data, signature, keyId, padding);
        public RsaPublicKeyDescriptor GenerateAndActivateKey(string newKeyId, int keySizeInBits = 2048, TimeSpan? previousKeyOverlapWindow = null) => _inner.GenerateAndActivateKey(newKeyId, keySizeInBits, previousKeyOverlapWindow);
        public RsaPublicKeyDescriptor RegisterRotatedKey(string newKeyId, RSAParameters fullParameters, TimeSpan? previousKeyOverlapWindow = null)
        {
            CapturedD = fullParameters.D;
            return _inner.RegisterRotatedKey(newKeyId, fullParameters, previousKeyOverlapWindow);
        }
        public RsaPublicKeyDescriptor RegisterPublicValidationKeyPem(string keyId, ReadOnlySpan<char> publicKeyPem, DateTimeOffset? expiresAtUtc = null) => _inner.RegisterPublicValidationKeyPem(keyId, publicKeyPem, expiresAtUtc);
        public bool RemoveValidationKey(string keyId) => _inner.RemoveValidationKey(keyId);
        public void Dispose() => _inner.Dispose();
    }

    [Fact]
    public async Task KeyRing_CacheCountersEvictionTombstoneTtlsAndConcurrentRevocation_KillsAllGaps()
    {
        var t0 = new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var clock = new ManualTimeProvider(t0);
        var store = new InterceptingKeyStore();
        var notifier = new TestRevocationNotifier();

        // 1. KeyRing uses options.TimeProvider when 4th ctor arg omitted, CacheTtl=10s
        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(10), TimeProvider = clock }, notifier);
        using var siblingRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(10), TimeProvider = clock });

        var idEnc = new KeyIdentifier("enc-key");
        var idSig = new KeyIdentifier("sig-key");
        await store.SaveKeyAsync(new CryptographicKey(new KeyMetadata(idEnc, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", t0), SecretBuffer.FromSpan(new byte[32])));
        await store.SaveKeyAsync(new CryptographicKey(new KeyMetadata(idEnc, new KeyVersion(2), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", t0), SecretBuffer.FromSpan(new byte[32])));
        await store.SaveKeyAsync(new CryptographicKey(new KeyMetadata(idSig, new KeyVersion(1), KeyPurpose.Signing, KeyStatus.Active, "AES-256-GCM", t0), SecretBuffer.FromSpan(new byte[32])));

        // First fetch hits store; second within < 10s hits cache
        ring.GetActiveKey(KeyPurpose.Encryption).Value.Dispose();
        siblingRing.GetActiveKey(KeyPurpose.Encryption).Value.Dispose();
        int metaCallsAfter1 = store.ListMetadataCalls;
        ring.GetActiveKey(KeyPurpose.Encryption).Value.Dispose();
        store.ListMetadataCalls.Should().Be(metaCallsAfter1);

        // Advance to exact expires == now (t0 + 10s) -> must NOT hit cache!
        clock.SetUtcNow(t0.AddSeconds(10));
        ring.GetActiveKey(KeyPurpose.Encryption).Value.Dispose();
        store.ListMetadataCalls.Should().Be(metaCallsAfter1 + 1);

        // KeyCache hit < 10s vs exact expires == now (t0 + 20s)
        ring.GetKey(idEnc, new KeyVersion(1)).Value.Dispose();
        int keyCallsAfter1 = store.GetKeyCalls;
        ring.GetKey(idEnc, new KeyVersion(1)).Value.Dispose();
        store.GetKeyCalls.Should().Be(keyCallsAfter1);
        clock.SetUtcNow(t0.AddSeconds(20));
        ring.GetKey(idEnc, new KeyVersion(1)).Value.Dispose();
        store.GetKeyCalls.Should().Be(keyCallsAfter1 + 1);

        // InvalidateKey(id, ver) removes specific key + matching active entry; InvalidateKey(id, null) removes ALL versions of idEnc but keeps idSig
        ring.GetKey(idEnc, new KeyVersion(2)).Value.Dispose();
        ring.GetKey(idSig, new KeyVersion(1)).Value.Dispose();
        ring.GetActiveKey(KeyPurpose.Signing).Value.Dispose();
        ring.InvalidateKey(idEnc, new KeyVersion(1));
        ring.KeyCacheCount.Should().Be(2); // enc:2 and sig:1 remain
        ring.ActiveKeyCacheCount.Should().Be(2); // enc:2 and sig:1 remain
        ring.InvalidateKey(idEnc, (KeyVersion?)null);
        ring.KeyCacheCount.Should().Be(1); // only sig:1
        ring.ActiveKeyCacheCount.Should().Be(1); // only sig:1

        // InvalidateActiveKey(KeyIdentifier) keeps other KeyIdentifier cached
        ring.GetActiveKey(KeyPurpose.Encryption).Value.Dispose();
        ring.ActiveKeyCacheCount.Should().Be(2);
        ring.InvalidateActiveKey(idEnc);
        ring.ActiveKeyCacheCount.Should().Be(1);

        // NotifyStoreActiveKeyChanged clears siblingRing active cache!
        siblingRing.ActiveKeyCacheCount.Should().BeGreaterThan(0);
        KeyRing.NotifyStoreActiveKeyChanged(store, KeyPurpose.Encryption);
        siblingRing.ActiveKeyCacheCount.Should().Be(0);

        // CacheTtl = TimeSpan.Zero: never caches + tombstone uses 5 minute TTL
        using var zeroRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.Zero, TimeProvider = clock });
        zeroRing.GetActiveKey(KeyPurpose.Encryption).Value.Dispose();
        zeroRing.ActiveKeyCacheCount.Should().Be(0);
        KeyRing.NotifyStoreKeyRevoked(store, idSig, new KeyVersion(1), KeyPurpose.Signing);
        int callsBeforeTomb = store.GetKeyCalls;
        (await zeroRing.GetKeyAsync(idSig, new KeyVersion(1))).Error.Code.Should().Be("Security.KeyRevoked");
        store.GetKeyCalls.Should().Be(callsBeforeTomb);
        clock.Advance(TimeSpan.FromMinutes(4).Add(TimeSpan.FromSeconds(59)));
        zeroRing.PruneKeyCache(clock.GetUtcNow());
        (await zeroRing.GetKeyAsync(idSig, new KeyVersion(1))).Error.Code.Should().Be("Security.KeyRevoked");
        clock.Advance(TimeSpan.FromSeconds(1)); // exact 5m!
        zeroRing.PruneKeyCache(clock.GetUtcNow());
        (await zeroRing.GetKeyAsync(idSig, new KeyVersion(1))).IsSuccess.Should().BeTrue();

        // Concurrent revocation DURING GetKeyAsync disposes returned CryptographicKey!
        store.OnBeforeGetKeyReturn = async (k, v) =>
        {
            store.OnBeforeGetKeyReturn = null;
            await notifier.NotifyRevokedAsync(k, v, KeyPurpose.Encryption);
        };
        var revDuringFetch = await ring.GetKeyAsync(idEnc, new KeyVersion(2));
        revDuringFetch.Error.Code.Should().Be("Security.KeyRevoked");
        store.LastReturnedKey!.IsDisposed.Should().BeTrue();

        // PruneKeyCache oldest-tombstone & expired/overflow KeyCache eviction
        ring.InvalidateAll();
        ring.MaxCacheCapacity = 5;
        for (int i = 0; i < 6; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            await notifier.NotifyRevokedAsync(new KeyIdentifier($"tomb-{i}"), new KeyVersion(1), KeyPurpose.Encryption);
        }
        ring.PruneKeyCache(clock.GetUtcNow()); // overflow = 6 - 4 = 2 oldest (tomb-0, tomb-1) evicted while tomb-5 stays!
        await store.SaveKeyAsync(new CryptographicKey(new KeyMetadata(new KeyIdentifier("tomb-0"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow()), SecretBuffer.FromSpan(new byte[32])));
        (await ring.GetKeyAsync(new KeyIdentifier("tomb-0"), new KeyVersion(1))).IsSuccess.Should().BeTrue();
        (await ring.GetKeyAsync(new KeyIdentifier("tomb-5"), new KeyVersion(1))).Error.Code.Should().Be("Security.KeyRevoked");

        // Dispose unregisters subscription & registry
        ring.Dispose();
        notifier.SubscribeDisposeCount.Should().BeGreaterThanOrEqualTo(1);
    }
}
