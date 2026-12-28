// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.KeyManagement;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

[Collection(EmpiricalStressSuiteDefinition.Name)]
[Trait("Category", "EmpiricalStress")]
public sealed class ChallengerM2EmpiricalTests
{

    [Fact]
    public async Task KeyRing_PruneKeyCache_ConcurrentWithActiveKeyRetrieval_ZeroCorruptedBuffers()
    {
        var store = new InMemoryKeyStore();
        var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(2) })
        {
            MaxCacheCapacity = 40
        };

        const int totalKeys = 100;
        var allZeroRef = new byte[32];

        // Seed store with 100 keys
        for (int i = 0; i < totalKeys; i++)
        {
            var meta = new KeyMetadata(
                KeyId: new KeyIdentifier($"k-{i:D4}"),
                Version: new KeyVersion(1),
                Purpose: KeyPurpose.Encryption,
                Status: KeyStatus.Active,
                AlgorithmId: "AES-256-GCM",
                CreatedAtUtc: DateTimeOffset.UtcNow);

            using var secretBuf = SecretBuffer.CreateRandom(32);
            var key = new CryptographicKey(meta, secretBuf);
            var saveRes = await store.SaveKeyAsync(key);
            saveRes.IsSuccess.Should().BeTrue();
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = cts.Token;

        var errors = new ConcurrentBag<string>();
        int zeroCount = 0;
        int successfulReads = 0;

        // 20 concurrent readers continuously fetching random keys from KeyRing
        var readerTasks = Enumerable.Range(0, 20).Select(async readerId =>
        {
            var rng = new Random(readerId + 42);
            try
            {
                while (!token.IsCancellationRequested)
                {
                    var targetIdx = rng.Next(0, totalKeys);
                    var keyId = new KeyIdentifier($"k-{targetIdx:D4}");
                    var keyRes = await keyRing.GetKeyAsync(keyId, new KeyVersion(1), token);

                    if (keyRes.IsSuccess)
                    {
                        using var key = keyRes.Value;
                        var keyBytes = key.GetKeyBytes();

                        if (keyBytes.Length != 32)
                        {
                            errors.Add($"Reader {readerId} observed unexpected key length: {keyBytes.Length}");
                        }

                        if (keyBytes.SequenceEqual(allZeroRef))
                        {
                            Interlocked.Increment(ref zeroCount);
                            errors.Add($"Reader {readerId} observed zeroed key bytes for key {keyId.Value}");
                        }

                        Interlocked.Increment(ref successfulReads);
                    }
                    else if (keyRes.Error.Code != "Security.KeyNotFound" && !token.IsCancellationRequested)
                    {
                        errors.Add($"Reader {readerId} failed: {keyRes.Error.Description}");
                    }

                    await Task.Yield();
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Cooperative stress-window timeout reached while calling KeyRing.GetKeyAsync.
            }
        });

        // 5 concurrent pruning tasks aggressively executing PruneKeyCache
        var prunerTasks = Enumerable.Range(0, 5).Select(async prunerId =>
        {
            while (!token.IsCancellationRequested)
            {
                // Force pruning of expired and overflow entries
                keyRing.PruneKeyCache(DateTimeOffset.UtcNow.AddSeconds(1));
                await Task.Delay(10, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        });

        // 2 concurrent invalidation tasks
        var invalidatorTasks = Enumerable.Range(0, 2).Select(async invId =>
        {
            var rng = new Random(invId + 999);
            while (!token.IsCancellationRequested)
            {
                var targetIdx = rng.Next(0, totalKeys);
                keyRing.InvalidateKey(new KeyIdentifier($"k-{targetIdx:D4}"), new KeyVersion(1));
                await Task.Delay(25, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        });

        await Task.WhenAll(readerTasks.Concat(prunerTasks).Concat(invalidatorTasks));

        errors.Should().BeEmpty();
        zeroCount.Should().Be(0, "PruneKeyCache must never corrupt or zero active buffers observed by concurrent readers");
        successfulReads.Should().BeGreaterThan(500, "Readers should have executed numerous successful concurrent reads");
    }

    [Fact]
    public async Task InMemoryKeyStore_RevokedKey_CannotTransitionToActiveOrRetired_UnderHighContention()
    {
        var store = new InMemoryKeyStore();
        var keyId = KeyIdentifier.Prefixed("terminal-key");
        var version = KeyVersion.Initial;

        var meta = new KeyMetadata(
            KeyId: keyId,
            Version: version,
            Purpose: KeyPurpose.Encryption,
            Status: KeyStatus.Active,
            AlgorithmId: "AES-256-GCM",
            CreatedAtUtc: DateTimeOffset.UtcNow);

        using (var key = new CryptographicKey(meta, SecretBuffer.CreateRandom(32)))
        {
            var saveRes = await store.SaveKeyAsync(key);
            saveRes.IsSuccess.Should().BeTrue();
        }

        // Revoke the key
        var revokeRes = await store.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        revokeRes.IsSuccess.Should().BeTrue();

        // 1. Direct attempt to transition from Revoked to Active must fail
        var reactivateRes = await store.UpdateStatusAsync(keyId, version, KeyStatus.Active);
        reactivateRes.IsFailure.Should().BeTrue();
        reactivateRes.Error.Code.Should().Be("Security.InvalidKeyTransition");

        // 2. Direct attempt to transition from Revoked to Retired must fail
        var retireRes = await store.UpdateStatusAsync(keyId, version, KeyStatus.Retired);
        retireRes.IsFailure.Should().BeTrue();
        retireRes.Error.Code.Should().Be("Security.InvalidKeyTransition");

        // 3. Direct attempt to transition from Revoked to Destroyed must fail (Revoked is terminal)
        var destroyRes = await store.UpdateStatusAsync(keyId, version, KeyStatus.Destroyed);
        destroyRes.IsFailure.Should().BeTrue();
        destroyRes.Error.Code.Should().Be("Security.InvalidKeyTransition");

        // 4. Idempotent Revoked -> Revoked is permitted
        var idempotentRevoke = await store.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);
        idempotentRevoke.IsSuccess.Should().BeTrue();

        // 5. Concurrent race: 40 threads attempt invalid transitions concurrently
        var errors = new ConcurrentBag<string>();
        int invalidTransitionBlockCount = 0;

        await Parallel.ForEachAsync(Enumerable.Range(0, 40), async (i, ct) =>
        {
            var targetStatus = (i % 2 == 0) ? KeyStatus.Active : KeyStatus.Retired;
            var attempt = await store.UpdateStatusAsync(keyId, version, targetStatus, ct);

            if (attempt.IsSuccess)
            {
                errors.Add($"Critical failure: Revoked key transitioned to {targetStatus}");
            }
            else if (attempt.Error.Code == "Security.InvalidKeyTransition")
            {
                Interlocked.Increment(ref invalidTransitionBlockCount);
            }
            else
            {
                errors.Add($"Unexpected error code: {attempt.Error.Code}");
            }
        });

        errors.Should().BeEmpty();
        invalidTransitionBlockCount.Should().Be(40);

        // Verify key remains Revoked and its memory in store is all zeroes
        var keyAfterRaces = await store.GetKeyAsync(keyId, version);
        keyAfterRaces.IsSuccess.Should().BeTrue();
        keyAfterRaces.Value.Metadata.Status.Should().Be(KeyStatus.Revoked);
        keyAfterRaces.Value.GetKeyBytes().SequenceEqual(new byte[32]).Should().BeTrue();
    }

    [Fact]
    public async Task KeyLifecycleManager_RevocationAuditFailure_EnforcesPermanentRevocationInStore()
    {
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(
            store,
            eventPublisher: evt =>
            {
                if (evt is EricksonLopez.Security.Abstractions.Events.KeyRevokedEvent)
                {
                    throw new InvalidOperationException("Simulated SIEM sink catastrophic crash");
                }
            },
            failOnAuditFailure: true);

        // Zero-cache KeyRing directly reflects storage state
        var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.Zero });
        var protector = new AesGcmSecretProtector(keyRing);

        // 1. Generate and activate key
        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        // 2. Encrypt a confidential payload
        byte[] plaintext = "strictly-confidential-secret-payload"u8.ToArray();
        var protectResult = await protector.ProtectAsync(plaintext, KeyPurpose.SecretProtection);
        protectResult.IsSuccess.Should().BeTrue();

        // 3. Revoke key: audit sink fails and throws exception
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Compromise detected");
        revokeResult.IsFailure.Should().BeTrue();
        revokeResult.Error.Code.Should().Be("Security.AuditFailed");

        // 4. Verify terminal revocation invariant: key is Revoked in store
        var storedKeyResult = await store.GetKeyAsync(keyId, version);
        storedKeyResult.IsSuccess.Should().BeTrue();
        storedKeyResult.Value.Metadata.Status.Should().Be(KeyStatus.Revoked);

        // 5. Decryption using the revoked key MUST fail
        var unprotectResult = await protector.UnprotectAsync(protectResult.Value);
        unprotectResult.IsFailure.Should().BeTrue();
        unprotectResult.Error.Code.Should().Be("Security.KeyRevoked");

        var unprotectBufferResult = await protector.UnprotectToSecretBufferAsync(protectResult.Value);
        unprotectBufferResult.IsFailure.Should().BeTrue();
        unprotectBufferResult.Error.Code.Should().Be("Security.KeyRevoked");

        // 6. Active key lookup must fail (no active key remaining)
        var activeKeyResult = await keyRing.GetActiveKeyAsync(KeyPurpose.SecretProtection);
        activeKeyResult.IsFailure.Should().BeTrue();
        activeKeyResult.Error.Code.Should().Be("Security.KeyNotFound");

        // 7. Store update status to Active must be blocked by terminal state guard
        var rollbackAttempt = await store.UpdateStatusAsync(keyId, version, KeyStatus.Active);
        rollbackAttempt.IsFailure.Should().BeTrue();
        rollbackAttempt.Error.Code.Should().Be("Security.InvalidKeyTransition");
    }

    [Fact]
    [Trait("AuditType", "RegressionGate")]
    [Trait("FindingId", "SEC-007")]
    public async Task RegressionGate_KeyLifecycleManager_RevocationAuditFailure_MustNotifyRevocationNotifierAndInvalidateCaches()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        bool notifierCalled = false;
        using var sub = notifier.Subscribe((k, v, p) => notifierCalled = true);

        using var lifecycle = new KeyLifecycleManager(
            store,
            eventPublisher: evt =>
            {
                if (evt is EricksonLopez.Security.Abstractions.Events.KeyRevokedEvent)
                {
                    throw new InvalidOperationException("Simulated SIEM sink crash");
                }
            },
            failOnAuditFailure: true,
            revocationNotifier: notifier);

        var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(30) }, notifier);
        var protector = new AesGcmSecretProtector(keyRing);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        // Warm the KeyRing cache by encrypting
        var protectResult = await protector.ProtectAsync("secret"u8.ToArray(), KeyPurpose.SecretProtection);
        protectResult.IsSuccess.Should().BeTrue();

        // Revoke with audit failure
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Compromise");
        revokeResult.IsFailure.Should().BeTrue();

        // REGRESSION GATE:
        // Even when audit publication fails in failOnAuditFailure mode, the revocation notifier
        // MUST be called so in-memory caches drop the revoked key!
        notifierCalled.Should().BeTrue(
            "Revocation notifier MUST be notified upon storage revocation, even if downstream audit sink fails");

        // And decryption with the revoked key MUST fail
        var unprotectResult = await protector.UnprotectAsync(protectResult.Value);
        unprotectResult.IsFailure.Should().BeTrue(
            "Cached KeyRing must have been invalidated so decryption fails with Security.KeyRevoked");
        unprotectResult.Error.Code.Should().Be("Security.KeyRevoked");
    }

    [Fact]
    public async Task AesGcmSecretProtector_ZeroBytePlaintext_FullRoundtrip_SyncAndAsync_WithAndWithoutAad()
    {
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(store);
        var keyRing = new KeyRing(store);
        var protector = new AesGcmSecretProtector(keyRing);

        await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);

        var emptyMemory = ReadOnlyMemory<byte>.Empty;
        var tenantAad = AuthenticatedContext.ForTenant("tenant-0-byte-stress");

        // Case 1: Async Protect / UnprotectAsync (without AAD)
        var encAsyncNoAad = await protector.ProtectAsync(emptyMemory, KeyPurpose.SecretProtection);
        encAsyncNoAad.IsSuccess.Should().BeTrue();
        var decAsyncNoAad = await protector.UnprotectAsync(encAsyncNoAad.Value);
        decAsyncNoAad.IsSuccess.Should().BeTrue();
        decAsyncNoAad.Value.Should().BeEmpty();

        // Case 2: Async Protect / UnprotectToSecretBufferAsync (without AAD)
        var decBufNoAad = await protector.UnprotectToSecretBufferAsync(encAsyncNoAad.Value);
        decBufNoAad.IsSuccess.Should().BeTrue();
        using (var buf = decBufNoAad.Value)
        {
            buf.Length.Should().Be(0);
            buf.Span.IsEmpty.Should().BeTrue();
            (buf as SecretBuffer)?.FixedTimeEquals(ReadOnlySpan<byte>.Empty).Should().BeTrue();
            (buf as SecretBuffer)?.FixedTimeEquals([1]).Should().BeFalse();
            buf.ToString().Should().Be("[REDACTED SECRET BUFFER]");
        }

        // Case 3: Async Protect / UnprotectAsync (with AAD)
        var encAsyncWithAad = await protector.ProtectAsync(emptyMemory, KeyPurpose.SecretProtection, tenantAad);
        encAsyncWithAad.IsSuccess.Should().BeTrue();
        var decAsyncWithAad = await protector.UnprotectAsync(encAsyncWithAad.Value, tenantAad);
        decAsyncWithAad.IsSuccess.Should().BeTrue();
        decAsyncWithAad.Value.Should().BeEmpty();

        // Case 4: Async Protect / UnprotectToSecretBufferAsync (with AAD)
        var decBufWithAad = await protector.UnprotectToSecretBufferAsync(encAsyncWithAad.Value, tenantAad);
        decBufWithAad.IsSuccess.Should().BeTrue();
        using (var buf = decBufWithAad.Value)
        {
            buf.Length.Should().Be(0);
            buf.Span.IsEmpty.Should().BeTrue();
        }

        // Case 5: Sync Protect / Unprotect (with & without AAD)
        var encSyncNoAad = protector.Protect(ReadOnlySpan<byte>.Empty, KeyPurpose.SecretProtection);
        encSyncNoAad.IsSuccess.Should().BeTrue();
        var decSyncNoAad = protector.Unprotect(encSyncNoAad.Value);
        decSyncNoAad.IsSuccess.Should().BeTrue();
        decSyncNoAad.Value.Should().BeEmpty();

        var encSyncWithAad = protector.Protect(ReadOnlySpan<byte>.Empty, KeyPurpose.SecretProtection, tenantAad);
        encSyncWithAad.IsSuccess.Should().BeTrue();
        var decSyncWithAad = protector.Unprotect(encSyncWithAad.Value, tenantAad);
        decSyncWithAad.IsSuccess.Should().BeTrue();
        decSyncWithAad.Value.Should().BeEmpty();

        // Case 6: Concurrent 0-byte stress test
        await Parallel.ForEachAsync(Enumerable.Range(0, 50), async (i, ct) =>
        {
            var enc = await protector.ProtectAsync(ReadOnlyMemory<byte>.Empty, KeyPurpose.SecretProtection, cancellationToken: ct);
            enc.IsSuccess.Should().BeTrue();

            var dec = await protector.UnprotectToSecretBufferAsync(enc.Value, cancellationToken: ct);
            dec.IsSuccess.Should().BeTrue();
            using (dec.Value)
            {
                dec.Value.Length.Should().Be(0);
                dec.Value.Span.IsEmpty.Should().BeTrue();
            }
        });
    }

    [Fact]
    public async Task AesGcmSecretProtector_DomainSeparation_CrossPurposeAndTamperedAlgorithm_StrictlyRejected()
    {
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(store);
        var keyRing = new KeyRing(store);
        var protector = new AesGcmSecretProtector(keyRing);

        // Generate keys for different purposes
        var signingKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Signing)).Value;
        var secretProtKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;

        byte[] payload = "adversarial-probe-payload"u8.ToArray();

        // 1. Protect with invalid KeyPurpose must fail
        var badPurposeList = new[]
        {
            KeyPurpose.Signing,
            KeyPurpose.TokenProtection,
            KeyPurpose.KeyWrapping
        };

        foreach (var badPurpose in badPurposeList)
        {
            var resAsync = await protector.ProtectAsync(payload, badPurpose);
            resAsync.IsFailure.Should().BeTrue();
            resAsync.Error.Code.Should().Be("Security.KeyPurposeMismatch");

            var resSync = protector.Protect(payload, badPurpose);
            resSync.IsFailure.Should().BeTrue();
            resSync.Error.Code.Should().Be("Security.KeyPurposeMismatch");
        }

        // 2. Protect with valid SecretProtection key
        var validEncrypted = await protector.ProtectAsync(payload, KeyPurpose.SecretProtection);
        validEncrypted.IsSuccess.Should().BeTrue();

        var deserialized = BinarySecurityEnvelopeSerializer.Shared.Deserialize(validEncrypted.Value);
        deserialized.IsSuccess.Should().BeTrue();

        // 3. Tamper algorithm in envelope
        var tamperedChaCha = deserialized.Value with { Algorithm = AeadAlgorithm.ChaCha20Poly1305 };
        var tamperedChaChaBytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(tamperedChaCha);

        var unprotectChaCha = await protector.UnprotectAsync(tamperedChaChaBytes);
        unprotectChaCha.IsFailure.Should().BeTrue();
        unprotectChaCha.Error.Code.Should().Be("Security.UnsupportedAlgorithm");

        var tamperedInvalidAlg = deserialized.Value with { Algorithm = (AeadAlgorithm)unchecked((byte)255) };
        var tamperedInvalidAlgBytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(tamperedInvalidAlg);

        var unprotectInvalidAlg = await protector.UnprotectAsync(tamperedInvalidAlgBytes);
        unprotectInvalidAlg.IsFailure.Should().BeTrue();
        unprotectInvalidAlg.Error.Code.Should().Be("Security.UnsupportedAlgorithm");

        // 4. Point envelope to signing key
        var crossPurposeEnvelope = deserialized.Value with
        {
            KeyId = signingKey.Metadata.KeyId,
            KeyVersion = signingKey.Metadata.Version
        };
        var crossPurposeBytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(crossPurposeEnvelope);

        var unprotectCross = await protector.UnprotectAsync(crossPurposeBytes);
        unprotectCross.IsFailure.Should().BeTrue();
        unprotectCross.Error.Code.Should().Be("Security.KeyPurposeMismatch");

        var unprotectCrossBuf = await protector.UnprotectToSecretBufferAsync(crossPurposeBytes);
        unprotectCrossBuf.IsFailure.Should().BeTrue();
        unprotectCrossBuf.Error.Code.Should().Be("Security.KeyPurposeMismatch");

        var unprotectCrossSync = protector.Unprotect(crossPurposeBytes);
        unprotectCrossSync.IsFailure.Should().BeTrue();
        unprotectCrossSync.Error.Code.Should().Be("Security.KeyPurposeMismatch");
    }

    [Fact]
    public void HmacSha256TokenHasher_ConstructorKeyLengthEnforcement_AndNoUnkeyedDegradation()
    {
        // 1. Reflection check: verify NO parameterless constructor exists
        var publicCtors = typeof(HmacSha256TokenHasher).GetConstructors(BindingFlags.Public | BindingFlags.Instance);
        publicCtors.Length.Should().Be(1);
        var parameters = publicCtors[0].GetParameters();
        parameters.Length.Should().Be(1);
        parameters[0].ParameterType.Should().Be(typeof(ReadOnlySpan<byte>));

        // 2. Key lengths < 32 bytes must throw ArgumentOutOfRangeException
        int[] invalidLengths = [0, 1, 15, 16, 24, 31];
        foreach (var length in invalidLengths)
        {
            var key = new byte[length];
            var ex = Assert.Throws<ArgumentOutOfRangeException>(() => new HmacSha256TokenHasher(key));
            ex.ParamName.Should().Be("pepperKey");
        }

        // 3. Key length == 32 bytes must succeed
        var validKey32 = new byte[32];
        RandomNumberGenerator.Fill(validKey32);
        using var hasher = new HmacSha256TokenHasher(validKey32);
        hasher.IsDisposed.Should().BeFalse();

        // 4. Key length > 32 bytes must succeed
        var validKey64 = new byte[64];
        RandomNumberGenerator.Fill(validKey64);
        using var hasher64 = new HmacSha256TokenHasher(validKey64);
        hasher64.IsDisposed.Should().BeFalse();

        // 5. Distinct keys produce distinct digests
        const string token = "audit_token_payload_xyz";
        var hash1 = hasher.HashToken(token);
        var hash2 = hasher64.HashToken(token);
        hash1.Should().NotBe(hash2);

        // 6. Verify digest never matches unkeyed SHA-256
        var unkeyedSha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
        hash1.Should().NotBe(unkeyedSha256);
        hash2.Should().NotBe(unkeyedSha256);

        // 7. TryHashToken destination buffer edge cases
        Span<char> tinyBuf = stackalloc char[63];
        var failTiny = hasher.TryHashToken(token, tinyBuf, out int writtenTiny);
        failTiny.Should().BeFalse();
        writtenTiny.Should().Be(0);

        var failEmptyToken = hasher.TryHashToken(string.Empty, stackalloc char[64], out int writtenEmpty);
        failEmptyToken.Should().BeFalse();
        writtenEmpty.Should().Be(0);

        // 8. Disposal scrubs pepper key and throws on subsequent use
        var ephemeralKey = RandomNumberGenerator.GetBytes(32);
        var ephemeralHasher = new HmacSha256TokenHasher(ephemeralKey);
        ephemeralHasher.Dispose();
        ephemeralHasher.IsDisposed.Should().BeTrue();
        ephemeralHasher.PepperKey.Should().AllSatisfy(b => b.Should().Be(0));

        Assert.Throws<ObjectDisposedException>(() => ephemeralHasher.HashToken(token));
        Assert.Throws<ObjectDisposedException>(() => ephemeralHasher.TryHashToken(token, stackalloc char[64], out _));
        Assert.Throws<ObjectDisposedException>(() => ephemeralHasher.VerifyToken(token, hash1));

        // 9. DI Container resolution: unconfigured pepper fails closed; configured pepper provides keyed hasher
        var unconfiguredServices = new ServiceCollection();
        unconfiguredServices.AddTokenSecurity();
        using var unconfiguredSp = unconfiguredServices.BuildServiceProvider();
        Assert.Throws<InvalidOperationException>(() => unconfiguredSp.GetRequiredService<ITokenHasher>());

        var services = new ServiceCollection();
        services.AddTokenSecurity(pepperKey: RandomNumberGenerator.GetBytes(32));
        using var sp = services.BuildServiceProvider();
        var diHasher = sp.GetRequiredService<ITokenHasher>();

        var diHash = diHasher.HashToken(token);
        diHash.Should().NotBe(unkeyedSha256, "DI-resolved ITokenHasher must be keyed HMAC, never unkeyed SHA-256");

        // 10. DI Container with invalid sub-32 key throws ArgumentOutOfRangeException eagerly at registration
        var badServices = new ServiceCollection();
        Assert.Throws<ArgumentOutOfRangeException>(() => badServices.AddTokenSecurity(pepperKey: new byte[16]));
    }

    [Fact]
    [Trait("Category", "AdversarialEdgeCase")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyLifecycleManager_RevokeKeyAsync_WhenRevocationNotifierThrows_AuditEventMustStillBePublishedAndKeyMustBeRevoked()
    {
        var store = new InMemoryKeyStore();
        var throwingNotifier = new ThrowingRevocationNotifier(new InvalidOperationException("Simulated distributed broker outage"));
        bool auditEventPublished = false;

        using var lifecycle = new KeyLifecycleManager(
            store,
            eventPublisher: evt =>
            {
                if (evt is EricksonLopez.Security.Abstractions.Events.KeyRevokedEvent)
                {
                    auditEventPublished = true;
                }
            },
            failOnAuditFailure: true,
            revocationNotifier: throwingNotifier);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        // Revoke key: notifier will throw, but audit publisher must STILL be invoked
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Compromise");
        revokeResult.IsSuccess.Should().BeTrue("Notifier exception is handled gracefully; audit publication succeeds");

        auditEventPublished.Should().BeTrue("Audit event publication MUST NOT be bypassed when the revocation notifier throws");

        // Confirm key is permanently Revoked in store and memory wiped
        var keyInStore = await store.GetKeyAsync(keyId, version);
        keyInStore.IsSuccess.Should().BeTrue("Store preserves archival record of the revoked key");
        keyInStore.Value.Metadata.Status.Should().Be(KeyStatus.Revoked, "Key status in store must be Revoked");
        keyInStore.Value.Metadata.RevokedAtUtc.Should().NotBeNull("Revocation timestamp must be recorded");
        keyInStore.Value.GetKeyBytes().SequenceEqual(new byte[32]).Should().BeTrue("Key material must be wiped to zero bytes");

        // KeyRing must reject access to revoked keys
        using var directKeyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.Zero });
        var ringResult = await directKeyRing.GetKeyAsync(keyId, version);
        ringResult.IsFailure.Should().BeTrue("KeyRing must reject access to revoked keys");
        ringResult.Error.Code.Should().Be("Security.KeyRevoked", "Error code must be Security.KeyRevoked");
    }

    [Fact]
    [Trait("Category", "AdversarialStress")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyLifecycleManager_RevokeKeyAsync_ConcurrentRevocationsUnderAuditFailure_TerminalRevocationGuaranteed()
    {
        var store = new InMemoryKeyStore();
        int notifierCallCount = 0;
        var notifier = new InProcessKeyRevocationNotifier();
        using var sub = notifier.Subscribe((k, v, p) => Interlocked.Increment(ref notifierCallCount));

        int auditAttemptCount = 0;
        using var lifecycle = new KeyLifecycleManager(
            store,
            eventPublisher: evt =>
            {
                if (evt is EricksonLopez.Security.Abstractions.Events.KeyRevokedEvent)
                {
                    Interlocked.Increment(ref auditAttemptCount);
                    throw new InvalidOperationException("SIEM cluster offline");
                }
            },
            failOnAuditFailure: true,
            revocationNotifier: notifier);

        var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(30) }, notifier);
        var protector = new AesGcmSecretProtector(keyRing);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        // Warm cache
        var protectResult = await protector.ProtectAsync("sensitive-payload"u8.ToArray(), KeyPurpose.SecretProtection);
        protectResult.IsSuccess.Should().BeTrue();

        // 30 concurrent racing revocation requests under fail-stop audit failure
        const int concurrentCallers = 30;
        var startSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = Enumerable.Range(0, concurrentCallers).Select(async _ =>
        {
            await startSignal.Task;
            return await lifecycle.RevokeKeyAsync(keyId, version, "EmergencyRevocation");
        }).ToArray();

        startSignal.SetResult();
        var results = await Task.WhenAll(tasks);

        // Every call must fail with AuditFailed due to failOnAuditFailure
        results.Should().AllSatisfy(r =>
        {
            r.IsFailure.Should().BeTrue();
            r.Error.Code.Should().Be("Security.AuditFailed");
        });

        // Revocation notifier must have been called
        notifierCallCount.Should().BeGreaterThan(0);
        auditAttemptCount.Should().BeGreaterThan(0);

        // Cached KeyRing MUST be invalidated: decryption must fail with Security.KeyRevoked
        var unprotectResult = await protector.UnprotectAsync(protectResult.Value);
        unprotectResult.IsFailure.Should().BeTrue("Revoked key cannot be used for decryption");
        unprotectResult.Error.Code.Should().Be("Security.KeyRevoked");

        var ringLookup = await keyRing.GetKeyAsync(keyId, version);
        ringLookup.IsFailure.Should().BeTrue("KeyRing.GetKeyAsync must return failure for revoked key");
        ringLookup.Error.Code.Should().Be("Security.KeyRevoked");

        // Key in store must be permanently Revoked and wiped
        var storeResult = await store.GetKeyAsync(keyId, version);
        storeResult.IsSuccess.Should().BeTrue("Store maintains archival entry for the revoked key");
        storeResult.Value.Metadata.Status.Should().Be(KeyStatus.Revoked);
        storeResult.Value.GetKeyBytes().SequenceEqual(new byte[32]).Should().BeTrue("Key material in store must be zeroed");
    }

    [Fact]
    [Trait("Category", "AdversarialEdgeCase")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyLifecycleManager_RevokeKeyAsync_WhenBothNotifierAndAuditPublisherFail_ReturnsAuditFailedAndMaintainsTerminalState()
    {
        var store = new InMemoryKeyStore();
        var throwingNotifier = new ThrowingRevocationNotifier(new TimeoutException("Redis pub/sub timeout"));
        bool auditAttempted = false;

        using var lifecycle = new KeyLifecycleManager(
            store,
            eventPublisher: evt =>
            {
                if (evt is EricksonLopez.Security.Abstractions.Events.KeyRevokedEvent)
                {
                    auditAttempted = true;
                    throw new InvalidOperationException("SIEM logging failed");
                }
            },
            failOnAuditFailure: true,
            revocationNotifier: throwingNotifier);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Compromise");

        revokeResult.IsFailure.Should().BeTrue("Audit failure under failOnAuditFailure returns failure");
        revokeResult.Error.Code.Should().Be("Security.AuditFailed");
        auditAttempted.Should().BeTrue("Audit publisher was reached despite notifier throwing");

        // Storage status is permanently Revoked
        var keyCheck = await store.GetKeyAsync(keyId, version);
        keyCheck.IsSuccess.Should().BeTrue("Store maintains key record for audit trail");
        keyCheck.Value.Metadata.Status.Should().Be(KeyStatus.Revoked, "Key must remain in terminal Revoked state");
        keyCheck.Value.GetKeyBytes().SequenceEqual(new byte[32]).Should().BeTrue("Key bytes in store must be zeroed");

        // Ensure rollback attempt to Active is rejected by terminal guard
        var rollbackAttempt = await store.UpdateStatusAsync(keyId, version, KeyStatus.Active);
        rollbackAttempt.IsFailure.Should().BeTrue("Store must reject transition from Revoked to Active");
        rollbackAttempt.Error.Code.Should().Be("Security.InvalidKeyTransition");

        // Consumer KeyRing must reject revoked key
        using var directKeyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.Zero });
        var ringCheck = await directKeyRing.GetKeyAsync(keyId, version);
        ringCheck.IsFailure.Should().BeTrue("Consumer KeyRing must reject revoked key");
        ringCheck.Error.Code.Should().Be("Security.KeyRevoked");
    }

    [Fact]
    [Trait("Category", "AdversarialEdgeCase")]
    [Trait("FindingId", "SEC-007")]
    public async Task DelegateKeyRevocationNotifier_WhenExternalBrokerThrows_LocalCachesInvalidatedAndAuditStillPublished()
    {
        var store = new InMemoryKeyStore();
        var brokerFailedException = new System.IO.IOException("Simulated connection timeout to message broker");
        var delegateNotifier = new DelegateKeyRevocationNotifier((k, v, p, ct) => ValueTask.FromException(brokerFailedException));

        bool auditPublished = false;
        using var lifecycle = new KeyLifecycleManager(
            store,
            eventPublisher: evt =>
            {
                if (evt is EricksonLopez.Security.Abstractions.Events.KeyRevokedEvent)
                {
                    auditPublished = true;
                }
            },
            failOnAuditFailure: true,
            revocationNotifier: delegateNotifier);

        var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) }, delegateNotifier);
        var protector = new AesGcmSecretProtector(keyRing);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        // Warm local KeyRing cache
        var protectResult = await protector.ProtectAsync("confidential"u8.ToArray(), KeyPurpose.SecretProtection);
        protectResult.IsSuccess.Should().BeTrue();

        // Revoke key: broker throws, but local notifier should have run first, and audit publisher must run next
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "CompromisedKey");
        revokeResult.IsSuccess.Should().BeTrue("Revocation succeeds because audit succeeded and broker failure was isolated");
        auditPublished.Should().BeTrue("Audit event was published successfully");

        // Verify local KeyRing was invalidated despite broker exception
        var unprotectResult = await protector.UnprotectAsync(protectResult.Value);
        unprotectResult.IsFailure.Should().BeTrue("Local cache must have been invalidated prior to broker invocation");
        unprotectResult.Error.Code.Should().Be("Security.KeyRevoked");
    }

    private sealed class ThrowingRevocationNotifier : IKeyRevocationNotifier
    {
        private readonly Exception _exception;

        public ThrowingRevocationNotifier(Exception exception)
        {
            _exception = exception;
        }

        public ValueTask NotifyRevokedAsync(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose, CancellationToken cancellationToken = default)
        {
            return ValueTask.FromException(_exception);
        }

        public IDisposable Subscribe(Action<KeyIdentifier, KeyVersion, KeyPurpose> handler)
        {
            return new DummySubscription();
        }

        private sealed class DummySubscription : IDisposable
        {
            public void Dispose() { }
        }
    }

    [Fact]
    [Trait("Category", "AdversarialStress")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_ConcurrentMultiInstanceRevocation_50ThreadsContinuousOperations_NoStaleKeyUsage()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        // 5 distinct KeyRing instances sharing the same notifier
        const int ringCount = 5;
        var options = new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(30) };
        var keyRings = Enumerable.Range(0, ringCount)
            .Select(_ => new KeyRing(store, options, notifier))
            .ToArray();
        var protectors = keyRings.Select(r => new AesGcmSecretProtector(r)).ToArray();

        // Generate and activate initial key
        var initialKeyRes = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        initialKeyRes.IsSuccess.Should().BeTrue();
        var currentKeyId = initialKeyRes.Value.Metadata.KeyId;
        var currentVersion = initialKeyRes.Value.Metadata.Version;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = cts.Token;
        var errors = new ConcurrentBag<string>();
        int successfulProtections = 0;
        int successfulUnprotections = 0;
        int expectedRevocationFailures = 0;

        // Ciphertexts pool created before revocation
        var ciphertexts = new ConcurrentBag<byte[]>();
        var initialCiphertexts = new List<byte[]>();

        // Pre-warm caches and populate initial ciphertexts
        for (int i = 0; i < ringCount; i++)
        {
            var p = await protectors[i].ProtectAsync("initial-warmup-payload"u8.ToArray(), KeyPurpose.SecretProtection);
            p.IsSuccess.Should().BeTrue();
            ciphertexts.Add(p.Value);
            initialCiphertexts.Add(p.Value);
        }

        // 50 concurrent worker tasks
        var workerTasks = Enumerable.Range(0, 50).Select(async workerId =>
        {
            var protector = protectors[workerId % ringCount];
            var keyRing = keyRings[workerId % ringCount];

            while (!token.IsCancellationRequested)
            {
                // 1. Protect operation
                var protectRes = await protector.ProtectAsync("test-data-payload"u8.ToArray(), KeyPurpose.SecretProtection);
                if (protectRes.IsSuccess)
                {
                    Interlocked.Increment(ref successfulProtections);
                    ciphertexts.Add(protectRes.Value);
                }

                // 2. Unprotect operation on random prior ciphertext
                var targetCt = (workerId % 2 == 0 && initialCiphertexts.Count > 0)
                    ? initialCiphertexts[workerId % initialCiphertexts.Count]
                    : (ciphertexts.TryPeek(out var ct) ? ct : null);

                if (targetCt != null)
                {
                    var unprotectRes = await protector.UnprotectAsync(targetCt);
                    if (unprotectRes.IsSuccess)
                    {
                        Interlocked.Increment(ref successfulUnprotections);
                    }
                    else if (unprotectRes.Error.Code == "Security.KeyRevoked" || unprotectRes.Error.Code == "Security.KeyNotFound")
                    {
                        Interlocked.Increment(ref expectedRevocationFailures);
                    }
                    else
                    {
                        errors.Add($"Unexpected unprotect error: {unprotectRes.Error.Code} - {unprotectRes.Error.Description}");
                    }
                }

                // 3. Direct KeyRing active key check
                try
                {
                    var activeKeyRes = await keyRing.GetActiveKeyAsync(KeyPurpose.SecretProtection, token);
                    if (activeKeyRes.IsSuccess)
                    {
                        using var k = activeKeyRes.Value;
                        if (k.Metadata.Status != KeyStatus.Active)
                        {
                            errors.Add($"Worker {workerId} obtained non-active key from KeyRing: status is {k.Metadata.Status}");
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                await Task.Yield();
            }
        });

        // Revocation task: triggers revocation in the middle of active traffic
        var revocationTask = Task.Run(async () =>
        {
            await Task.Delay(200).ConfigureAwait(false);
            // Revoke the initial key
            var revokeRes = await lifecycle.RevokeKeyAsync(currentKeyId, currentVersion, "Mid-traffic compromise");
            revokeRes.IsSuccess.Should().BeTrue();

            // Rotate to a new active key
            var newKeyRes = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
            newKeyRes.IsSuccess.Should().BeTrue();
        });

        await Task.WhenAll(workerTasks.Concat([revocationTask]));

        errors.Should().BeEmpty();
        successfulProtections.Should().BeGreaterThan(50);
        expectedRevocationFailures.Should().BeGreaterThan(0, "Subsequent decrypts of revoked ciphertext must observe KeyRevoked");

        foreach (var r in keyRings)
        {
            r.Dispose();
        }
    }

    [Fact]
    [Trait("Category", "AdversarialRace")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_ConcurrentRevocationDuringInFlightStoreFetch_MustNotRepopulateCacheWithRevokedKey()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        var keyFetchedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var proceedFetchTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var interceptingStore = new InterceptingKeyStore(store, onPostGetKeyAsync: (id, ver) =>
        {
            if (id == keyId && ver == version)
            {
                keyFetchedTcs.TrySetResult(true);
                proceedFetchTcs.Task.GetAwaiter().GetResult();
            }
        });

        using var keyRing = new KeyRing(interceptingStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(1) }, notifier);

        // Thread A: calls GetActiveKeyAsync (cold cache, triggers store fetch)
        var fetchTask = Task.Run(async () =>
        {
            return await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption);
        });

        // Wait until Thread A has obtained key from store
        await keyFetchedTcs.Task;

        // Thread B: revokes the key while Thread A has fetched but not yet completed caching
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Compromised while fetching");
        revokeResult.IsSuccess.Should().BeTrue();

        // Allow Thread A to proceed to caching
        proceedFetchTcs.SetResult(true);
        var threadAResult = await fetchTask;

        // Now, subsequent caller Thread C asks KeyRing for active key
        var threadCResult = await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption);

        // Thread C MUST NOT receive the revoked key!
        threadCResult.IsFailure.Should().BeTrue("A revoked key must NEVER be returned from cache to subsequent callers");
    }

    [Fact]
    [Trait("Category", "AdversarialRace")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_ConcurrentRevocationDuringInFlightListMetadataAsync_MustNotRepopulateCacheWithRevokedKey()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        var listFetchedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var proceedListTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var interceptingStore = new InterceptingKeyStore(
            store,
            onPostListMetadataAsync: _ =>
            {
                listFetchedTcs.TrySetResult(true);
                proceedListTcs.Task.GetAwaiter().GetResult();
            });

        using var keyRing = new KeyRing(interceptingStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(1) }, notifier);

        // Thread A: calls GetActiveKeyAsync (cold cache, triggers ListMetadataAsync)
        var fetchTask = Task.Run(async () =>
        {
            return await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption);
        });

        // Wait until Thread A has performed ListMetadataAsync
        await listFetchedTcs.Task;

        // Thread B: revokes the key while Thread A is between ListMetadataAsync and caching
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Compromised during list metadata");
        revokeResult.IsSuccess.Should().BeTrue();

        // Release Thread A to continue
        proceedListTcs.SetResult(true);
        var threadAResult = await fetchTask;

        // Thread A MUST NOT return a revoked key (returns KeyRevoked or KeyNotFound)
        threadAResult.IsFailure.Should().BeTrue("Caller whose in-flight list raced with revocation must not get a usable key");
        (threadAResult.Error.Code == "Security.KeyRevoked" || threadAResult.Error.Code == "Security.KeyNotFound").Should().BeTrue();

        // Thread C: subsequent caller
        var threadCResult = await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption);
        threadCResult.IsFailure.Should().BeTrue("A revoked key must NEVER be returned from cache to subsequent callers");
        (threadCResult.Error.Code == "Security.KeyRevoked" || threadCResult.Error.Code == "Security.KeyNotFound").Should().BeTrue();

        // Direct lookup must also be rejected
        var directResult = await keyRing.GetKeyAsync(keyId, version);
        directResult.IsFailure.Should().BeTrue();
        directResult.Error.Code.Should().Be("Security.KeyRevoked");
    }

    [Fact]
    [Trait("Category", "AdversarialRace")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_ConcurrentRevocationDuringInFlightDirectGetKeyAsync_MustNotCacheRevokedKey()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        var keyFetchedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var proceedFetchTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var interceptingStore = new InterceptingKeyStore(store, onPostGetKeyAsync: (id, ver) =>
        {
            if (id == keyId && ver == version)
            {
                keyFetchedTcs.TrySetResult(true);
                proceedFetchTcs.Task.GetAwaiter().GetResult();
            }
        });

        using var keyRing = new KeyRing(interceptingStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(1) }, notifier);

        // Thread A calls GetKeyAsync directly (e.g. decryption/historical lookup)
        var fetchTask = Task.Run(async () =>
        {
            return await keyRing.GetKeyAsync(keyId, version);
        });

        await keyFetchedTcs.Task;

        // Thread B revokes the key
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Compromised during direct GetKeyAsync");
        revokeResult.IsSuccess.Should().BeTrue();

        // Allow Thread A to proceed
        proceedFetchTcs.SetResult(true);
        var threadAResult = await fetchTask;

        threadAResult.IsFailure.Should().BeTrue("Thread A must reject the key revoked during resolution");
        threadAResult.Error.Code.Should().Be("Security.KeyRevoked");

        // Subsequent caller Thread C
        var threadCResult = await keyRing.GetKeyAsync(keyId, version);
        threadCResult.IsFailure.Should().BeTrue("Thread C must reject revoked key");
        threadCResult.Error.Code.Should().Be("Security.KeyRevoked");
    }

    [Fact]
    [Trait("Category", "AdversarialRace")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_ConcurrentRotationDuringInFlightStoreFetch_MustNotCacheStaleSupersededVersion()
    {
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(store);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        genResult.IsSuccess.Should().BeTrue();
        var keyId = genResult.Value.Metadata.KeyId;
        var v1 = genResult.Value.Metadata.Version;

        var fetchStartedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var proceedFetchTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var interceptingStore = new InterceptingKeyStore(store, onPostGetKeyAsync: (id, ver) =>
        {
            if (id == keyId && ver == v1)
            {
                fetchStartedTcs.TrySetResult(true);
                proceedFetchTcs.Task.GetAwaiter().GetResult();
            }
        });

        using var keyRing = new KeyRing(interceptingStore, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) });

        // Thread A fetches active key (v1)
        var fetchTask = Task.Run(async () =>
        {
            return await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption);
        });

        await fetchStartedTcs.Task;

        // Thread B rotates key: v2 becomes active, v1 becomes Retired
        var rotateResult = await lifecycle.RotateKeyAsync(KeyPurpose.Encryption);
        rotateResult.IsSuccess.Should().BeTrue();
        var v2 = rotateResult.Value.Metadata.Version;
        v2.Value.Should().BeGreaterThan(v1.Value);

        // Application invalidates active cache on rotation
        keyRing.InvalidateActiveKey(KeyPurpose.Encryption);

        // Release Thread A
        proceedFetchTcs.SetResult(true);
        var threadAResult = await fetchTask;
        threadAResult.IsSuccess.Should().BeTrue("Thread A started before rotation, returns fetched key");

        // Subsequent caller Thread C MUST observe the new version v2, NOT stale v1 in active cache!
        var threadCResult = await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption);
        threadCResult.IsSuccess.Should().BeTrue();
        threadCResult.Value.Metadata.Version.Value.Should().Be(v2.Value, "Subsequent callers must receive rotated version 2, not stale version 1");
        threadCResult.Value.Metadata.Status.Should().Be(KeyStatus.Active);
    }

    [Fact]
    [Trait("Category", "AdversarialEdgeCase")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_PrunedTombstonesUnderHighEviction_StillSafelyRejectsRevokedKeys()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        var genResult = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        var keyId = genResult.Value.Metadata.KeyId;
        var version = genResult.Value.Metadata.Version;

        using var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(1) }, notifier);
        keyRing.MaxCacheCapacity = 10;

        // Revoke the key
        var revokeResult = await lifecycle.RevokeKeyAsync(keyId, version, "Eviction test");
        revokeResult.IsSuccess.Should().BeTrue();

        // Flood tombstones past MaxCacheCapacity to force tombstone pruning
        for (int i = 0; i < 20; i++)
        {
            await notifier.NotifyRevokedAsync(KeyIdentifier.Prefixed($"dummy-{i}"), KeyVersion.Initial, KeyPurpose.Encryption);
        }

        // Force pruning with simulated future time to evict expired/overflow entries
        keyRing.PruneKeyCache(DateTimeOffset.UtcNow.AddHours(1));

        // Now lookup the originally revoked key: even if its tombstone was pruned from in-memory cache,
        // the store fetch MUST detect KeyStatus.Revoked, re-tombstone it, and reject with Security.KeyRevoked!
        var lookupResult = await keyRing.GetKeyAsync(keyId, version);
        lookupResult.IsFailure.Should().BeTrue("Pruned tombstone must still result in rejection when verified against store");
        lookupResult.Error.Code.Should().Be("Security.KeyRevoked");
    }

    [Fact]
    [Trait("Category", "AdversarialStress")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_HighConcurrentLoad_50ThreadsContinuousOperations_NeverReturnsRevokedKey()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        using var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(5) }, notifier);

        // Pre-create initial key
        var initialGen = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        initialGen.IsSuccess.Should().BeTrue();

        var revokedKeys = new ConcurrentDictionary<string, DateTimeOffset>();
        var errors = new ConcurrentBag<string>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = cts.Token;

        int successfulReads = 0;
        int expectedRejections = 0;

        // 50 concurrent reader threads
        var readers = Enumerable.Range(0, 50).Select(async threadId =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    // Alternate between GetActiveKeyAsync and random GetKeyAsync
                    if (threadId % 2 == 0)
                    {
                        var callStartTime = DateTimeOffset.UtcNow;
                        var res = await keyRing.GetActiveKeyAsync(KeyPurpose.Encryption, token);
                        if (res.IsSuccess)
                        {
                            using var k = res.Value;
                            var id = $"{k.Metadata.KeyId.Value}:{k.Metadata.Version.Value}";
                            if (revokedKeys.TryGetValue(id, out var revokedAt))
                            {
                                var delayMs = (callStartTime - revokedAt).TotalMilliseconds;
                                if (delayMs > 50)
                                {
                                    errors.Add($"CRITICAL: GetActiveKeyAsync called {delayMs:F1}ms AFTER revocation returned revoked key {id}!");
                                }
                            }
                            if (k.Metadata.Status == KeyStatus.Revoked || k.Metadata.Status == KeyStatus.Destroyed)
                            {
                                errors.Add($"CRITICAL: Active key had status {k.Metadata.Status}!");
                            }
                            var bytes = k.GetKeyBytes();
                            if (bytes.Length != 32 || bytes.ToArray().All(b => b == 0))
                            {
                                errors.Add($"CRITICAL: Key bytes were zeroed or invalid length {bytes.Length}!");
                            }
                            Interlocked.Increment(ref successfulReads);
                        }
                    }
                    else
                    {
                        // Direct lookup
                        var metaRes = await store.ListMetadataAsync(KeyPurpose.Encryption, token);
                        if (metaRes.IsSuccess && metaRes.Value.Count > 0)
                        {
                            var target = metaRes.Value[Random.Shared.Next(metaRes.Value.Count)];
                            var callStartTime = DateTimeOffset.UtcNow;
                            var res = await keyRing.GetKeyAsync(target.KeyId, target.Version, token);
                            var id = $"{target.KeyId.Value}:{target.Version.Value}";
                            if (revokedKeys.TryGetValue(id, out var revokedAt))
                            {
                                var delayMs = (callStartTime - revokedAt).TotalMilliseconds;
                                if (res.IsSuccess && delayMs > 50)
                                {
                                    errors.Add($"CRITICAL: GetKeyAsync called {delayMs:F1}ms AFTER revocation returned revoked key {id}!");
                                }
                                else if (res.IsFailure && res.Error.Code == "Security.KeyRevoked")
                                {
                                    Interlocked.Increment(ref expectedRejections);
                                }
                            }
                            else if (res.IsSuccess)
                            {
                                using var k = res.Value;
                                var bytes = k.GetKeyBytes();
                                if (bytes.Length != 32 || bytes.ToArray().All(b => b == 0))
                                {
                                    errors.Add($"CRITICAL: Key bytes were zeroed or invalid length {bytes.Length}!");
                                }
                                Interlocked.Increment(ref successfulReads);
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    errors.Add($"Unexpected exception: {ex.GetType().Name}: {ex.Message}");
                }

                await Task.Yield();
            }
        });

        // 1 mutator thread rotating and revoking
        var mutator = Task.Run(async () =>
        {
            int iteration = 0;
            try
            {
                while (!token.IsCancellationRequested)
                {
                    await Task.Delay(50, token).ConfigureAwait(false);
                    // Rotate
                    var rotateRes = await lifecycle.RotateKeyAsync(KeyPurpose.Encryption, cancellationToken: token);
                    if (rotateRes.IsSuccess)
                    {
                        keyRing.InvalidateActiveKey(KeyPurpose.Encryption);
                    }

                    // Revoke older keys periodically
                    if (++iteration % 3 == 0)
                    {
                        var listRes = await store.ListMetadataAsync(KeyPurpose.Encryption, token);
                        if (listRes.IsSuccess)
                        {
                            var activeOrRetired = listRes.Value
                                .Where(m => m.Status is KeyStatus.Retired)
                                .ToList();

                            if (activeOrRetired.Count > 0)
                            {
                                var toRevoke = activeOrRetired[0];
                                var revRes = await lifecycle.RevokeKeyAsync(toRevoke.KeyId, toRevoke.Version, "Periodic stress revocation", token);
                                if (revRes.IsSuccess)
                                {
                                    revokedKeys[$"{toRevoke.KeyId.Value}:{toRevoke.Version.Value}"] = DateTimeOffset.UtcNow;
                                }
                            }
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Clean shutdown on cancellation
            }
        });

        await Task.WhenAll(readers.Concat([mutator]));

        errors.Should().BeEmpty();
        successfulReads.Should().BeGreaterThan(50, "Concurrent reads should succeed under load");
    }

    private sealed class InterceptingKeyStore : IKeyStore
    {
        private readonly IKeyStore _inner;
        private readonly Action<KeyIdentifier, KeyVersion>? _onPostGetKeyAsync;
        private readonly Action<KeyPurpose?>? _onPostListMetadataAsync;

        public InterceptingKeyStore(
            IKeyStore inner,
            Action<KeyIdentifier, KeyVersion>? onPostGetKeyAsync = null,
            Action<KeyPurpose?>? onPostListMetadataAsync = null)
        {
            _inner = inner;
            _onPostGetKeyAsync = onPostGetKeyAsync;
            _onPostListMetadataAsync = onPostListMetadataAsync;
        }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            _inner.SaveKeyAsync(key, cancellationToken);

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
        {
            var res = await _inner.GetKeyAsync(keyId, version, cancellationToken);
            _onPostGetKeyAsync?.Invoke(keyId, version);
            return res;
        }

        public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
        {
            var res = await _inner.ListMetadataAsync(purpose, cancellationToken);
            _onPostListMetadataAsync?.Invoke(purpose);
            return res;
        }

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken = default) =>
            _inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
    }
}

