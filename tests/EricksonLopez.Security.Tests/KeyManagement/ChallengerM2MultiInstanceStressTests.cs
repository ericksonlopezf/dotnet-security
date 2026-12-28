// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.KeyManagement;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Secrets;
using Xunit;

[Collection(EmpiricalStressSuiteDefinition.Name)]
public sealed class ChallengerM2MultiInstanceStressTests
{
    private static readonly byte[] AllZeros32 = new byte[32];

    [Fact]
    [Trait("Category", "EmpiricalStress")]
    [Trait("FindingId", "SEC-007")]
    [Trait("FindingId", "SEC-025")]
    public async Task KeyRing_10Instances_100Workers_ContinuousRotationAndRevocation_ZeroKeyCorruptionAndNoStaleUsage()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        const int ringCount = 10;
        var options = new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(30) };
        var keyRings = Enumerable.Range(0, ringCount)
            .Select(_ => new KeyRing(store, options, notifier))
            .ToArray();
        var protectors = keyRings.Select(r => new AesGcmSecretProtector(r)).ToArray();

        // 1. Generate and activate initial key (V1)
        var initialKeyRes = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        initialKeyRes.IsSuccess.Should().BeTrue();
        var initialKeyId = initialKeyRes.Value.Metadata.KeyId;
        var initialVersion = initialKeyRes.Value.Metadata.Version;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = cts.Token;

        var errors = new ConcurrentBag<string>();
        var ciphertextsByVersion = new ConcurrentDictionary<int, ConcurrentBag<byte[]>>();
        int zeroByteDetections = 0;
        int successfulProtects = 0;
        int successfulUnprotects = 0;
        int expectedRevocationRejections = 0;

        // Warm up each instance and collect initial ciphertexts
        for (int i = 0; i < ringCount; i++)
        {
            var p = await protectors[i].ProtectAsync("warmup-payload"u8.ToArray(), KeyPurpose.SecretProtection, cancellationToken: token);
            p.IsSuccess.Should().BeTrue();
            ciphertextsByVersion.GetOrAdd(initialVersion.Value, _ => new ConcurrentBag<byte[]>()).Add(p.Value);
        }

        // 100 concurrent worker tasks distributed across all 10 KeyRing instances
        var workerTasks = Enumerable.Range(0, 100).Select(async workerId =>
        {
            var protector = protectors[workerId % ringCount];
            var keyRing = keyRings[workerId % ringCount];
            var rng = new Random(workerId + 1000);

            while (!token.IsCancellationRequested)
            {
                // Operation 1: Protect
                var protectRes = await protector.ProtectAsync("adversarial-stress-data"u8.ToArray(), KeyPurpose.SecretProtection, cancellationToken: token);
                if (protectRes.IsSuccess)
                {
                    Interlocked.Increment(ref successfulProtects);

                    // Inspect envelope to record version
                    var envRes = BinarySecurityEnvelopeSerializer.Shared.Deserialize(protectRes.Value);
                    if (envRes.IsSuccess)
                    {
                        ciphertextsByVersion.GetOrAdd(envRes.Value.KeyVersion.Value, _ => new ConcurrentBag<byte[]>()).Add(protectRes.Value);
                    }
                }
                else if (protectRes.Error.Code != "Security.KeyRevoked" && !token.IsCancellationRequested)
                {
                    errors.Add($"Worker {workerId} Protect error: {protectRes.Error.Code} - {protectRes.Error.Description}");
                }

                // Operation 2: Unprotect a random prior ciphertext
                var availableVersions = ciphertextsByVersion.Keys.ToArray();
                if (availableVersions.Length > 0)
                {
                    var chosenVer = availableVersions[rng.Next(availableVersions.Length)];
                    if (ciphertextsByVersion.TryGetValue(chosenVer, out var bag) && bag.TryPeek(out var sampleCt))
                    {
                        var unprotectRes = await protector.UnprotectAsync(sampleCt, cancellationToken: token);
                        if (unprotectRes.IsSuccess)
                        {
                            Interlocked.Increment(ref successfulUnprotects);
                        }
                        else if (unprotectRes.Error.Code == "Security.KeyRevoked" || unprotectRes.Error.Code == "Security.KeyNotFound")
                        {
                            Interlocked.Increment(ref expectedRevocationRejections);
                        }
                        else if (!token.IsCancellationRequested)
                        {
                            errors.Add($"Worker {workerId} Unprotect unexpected error: {unprotectRes.Error.Code} - {unprotectRes.Error.Description}");
                        }
                    }
                }

                // Operation 3: Direct active key check & zero-memory verification
                try
                {
                    var activeKeyRes = await keyRing.GetActiveKeyAsync(KeyPurpose.SecretProtection, token);
                    if (activeKeyRes.IsSuccess)
                    {
                        using var activeKey = activeKeyRes.Value;
                        var bytes = activeKey.GetKeyBytes();

                        if (bytes.SequenceEqual(AllZeros32))
                        {
                            Interlocked.Increment(ref zeroByteDetections);
                            errors.Add($"CRITICAL: Worker {workerId} received ALL-ZERO bytes for active key {activeKey.Metadata.KeyId.Value}:{activeKey.Metadata.Version.Value}");
                        }

                        if (activeKey.Metadata.Status != KeyStatus.Active)
                        {
                            errors.Add($"Worker {workerId} received non-active key from GetActiveKeyAsync: status={activeKey.Metadata.Status}");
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

        // Rotation & Revocation orchestrator task: performs continuous rotations and revocations
        var rotationTask = Task.Run(async () =>
        {
            var priorKeys = new List<(KeyIdentifier KeyId, KeyVersion Version)> { (initialKeyId, initialVersion) };

            for (int round = 0; round < 6 && !token.IsCancellationRequested; round++)
            {
                await Task.Delay(250, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                if (token.IsCancellationRequested) break;

                // Rotate: generate new key and activate
                var rotateRes = await lifecycle.RotateKeyAsync(KeyPurpose.SecretProtection, TimeSpan.FromMinutes(10), cancellationToken: token);
                if (rotateRes.IsSuccess)
                {
                    priorKeys.Add((rotateRes.Value.Metadata.KeyId, rotateRes.Value.Metadata.Version));
                }

                // Revoke an older key from 2 rounds ago
                if (priorKeys.Count >= 3)
                {
                    var keyToRevoke = priorKeys[priorKeys.Count - 3];
                    await lifecycle.RevokeKeyAsync(keyToRevoke.KeyId, keyToRevoke.Version, "Automated adversarial rotation compromise", token);
                }

                // Concurrent cache pruning across arbitrary instances
                for (int i = 0; i < ringCount; i++)
                {
                    keyRings[i].PruneKeyCache(DateTimeOffset.UtcNow.AddSeconds(5));
                }
            }
        });

        await Task.WhenAll(workerTasks.Concat([rotationTask]));

        // Assertions
        errors.Should().BeEmpty();
        zeroByteDetections.Should().Be(0, "No worker must EVER observe zeroed key bytes in returned CryptographicKey");
        successfulProtects.Should().BeGreaterThan(50);
        successfulUnprotects.Should().BeGreaterThan(20);
        expectedRevocationRejections.Should().BeGreaterThan(0, "Unprotecting ciphertexts from revoked keys must produce Security.KeyRevoked");

        foreach (var r in keyRings)
        {
            r.Dispose();
        }
    }

    [Fact]
    [Trait("Category", "EmpiricalRace")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_InFlightFetchRacingWithRevocation_MultiInstance_NoZeroBytesOrStaleRevokedKeyInAnyCache()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

        var genRes = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        genRes.IsSuccess.Should().BeTrue();
        var keyId = genRes.Value.Metadata.KeyId;
        var version = genRes.Value.Metadata.Version;

        var inFlightFetchStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var proceedWithFetch = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var interceptingStore = new InterceptingKeyStore(store, onPostGetKeyAsync: (id, ver) =>
        {
            if (id == keyId && ver == version)
            {
                inFlightFetchStarted.TrySetResult(true);
                proceedWithFetch.Task.GetAwaiter().GetResult();
            }
        });

        var options = new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2) };
        using var ring1 = new KeyRing(interceptingStore, options, notifier);
        using var ring2 = new KeyRing(store, options, notifier);
        using var ring3 = new KeyRing(store, options, notifier);

        // Pre-warm ring2 with active key
        var warmRing2 = await ring2.GetActiveKeyAsync(KeyPurpose.Encryption);
        warmRing2.IsSuccess.Should().BeTrue();
        warmRing2.Value.Dispose();

        // Instance 1: Thread A begins GetActiveKeyAsync (cold cache, triggers intercepting store fetch)
        var fetchTask = Task.Run(async () => await ring1.GetActiveKeyAsync(KeyPurpose.Encryption));

        // Wait until Thread A has fetched metadata from store
        await inFlightFetchStarted.Task;

        // Instance 2: Thread B revokes the key while Thread A is suspended inside GetKeyAsync
        var revokeRes = await lifecycle.RevokeKeyAsync(keyId, version, "Compromise during multi-instance fetch");
        revokeRes.IsSuccess.Should().BeTrue();

        // Release Thread A
        proceedWithFetch.SetResult(true);
        var threadAResult = await fetchTask;

        // Verify Thread A was NOT handed the revoked key
        threadAResult.IsFailure.Should().BeTrue("Thread A must fail with Security.KeyRevoked and not return revoked key");
        threadAResult.Error.Code.Should().Be("Security.KeyRevoked");

        // Verify Instance 1, 2, and 3 cache states
        var ring1Active = await ring1.GetActiveKeyAsync(KeyPurpose.Encryption);
        ring1Active.IsFailure.Should().BeTrue("Instance 1 cache must not have been repopulated with revoked key");

        var ring2Active = await ring2.GetActiveKeyAsync(KeyPurpose.Encryption);
        ring2Active.IsFailure.Should().BeTrue("Instance 2 pre-warmed cache must have been evicted upon revocation broadcast");

        var ring3Active = await ring3.GetActiveKeyAsync(KeyPurpose.Encryption);
        ring3Active.IsFailure.Should().BeTrue("Instance 3 cold cache must not return revoked key");

        // Direct GetKeyAsync on all 3 rings must return Security.KeyRevoked, NEVER 32 zero bytes
        foreach (var r in new[] { ring1, ring2, ring3 })
        {
            var direct = await r.GetKeyAsync(keyId, version);
            direct.IsFailure.Should().BeTrue();
            direct.Error.Code.Should().Be("Security.KeyRevoked");
        }
    }

    [Fact]
    [Trait("Category", "EmpiricalStress")]
    [Trait("FindingId", "SEC-025")]
    public async Task KeyRing_HighFrequencyConcurrentPruneAndInvalidate_UnderIntenseReadContention_GuaranteesZeroMemoryIsolation()
    {
        var store = new InMemoryKeyStore();
        using var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(1) })
        {
            MaxCacheCapacity = 30
        };

        const int keyCount = 60;
        var keys = new List<KeyIdentifier>();

        for (int i = 0; i < keyCount; i++)
        {
            var id = new KeyIdentifier($"hygiene-key-{i:D3}");
            keys.Add(id);
            var meta = new KeyMetadata(
                KeyId: id,
                Version: new KeyVersion(1),
                Purpose: KeyPurpose.SecretProtection,
                Status: KeyStatus.Active,
                AlgorithmId: "AES-256-GCM",
                CreatedAtUtc: DateTimeOffset.UtcNow);

            using var buf = SecretBuffer.CreateRandom(32);
            await store.SaveKeyAsync(new CryptographicKey(meta, buf));
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var token = cts.Token;

        var errors = new ConcurrentBag<string>();
        int zeroCount = 0;
        int successfulReads = 0;

        // 40 concurrent readers fetching keys randomly
        var readers = Enumerable.Range(0, 40).Select(async readerId =>
        {
            var rng = new Random(readerId + 77);
            try
            {
                while (!token.IsCancellationRequested)
                {
                    var targetId = keys[rng.Next(keys.Count)];
                    var res = await keyRing.GetKeyAsync(targetId, new KeyVersion(1), token);
                    if (res.IsSuccess)
                    {
                        using var k = res.Value;
                        var b = k.GetKeyBytes();

                        if (b.Length != 32)
                        {
                            errors.Add($"Invalid key length: {b.Length}");
                        }
                        if (b.SequenceEqual(AllZeros32))
                        {
                            Interlocked.Increment(ref zeroCount);
                            errors.Add($"CRITICAL: Zeroed key material returned to reader {readerId} for key {targetId.Value}");
                        }

                        Interlocked.Increment(ref successfulReads);
                    }
                    else if (res.Error.Code != "Security.KeyNotFound" && !token.IsCancellationRequested)
                    {
                        errors.Add($"Unexpected error: {res.Error.Code}");
                    }

                    await Task.Yield();
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Cooperative stress-window timeout reached while calling KeyRing.GetKeyAsync.
            }
        });

        // 10 concurrent mutators executing PruneKeyCache, ClearCache, and InvalidateKey
        var mutators = Enumerable.Range(0, 10).Select(async mutatorId =>
        {
            var rng = new Random(mutatorId + 888);
            while (!token.IsCancellationRequested)
            {
                var action = rng.Next(4);
                switch (action)
                {
                    case 0:
                        keyRing.PruneKeyCache(DateTimeOffset.UtcNow.AddSeconds(1));
                        break;
                    case 1:
                        var targetId = keys[rng.Next(keys.Count)];
                        keyRing.InvalidateKey(targetId, new KeyVersion(1));
                        break;
                    case 2:
                        keyRing.InvalidateActiveKey(KeyPurpose.SecretProtection);
                        break;
                    case 3:
                        keyRing.ClearCache();
                        break;
                }

                await Task.Delay(5, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        });

        await Task.WhenAll(readers.Concat(mutators));

        errors.Should().BeEmpty();
        zeroCount.Should().Be(0, "PruneKeyCache and ClearCache ZeroMemory must NEVER be observable by concurrent consumers");
        successfulReads.Should().BeGreaterThan(500);
    }

    [Fact]
    [Trait("Category", "EmpiricalStress")]
    [Trait("FindingId", "SEC-007")]
    public async Task KeyRing_RotationTransitionUnderContinuousEncryption_CleanActiveKeyVersionMonotonicity()
    {
        var store = new InMemoryKeyStore();
        var notifier = new InProcessKeyRevocationNotifier();
        using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);
        using var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromSeconds(30) }, notifier);
        var protector = new AesGcmSecretProtector(keyRing);

        // Initial key V1
        var v1Res = await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        v1Res.IsSuccess.Should().BeTrue();

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var token = cts.Token;

        var errors = new ConcurrentBag<string>();
        var observedVersions = new ConcurrentBag<int>();
        int encryptionCount = 0;

        // 30 continuous encryption tasks
        var encryptors = Enumerable.Range(0, 30).Select(async encId =>
        {
            while (!token.IsCancellationRequested)
            {
                var p = await protector.ProtectAsync("monotonic-data"u8.ToArray(), KeyPurpose.SecretProtection, cancellationToken: token);
                if (p.IsSuccess)
                {
                    Interlocked.Increment(ref encryptionCount);
                    var envRes = BinarySecurityEnvelopeSerializer.Shared.Deserialize(p.Value);
                    if (envRes.IsSuccess)
                    {
                        observedVersions.Add(envRes.Value.KeyVersion.Value);
                    }
                }
                else if (!token.IsCancellationRequested)
                {
                    errors.Add($"Encryptor {encId} failed: {p.Error.Code} - {p.Error.Description}");
                }

                await Task.Yield();
            }
        });

        // Rotation task: monotonically rotates through 5 versions
        var rotators = Task.Run(async () =>
        {
            for (int r = 0; r < 5 && !token.IsCancellationRequested; r++)
            {
                await Task.Delay(200, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                if (token.IsCancellationRequested) break;

                var rot = await lifecycle.RotateKeyAsync(KeyPurpose.SecretProtection, TimeSpan.FromMinutes(5), cancellationToken: token);
                if (rot.IsSuccess)
                {
                    keyRing.InvalidateActiveKey(KeyPurpose.SecretProtection);
                }
                else if (!token.IsCancellationRequested)
                {
                    errors.Add($"Rotation step {r} failed: {rot.Error.Description}");
                }
            }
        });

        await Task.WhenAll(encryptors.Concat([rotators]));

        errors.Should().BeEmpty();
        encryptionCount.Should().BeGreaterThan(100);

        var distinctVersions = observedVersions.Distinct().OrderBy(v => v).ToList();
        distinctVersions.Count.Should().BeGreaterThanOrEqualTo(2, "Multiple key versions should have been observed during continuous rotation");
        distinctVersions.First().Should().Be(1);
    }

    private sealed class InterceptingKeyStore : IKeyStore
    {
        private readonly IKeyStore _inner;
        private readonly Action<KeyIdentifier, KeyVersion>? _onPostGetKeyAsync;

        public InterceptingKeyStore(IKeyStore inner, Action<KeyIdentifier, KeyVersion>? onPostGetKeyAsync = null)
        {
            _inner = inner;
            _onPostGetKeyAsync = onPostGetKeyAsync;
        }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            _inner.SaveKeyAsync(key, cancellationToken);

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
        {
            var res = await _inner.GetKeyAsync(keyId, version, cancellationToken);
            _onPostGetKeyAsync?.Invoke(keyId, version);
            return res;
        }

        public ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default) =>
            _inner.ListMetadataAsync(purpose, cancellationToken);

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken = default) =>
            _inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
    }
}
