// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreRound12GapClosureTests
{
    private sealed class ManualClock(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _now = initialUtc;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class ThrowingRevocationNotifier : IKeyRevocationNotifier
    {
        public ValueTask NotifyRevokedAsync(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Simulated revocation transport outage.");

        public IDisposable Subscribe(Action<KeyIdentifier, KeyVersion, KeyPurpose> callback) =>
            new NoOpDisposable();

        private sealed class NoOpDisposable : IDisposable
        {
            public void Dispose()
            {
            }
        }
    }

    [Fact]
    public void AesGcmAndChaCha20AndHkdfEngines_TelemetryAndTamperedDestinationScrubbing_EmitsTagsAndZeroesCallerBuffer()
    {
        var activities = new List<Activity>();
        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activities.Add
        };
        ActivitySource.AddActivityListener(activityListener);

        var key = RandomNumberGenerator.GetBytes(32);
        var plaintext = "telemetry-and-zeroing-contract"u8.ToArray();
        var aad = "context-aad"u8.ToArray();

        // 1. AesGcm span Encrypt + valid Decrypt + tampered Decrypt caller destination scrubbing
        Span<byte> aesNonce = stackalloc byte[12];
        var aesCipher = new byte[plaintext.Length];
        Span<byte> aesTag = stackalloc byte[16];
        var aesEncRes = AesGcmEncryptionEngine.Shared.Encrypt(plaintext, key, aesNonce, aesCipher, aesTag, aad);
        aesEncRes.IsSuccess.Should().BeTrue();

        var aesSpanAct = activities.Last(a => a.OperationName == SecurityActivitySource.EncryptOperation);
        aesSpanAct.GetTagItem(SecurityActivitySource.TagAlgorithm).Should().Be("aes-256-gcm");
        aesSpanAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("success");

        var dirtyAesDest = Enumerable.Repeat((byte)0xAA, plaintext.Length).ToArray();
        Span<byte> badAesTag = stackalloc byte[16];
        aesTag.CopyTo(badAesTag);
        badAesTag[0] ^= 0xFF;

        var aesFailDec = AesGcmEncryptionEngine.Shared.Decrypt(aesCipher, key, aesNonce, badAesTag, aad, dirtyAesDest, out int aesWritten);
        aesFailDec.IsFailure.Should().BeTrue();
        aesWritten.Should().Be(0);
        dirtyAesDest.Should().OnlyContain(b => b == 0);

        var aesFailAct = activities.Last(a => a.OperationName == SecurityActivitySource.DecryptOperation);
        aesFailAct.Status.Should().Be(ActivityStatusCode.Error);
        aesFailAct.StatusDescription.Should().NotBeNullOrWhiteSpace();
        aesFailAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("failure");
        aesFailAct.GetTagItem(SecurityActivitySource.TagErrorCode).Should().Be("AuthenticationTagMismatch");

        // 2. ChaCha20Poly1305 allocating Encrypt + span Encrypt + valid Decrypt + tampered Decrypt
        if (ChaCha20Poly1305EncryptionEngine.IsSupported)
        {
            activities.Clear();
            var chachaAllocRes = ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(plaintext, key, aad);
            chachaAllocRes.IsSuccess.Should().BeTrue();

            var chachaAllocAct = activities.Single(a => a.OperationName == SecurityActivitySource.EncryptOperation);
            chachaAllocAct.GetTagItem(SecurityActivitySource.TagAlgorithm).Should().Be("chacha20-poly1305");
            chachaAllocAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("success");

            activities.Clear();
            Span<byte> chachaNonce = stackalloc byte[12];
            var chachaCipher = new byte[plaintext.Length];
            Span<byte> chachaTag = stackalloc byte[16];
            var chachaSpanRes = ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(plaintext, key, chachaNonce, chachaCipher, chachaTag, aad);
            chachaSpanRes.IsSuccess.Should().BeTrue();

            var chachaSpanAct = activities.Single(a => a.OperationName == SecurityActivitySource.EncryptOperation);
            chachaSpanAct.GetTagItem(SecurityActivitySource.TagAlgorithm).Should().Be("chacha20-poly1305");
            chachaSpanAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("success");

            activities.Clear();
            var validChachaDest = new byte[plaintext.Length];
            var chachaValidDec = ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(
                chachaCipher, key, chachaNonce, chachaTag, aad, validChachaDest, out int chachaOkBytes);
            chachaValidDec.IsSuccess.Should().BeTrue();
            chachaOkBytes.Should().Be(plaintext.Length);

            var chachaOkAct = activities.Single(a => a.OperationName == SecurityActivitySource.DecryptOperation);
            chachaOkAct.GetTagItem(SecurityActivitySource.TagAlgorithm).Should().Be("chacha20-poly1305");
            chachaOkAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("success");

            activities.Clear();
            var dirtyChachaDest = Enumerable.Repeat((byte)0xCC, plaintext.Length).ToArray();
            Span<byte> badChachaTag = stackalloc byte[16];
            chachaTag.CopyTo(badChachaTag);
            badChachaTag[0] ^= 0xFF;

            var chachaFailDec = ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(
                chachaCipher, key, chachaNonce, badChachaTag, aad, dirtyChachaDest, out _);
            chachaFailDec.IsFailure.Should().BeTrue();
            dirtyChachaDest.Should().OnlyContain(b => b == 0);

            var chachaFailAct = activities.Single(a => a.OperationName == SecurityActivitySource.DecryptOperation);
            chachaFailAct.Status.Should().Be(ActivityStatusCode.Error);
            chachaFailAct.StatusDescription.Should().NotBeNullOrWhiteSpace();
            chachaFailAct.GetTagItem(SecurityActivitySource.TagErrorCode).Should().Be("AuthenticationTagMismatch");
        }

        // 3. HkdfAesGcmEncryptionEngine tampered Decrypt zeroes caller plaintextDestination
        var hkdfEnc = HkdfAesGcmEncryptionEngine.Shared.Encrypt(plaintext, key, aad);
        hkdfEnc.IsSuccess.Should().BeTrue();
        var dirtyHkdfDest = Enumerable.Repeat((byte)0xDD, plaintext.Length).ToArray();
        var badHkdfTag = hkdfEnc.Value.Tag.ToArray();
        badHkdfTag[0] ^= 0xFF;

        var hkdfFail = HkdfAesGcmEncryptionEngine.Shared.Decrypt(
            hkdfEnc.Value.Ciphertext.Span, key, hkdfEnc.Value.Nonce.Span, badHkdfTag, aad, dirtyHkdfDest, out _);
        hkdfFail.IsFailure.Should().BeTrue();
        dirtyHkdfDest.Should().OnlyContain(b => b == 0);
    }

    [Fact]
    public void PasswordHashers_TelemetryAndBoundaryLengthsAndSpoofedFallback_EmitsExpectedTagsAndEnforcesExact512Limit()
    {
        var activities = new List<Activity>();
        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activities.Add
        };
        ActivitySource.AddActivityListener(activityListener);

        var legacyDurations = new List<double>();
        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == SecurityMeter.MeterName &&
                instrument.Name == "security.legacypbkdf2.hashing_duration_ms")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.SetMeasurementEventCallback<double>((_, measurement, _, _) => legacyDurations.Add(measurement));
        meterListener.Start();

        var legacyHasher = new LegacyPbkdf2PasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1, saltSizeBytes: 16);
        string legacyHash = legacyHasher.HashPassword("CorrectHorseBatteryStaple!");

        var legacyHashAct = activities.Single(a => a.OperationName == SecurityActivitySource.HashPasswordOperation);
        legacyHashAct.GetTagItem(SecurityActivitySource.TagHashAlgorithm).Should().Be("pbkdf2-sha512");
        legacyHashAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("success");
        legacyDurations.Should().ContainSingle().Which.Should().BeGreaterThanOrEqualTo(0.0);

        activities.Clear();
        var legacyVerifyRes = legacyHasher.VerifyPassword("CorrectHorseBatteryStaple!", legacyHash);
        legacyVerifyRes.Should().Be(PasswordVerificationResult.Success);
        var legacyVerifyAct = activities.Single(a => a.OperationName == SecurityActivitySource.VerifyPasswordOperation);
        legacyVerifyAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("success");

        // Exact 512-char boundary on LegacyPbkdf2PasswordHasher, Pbkdf2PasswordHasher, and CompositePasswordHasher
        var parts = legacyHash.Split('$', StringSplitOptions.RemoveEmptyEntries);
        string prefixAndHeader = $"$legacy-pbkdf2${parts[1]}${parts[2]},x=";
        string suffix = $"${parts[3]}${parts[4]}";
        int fillerLen = 512 - prefixAndHeader.Length - suffix.Length;
        string exact512Legacy = prefixAndHeader + new string('a', fillerLen) + suffix;
        exact512Legacy.Length.Should().Be(512);
        legacyHasher.VerifyPassword("CorrectHorseBatteryStaple!", exact512Legacy)
            .Should().Be(PasswordVerificationResult.Success);
        legacyHasher.VerifyPassword("CorrectHorseBatteryStaple!", exact512Legacy + "a")
            .Should().Be(PasswordVerificationResult.Failed);

        var composite = new CompositePasswordHasher(Pbkdf2PasswordHasher.Default);
        composite.VerifyPassword("CorrectHorseBatteryStaple!", exact512Legacy)
            .Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        // Argon2id telemetry + modern success vs unpadded t=120000 legacy spoofed fallback
        using var argon = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1, saltSizeBytes: 16);
        string argonHash = argon.HashPassword("ModernArgonSecret!");

        activities.Clear();
        argon.VerifyPassword("ModernArgonSecret!", argonHash).Should().Be(PasswordVerificationResult.Success);
        var argonVerifyAct = activities.Single(a => a.OperationName == SecurityActivitySource.VerifyPasswordOperation);
        argonVerifyAct.GetTagItem(SecurityActivitySource.TagHashAlgorithm).Should().Be("argon2id");
        argonVerifyAct.GetTagItem(SecurityActivitySource.TagResult).Should().Be("success");

        var compositeArgonPrimary = new CompositePasswordHasher(argon);
        compositeArgonPrimary.VerifyPassword("ModernArgonSecret!", argonHash).Should().Be(PasswordVerificationResult.Success);

        // Unpadded 24-byte Base64 (32 chars, zero '=' padding) with ",t=120000," triggers IsPotentialLegacySpoofedArgon2idHash ONLY via Contains(",t=120000,")
        byte[] salt24 = RandomNumberGenerator.GetBytes(24);
        byte[] derived24 = Rfc2898DeriveBytes.Pbkdf2(
            "LegacySpoofedSecret!".AsSpan(),
            salt24,
            120_000,
            HashAlgorithmName.SHA512,
            24);
        string salt24B64 = Convert.ToBase64String(salt24);
        string derived24B64 = Convert.ToBase64String(derived24);
        salt24B64.EndsWith('=').Should().BeFalse();
        derived24B64.EndsWith('=').Should().BeFalse();

        string unpaddedSpoofed = $"$argon2id$v=19$m=65536,t=120000,p=4${salt24B64}${derived24B64}";
        unpaddedSpoofed.EndsWith('=').Should().BeFalse();
        compositeArgonPrimary.VerifyPassword("LegacySpoofedSecret!", unpaddedSpoofed)
            .Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        argon.VerifyPassword("LegacySpoofedSecret!", unpaddedSpoofed)
            .Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        argon.VerifyPassword("WrongPassword!", unpaddedSpoofed)
            .Should().Be(PasswordVerificationResult.Failed);
    }

    [Fact]
    public async Task ApiKeyValidatorAndGeneratorAndTokenHasher_MetricsAndBoundaries_EmitsExactMetricTagsAndEnforcesBounds()
    {
        var metricTags = new List<string>();
        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == SecurityMeter.MeterName &&
                instrument.Name == "security.apikey.validations_total")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var kv in tags)
            {
                if (kv.Key == "security.result" && kv.Value is string s)
                {
                    metricTags.Add(s);
                }
            }
        });
        meterListener.Start();

        using var hasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        var generator = new ApiKeyGenerator(hasher);

        var actWhitespacePrefix = () => generator.GenerateApiKey("tenant-1", "key", "   ");
        actWhitespacePrefix.Should().Throw<ArgumentException>();
        var actWhitespacePrefixBuf = () => generator.GenerateApiKeySecretBuffer("tenant-1", "key", "   ");
        actWhitespacePrefixBuf.Should().Throw<ArgumentException>();

        var store = new InMemoryApiKeyStore();
        var validator = new ApiKeyValidator(store, hasher, expectedPrefix: "ek_live");

        // 1. Malformed format -> "invalid" metric
        metricTags.Clear();
        (await validator.ValidateApiKeyAsync("malformed-no-underscore")).IsFailure.Should().BeTrue();
        metricTags.Should().ContainSingle().Which.Should().Be("invalid");

        // 2. Prefix mismatch -> "invalid" metric
        metricTags.Clear();
        (await validator.ValidateApiKeyAsync("ek_test_1234567890abcdef_secretvalue")).IsFailure.Should().BeTrue();
        metricTags.Should().ContainSingle().Which.Should().Be("invalid");

        // 3. Printable ASCII boundary in secret segment: '!' (0x21) and '~' (0x7E) are structurally valid; ' ' (0x20) and '\x7F' are format-invalid
        string boundarySecret = "!validPrintableAsciiSecret~";
        var boundaryKeyId = new ApiKeyId("ek_live_abcdef0123456789");
        var boundaryApiKey = new ApiKey(
            Id: boundaryKeyId,
            OwnerId: "owner-1",
            Name: "cidr-key",
            DisplayPrefix: "ek_live_abcdef0123456789_****",
            HashedSecret: hasher.HashToken(boundarySecret),
            CreatedAtUtc: DateTimeOffset.UtcNow.AddMinutes(-5),
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddHours(1))
        {
            AllowedCidrs = new[] { "10.0.0.0/8" }
        };
        (await store.SaveAsync(boundaryApiKey)).IsSuccess.Should().BeTrue();

        // Null IP on CIDR-restricted key -> "ip_rejected"
        metricTags.Clear();
        var nullIpRes = await validator.ValidateApiKeyAsync($"{boundaryKeyId.Value}_{boundarySecret}", clientIpAddress: null);
        nullIpRes.IsFailure.Should().BeTrue();
        metricTags.Should().ContainSingle().Which.Should().Be("ip_rejected");

        // Disallowed IP on CIDR-restricted key -> "ip_not_allowed"
        metricTags.Clear();
        var badIpRes = await validator.ValidateApiKeyAsync($"{boundaryKeyId.Value}_{boundarySecret}", IPAddress.Parse("192.168.1.25"));
        badIpRes.IsFailure.Should().BeTrue();
        metricTags.Should().ContainSingle().Which.Should().Be("ip_not_allowed");

        // Allowed IP succeeds
        var okIpRes = await validator.ValidateApiKeyAsync($"{boundaryKeyId.Value}_{boundarySecret}", IPAddress.Parse("10.1.2.3"));
        okIpRes.IsSuccess.Should().BeTrue();

        // Control char 0x007F (ASCII DEL) and space 0x20 rejected as format invalid
        (await validator.ValidateApiKeyAsync($"{boundaryKeyId.Value}_secret\u007Fchar")).Error.Message.Should().Contain("format is invalid");
        (await validator.ValidateApiKeyAsync($"{boundaryKeyId.Value}_secret char")).Error.Message.Should().Contain("format is invalid");

        // HmacSha256TokenHasher: '/' (ASCII 47 = '0' - 1) and ':' (ASCII 58 = '9' + 1) in expectedHash must fail hex decoding even if low nibble matches
        string realDigest = hasher.HashToken("nibble-probe");
        string slashForged = "/" + realDigest[1..];
        string colonForged = ":" + realDigest[1..];
        hasher.VerifyToken("nibble-probe", slashForged).Should().BeFalse();
        hasher.VerifyToken("nibble-probe", colonForged).Should().BeFalse();

        // Long token > 256 UTF-8 bytes exercises ArrayPool path
        string longToken = new('Z', 300);
        string longDigest = hasher.HashToken(longToken);
        hasher.VerifyToken(longToken, longDigest).Should().BeTrue();
    }

    [Fact]
    public async Task KeyLifecycleAndKeyRingAndRsaKeyRing_AuditTelemetryAndHeapMemoryZeroing_ScrubsEveryCachedAndActiveKeyBuffer()
    {
        var activities = new List<Activity>();
        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activities.Add
        };
        ActivitySource.AddActivityListener(activityListener);

        // 1. KeyLifecycleManager error telemetry spans + store-wide active-key notification
        var store = new InMemoryKeyStore();
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 28, 12, 0, 0, TimeSpan.Zero));
        using var observerRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(10) }, null, clock);

        using var failStopManager = new KeyLifecycleManager(
            store,
            eventPublisher: _ => throw new InvalidOperationException("Audit sink down"),
            failOnAuditFailure: true,
            revocationNotifier: new ThrowingRevocationNotifier(),
            keyRing: null,
            timeProvider: clock);

        var genRes = await failStopManager.GenerateAndActivateKeyAsync(KeyPurpose.Encryption);
        genRes.IsSuccess.Should().BeTrue();
        var v1Key = genRes.Value;

        // Warm observerRing active cache, then verify RotateKeyAsync fail-stop sets Error status on Activity
        (await observerRing.GetActiveKeyAsync(KeyPurpose.Encryption)).IsSuccess.Should().BeTrue();
        activities.Clear();
        var failStopRotate = await failStopManager.RotateKeyAsync(KeyPurpose.Encryption);
        failStopRotate.IsFailure.Should().BeTrue();
        activities.Single(a => a.OperationName == "KeyLifecycleEventFailed").Status.Should().Be(ActivityStatusCode.Error);

        // Degraded audit mode on RotateKeyAsync + RevokeKeyAsync sets Error status on both activities
        using var degradedManager = new KeyLifecycleManager(
            store,
            eventPublisher: _ => throw new InvalidOperationException("Degraded audit error"),
            failOnAuditFailure: false,
            revocationNotifier: new ThrowingRevocationNotifier(),
            keyRing: null,
            timeProvider: clock);

        activities.Clear();
        var okRotate = await degradedManager.RotateKeyAsync(KeyPurpose.Encryption);
        okRotate.IsSuccess.Should().BeTrue();
        activities.Single(a => a.OperationName == "KeyLifecycleEventFailed").Status.Should().Be(ActivityStatusCode.Error);

        activities.Clear();
        var revokeRes = await degradedManager.RevokeKeyAsync(v1Key.Metadata.KeyId, v1Key.Metadata.Version, "compromised");
        revokeRes.IsSuccess.Should().BeTrue();
        activities.Single(a => a.OperationName == "KeyRevocationNotificationFailed").Status.Should().Be(ActivityStatusCode.Error);
        activities.Single(a => a.OperationName == "KeyLifecycleEventFailed").Status.Should().Be(ActivityStatusCode.Error);

        // 2. KeyRing heap-buffer ZeroMemory verification across InvalidateKey, InvalidateActiveKey, PruneKeyCache, and Dispose
        var activeCacheField = typeof(KeyRing).GetField("_activeKeyCache", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var keyCacheField = typeof(KeyRing).GetField("_keyCache", BindingFlags.Instance | BindingFlags.NonPublic)!;

        static byte[] GrabCachedBytes(object dictObj)
        {
            foreach (DictionaryEntry de in (IDictionary)dictObj)
            {
                var bytesField = de.Value!.GetType().GetField("Item2")!;
                return (byte[])bytesField.GetValue(de.Value)!;
            }

            throw new InvalidOperationException("Expected non-empty cache dictionary.");
        }

        var store2 = new InMemoryKeyStore();
        using var cleanMgr = new KeyLifecycleManager(store2, null, false, null, null, clock);
        var kRes = await cleanMgr.GenerateAndActivateKeyAsync(KeyPurpose.Signing);
        kRes.IsSuccess.Should().BeTrue();
        var kMeta = kRes.Value.Metadata;

        using (var ringA = new KeyRing(store2, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5) }, null, clock))
        {
            (await ringA.GetActiveKeyAsync(KeyPurpose.Signing)).IsSuccess.Should().BeTrue();
            byte[] activeBytes1 = GrabCachedBytes(activeCacheField.GetValue(ringA)!);
            byte[] keyBytes1 = GrabCachedBytes(keyCacheField.GetValue(ringA)!);
            activeBytes1.Should().Contain(b => b != 0);
            keyBytes1.Should().Contain(b => b != 0);

            ringA.InvalidateKey(kMeta.KeyId, kMeta.Version);
            activeBytes1.Should().OnlyContain(b => b == 0);
            keyBytes1.Should().OnlyContain(b => b == 0);

            (await ringA.GetActiveKeyAsync(KeyPurpose.Signing)).IsSuccess.Should().BeTrue();
            byte[] activeBytes2 = GrabCachedBytes(activeCacheField.GetValue(ringA)!);
            byte[] keyBytes2 = GrabCachedBytes(keyCacheField.GetValue(ringA)!);
            ringA.InvalidateKey(kMeta.KeyId, version: null);
            activeBytes2.Should().OnlyContain(b => b == 0);
            keyBytes2.Should().OnlyContain(b => b == 0);

            (await ringA.GetActiveKeyAsync(KeyPurpose.Signing)).IsSuccess.Should().BeTrue();
            byte[] activeBytes3 = GrabCachedBytes(activeCacheField.GetValue(ringA)!);
            ringA.InvalidateActiveKey(KeyPurpose.Signing);
            activeBytes3.Should().OnlyContain(b => b == 0);

            (await ringA.GetActiveKeyAsync(KeyPurpose.Signing)).IsSuccess.Should().BeTrue();
            byte[] activeBytes4 = GrabCachedBytes(activeCacheField.GetValue(ringA)!);
            ringA.InvalidateActiveKey(kMeta.KeyId);
            activeBytes4.Should().OnlyContain(b => b == 0);

            (await ringA.GetKeyAsync(kMeta.KeyId, kMeta.Version)).IsSuccess.Should().BeTrue();
            byte[] keyBytes5 = GrabCachedBytes(keyCacheField.GetValue(ringA)!);
            ringA.PruneKeyCache(clock.GetUtcNow().AddMinutes(10));
            keyBytes5.Should().OnlyContain(b => b == 0);

            ringA.InvalidateAll();
            (await ringA.GetActiveKeyAsync(KeyPurpose.Signing)).IsSuccess.Should().BeTrue();
            byte[] activeBytes6 = GrabCachedBytes(activeCacheField.GetValue(ringA)!);
            byte[] keyBytes6 = GrabCachedBytes(keyCacheField.GetValue(ringA)!);
            ringA.Dispose();
            activeBytes6.Should().OnlyContain(b => b == 0);
            keyBytes6.Should().OnlyContain(b => b == 0);
        }

        // 3. RsaKeyRing heap-field _activeParameters ZeroMemory on RegisterRotatedKey and Dispose
        var rsaRing = RsaKeyRing.CreateEphemeral("kid-v1", 2048, clock);
        var activeParamsField = typeof(RsaKeyRing).GetField("_activeParameters", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var initialParams = (RSAParameters)activeParamsField.GetValue(rsaRing)!;

        rsaRing.GenerateAndActivateKey("kid-v2", 2048, TimeSpan.FromMinutes(5));
        initialParams.D.Should().OnlyContain(b => b == 0);
        initialParams.P.Should().OnlyContain(b => b == 0);
        initialParams.Q.Should().OnlyContain(b => b == 0);
        initialParams.DP.Should().OnlyContain(b => b == 0);
        initialParams.DQ.Should().OnlyContain(b => b == 0);
        initialParams.InverseQ.Should().OnlyContain(b => b == 0);

        // Exact expiry boundary on GetValidationKeys (ExpiresAtUtc == now is pruned/excluded)
        clock.Advance(TimeSpan.FromMinutes(5));
        rsaRing.GetValidationKeys().Select(k => k.KeyId).Should().Equal("kid-v2");

        var actBlankKid = () => rsaRing.GenerateAndActivateKey("   ");
        actBlankKid.Should().Throw<ArgumentException>();
        var actTooBig = () => rsaRing.GenerateAndActivateKey("kid-big", 8193);
        actTooBig.Should().Throw<ArgumentOutOfRangeException>();

        var rotatedParams = (RSAParameters)activeParamsField.GetValue(rsaRing)!;
        rsaRing.Dispose();
        rotatedParams.D.Should().OnlyContain(b => b == 0);
        rotatedParams.P.Should().OnlyContain(b => b == 0);
        rotatedParams.Q.Should().OnlyContain(b => b == 0);
        rotatedParams.DP.Should().OnlyContain(b => b == 0);
        rotatedParams.DQ.Should().OnlyContain(b => b == 0);
        rotatedParams.InverseQ.Should().OnlyContain(b => b == 0);
        rsaRing.ValidationKeyCount.Should().Be(0);
    }

    [Fact]
    public async Task SecretProtectorsAndKmsAndHmacAndMakerChecker_HeapWipingAndMalformedPayloads_ScrubsKeysAndRejectsTamperedFrames()
    {
        // 1. LocalAesGcmKmsKeyWrappingProvider: RotateKek scrubs old _kek + UnwrapKeyAsync reports "v153" on format byte 0x99
        var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var kekField = typeof(LocalAesGcmKmsKeyWrappingProvider).GetField("_kek", BindingFlags.Instance | BindingFlags.NonPublic)!;
        byte[] kekRef = (byte[])kekField.GetValue(kms)!;
        byte[] oldKekSnapshot = (byte[])kekRef.Clone();
        oldKekSnapshot.Should().Contain(b => b != 0);

        var badEnvelope = new byte[40];
        badEnvelope[0] = 0x99; // 153
        var unwrapBadVer = await kms.UnwrapKeyAsync(badEnvelope);
        unwrapBadVer.IsFailure.Should().BeTrue();
        unwrapBadVer.Error.Message.Should().Contain("0x99");

        kms.RotateKek(RandomNumberGenerator.GetBytes(32));
        kms.Dispose();
        kekRef.Should().OnlyContain(b => b == 0);

        // 2. VersionedAesGcmSecretProtector: descending MasterKeys order + RotateMasterKey purge + Dispose scrubs _keysByVersion + bad format/version errors
        var secOpts = new VersionedSecretProtectorOptions { HkdfDomainPrefix = "el.test", ActiveKeyVersion = 1 };
        secOpts.MasterKeys[3] = RandomNumberGenerator.GetBytes(32);
        secOpts.MasterKeys[2] = RandomNumberGenerator.GetBytes(32);
        secOpts.MasterKeys[1] = RandomNumberGenerator.GetBytes(32);

        var protector = new VersionedAesGcmSecretProtector(secOpts);
        protector.ActiveKeyVersion.Should().Be(1);

        var keysDictField = typeof(VersionedAesGcmSecretProtector).GetField("_keysByVersion", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var internalKeys = (Dictionary<int, byte[]>)keysDictField.GetValue(protector)!;
        byte[] v1Ref = internalKeys[1];
        byte[] v2Ref = internalKeys[2];
        byte[] v3PreRef = internalKeys[3];

        protector.RotateMasterKey(3, RandomNumberGenerator.GetBytes(32), purgeRetiredKeys: true);
        v3PreRef.Should().OnlyContain(b => b == 0);
        v1Ref.Should().OnlyContain(b => b == 0);
        v2Ref.Should().OnlyContain(b => b == 0);

        var badPayloadVer = new byte[35];
        badPayloadVer[0] = 0x99;
        var unprotBadFmt = protector.UnprotectStringFromBytes(badPayloadVer, "purpose", "tenant:1");
        unprotBadFmt.Error.Message.Should().Contain("0x99");

        var missingKeyPayload = new byte[35];
        missingKeyPayload[0] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(missingKeyPayload.AsSpan(1, 2), 7);
        var unprotMissingKey = protector.UnprotectStringFromBytes(missingKeyPayload, "purpose", "tenant:1");
        unprotMissingKey.Error.Message.Should().Contain("7");

        byte[] v3Ref = internalKeys[3];
        protector.Dispose();
        v3Ref.Should().OnlyContain(b => b == 0);
        internalKeys.Count.Should().Be(0);

        // 3. VersionedCredentialHmacService: descending PepperKeys order + Dispose scrubs _pepperRing + ServiceCredentialEvaluator bounds
        var hmacOpts = new VersionedCredentialHmacOptions { HkdfDomainPrefix = "el.hmac" };
        hmacOpts.PepperKeys[2] = RandomNumberGenerator.GetBytes(32);
        hmacOpts.PepperKeys[1] = RandomNumberGenerator.GetBytes(32);

        var credHmac = new VersionedCredentialHmacService(hmacOpts);
        credHmac.ActivePepperVersion.Should().Be(2);

        var evaluator = new ServiceCredentialEvaluator(credHmac);
        evaluator.TryExtractKeyPrefix(new string('a', 42), out _).Should().BeFalse();
        evaluator.TryExtractKeyPrefix("sk__12345678_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq", out _).Should().BeFalse();

        var pepperField = typeof(VersionedCredentialHmacService).GetField("_pepperRing", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var pepperRing = (FrozenDictionary<int, byte[]>)pepperField.GetValue(credHmac)!;
        byte[] p1Ref = pepperRing[1];
        byte[] p2Ref = pepperRing[2];

        credHmac.Dispose();
        credHmac.Dispose();
        p1Ref.Should().OnlyContain(b => b == 0);
        p2Ref.Should().OnlyContain(b => b == 0);

        // 4. MakerCheckerGrantValidator: Dispose scrubs _signingKey + middle dot at index 0 + signed malformed binary payload frames
        byte[] mcKey = RandomNumberGenerator.GetBytes(32);
        var mcValidator = new MakerCheckerGrantValidator(mcKey);

        static string SignRawPayload(byte[] signingKey, byte[] payload)
        {
            ReadOnlySpan<byte> header = "EL.MCG.V2"u8;
            byte[] framed = new byte[header.Length + 4 + payload.Length];
            header.CopyTo(framed);
            BinaryPrimitives.WriteInt32LittleEndian(framed.AsSpan(header.Length, 4), payload.Length);
            payload.CopyTo(framed.AsSpan(header.Length + 4));
            byte[] mac = HMACSHA256.HashData(signingKey, framed);
            return $"mcg2.{CanonicalBase64Url.Encode(payload)}.{CanonicalBase64Url.Encode(mac)}";
        }

        // Dot at index 0 of middle segment ("mcg2..payload.mac")
        var fourSegErr = await mcValidator.ValidateAsync("mcg2..payload.mac", "maker-1", "payments.approve");
        fourSegErr.Error.Code.Should().Be("MakerChecker.MalformedToken");
        fourSegErr.Error.Message.Should().Contain("three segments");

        // Signed 101-byte payload (< 102 minimum)
        var short101 = new byte[101];
        short101[0] = 2;
        (await mcValidator.ValidateAsync(SignRawPayload(mcKey, short101), "maker-1", "payments.approve"))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Signed 103-byte payload where 5th string header lacks 4 bytes (offset + 4 > source.Length)
        byte[] BuildHeader82()
        {
            var buf = new List<byte> { 2 };
            buf.AddRange(Guid.NewGuid().ToByteArray());
            buf.AddRange(Guid.Empty.ToByteArray());
            buf.AddRange(Guid.Empty.ToByteArray());
            buf.AddRange(Guid.Empty.ToByteArray());
            var ts = new byte[16];
            long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            BinaryPrimitives.WriteInt64LittleEndian(ts.AsSpan(0, 8), nowSec);
            BinaryPrimitives.WriteInt64LittleEndian(ts.AsSpan(8, 8), nowSec + 300);
            buf.AddRange(ts);
            buf.Add(0); // unbound
            return buf.ToArray();
        }

        static void AppendSegment(List<byte> dst, ReadOnlySpan<byte> seg)
        {
            Span<byte> len = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(len, seg.Length);
            dst.AddRange(len.ToArray());
            dst.AddRange(seg.ToArray());
        }

        // Case A: truncated before 5th length header (offset + 4 > source.Length)
        var truncHeader = new List<byte>(BuildHeader82());
        AppendSegment(truncHeader, "maker"u8);
        AppendSegment(truncHeader, "checker"u8);
        AppendSegment(truncHeader, "scope"u8);
        AppendSegment(truncHeader, "*"u8);
        truncHeader.AddRange(new byte[] { 1, 0 }); // only 2 bytes instead of 4-byte length!
        (await mcValidator.ValidateAsync(SignRawPayload(mcKey, truncHeader.ToArray()), "maker", "scope"))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Case B: byteLen == 0
        var zeroLenSeg = new List<byte>(BuildHeader82());
        zeroLenSeg.AddRange(new byte[20]); // five 0-length headers (total 102 bytes!)
        (await mcValidator.ValidateAsync(SignRawPayload(mcKey, zeroLenSeg.ToArray()), "maker", "scope"))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Case C: invalid UTF-8 byte 0xFF triggers StrictUtf8 DecoderFallbackException
        var badUtf8Seg = new List<byte>(BuildHeader82());
        AppendSegment(badUtf8Seg, new byte[] { 0xFF, 0xFE });
        AppendSegment(badUtf8Seg, "checker"u8);
        AppendSegment(badUtf8Seg, "scope"u8);
        AppendSegment(badUtf8Seg, "*"u8);
        AppendSegment(badUtf8Seg, "*"u8);
        (await mcValidator.ValidateAsync(SignRawPayload(mcKey, badUtf8Seg.ToArray()), "maker", "scope"))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Case D: declared byteLen (50) exceeds remaining source bytes (10) -> catches offset - byteLen mutation
        var overflowLenSeg = new List<byte>(BuildHeader82());
        AppendSegment(overflowLenSeg, "maker"u8);
        AppendSegment(overflowLenSeg, "checker"u8);
        AppendSegment(overflowLenSeg, "scope"u8);
        AppendSegment(overflowLenSeg, "*"u8);
        Span<byte> len50 = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len50, 50);
        overflowLenSeg.AddRange(len50.ToArray());
        overflowLenSeg.AddRange(new byte[10]);
        (await mcValidator.ValidateAsync(SignRawPayload(mcKey, overflowLenSeg.ToArray()), "maker", "scope"))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Case E: declared byteLen (1025 > MaxFieldLengthChars * 4) -> catches && and >= 1024 mutations
        var hugeLenSeg = new List<byte>(BuildHeader82());
        Span<byte> len1025 = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len1025, 1025);
        hugeLenSeg.AddRange(len1025.ToArray());
        hugeLenSeg.AddRange(new byte[10]);
        (await mcValidator.ValidateAsync(SignRawPayload(mcKey, hugeLenSeg.ToArray()), "maker", "scope"))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");

        // Case F: exact 1024-byte UTF-8 segment is within MaxFieldLengthChars * 4 bound before field token check
        var exact1024Seg = new List<byte>(BuildHeader82());
        AppendSegment(exact1024Seg, Enumerable.Repeat((byte)'a', 256).ToArray());
        AppendSegment(exact1024Seg, "checker"u8);
        AppendSegment(exact1024Seg, "scope"u8);
        AppendSegment(exact1024Seg, "*"u8);
        AppendSegment(exact1024Seg, "*"u8);
        var exact256Res = await mcValidator.ValidateAsync(SignRawPayload(mcKey, exact1024Seg.ToArray()), new string('a', 256), "scope");
        exact256Res.IsSuccess.Should().BeTrue();

        var signingKeyField = typeof(MakerCheckerGrantValidator).GetField("_signingKey", BindingFlags.Instance | BindingFlags.NonPublic)!;
        byte[] internalMcKey = (byte[])signingKeyField.GetValue(mcValidator)!;
        mcValidator.Dispose();
        mcValidator.Dispose();
        internalMcKey.Should().OnlyContain(b => b == 0);
    }

    [Fact]
    public void ConstantTimeComparerAndCryptographicRandomAndPciDataGuard_EdgeBoundaries_BehaveDeterministically()
    {
        // 1. ConstantTimeComparer null coalescing & StackUtf8BufferLimit (256) boundary
        ConstantTimeComparer.Equals(null, "non-null-secret").Should().BeFalse();
        ConstantTimeComparer.Equals("non-null-secret", null).Should().BeFalse();
        ConstantTimeComparer.Equals(null, null).Should().BeTrue();

        string s85 = new('x', 85); // 1 + 85*3 = 256 (exact stackalloc boundary)
        string s86 = new('x', 86); // 1 + 86*3 = 259 (ArrayPool path)
        ConstantTimeComparer.Equals(s85, s85).Should().BeTrue();
        ConstantTimeComparer.Equals(s86, s86).Should().BeTrue();
        ConstantTimeComparer.Equals(s85, s86).Should().BeFalse();

        // 2. CryptographicRandom TryGetUrlSafeString at byteLength = 256 and 257
        Span<char> largeDest = stackalloc char[400];
        CryptographicRandom.Shared.TryGetUrlSafeString(largeDest, 256, out int written256).Should().BeTrue();
        written256.Should().BeGreaterThan(340);
        CryptographicRandom.Shared.TryGetUrlSafeString(largeDest, 257, out int written257).Should().BeTrue();
        written257.Should().BeGreaterThan(written256);

        Span<char> tinyDest = stackalloc char[10];
        CryptographicRandom.Shared.TryGetUrlSafeString(tinyDest, 257, out int writtenFail).Should().BeFalse();
        writtenFail.Should().Be(0);

        // 3. PciDataGuard: 20-digit hyphenated sequence whose trailing 16 digits form a Luhn-valid Visa PAN must NOT match or redact!
        const string twentyDigitWithTrailingValidVisa = "0000-4532-0151-1283-0366";
        PciDataGuard.ContainsLuhnPan(twentyDigitWithTrailingValidVisa).Should().BeFalse();
        PciDataGuard.RedactPanSequences(twentyDigitWithTrailingValidVisa).Should().BeSameAs(twentyDigitWithTrailingValidVisa);
        PciDataGuard.RedactPanSequences("0000-4532-0151-1283-0366 and 4532-0151-1283-0366")
            .Should().Be("0000-4532-0151-1283-0366 and [REDACTED-PAN]");

        // Trailing "%B" at exact input.Length - 2 boundary
        const string trailingPctB = "0123456789abcdef%B";
        PciDataGuard.ContainsTrackData(trailingPctB).Should().BeFalse();
        PciDataGuard.RedactPanSequences(trailingPctB).Should().BeSameAs(trailingPctB);
    }
}
