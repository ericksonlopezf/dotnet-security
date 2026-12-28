// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Xunit;

public sealed class Wave1CoreSecurityRegressionTests
{
    private sealed class MutableTimeProvider : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    [Fact]
    public void SecretBuffer_Dispose_BumpsInvalidationEpoch_And_ProtectedSecret_And_SecretJsonIgnore_Enforced_SEC046_SEC047_INV08()
    {
        long epochBefore = CryptographicKey.InvalidationEpoch;
        var secretBuf = SecretBuffer.CreateRandom(32);

        // Warm thread-local AEAD handle cache with secretBuf bytes
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> cipher = stackalloc byte[8];
        Span<byte> tag = stackalloc byte[16];
        AesGcmEncryptionEngine.Shared.Encrypt("12345678"u8, secretBuf.Span, nonce, cipher, tag).IsSuccess.Should().BeTrue();

        secretBuf.Dispose();
        CryptographicKey.InvalidationEpoch.Should().BeGreaterThan(epochBefore);

        // ProtectedSecret implements IDisposable, zeroes owned payload, and throws ObjectDisposedException
        byte[] rawEnvelope = [0xAA, 0xBB, 0xCC, 0xDD];
        var protectedSecret = new ProtectedSecret(KeyIdentifier.New(), KeyVersion.Initial, rawEnvelope);
        protectedSecret.IsDisposed.Should().BeFalse();
        protectedSecret.Dispose();
        protectedSecret.IsDisposed.Should().BeTrue();
        Assert.Throws<ObjectDisposedException>(() => _ = protectedSecret.ProtectedBytes);

        // INV-08: Secret<T>.Value has [JsonIgnore] so accidental JSON serialization never leaks plaintext
        using var secretString = new Secret<string>("TOP-SECRET-API-KEY-VALUE");
        string json = JsonSerializer.Serialize(secretString);
        json.Should().NotContain("TOP-SECRET-API-KEY-VALUE");
    }

    [Theory]
    [InlineData("YWJj ZGVm")]
    [InlineData("YWJj\nZGVm")]
    [InlineData("YWJj\r\nZGVm")]
    [InlineData("YWJj\tZGVm")]
    [InlineData(" YWJjZGVm")]
    [InlineData("YWJjZGVm ")]
    [InlineData("YWJj+ZGV")]
    [InlineData("YWJj/ZGV")]
    [InlineData("YWJjZA==")]
    public void CanonicalBase64Url_DecodeStrict_RejectsEmbeddedWhitespaceAndNonAlphabetChars_SEC023(string malformed)
    {
        Assert.Throws<FormatException>(() => CanonicalBase64Url.DecodeStrict(malformed));
    }

    [Fact]
    public async Task AesGcmSecretProtector_FormatVersion2_AuthenticatesEnvelopeHeader_WhilePreservingFormatVersion1DualRead_SEC021_INV03()
    {
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(store);
        using var keyRing = new KeyRing(store);
        (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).IsSuccess.Should().BeTrue();

        var protector = new AesGcmSecretProtector(keyRing);
        var aad = AuthenticatedContext.ForTenant("tenant-header-bind");
        byte[] plaintext = "header-authenticated-secret"u8.ToArray();

        // 1. New envelopes emit FormatVersion == 2
        byte[] protectedV2 = (await protector.ProtectAsync(plaintext, KeyPurpose.SecretProtection, aad)).Value;
        var parsedV2 = BinarySecurityEnvelopeSerializer.Shared.Deserialize(protectedV2);
        parsedV2.IsSuccess.Should().BeTrue();
        parsedV2.Value.FormatVersion.Should().Be(AesGcmSecretProtector.HeaderAuthenticatedFormatVersion);

        // 2. Downgrading FormatVersion byte from 2 -> 1 MUST fail AEAD tag verification!
        var downgradedEnv = parsedV2.Value with { FormatVersion = 1 };
        byte[] downgradedBytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(downgradedEnv);
        var downgradedResult = await protector.UnprotectAsync(downgradedBytes, aad);
        downgradedResult.IsFailure.Should().BeTrue();
        downgradedResult.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // 3. Legacy FormatVersion == 1 envelope (raw caller AAD only) STILL decrypts cleanly via dual-read!
        using var activeKey = (await keyRing.GetActiveKeyAsync(KeyPurpose.SecretProtection)).Value;
        var rawEnc = AesGcmEncryptionEngine.Shared.Encrypt(plaintext, activeKey.GetKeyBytes(), aad.Span).Value;
        var legacyV1Env = new SecurityEnvelope(
            FormatVersion: 1,
            Algorithm: AeadAlgorithm.Aes256Gcm,
            KeyId: activeKey.Metadata.KeyId,
            KeyVersion: activeKey.Metadata.Version,
            Nonce: rawEnc.Nonce,
            Tag: rawEnc.Tag,
            Ciphertext: rawEnc.Ciphertext,
            AssociatedData: aad.Span.ToArray());
        byte[] legacyV1Bytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(legacyV1Env);

        var legacyRead = await protector.UnprotectAsync(legacyV1Bytes, aad);
        legacyRead.IsSuccess.Should().BeTrue();
        legacyRead.Value.Should().Equal(plaintext);
    }

    [Fact]
    public async Task KeyLifecycleAndKeyRing_EnforceNonCancellableRevocationEviction_ImmediateRotationRefresh_ExpiresAtCap_AndStateMachine_SEC025_SEC027_INV05()
    {
        var clock = new MutableTimeProvider();
        var store = new InMemoryKeyStore();
        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(30) }, revocationNotifier: null, timeProvider: clock);
        using var lifecycle = new KeyLifecycleManager(store, eventPublisher: null, failOnAuditFailure: false, revocationNotifier: null, keyRing: ring, timeProvider: clock);

        // 1. KeyRing caps cache TTL by Metadata.ExpiresAtUtc (5s key expiry inside 30m CacheTtl)
        using var shortKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.Encryption, validityPeriod: TimeSpan.FromSeconds(5))).Value;
        (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).IsSuccess.Should().BeTrue();

        clock.UtcNow = clock.UtcNow.AddSeconds(6);
        var expiredLookup = await ring.GetActiveKeyAsync(KeyPurpose.Encryption);
        expiredLookup.IsFailure.Should().BeTrue();
        expiredLookup.Error.Code.Should().Be("Security.KeyExpired");

        var historicalDecryption = await ring.GetKeyAsync(shortKey.Metadata.KeyId, shortKey.Metadata.Version);
        historicalDecryption.IsSuccess.Should().BeTrue("NIST SP 800-57 recipient-usage period permits decrypting historical ciphertexts after originator ExpiresAtUtc unless Revoked or Destroyed");

        // 2. SEC-025: RotateKeyAsync immediately evicts KeyRing's 30m active key cache (0ms staleness)
        using var v2Key = (await lifecycle.RotateKeyAsync(KeyPurpose.Encryption, validityPeriod: TimeSpan.FromHours(1))).Value;
        using var cachedV2 = (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value;
        cachedV2.Metadata.Version.Value.Should().Be(2);

        using var v3Key = (await lifecycle.RotateKeyAsync(KeyPurpose.Encryption, validityPeriod: TimeSpan.FromHours(1))).Value;
        using var immediateV3 = (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value;
        immediateV3.Metadata.Version.Value.Should().Be(3);

        // 3. P0 SEC-027 & SEC-030: Cancelled caller token + throwing distributed revocation broker NEVER leaves revoked key alive in local KeyRing cache
        using var ctsAfterStore = new CancellationTokenSource();
        bool brokerObservedUncancelledToken = false;
        var cancellingBroker = new DelegateKeyRevocationNotifier((_, _, _, ct) =>
        {
            ctsAfterStore.Cancel();
            brokerObservedUncancelledToken = !ct.IsCancellationRequested;
            throw new OperationCanceledException("Simulated broker cancellation");
        });
        using var ringWithBroker = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(30) }, cancellingBroker, clock);
        using var lifecycleWithBroker = new KeyLifecycleManager(store, eventPublisher: null, failOnAuditFailure: false, revocationNotifier: cancellingBroker, keyRing: ringWithBroker, timeProvider: clock);

        // Warm v3 in ringWithBroker
        (await ringWithBroker.GetKeyAsync(v3Key.Metadata.KeyId, v3Key.Metadata.Version)).IsSuccess.Should().BeTrue();

        var revokeRes = await lifecycleWithBroker.RevokeKeyAsync(v3Key.Metadata.KeyId, v3Key.Metadata.Version, "Emergency Compromise", ctsAfterStore.Token);
        revokeRes.IsSuccess.Should().BeTrue();
        brokerObservedUncancelledToken.Should().BeTrue("broker broadcast must receive CancellationToken.None once store commits revocation");

        // Even though caller token cancelled and distributed broker threw OperationCanceledException, local KeyRing MUST have evicted v3!
        var afterCancelledRevoke = await ringWithBroker.GetKeyAsync(v3Key.Metadata.KeyId, v3Key.Metadata.Version);
        afterCancelledRevoke.IsFailure.Should().BeTrue();
        afterCancelledRevoke.Error.Code.Should().Be("Security.KeyRevoked");

        // 4. INV-05: Strict KeyStatus state-machine transitions
        (await store.UpdateStatusAsync(v3Key.Metadata.KeyId, v3Key.Metadata.Version, KeyStatus.Active)).IsFailure.Should().BeTrue();
        (await store.UpdateStatusAsync(v3Key.Metadata.KeyId, v3Key.Metadata.Version, KeyStatus.Retired)).IsFailure.Should().BeTrue();
        (await store.UpdateStatusAsync(v2Key.Metadata.KeyId, v2Key.Metadata.Version, KeyStatus.Active)).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task LocalKek_ConcurrentRotateKek_And_RsaKeyRingProvider_HandleRetirement_RemainSafe_SEC033_SEC034()
    {
        using var kek = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        byte[] aad = "kek-concurrency-aad"u8.ToArray();

        // Concurrent WrapKeyAsync + RotateKek stress (P0 SEC-034)
        var tasks = new Task[9];
        for (int t = 0; t < 8; t++)
        {
            tasks[t] = Task.Run(async () =>
            {
                for (int i = 0; i < 30; i++)
                {
                    var w = await kek.WrapKeyAsync(dek, aad);
                    w.IsSuccess.Should().BeTrue();
                }
            });
        }

        tasks[8] = Task.Run(() =>
        {
            for (int r = 0; r < 10; r++)
            {
                kek.RotateKek(RandomNumberGenerator.GetBytes(32));
            }
        });

        await Task.WhenAll(tasks);

        // RsaKeyRingProvider deterministically disposes retired RSA handles once leases drain
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        RSA retiredHandle;
        using (var rsaProvider = new RsaKeyRingProvider("kid-1", rsa1.ExportRSAPrivateKeyPem()))
        {
            retiredHandle = rsaProvider.GetActiveSigningKey().Rsa;
            rsaProvider.RotateSigningKey("kid-2", rsa2.ExportParameters(includePrivateParameters: true));
            Assert.Throws<ObjectDisposedException>(() => retiredHandle.SignData("x"u8.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        // RsaKeyEnvelopeProtector length-prefixed AAD framing prevents prefix/kid boundary collisions
        using var freshKek = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
        var protectorA = new RsaKeyEnvelopeProtector(freshKek, aadDomainPrefix: "domain:a");
        var protectorB = new RsaKeyEnvelopeProtector(freshKek, aadDomainPrefix: "domain");

        var wrapped = await protectorA.GenerateAndWrapKeyAsync("b", keySizeInBits: 2048);
        wrapped.IsSuccess.Should().BeTrue();

        // "domain:a" + "b" MUST NOT unwrap under "domain" + "a:b" or "a|kid:b"!
        var collisionAttempt = await protectorB.UnwrapToRsaParametersAsync("a|kid:b", wrapped.Value.WrappedPrivateKeyPkcs8);
        collisionAttempt.IsFailure.Should().BeTrue();
        collisionAttempt.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Fact]
    public void CompositePasswordHasher_Eliminates2xCpuAmplification_And_TokensAndApiKeys_EnforceCidrAndConstantTimeHex_SEC039_SEC050_SEC054()
    {
        // Modern unpadded RFC 9106 Argon2id hash failure executes Argon2id ONCE without falling through to PBKDF2
        using var fastArgon = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        var composite = new CompositePasswordHasher(primaryHasher: fastArgon);
        string modernArgonHash = fastArgon.HashPassword("RightPassword!");
        string[] argonParts = modernArgonHash.Split('$');
        argonParts[4].Should().NotContain("=");
        argonParts[5].Should().NotContain("=");
        composite.VerifyPassword("WrongPassword!", modernArgonHash).Should().Be(PasswordVerificationResult.Failed);

        // & INV-09: HmacSha256TokenHasher verifies uppercase/mixed-case hex in constant time & rejects > 4096-char tokens
        using var tokenHasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        string lowerDigest = tokenHasher.HashToken("session-token-abc");
        string upperDigest = lowerDigest.ToUpperInvariant();
        tokenHasher.VerifyToken("session-token-abc", upperDigest).Should().BeTrue();

        string oversizedToken = new('T', HmacSha256TokenHasher.MaxTokenLengthChars + 1);
        Assert.Throws<ArgumentOutOfRangeException>(() => tokenHasher.HashToken(oversizedToken));
        tokenHasher.VerifyToken(oversizedToken, lowerDigest).Should().BeFalse();

        // & SEC-054: ApiKeyGenerator >= 256-bit secret + ApiKeyValidator whitespace guard, prefix enforcement & CIDR enforcement
        var apiKeyStore = new InMemoryApiKeyStore();
        var generator = new ApiKeyGenerator(tokenHasher);
        var issued = generator.GenerateApiKey("tenant-1", "Prod Service", prefix: "ek_live");

        int lastUnderscore = issued.PlaintextApiKey.LastIndexOf('_');
        string secretSegment = issued.PlaintextApiKey[(lastUnderscore + 1)..];
        secretSegment.Length.Should().BeGreaterThanOrEqualTo(44);
        secretSegment.Should().NotContain("_");

        var cidrKey = issued.Key with { AllowedCidrs = ["10.20.0.0/16", "2001:db8::/32"] };
        apiKeyStore.SaveAsync(cidrKey).AsTask().GetAwaiter().GetResult().IsSuccess.Should().BeTrue();

        var validator = new ApiKeyValidator(apiKeyStore, tokenHasher, expectedPrefix: "ek_live");

        // "   _secret" returns InvalidToken cleanly instead of throwing ArgumentException
        validator.ValidateApiKeyAsync("   _secret").AsTask().GetAwaiter().GetResult().Error.Code.Should().Be("Security.InvalidToken");

        // Non-matching prefix returns InvalidToken
        validator.ValidateApiKeyAsync("other_prefix_1234567890abcdef_" + secretSegment).AsTask().GetAwaiter().GetResult().Error.Code.Should().Be("Security.InvalidToken");

        // CIDR enforcement: null IP -> ClientIpRejected, out-of-range IP -> ClientIpNotAllowed, allowed IP (including IPv4-mapped IPv6) -> Success!
        validator.ValidateApiKeyAsync(issued.PlaintextApiKey).AsTask().GetAwaiter().GetResult().Error.Code.Should().Be("Security.ClientIpRejected");
        validator.ValidateApiKeyAsync(issued.PlaintextApiKey, IPAddress.Parse("192.168.1.50")).AsTask().GetAwaiter().GetResult().Error.Code.Should().Be("Security.ClientIpNotAllowed");
        validator.ValidateApiKeyAsync(issued.PlaintextApiKey, IPAddress.Parse("10.20.5.9")).AsTask().GetAwaiter().GetResult().IsSuccess.Should().BeTrue();
        validator.ValidateApiKeyAsync(issued.PlaintextApiKey, IPAddress.Parse("::ffff:10.20.5.9")).AsTask().GetAwaiter().GetResult().IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task ConcurrentTokenRefreshHttpHandler_IsolatesCaller1Cancellation_UsesRefreshTokenProvider_AndReplaysNonSeekableContent_SEC056()
    {
        string accessToken = "expired-v1";
        string refreshToken = "rt-initial-001";
        string? observedRefreshToken = null;
        int refreshCount = 0;

        var refreshEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowRefreshComplete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using var inner = new BodyEchoBearerStubHandler("fresh-v2");
        using var handler = new ConcurrentTokenRefreshHttpHandler(
            getAccessTokenAsync: _ => ValueTask.FromResult<string?>(Volatile.Read(ref accessToken)),
            refreshTokenProvider: _ => ValueTask.FromResult<string?>(Volatile.Read(ref refreshToken)),
            refreshWithTokenAsync: async (rt, ct) =>
            {
                Interlocked.Increment(ref refreshCount);
                observedRefreshToken = rt;
                refreshEntered.TrySetResult();
                await allowRefreshComplete.Task.WaitAsync(ct);
                Volatile.Write(ref accessToken, "fresh-v2");
                Volatile.Write(ref refreshToken, "rt-rotated-002");
                return true;
            })
        {
            InnerHandler = inner
        };

        using var client = new HttpClient(handler) { BaseAddress = new Uri("https://api.example.test") };
        using var caller1Cts = new CancellationTokenSource();

        // Caller #1 starts POST with non-seekable StreamContent and triggers 401 refresh
        using var nonSeekable1 = new NonSeekableReadStream("{\"amount\":100}"u8.ToArray());
        var req1 = new HttpRequestMessage(HttpMethod.Post, "/v1/transfers") { Content = new StreamContent(nonSeekable1) };
        Task<HttpResponseMessage> caller1Task = client.SendAsync(req1, caller1Cts.Token);

        await refreshEntered.Task;

        // Caller #2 joins the in-flight refresh with its own non-seekable StreamContent
        using var nonSeekable2 = new NonSeekableReadStream("{\"amount\":250}"u8.ToArray());
        var req2 = new HttpRequestMessage(HttpMethod.Post, "/v1/transfers") { Content = new StreamContent(nonSeekable2) };
        Task<HttpResponseMessage> caller2Task = client.SendAsync(req2);

        // Cancel Caller #1 MID-REFRESH! Shared refresh MUST NOT abort for Caller #2!
        caller1Cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => caller1Task);

        allowRefreshComplete.SetResult();
        using HttpResponseMessage resp2 = await caller2Task;

        resp2.StatusCode.Should().Be(HttpStatusCode.OK);
        string echoedBody = await resp2.Content.ReadAsStringAsync();
        echoedBody.Should().Be("{\"amount\":250}");
        observedRefreshToken.Should().Be("rt-initial-001");
        refreshCount.Should().Be(1);
    }

    [Fact]
    public async Task MakerCheckerGrantValidator_EnforcesNullGuard_ResourceAndPayloadBinding_AndSingleUseReplayProtection_SEC058()
    {
        using var validator = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32));
        Guid approverId = Guid.NewGuid();
        Guid actorId = Guid.NewGuid();
        Guid companyId = Guid.NewGuid();

        // 1. P0 Null guard on ValidateAsync(null!) — returns Failure instead of throwing NullReferenceException
        var nullGuidRes = await validator.ValidateAsync(null!, actorId, companyId, "wire:execute");
        nullGuidRes.IsFailure.Should().BeTrue();
        var nullStrRes = await validator.ValidateAsync(null!, "maker-1", "wire:execute");
        nullStrRes.IsFailure.Should().BeTrue();
        var nullBoundRes = await validator.ValidateGrantAsync(null!, "maker-1", "wire:execute", "wire-99", new string('a', 64));
        nullBoundRes.IsFailure.Should().BeTrue();

        // 2. Pre-decode length cap (> 2048 chars) and '|' / control-character rejection
        validator.Validate(new string('A', 2049), actorId, companyId, "wire:execute").IsFailure.Should().BeTrue();
        validator.IssueGrant("maker|injected", "checker-1", "wire:execute").IsFailure.Should().BeTrue();
        validator.IssueGrant("maker-1", "checker\0injected", "wire:execute").IsFailure.Should().BeTrue();
        validator.IssueGrant("maker-1", "checker-1", "wire|admin").IsFailure.Should().BeTrue();

        // 3. Resource & Payload SHA-256 binding prevents cross-resource and tampered-amount transplant attacks
        string payload100Hash = Convert.ToHexString(SHA256.HashData("{\"wireId\":\"W-100\",\"amount\":500}"u8)).ToLowerInvariant();
        string payload999Hash = Convert.ToHexString(SHA256.HashData("{\"wireId\":\"W-100\",\"amount\":500000}"u8)).ToLowerInvariant();

        var issuedBound = validator.IssueGrant("maker-alice", "checker-bob", "treasury:wire", "wire:W-100", payload100Hash);
        issuedBound.IsSuccess.Should().BeTrue();

        // Wrong resource rejected (grant is NOT consumed when validation fails!)
        var wrongResource = await validator.ValidateGrantAsync(issuedBound.Value, "maker-alice", "treasury:wire", "wire:W-200", payload100Hash);
        wrongResource.IsFailure.Should().BeTrue();
        wrongResource.Error.Code.Should().Be("MakerChecker.ResourceMismatch");

        // Wrong payload digest (amount tampering) rejected
        var wrongPayload = await validator.ValidateGrantAsync(issuedBound.Value, "maker-alice", "treasury:wire", "wire:W-100", payload999Hash);
        wrongPayload.IsFailure.Should().BeTrue();
        wrongPayload.Error.Code.Should().Be("MakerChecker.PayloadMismatch");

        // Downgrading a resource-bound grant through unbound ValidateAsync MUST fail closed
        var downgradeAttempt = await validator.ValidateAsync(issuedBound.Value, "maker-alice", "treasury:wire");
        downgradeAttempt.IsFailure.Should().BeTrue();
        downgradeAttempt.Error.Code.Should().Be("MakerChecker.ResourceBindingRequired");

        // Valid redemption succeeds ONCE
        var redeemed = await validator.ValidateGrantAsync(issuedBound.Value, "maker-alice", "treasury:wire", "wire:W-100", payload100Hash);
        redeemed.IsSuccess.Should().BeTrue();
        redeemed.Value.MakerId.Should().Be("maker-alice");
        redeemed.Value.CheckerId.Should().Be("checker-bob");
        redeemed.Value.TargetResourceId.Should().Be("wire:W-100");
        redeemed.Value.PayloadSha256Hex.Should().Be(payload100Hash);

        // Second redemption of the SAME grant MUST fail with MakerChecker.GrantReplayed!
        var replayAttempt = await validator.ValidateGrantAsync(issuedBound.Value, "maker-alice", "treasury:wire", "wire:W-100", payload100Hash);
        replayAttempt.IsFailure.Should().BeTrue();
        replayAttempt.Error.Code.Should().Be("MakerChecker.GrantReplayed");
    }

    [Fact]
    public void BinaryImageInspector_ValidatesFullPngJpegGifWebPContainers_AndDetectsPolyglotsBeyond4KiB_SEC059_SEC060()
    {
        // 1. Valid JPEG (SOI + SOF0 4x4 + SOS + entropy + EOI)
        byte[] validJpeg =
        [
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x04, 0x00, 0x04, 0x01, 0x01, 0x11, 0x00,
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
            0xAB, 0xCD, 0xFF, 0x00, 0x12,
            0xFF, 0xD9
        ];
        var jpegOk = BinaryImageInspector.Inspect(validJpeg);
        jpegOk.IsSuccess.Should().BeTrue();
        jpegOk.Value.MimeType.Should().Be("image/jpeg");
        jpegOk.Value.WidthPx.Should().Be(4);
        jpegOk.Value.HeightPx.Should().Be(4);

        // JPEG with trailing polyglot garbage after FF D9 rejected
        byte[] jpegTrailing = [.. validJpeg, 0x99, 0x88];
        BinaryImageInspector.Inspect(jpegTrailing).IsFailure.Should().BeTrue();

        // 2. Valid GIF89a (2x2 + 2-color GCT + Image Descriptor + LZW sub-block + 0x3B trailer)
        byte[] validGif =
        [
            (byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a',
            0x02, 0x00, 0x02, 0x00, 0x80, 0x00, 0x00,
            0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
            0x2C, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00,
            0x02, 0x02, 0x4C, 0x01, 0x00,
            0x3B
        ];
        var gifOk = BinaryImageInspector.Inspect(validGif);
        gifOk.IsSuccess.Should().BeTrue();
        gifOk.Value.MimeType.Should().Be("image/gif");

        // GIF missing 0x3B trailer rejected
        BinaryImageInspector.Inspect(validGif.AsSpan(0, validGif.Length - 1)).IsFailure.Should().BeTrue();

        // 3. Valid WebP VP8L (RIFF exact length + WEBP + VP8L 1x1)
        byte[] validWebp =
        [
            (byte)'R', (byte)'I', (byte)'F', (byte)'F',
            18, 0, 0, 0, // payload.Length (26) - 8 = 18
            (byte)'W', (byte)'E', (byte)'B', (byte)'P',
            (byte)'V', (byte)'P', (byte)'8', (byte)'L',
            6, 0, 0, 0,
            0x2F, 0x00, 0x00, 0x00, 0x00, 0x00
        ];
        var webpOk = BinaryImageInspector.Inspect(validWebp);
        webpOk.IsSuccess.Should().BeTrue();
        webpOk.Value.MimeType.Should().Be("image/webp");
        webpOk.Value.WidthPx.Should().Be(1);
        webpOk.Value.HeightPx.Should().Be(1);

        // WebP with mismatched RIFF size (trailing bytes) rejected
        byte[] webpTrailing = [.. validWebp, 0x00, 0x00];
        BinaryImageInspector.Inspect(webpTrailing).IsFailure.Should().BeTrue();

        // 4. SEC-060: Embedded <?php / <script> / PK\x03\x04 positioned AFTER 5,000 bytes inside PNG IDAT MUST be rejected!
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        ms.Write([0x00, 0x00, 0x00, 0x0D, (byte)'I', (byte)'H', (byte)'D', (byte)'R', 0, 0, 0, 8, 0, 0, 0, 8, 8, 6, 0, 0, 0, 0, 0, 0, 0]);
        byte[] fillerAndPhp = new byte[5200];
        Array.Fill(fillerAndPhp, (byte)0x41);
        "<?php system($_GET['cmd']); ?>"u8.CopyTo(fillerAndPhp.AsSpan(5100));
        Span<byte> idatHeader = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(idatHeader[..4], (uint)fillerAndPhp.Length);
        "IDAT"u8.CopyTo(idatHeader[4..]);
        ms.Write(idatHeader);
        ms.Write(fillerAndPhp);
        ms.Write([0, 0, 0, 0]); // CRC
        ms.Write([0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82]);

        var phpPolyglotRes = BinaryImageInspector.Inspect(ms.ToArray());
        phpPolyglotRes.IsFailure.Should().BeTrue();
        phpPolyglotRes.Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");
    }

    [Fact]
    public void PciDataGuard_DetectsMultiTrackOccurrences_MultiSpaceDotsUnicodeDashesAndFullwidthDigits_SEC061_SEC062()
    {
        // Decoy short %B prefix followed later by real Track 1 record MUST be caught!
        string decoyThenRealTrack1 = "Header %B123^ followed by %B4111111111111111^DOE/JOHN^291210100000?";
        PciDataGuard.ContainsTrackData(decoyThenRealTrack1).Should().BeTrue();
        PciDataGuard.ValidateNoCardholderData(decoyThenRealTrack1).Error.Code.Should().Be("Pci.TrackDataProhibited");

        // Decoy ';' followed later by real Track 2 record
        string decoyThenRealTrack2 = "Note; not track; ;4111111111111111=291210100000?";
        PciDataGuard.ContainsTrackData(decoyThenRealTrack2).Should().BeTrue();

        // Multi-space, dot, Unicode en-dash (\u2013), NBSP (\u00A0), and Unicode fullwidth digits (０-９)
        string doubleSpacedPan = "Customer card 4532  0151  1283  0366 failed";
        PciDataGuard.ContainsLuhnPan(doubleSpacedPan).Should().BeTrue();
        PciDataGuard.RedactPanSequences(doubleSpacedPan).Should().Be("Customer card [REDACTED-PAN] failed");

        string dottedPan = "PAN: 4532.0151.1283.0366.";
        PciDataGuard.ContainsLuhnPan(dottedPan).Should().BeTrue();
        PciDataGuard.RedactPanSequences(dottedPan).Should().Be("PAN: [REDACTED-PAN].");

        string unicodeDashAndNbspPan = "PAN 4532\u20130151\u00A01283\u20140366 end";
        PciDataGuard.ContainsLuhnPan(unicodeDashAndNbspPan).Should().BeTrue();
        PciDataGuard.RedactPanSequences(unicodeDashAndNbspPan).Should().Be("PAN [REDACTED-PAN] end");

        string fullwidthPan = "Card ４５３２  ０１５１  １２８３  ０３６６ submitted";
        PciDataGuard.ContainsLuhnPan(fullwidthPan).Should().BeTrue();
        PciDataGuard.RedactPanSequences(fullwidthPan).Should().Be("Card [REDACTED-PAN] submitted");

        // Fullwidth 3-digit CVV rejected as payment token
        PciDataGuard.ValidatePaymentToken("１２３").Error.Code.Should().Be("Pci.RawCvvProhibited");
    }

    private sealed class NonSeekableReadStream(byte[] data) : Stream
    {
        private int _pos;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int available = data.Length - _pos;
            if (available <= 0)
            {
                return 0;
            }

            int toCopy = Math.Min(count, available);
            data.AsSpan(_pos, toCopy).CopyTo(buffer.AsSpan(offset, toCopy));
            _pos += toCopy;
            return toCopy;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class BodyEchoBearerStubHandler(string expectedValidToken) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken)
                : string.Empty;

            if (request.Headers.Authorization?.Parameter != expectedValidToken)
            {
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        }
    }
}
