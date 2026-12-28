// Copyright © Erickson Lopez. MIT License.

using System;
using System.Buffers;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Xunit;

namespace EricksonLopez.Security.Tests;

public sealed class Wave2SecretsTokensCoverageTests
{
    [Fact]
    public void CanonicalBase64UrlAndSecretResolver_PaddingChecksAndRawSecretFlag_BehavesAsExpected()
    {
        Assert.Equal(string.Empty, CanonicalBase64Url.Encode(ReadOnlySpan<byte>.Empty));
        Assert.Empty(CanonicalBase64Url.DecodeStrict(ReadOnlySpan<char>.Empty));

        Assert.False(CanonicalBase64Url.HasNonCanonicalPaddingBits(ReadOnlySpan<char>.Empty));
        Assert.True(CanonicalBase64Url.HasNonCanonicalPaddingBits("abcde".AsSpan()));
        Assert.True(CanonicalBase64Url.HasNonCanonicalPaddingBits("ab+d".AsSpan()));
        Assert.False(CanonicalBase64Url.HasNonCanonicalPaddingBits("abcd".AsSpan()));
        Assert.False(CanonicalBase64Url.HasNonCanonicalPaddingBits("AQ".AsSpan()));
        Assert.True(CanonicalBase64Url.HasNonCanonicalPaddingBits("AB".AsSpan()));
        Assert.False(CanonicalBase64Url.HasNonCanonicalPaddingBits("AAE".AsSpan()));
        Assert.True(CanonicalBase64Url.HasNonCanonicalPaddingBits("AAB".AsSpan()));

        var resolverDefault = new CompositeSecretResolver(new EmptySecretStore());
        Assert.False(resolverDefault.AllowRawSecrets);

        var resolverAllowRaw = new CompositeSecretResolver(new EmptySecretStore(), allowRawSecrets: true);
        Assert.True(resolverAllowRaw.AllowRawSecrets);
    }

    [Fact]
    public async Task AesGcmSecretProtector_ValidationAndEnvelopeEdgeCases_ReturnsExpectedErrors()
    {
        var store = new InMemoryKeyStore();
        using var lifecycle = new KeyLifecycleManager(store);
        using var _ = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
        using var ring = new KeyRing(store);
        var protector = new AesGcmSecretProtector(ring);

        var oversizedAad = AuthenticatedContext.FromBytes(new byte[BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes + 1]);
        Assert.Equal("Security.PayloadTooLarge", (await protector.ProtectAsync("abc"u8.ToArray(), KeyPurpose.SecretProtection, oversizedAad)).Error.Code);
        Assert.Equal("Security.PayloadTooLarge", protector.Protect("abc"u8, KeyPurpose.SecretProtection, oversizedAad).Error.Code);

        int oversizedSecretLen = BinarySecurityEnvelopeSerializer.MaxCiphertextPayloadBytes + 1;
        byte[] rented = ArrayPool<byte>.Shared.Rent(oversizedSecretLen + 16);
        try
        {
            Assert.Equal("Security.PayloadTooLarge", (await protector.ProtectAsync(rented.AsMemory(0, oversizedSecretLen))).Error.Code);
            Assert.Equal("Security.PayloadTooLarge", protector.Protect(rented.AsSpan(0, oversizedSecretLen)).Error.Code);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }

        // Unsupported envelope algorithm on UnprotectToSecretBufferAsync and Unprotect
        var chaChaEnvelope = new SecurityEnvelope(
            2,
            AeadAlgorithm.ChaCha20Poly1305,
            new KeyIdentifier("k-1"),
            KeyVersion.Initial,
            new byte[12],
            new byte[16],
            new byte[] { 1, 2, 3 });
        byte[] serializedChaCha = BinarySecurityEnvelopeSerializer.Shared.Serialize(chaChaEnvelope);

        Assert.Equal("Security.UnsupportedAlgorithm", (await protector.UnprotectToSecretBufferAsync(serializedChaCha)).Error.Code);
        Assert.Equal("Security.UnsupportedAlgorithm", protector.Unprotect(serializedChaCha).Error.Code);

        Assert.Equal("Security.KeyPurposeMismatch", protector.ProtectToBase64Url("abc"u8, KeyPurpose.Signing).Error.Code);
        Assert.Equal("Security.InvalidCiphertext", protector.UnprotectFromBase64Url("   ").Error.Code);

        // Unsupported FormatVersion inside TryValidateAndBuildAad via custom serializer
        var activeKey = ring.GetActiveKey(KeyPurpose.SecretProtection).Value;
        using (activeKey)
        {
            var customSerializer = new FixedVersionEnvelopeSerializer(new SecurityEnvelope(
                FormatVersion: 99,
                Algorithm: AeadAlgorithm.Aes256Gcm,
                KeyId: activeKey.Metadata.KeyId,
                KeyVersion: activeKey.Metadata.Version,
                Nonce: new byte[12],
                Tag: new byte[16],
                Ciphertext: new byte[] { 1 }));
            var customProtector = new AesGcmSecretProtector(ring, serializer: customSerializer);
            Assert.Equal("Security.InvalidCiphertext", customProtector.Unprotect([0x99]).Error.Code);
        }
    }

    [Fact]
    public void VersionedAesGcmSecretProtector_KeyRotationOverloadsAndOversizedPayloads_BehavesAsExpected()
    {
        var opts = new VersionedSecretProtectorOptions();
        opts.AddMasterKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)));
        // 64-char non-hex string that IS valid Base64 (decodes to 48 bytes -> slices first 32 bytes)
        opts.AddMasterKeyFromEncoded(2, new string('z', 64));
        Assert.Equal(32, opts.MasterKeys[1].Length);
        Assert.Equal(32, opts.MasterKeys[2].Length);

        // Invalid MinimumDecryptionKeyVersion in constructor
        var badMinOpts = new VersionedSecretProtectorOptions
        {
            ActiveKeyVersion = 1,
            MinimumDecryptionKeyVersion = 2
        };
        badMinOpts.MasterKeys[1] = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(badMinOpts));

        // Pre-stage v1 and v3 with ActiveKeyVersion = 1 so RotateMasterKey(3, ...) overwrites and scrubs pre-staged v3
        var liveOpts = new VersionedSecretProtectorOptions
        {
            ActiveKeyVersion = 1,
            MinimumDecryptionKeyVersion = 1,
            RequireAssociatedData = true
        };
        liveOpts.MasterKeys[1] = RandomNumberGenerator.GetBytes(32);
        liveOpts.MasterKeys[3] = RandomNumberGenerator.GetBytes(32);

        var protector = new VersionedAesGcmSecretProtector(liveOpts);
        protector.MinimumDecryptionKeyVersion = 1;
        Assert.Equal(1, protector.MinimumDecryptionKeyVersion);

        Assert.Throws<ArgumentOutOfRangeException>(() => protector.SetMinimumDecryptionKeyVersion(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => protector.SetMinimumDecryptionKeyVersion(99));
        Assert.Throws<ArgumentException>(() => protector.RotateMasterKey(2, new byte[16]));
        Assert.Throws<ArgumentOutOfRangeException>(() => protector.RotateMasterKey(1, RandomNumberGenerator.GetBytes(32)));
        Assert.Throws<ArgumentOutOfRangeException>(() => protector.RotateMasterKey(70_000, RandomNumberGenerator.GetBytes(32)));

        protector.RotateMasterKey(3, RandomNumberGenerator.GetBytes(32), purgeRetiredKeys: false);
        Assert.Equal(3, protector.ActiveKeyVersion);
        protector.RotateMasterKey(4, RandomNumberGenerator.GetBytes(32), purgeRetiredKeys: true);
        Assert.Equal(4, protector.ActiveKeyVersion);
        Assert.Equal(4, protector.MinimumDecryptionKeyVersion);

        // Exercise all string-context, AuthenticatedContext, and byte-array overloads (both failure and success branches)
        var aadCtx = AuthenticatedContext.FromBytes("tenant:42"u8);

        Assert.Equal("Security.AssociatedDataMismatch", protector.Protect("abc"u8, "api", "   ").Error.Code);
        var envFromCtx = protector.Protect("abc"u8, "api", "tenant:42");
        Assert.True(envFromCtx.IsSuccess);

        Assert.Equal("Security.AssociatedDataMismatch", protector.ProtectString("abc", "api", "   ").Error.Code);

        var bytesFromAadCtx = protector.ProtectToBytes("abc"u8, "api", aadCtx);
        Assert.True(bytesFromAadCtx.IsSuccess);
        var bytesFromSpan = protector.ProtectToBytes("abc"u8, "api", "tenant:42"u8);
        Assert.True(bytesFromSpan.IsSuccess);
        Assert.Equal("Security.AssociatedDataMismatch", protector.ProtectToBytes("abc"u8, "api", "   ").Error.Code);

        var strBytesFromAadCtx = protector.ProtectStringToBytes("hello-world", "api", aadCtx);
        Assert.True(strBytesFromAadCtx.IsSuccess);
        Assert.Equal("Security.PolicyViolation", protector.ProtectStringToBytes("", "api", "tenant:42"u8).Error.Code);
        Assert.Equal("Security.AssociatedDataMismatch", protector.ProtectStringToBytes("hello-world", "api", "   ").Error.Code);
        var strBytesFromStrCtx = protector.ProtectStringToBytes("hello-world", "api", "tenant:42");
        Assert.True(strBytesFromStrCtx.IsSuccess);

        Assert.Equal("Security.AssociatedDataMismatch", protector.Unprotect(envFromCtx.Value.Ciphertext, "api", "   ").Error.Code);
        var unprotStrCtx = protector.Unprotect(envFromCtx.Value.Ciphertext, "api", "tenant:42");
        Assert.True(unprotStrCtx.IsSuccess);
        Assert.Equal("abc", Encoding.UTF8.GetString(unprotStrCtx.Value));

        Assert.Equal("Security.AssociatedDataMismatch", protector.UnprotectToSecretBuffer(envFromCtx.Value.Ciphertext, "api", "   ").Error.Code);
        var unprotBufCtx = protector.UnprotectToSecretBuffer(envFromCtx.Value.Ciphertext, "api", "tenant:42");
        Assert.True(unprotBufCtx.IsSuccess);
        using (unprotBufCtx.Value)
        {
            Assert.Equal("abc", Encoding.UTF8.GetString(unprotBufCtx.Value.Span));
        }

        var unprotBytesAadCtx = protector.UnprotectFromBytes(bytesFromAadCtx.Value, "api", aadCtx);
        Assert.True(unprotBytesAadCtx.IsSuccess);
        Assert.Equal("abc", Encoding.UTF8.GetString(unprotBytesAadCtx.Value));
        Assert.Equal("Security.InvalidCiphertext", protector.UnprotectFromBytes([1, 2], "api", "tenant:42"u8).Error.Code);
        Assert.Equal("Security.AssociatedDataMismatch", protector.UnprotectFromBytes(bytesFromSpan.Value, "api", "   ").Error.Code);
        Assert.Equal("Security.PolicyViolation", protector.UnprotectFromBytes(bytesFromSpan.Value, "   ", "tenant:42"u8).Error.Code);
        Assert.Equal("Security.AssociatedDataMismatch", protector.UnprotectFromBytes(bytesFromSpan.Value, "api", ReadOnlySpan<byte>.Empty).Error.Code);

        var unprotStrFromBytes = protector.UnprotectStringFromBytes(strBytesFromAadCtx.Value, "api", aadCtx);
        Assert.True(unprotStrFromBytes.IsSuccess);
        Assert.Equal("hello-world", unprotStrFromBytes.Value);
        Assert.Equal("Security.AssociatedDataMismatch", protector.UnprotectStringFromBytes(strBytesFromStrCtx.Value, "api", "   ").Error.Code);

        // Oversized payload checks (> 64 MiB)
        int oversizedPlain = VersionedAesGcmSecretProtector.MaxPayloadBytes + 1;
        int oversizedCipher = 3 + 12 + 16 + oversizedPlain;
        byte[] rented = ArrayPool<byte>.Shared.Rent(oversizedCipher + 16);
        try
        {
            Assert.Equal("Security.PayloadTooLarge", protector.ProtectToBytes(rented.AsSpan(0, oversizedPlain), "api", "tenant:42"u8).Error.Code);
            Assert.Equal("Security.PayloadTooLarge", protector.UnprotectFromBytes(rented.AsSpan(0, oversizedCipher), "api", "tenant:42"u8).Error.Code);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }

        protector.Dispose();
        protector.Dispose();
    }

    [Fact]
    public async Task TokenGeneratorsAndValidators_PrefixValidationAndEvaluation_EnforcesTokenRules()
    {
        // ApiKeyGenerator with non-HMAC custom ITokenHasher + prefix validation errors
        var customGenerator = new ApiKeyGenerator(new SimpleSha256TokenHasher());
        var (issuedKey, secretBuf) = customGenerator.GenerateApiKeySecretBuffer("tenant-1", "CI Token");
        using (secretBuf)
        {
            Assert.True(secretBuf.Length > issuedKey.Id.Value.Length);
        }

        Assert.Throws<ArgumentException>(() => customGenerator.GenerateApiKey("t", "n", prefix: "___"));
        Assert.Throws<ArgumentException>(() => customGenerator.GenerateApiKey("t", "n", prefix: new string('p', 65)));
        Assert.Throws<ArgumentException>(() => customGenerator.GenerateApiKey("t", "n", prefix: "ek__live"));
        Assert.Throws<ArgumentException>(() => customGenerator.GenerateApiKey("t", "n", prefix: "ek$live"));

        // ApiKeyValidator constructor & structural raw key edge cases
        var emptyKeyStore = new MissingApiKeyStore();
        Assert.Throws<ArgumentException>(() => new ApiKeyValidator(emptyKeyStore, expectedPrefix: "   "));
        Assert.Throws<ArgumentException>(() => new ApiKeyValidator(emptyKeyStore, expectedPrefix: "___"));

        var validator = new ApiKeyValidator(emptyKeyStore);
        Assert.Equal("Security.InvalidToken", (await validator.ValidateApiKeyAsync("_ek_secret123456")).Error.Code);
        Assert.Equal("Security.InvalidToken", (await validator.ValidateApiKeyAsync("ek__secret123456")).Error.Code);
        Assert.Equal("Security.InvalidToken", (await validator.ValidateApiKeyAsync("ek__live_secret123456")).Error.Code);
        Assert.Equal("Security.InvalidToken", (await validator.ValidateApiKeyAsync("ek$live_secret123456")).Error.Code);

        // OpaqueTokenGenerator.GenerateTokenSecretBuffer
        Assert.Throws<ArgumentOutOfRangeException>(() => OpaqueTokenGenerator.Shared.GenerateTokenSecretBuffer(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => OpaqueTokenGenerator.Shared.GenerateTokenSecretBuffer(-4));
        using var tokenBuf = OpaqueTokenGenerator.Shared.GenerateTokenSecretBuffer(32);
        Assert.Equal(32, tokenBuf.Length);

        // ServiceCredentialEvaluator >512 length & prefix mismatch after valid HMAC
        var hmacOpts = new VersionedCredentialHmacOptions { ActivePepperVersion = 1 };
        hmacOpts.PepperKeys[1] = RandomNumberGenerator.GetBytes(32);
        using var hmacSvc = new VersionedCredentialHmacService(hmacOpts);
        var evaluator = new ServiceCredentialEvaluator(hmacSvc);

        string oversizedRawKey = new('x', 513);
        Assert.False(evaluator.TryExtractKeyPrefix(oversizedRawKey.AsSpan(), out _));
        Assert.Equal("Security.InvalidToken", evaluator.Evaluate(oversizedRawKey.AsSpan(), candidate: null).Error.Code);

        string validRawKey = "ohk_live_Ab12Cd34_0123456789abcdefghijklmnopqrstuvwxyzABCD_12";
        string validHmac = hmacSvc.ComputeServiceCredentialHmac(validRawKey, pepperVersion: 1);
        var mismatchedPrefixRecord = new ServiceCredentialRecord(
            CredentialId: "cred-mismatch",
            PrincipalId: "sp-1",
            KeyPrefix: "ohk_live_Zz99Yy88",
            SecretHmacHex: validHmac,
            PepperVersion: 1,
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddDays(30),
            GraceUntilUtc: null,
            IsRevoked: false,
            AllowedCidrs: null);
        var mismatchResult = evaluator.Evaluate(validRawKey.AsSpan(), mismatchedPrefixRecord);
        Assert.Equal("Security.InvalidToken", mismatchResult.Error.Code);
    }

    [Fact]
    public async Task ConcurrentTokenRefreshHttpHandler_BufferingSingleFlightAndShedding_HandlesAllHttpFlows()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new ConcurrentTokenRefreshHttpHandler(_ => ValueTask.FromResult<string?>("t"), null!));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new ConcurrentTokenRefreshHttpHandler(
                _ => ValueTask.FromResult<string?>("t"),
                null,
                (_, _) => ValueTask.FromResult(true),
                refreshTimeout: TimeSpan.Zero));

        // 1) maxBufferedContentBytes: 0 -> NonReplayable single pass (both non-empty and null bearer token)
        string? currentBearer = "tok-single";
        using (var handlerZeroBuf = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>(currentBearer),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 0)
        {
            InnerHandler = new DelegateHttpHandler((req, _) =>
            {
                string auth = req.Headers.Authorization?.Parameter ?? "<none>";
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { ReasonPhrase = auth });
            })
        })
        using (var client = new HttpClient(handlerZeroBuf))
        {
            using var r1 = await client.PostAsync("https://example.test/upload", new StringContent("body-1"));
            Assert.Equal("tok-single", r1.ReasonPhrase);

            currentBearer = null;
            using var r2 = await client.PostAsync("https://example.test/upload", new StringContent("body-2"));
            Assert.Equal("<none>", r2.ReasonPhrase);
        }

        // 2) Declared ContentLength > maxBufferedContentBytes -> NonReplayable fast path
        using (var handlerDeclaredLarge = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok-large"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 4)
        {
            InnerHandler = new DelegateHttpHandler(async (req, ct) =>
            {
                byte[] received = await req.Content!.ReadAsByteArrayAsync(ct);
                return new HttpResponseMessage(HttpStatusCode.OK) { ReasonPhrase = received.Length.ToString() };
            })
        })
        using (var client = new HttpClient(handlerDeclaredLarge))
        {
            using var r = await client.PostAsync("https://example.test/bin", new ByteArrayContent(new byte[12]));
            Assert.Equal("12", r.ReasonPhrase);
        }

        // 3) Unknown ContentLength exceeding maxBufferedContentBytes on SEEKABLE stream
        using (var handlerSeekableOverflow = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok-seek"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 4)
        {
            InnerHandler = new DelegateHttpHandler(async (req, ct) =>
            {
                byte[] received = await req.Content!.ReadAsByteArrayAsync(ct);
                return new HttpResponseMessage(HttpStatusCode.OK) { ReasonPhrase = Encoding.ASCII.GetString(received) };
            })
        })
        using (var client = new HttpClient(handlerSeekableOverflow))
        {
            var content = new UnknownLengthHttpContent(new MemoryStream("0123456789"u8.ToArray()));
            content.Headers.TryAddWithoutValidation("X-Payload-Tag", "seekable");
            using var r = await client.PostAsync("https://example.test/seek", content);
            Assert.Equal("0123456789", r.ReasonPhrase);
        }

        // 4) Unknown ContentLength exceeding maxBufferedContentBytes on NON-SEEKABLE stream -> CombinedReadStream (async & sync reads + unsupported members)
        for (int mode = 0; mode < 2; mode++)
        {
            int currentMode = mode;
            using var handlerNonSeek = new ConcurrentTokenRefreshHttpHandler(
                _ => ValueTask.FromResult<string?>("tok-nonseek"),
                null,
                (_, _) => ValueTask.FromResult(true),
                maxBufferedContentBytes: 4)
            {
                InnerHandler = new DelegateHttpHandler(async (req, ct) =>
                {
                    Stream combined = await req.Content!.ReadAsStreamAsync(ct);
                    Assert.True(combined.CanRead);
                    Assert.False(combined.CanSeek);
                    Assert.False(combined.CanWrite);
                    combined.Flush();
                    Assert.Throws<NotSupportedException>(() => _ = combined.Length);
                    Assert.Throws<NotSupportedException>(() => _ = combined.Position);
                    Assert.Throws<NotSupportedException>(() => combined.Position = 0);
                    Assert.Throws<NotSupportedException>(() => combined.Seek(0, SeekOrigin.Begin));
                    Assert.Throws<NotSupportedException>(() => combined.SetLength(0));
                    Assert.Throws<NotSupportedException>(() => combined.Write([1], 0, 1));

                    using var collected = new MemoryStream();
                    byte[] small = new byte[2];
                    if (currentMode == 0)
                    {
                        int n;
                        while ((n = await combined.ReadAsync(small, ct)) > 0)
                        {
                            collected.Write(small, 0, n);
                        }
                    }
                    else
                    {
                        int n;
                        while ((n = combined.Read(small, 0, small.Length)) > 0)
                        {
                            collected.Write(small, 0, n);
                        }
                    }

                    req.Content.Dispose();
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        ReasonPhrase = Encoding.ASCII.GetString(collected.ToArray())
                    };
                })
            };

            using var client = new HttpClient(handlerNonSeek);
            var nonSeekStream = new NonSeekableChunkedStream(["ABC"u8.ToArray(), "DEF"u8.ToArray(), "GHIJ"u8.ToArray()]);
            var content = new UnknownLengthHttpContent(nonSeekStream);
            content.Headers.TryAddWithoutValidation("X-Mode", currentMode.ToString());
            using var resp = await client.PostAsync("https://example.test/nonseek", content);
            Assert.Equal("ABCDEFGHIJ", resp.ReasonPhrase);
        }

        // 5) Stream throwing IOException during CaptureReplayableContentAsync
        using (var handlerStreamFault = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok"),
            _ => ValueTask.FromResult(true))
        {
            InnerHandler = new DelegateHttpHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)))
        })
        using (var client = new HttpClient(handlerStreamFault))
        {
            var faultyContent = new UnknownLengthHttpContent(new ThrowingReadStream());
            await Assert.ThrowsAsync<IOException>(async () =>
                await client.PostAsync("https://example.test/fault", faultyContent));
        }

        // 6) Pre-check fast-path retry (token already rotated before joining single-flight) + CloneHttpRequest headers/options/body
        int preCheckCalls = 0;
        using (var handlerPreCheck = new ConcurrentTokenRefreshHttpHandler(
            _ =>
            {
                int c = Interlocked.Increment(ref preCheckCalls);
                return ValueTask.FromResult<string?>(c == 1 ? "stale-token" : "already-fresh-token");
            },
            _ => ValueTask.FromResult(false))
        {
            InnerHandler = new DelegateHttpHandler((req, _) =>
            {
                if (req.Headers.Authorization?.Parameter == "stale-token")
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
                }

                bool hasCustomHeader = req.Headers.Contains("X-Custom-Trace");
                bool hasOption = req.Options.TryGetValue(new HttpRequestOptionsKey<string>("OptKey"), out string? optVal) && optVal == "OptVal";
                return Task.FromResult(new HttpResponseMessage(hasCustomHeader && hasOption ? HttpStatusCode.OK : HttpStatusCode.BadRequest));
            })
        })
        using (var client = new HttpClient(handlerPreCheck))
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "https://example.test/precheck")
            {
                Content = new StringContent("{\"a\":1}", Encoding.UTF8, "application/json")
            };
            req.Headers.TryAddWithoutValidation("X-Custom-Trace", "trace-123");
            req.Options.Set(new HttpRequestOptionsKey<string>("OptKey"), "OptVal");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        // 7) Waiter shedding (maxConcurrentWaiters: 1) + refresh returning false
        var refreshStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRefresh = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using (var handlerWaiterCap = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("expired-tok"),
            _ => ValueTask.FromResult<string?>("rt-1"),
            async (_, _) =>
            {
                refreshStarted.TrySetResult();
                return await releaseRefresh.Task;
            },
            maxConcurrentWaiters: 1)
        {
            InnerHandler = new DelegateHttpHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)))
        })
        using (var client = new HttpClient(handlerWaiterCap))
        {
            Task<HttpResponseMessage> first401Task = client.GetAsync("https://example.test/shed-1");
            await refreshStarted.Task;

            // Second concurrent 401 exceeds maxConcurrentWaiters=1 and immediately sheds with 401
            using var shedResp = await client.GetAsync("https://example.test/shed-2");
            Assert.Equal(HttpStatusCode.Unauthorized, shedResp.StatusCode);

            // Complete refresh with false -> first request also returns 401 without retry
            releaseRefresh.SetResult(false);
            using var firstResp = await first401Task;
            Assert.Equal(HttpStatusCode.Unauthorized, firstResp.StatusCode);
        }

        // 8) ExecuteSingleFlightRefreshAsync inner double-check (token changes on 3rd getAccessTokenAsync call)
        int doubleCheckCalls = 0;
        bool refreshDelegateInvoked = false;
        using (var handlerDoubleCheck = new ConcurrentTokenRefreshHttpHandler(
            _ =>
            {
                int c = Interlocked.Increment(ref doubleCheckCalls);
                return ValueTask.FromResult<string?>(c <= 2 ? "old-tok" : "new-tok");
            },
            _ =>
            {
                refreshDelegateInvoked = true;
                return ValueTask.FromResult(true);
            })
        {
            InnerHandler = new DelegateHttpHandler((req, _) =>
                Task.FromResult(new HttpResponseMessage(
                    req.Headers.Authorization?.Parameter == "new-tok" ? HttpStatusCode.OK : HttpStatusCode.Unauthorized)))
        })
        using (var client = new HttpClient(handlerDoubleCheck))
        {
            using var resp = await client.GetAsync("https://example.test/doublecheck");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.False(refreshDelegateInvoked);

            // Subsequent call starts with "new-tok" and receives immediate 200 OK on replayable path
            using var directOk = await client.GetAsync("https://example.test/direct-ok");
            Assert.Equal(HttpStatusCode.OK, directOk.StatusCode);
        }
    }

    private sealed class EmptySecretStore : ISecretStore
    {
        public ValueTask<Result<Redacted<string>>> GetSecretAsync(string secretName, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<Redacted<string>>.Failure(SecurityError.SecretNotFound(secretName)));

        public ValueTask<EricksonLopez.Result.Result> SetSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(EricksonLopez.Result.Result.Success());
    }

    private sealed class FixedVersionEnvelopeSerializer(SecurityEnvelope fixedEnvelope) : ISecurityEnvelopeSerializer
    {
        public byte[] Serialize(SecurityEnvelope envelope) => BinarySecurityEnvelopeSerializer.Shared.Serialize(envelope);

        public bool TrySerialize(SecurityEnvelope envelope, Span<byte> destination, out int bytesWritten) =>
            BinarySecurityEnvelopeSerializer.Shared.TrySerialize(envelope, destination, out bytesWritten);

        public Result<SecurityEnvelope> Deserialize(ReadOnlySpan<byte> payload) => fixedEnvelope;
    }

    private sealed class SimpleSha256TokenHasher : ITokenHasher
    {
        public string HashToken(ReadOnlySpan<char> plaintextToken)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(plaintextToken.ToString());
            return Convert.ToHexString(SHA256.HashData(bytes));
        }

        public bool VerifyToken(ReadOnlySpan<char> plaintextToken, string expectedHash) =>
            string.Equals(HashToken(plaintextToken), expectedHash, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class MissingApiKeyStore : IApiKeyStore
    {
        public ValueTask<EricksonLopez.Result.Result> SaveAsync(ApiKey apiKey, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(EricksonLopez.Result.Result.Success());

        public ValueTask<Result<ApiKey>> GetByIdAsync(ApiKeyId keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<ApiKey>.Failure(SecurityError.InvalidToken("not found")));

        public ValueTask<EricksonLopez.Result.Result> RevokeAsync(ApiKeyId keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(EricksonLopez.Result.Result.Success());
    }

    private sealed class DelegateHttpHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }

    private sealed class UnknownLengthHttpContent(Stream innerStream) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            innerStream.CopyToAsync(stream);

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult(innerStream);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                innerStream.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class NonSeekableChunkedStream(byte[][] chunks) : Stream
    {
        private int _chunkIndex;
        private int _offsetInChunk;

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
            if (_chunkIndex >= chunks.Length)
            {
                return 0;
            }

            byte[] current = chunks[_chunkIndex];
            int toCopy = Math.Min(count, current.Length - _offsetInChunk);
            Buffer.BlockCopy(current, _offsetInChunk, buffer, offset, toCopy);
            _offsetInChunk += toCopy;
            if (_offsetInChunk >= current.Length)
            {
                _chunkIndex++;
                _offsetInChunk = 0;
            }

            return toCopy;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class ThrowingReadStream : Stream
    {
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

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new IOException("Simulated request stream failure.");

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
