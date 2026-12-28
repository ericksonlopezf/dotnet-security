// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Randomness;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreTokensPasswordsAndDiGapClosureTests
{
    private sealed class ManualTimeProvider(DateTimeOffset initial) : TimeProvider
    {
        private DateTimeOffset _now = initial;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class SpyTokenHasher : ITokenHasher, IDisposable
    {
        private readonly HmacSha256TokenHasher _inner = new(new byte[32]);
        public int VerifyCalls { get; private set; }
        public string? LastVerifyHash { get; private set; }
        public string HashToken(ReadOnlySpan<char> token) => _inner.HashToken(token);
        public bool VerifyToken(ReadOnlySpan<char> token, string expectedHash)
        {
            VerifyCalls++;
            LastVerifyHash = expectedHash;
            return _inner.VerifyToken(token, expectedHash);
        }
        public void Dispose() => _inner.Dispose();
    }

    private sealed class SpyVersionedHmacService : IVersionedCredentialHmacService
    {
        public readonly List<(string Purpose, string Cred, string Expected)> VerifyCalls = [];
        public int ActivePepperVersion => 1;
        public string ComputeHmac(string domainPurpose, ReadOnlySpan<char> credential, int? pepperVersion = null) => new('0', 64);
        public bool VerifyHmac(string domainPurpose, ReadOnlySpan<char> credential, ReadOnlySpan<char> expectedHexDigest, int? pepperVersion = null)
        {
            VerifyCalls.Add((domainPurpose, credential.ToString(), expectedHexDigest.ToString()));
            return false;
        }
        public IReadOnlyList<GeneratedBackupCode> GenerateBackupCodes(int count = 8) => [];
        public string ComputeBackupCodeHmac(ReadOnlySpan<char> rawBackupCode, int? pepperVersion = null) => new('0', 64);
        public bool VerifyBackupCode(ReadOnlySpan<char> rawBackupCode, ReadOnlySpan<char> expectedHexDigest, int? pepperVersion = null) => false;
        public IssuedServiceCredential IssueServiceCredential(string prefixTag = "sk_live") => new("k", "p", new('0', 64), 1);
        public string ComputeServiceCredentialHmac(ReadOnlySpan<char> rawCredential, int? pepperVersion = null) => new('0', 64);
    }

    private sealed class FakeApiKeyStore : IApiKeyStore
    {
        private readonly Dictionary<string, ApiKey> _keys = new(StringComparer.Ordinal);
        public void Add(ApiKey key) => _keys[key.Id.Value] = key;
        public ValueTask<Result<ApiKey>> GetByIdAsync(ApiKeyId id, CancellationToken cancellationToken = default) =>
            _keys.TryGetValue(id.Value, out var k)
                ? ValueTask.FromResult(Result<ApiKey>.Success(k))
                : ValueTask.FromResult(Result<ApiKey>.Failure(Error.NotFound("ApiKey.NotFound", "Missing")));
        public ValueTask<Result> SaveAsync(ApiKey apiKey, CancellationToken cancellationToken = default) { Add(apiKey); return ValueTask.FromResult(Result.Success()); }
        public ValueTask<Result> RevokeAsync(ApiKeyId id, CancellationToken cancellationToken = default) => ValueTask.FromResult(Result.Success());
    }

    private sealed class NonSeekableStreamContent : HttpContent
    {
        private readonly byte[] _data;
        public bool StreamDisposed { get; private set; }
        public NonSeekableStreamContent(byte[] data, string mediaType = "application/octet-stream")
        {
            _data = data;
            Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(_data, 0, _data.Length);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new TrackingNonSeekableStream(_data, () => StreamDisposed = true));

        private sealed class TrackingNonSeekableStream(byte[] data, Action onDispose) : MemoryStream(data, writable: false)
        {
            public override bool CanSeek => false;
            protected override void Dispose(bool disposing)
            {
                base.Dispose(disposing);
                onDispose();
            }
        }
    }

    private sealed class SeekableTrackingStreamContent : HttpContent
    {
        private readonly byte[] _data;
        public SeekableTrackingStreamContent(byte[] data)
        {
            _data = data;
            Headers.ContentType = new MediaTypeHeaderValue("text/plain");
            Headers.TryAddWithoutValidation("X-Content-Custom", "seek-val");
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(_data, 0, _data.Length);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new MemoryStream(_data, writable: false));
    }

    private sealed class RecordingHttpHandler(Func<HttpRequestMessage, int, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        public readonly List<(string? Auth, string? Body, string? CustomHeader, string? ContentCustomHeader)> CapturedRequests = [];
        private int _callCount;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            int call = Interlocked.Increment(ref _callCount);
            string? body = request.Content is not null ? await request.Content.ReadAsStringAsync(cancellationToken) : null;
            string? cust = request.Headers.TryGetValues("X-Req-Custom", out var vals) ? string.Join(",", vals) : null;
            string? contentCust = request.Content?.Headers.TryGetValues("X-Content-Custom", out var cVals) == true ? string.Join(",", cVals) : null;
            CapturedRequests.Add((request.Headers.Authorization?.Parameter, body, cust, contentCust));
            return await handler(request, call, cancellationToken);
        }
    }

    [Fact]
    public async Task ConcurrentTokenRefreshHttpHandler_BufferingStreamingDisposalAndTimeout_KillsAllGaps()
    {
        Action aTimeout = () => _ = new ConcurrentTokenRefreshHttpHandler(_ => ValueTask.FromResult<string?>("t"), null, (_, _) => ValueTask.FromResult(true), TimeSpan.Zero);
        Action aWaiters = () => _ = new ConcurrentTokenRefreshHttpHandler(_ => ValueTask.FromResult<string?>("t"), null, (_, _) => ValueTask.FromResult(true), maxConcurrentWaiters: 0);
        Action aMaxBuf = () => _ = new ConcurrentTokenRefreshHttpHandler(_ => ValueTask.FromResult<string?>("t"), null, (_, _) => ValueTask.FromResult(true), maxBufferedContentBytes: -1);
        aTimeout.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Refresh timeout must be greater than zero.*");
        aWaiters.Should().Throw<ArgumentOutOfRangeException>();
        aMaxBuf.Should().Throw<ArgumentOutOfRangeException>();

        // 1. Exact declaredLength == maxBufferedContentBytes (buffered & replayed on 401), Auth header replaced, custom & content headers preserved
        string currentToken = "tok-1";
        var inner = new RecordingHttpHandler((_, call, _) =>
            Task.FromResult(call == 1 ? new HttpResponseMessage(HttpStatusCode.Unauthorized) : new HttpResponseMessage(HttpStatusCode.OK)));
        using var client = new HttpClient(new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>(currentToken),
            _ => ValueTask.FromResult<string?>("ref-1"),
            (_, _) => { currentToken = "tok-2"; return ValueTask.FromResult(true); },
            maxBufferedContentBytes: 10)
        { InnerHandler = inner });

        var req1 = new HttpRequestMessage(HttpMethod.Post, "https://example.test/a")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        req1.Headers.TryAddWithoutValidation("X-Req-Custom", "v1");
        req1.Content = new StringContent("1234567890", Encoding.UTF8, "application/json");
        req1.Content.Headers.TryAddWithoutValidation("X-Content-Custom", "c1");
        (await client.SendAsync(req1)).StatusCode.Should().Be(HttpStatusCode.OK);
        inner.CapturedRequests.Count.Should().Be(2);
        inner.CapturedRequests[1].Auth.Should().Be("tok-2");
        inner.CapturedRequests[1].Body.Should().Be("1234567890");
        inner.CapturedRequests[1].CustomHeader.Should().Be("v1");
        inner.CapturedRequests[1].ContentCustomHeader.Should().Be("c1");

        // Retry with null refreshed token strips stale Authorization header & preserves Version/VersionPolicy
        string? tokNull = "tok-initial";
        Version? retryVersion = null;
        HttpVersionPolicy? retryPolicy = null;
        var innerNullAuth = new RecordingHttpHandler((req, call, _) =>
        {
            if (call == 2) { retryVersion = req.Version; retryPolicy = req.VersionPolicy; }
            return Task.FromResult(call == 1 ? new HttpResponseMessage(HttpStatusCode.Unauthorized) : new HttpResponseMessage(HttpStatusCode.OK));
        });
        using var clientNullAuth = new HttpClient(new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>(tokNull),
            null,
            (_, _) => { tokNull = null; return ValueTask.FromResult(true); },
            maxBufferedContentBytes: 100)
        { InnerHandler = innerNullAuth });
        var reqNullAuth = new HttpRequestMessage(HttpMethod.Get, "https://example.test/null-auth")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        (await clientNullAuth.SendAsync(reqNullAuth)).StatusCode.Should().Be(HttpStatusCode.OK);
        innerNullAuth.CapturedRequests[1].Auth.Should().BeNull();
        retryVersion.Should().Be(HttpVersion.Version20);
        retryPolicy.Should().Be(HttpVersionPolicy.RequestVersionExact);

        // 2. declaredLength == maxBufferedContentBytes + 1 -> NOT buffered (single pass)
        var innerNoRetry = new RecordingHttpHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        using var clientNoRetry = new HttpClient(new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok-1"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 10)
        { InnerHandler = innerNoRetry });
        var reqTooBig = new HttpRequestMessage(HttpMethod.Post, "https://example.test/b") { Content = new StringContent("12345678901") };
        (await clientNoRetry.SendAsync(reqTooBig)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        innerNoRetry.CapturedRequests.Count.Should().Be(1);

        // 3. Unknown Content-Length Seekable > maxBufferedContentBytes (10000B > 10B) restores Position=0 + preserves headers
        byte[] seekData = Encoding.ASCII.GetBytes(new string('S', 9000));
        var innerSeek = new RecordingHttpHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        using var clientSeek = new HttpClient(new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 10)
        { InnerHandler = innerSeek });
        var reqSeek = new HttpRequestMessage(HttpMethod.Post, "https://example.test/seek") { Content = new SeekableTrackingStreamContent(seekData) };
        (await clientSeek.SendAsync(reqSeek)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        innerSeek.CapturedRequests.Count.Should().Be(1);
        innerSeek.CapturedRequests[0].Body!.Length.Should().Be(9000);
        innerSeek.CapturedRequests[0].ContentCustomHeader.Should().Be("seek-val");

        // 4. Unknown Content-Length Non-Seekable > maxBufferedContentBytes uses CombinedReadStream across chunk boundaries (20000 > 8500) and disposes cleanly
        byte[] nonSeekData = Encoding.ASCII.GetBytes(new string('N', 20000));
        var nonSeekContent = new NonSeekableStreamContent(nonSeekData);
        nonSeekContent.Headers.TryAddWithoutValidation("X-Content-Custom", "nonseek-val");
        var innerNonSeek = new RecordingHttpHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        using var clientNonSeek = new HttpClient(new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 8500)
        { InnerHandler = innerNonSeek });
        var reqNonSeek = new HttpRequestMessage(HttpMethod.Post, "https://example.test/nonseek") { Content = nonSeekContent };
        (await clientNonSeek.SendAsync(reqNonSeek)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        innerNonSeek.CapturedRequests[0].Body!.Length.Should().Be(20000);
        innerNonSeek.CapturedRequests[0].ContentCustomHeader.Should().Be("nonseek-val");
        reqNonSeek.Content.Dispose();
        nonSeekContent.StreamDisposed.Should().BeTrue();

        // Sync CombinedReadStream.Read verification
        var nonSeekSync = new NonSeekableStreamContent(nonSeekData);
        int syncTotal = 0;
        using var syncClient = new HttpClient(new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 8500)
        {
            InnerHandler = new RecordingHttpHandler((req, _, ct) =>
            {
                using var s = req.Content!.ReadAsStream(ct);
                byte[] b = new byte[4096];
                int n;
                while ((n = s.Read(b, 0, b.Length)) > 0) syncTotal += n;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
            })
        });
        (await syncClient.SendAsync(new HttpRequestMessage(HttpMethod.Post, "https://example.test/sync") { Content = nonSeekSync })).StatusCode.Should().Be(HttpStatusCode.OK);
        syncTotal.Should().Be(20000);
        nonSeekSync.StreamDisposed.Should().BeTrue();

        // 5. maxBufferedContentBytes == 0 bypasses buffering
        var innerZeroBuf = new RecordingHttpHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        using var clientZeroBuf = new HttpClient(new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"), null, (_, _) => ValueTask.FromResult(true), maxBufferedContentBytes: 0)
        { InnerHandler = innerZeroBuf });
        (await clientZeroBuf.SendAsync(new HttpRequestMessage(HttpMethod.Post, "https://example.test/z") { Content = new StringContent("abc") })).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        innerZeroBuf.CapturedRequests.Count.Should().Be(1);

        // 6. Refresh timeout cancellation & Dispose cancels in-flight refresh
        var innerTimeout = new RecordingHttpHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        var timeoutHandler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"),
            null,
            async (_, ct) => { await Task.Delay(Timeout.Infinite, ct); return true; },
            refreshTimeout: TimeSpan.FromMilliseconds(30))
        { InnerHandler = innerTimeout };
        using var clientTimeout = new HttpClient(timeoutHandler);
        Func<Task> actTimeout = async () => await clientTimeout.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://example.test/to"));
        await actTimeout.Should().ThrowAsync<TaskCanceledException>();

        var disposeCancelsHandler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"),
            null,
            async (_, ct) => { await Task.Delay(5000, ct); return true; },
            refreshTimeout: TimeSpan.FromSeconds(10))
        { InnerHandler = new RecordingHttpHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized))) };
        using var clientDisp = new HttpClient(disposeCancelsHandler);
        var pendingTask = clientDisp.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://example.test/disp"));
        await Task.Delay(25);
        disposeCancelsHandler.Dispose();
        disposeCancelsHandler.Dispose();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await pendingTask);
    }

    [Fact]
    public async Task TokenGeneratorsValidatorsHmacAndServiceEvaluator_AllBoundaries_KillAllGaps()
    {
        // OpaqueTokenGenerator
        Action actBadBuf = () => OpaqueTokenGenerator.Shared.GenerateTokenSecretBuffer(0);
        actBadBuf.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Byte length must be positive.*");
        using var tokBuf = OpaqueTokenGenerator.Shared.GenerateTokenSecretBuffer(16);
        tokBuf.Length.Should().Be(16);

        // HmacSha256TokenHasher boundaries & constant-time hex nibble validation
        Action actShortPepper = () => _ = new HmacSha256TokenHasher(new byte[31]);
        actShortPepper.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*HMAC-SHA256 token key must be at least 256 bits (32 bytes).*");

        byte[] pepper = new byte[32];
        RandomNumberGenerator.Fill(pepper);
        var hasher = new HmacSha256TokenHasher(pepper);
        string maxToken = new('a', HmacSha256TokenHasher.MaxTokenLengthChars);
        string overToken = new('a', HmacSha256TokenHasher.MaxTokenLengthChars + 1);
        Span<char> dest64 = stackalloc char[64];
        hasher.TryHashToken(maxToken, dest64, out int hw).Should().BeTrue();
        hw.Should().Be(64);
        hasher.TryHashToken(overToken, dest64, out _).Should().BeFalse();

        string upperAndLowerHex = hasher.HashToken(maxToken).ToUpperInvariant();
        hasher.VerifyToken(maxToken, upperAndLowerHex).Should().BeTrue();
        hasher.VerifyToken(maxToken, "0123456789ABCDEFabcdef01234567890123456789ABCDEFabcdef0123456789").Should().BeFalse();
        hasher.VerifyToken(overToken, upperAndLowerHex).Should().BeFalse();
        Action actHashOver = () => hasher.HashToken(overToken);
        actHashOver.Should().Throw<ArgumentOutOfRangeException>().WithMessage($"*Token length cannot exceed {HmacSha256TokenHasher.MaxTokenLengthChars} characters.*");

        // Verify constant-time hex decoder rejects boundary invalid chars ('/', ':', '@', 'G', '`', 'g') in both high and low nibbles
        foreach (char bad in new[] { '/', ':', '@', 'G', '`', 'g' })
        {
            char[] badHi = upperAndLowerHex.ToCharArray();
            badHi[0] = bad;
            hasher.VerifyToken(maxToken, new string(badHi)).Should().BeFalse();
            char[] badLo = upperAndLowerHex.ToCharArray();
            badLo[1] = bad;
            hasher.VerifyToken(maxToken, new string(badLo)).Should().BeFalse();
        }

        // Caller-visible pepper key scrubbing on Dispose
        byte[] internalPepper = hasher.PepperKey;
        hasher.Dispose();
        hasher.Dispose();
        internalPepper.Should().AllSatisfy(b => b.Should().Be(0));

        // ApiKeyGenerator guards & SecretBuffer fast path
        using var realHasher = new HmacSha256TokenHasher(pepper);
        var gen = new ApiKeyGenerator(realHasher);
        Action g1 = () => gen.GenerateApiKey(" ", "n");
        Action g2 = () => gen.GenerateApiKey("o", " ");
        Action g3 = () => gen.GenerateApiKey("o", "n", " ");
        Action g4 = () => gen.GenerateApiKeySecretBuffer(" ", "n");
        Action g5 = () => gen.GenerateApiKeySecretBuffer("o", " ");
        Action g6 = () => gen.GenerateApiKeySecretBuffer("o", "n", " ");
        Action g7 = () => gen.GenerateApiKey("o", "n", new string('a', 65));
        Action g8 = () => gen.GenerateApiKey("o", "n", "a__b");
        Action g9 = () => gen.GenerateApiKey("o", "n", "a$b");
        foreach (var act in new[] { g1, g2, g3, g4, g5, g6 }) act.Should().Throw<ArgumentException>();
        g7.Should().Throw<ArgumentException>().WithMessage("*at most 64 characters*");
        g8.Should().Throw<ArgumentException>().WithMessage("*consecutive underscores*");
        g9.Should().Throw<ArgumentException>().WithMessage("*only contain ASCII letters, digits, hyphens, and single internal underscores*");

        var maxPrefIssued = gen.GenerateApiKey("owner", "name", new string('p', 64));
        maxPrefIssued.Key.DisplayPrefix.Should().Be($"{maxPrefIssued.Key.Id.Value}_****");
        (maxPrefIssued.Key.ExpiresAtUtc - maxPrefIssued.Key.CreatedAtUtc)!.Value.TotalDays.Should().BeApproximately(365, 1);

        var (sbKey, sbSecret) = gen.GenerateApiKeySecretBuffer("owner", "name", "ek-live_1");
        using (sbSecret)
        {
            sbKey.DisplayPrefix.Should().Be($"{sbKey.Id.Value}_****");
            string rawFromSb = Encoding.UTF8.GetString(sbSecret.Span);
            int lastUs = rawFromSb.LastIndexOf('_');
            realHasher.VerifyToken(rawFromSb.AsSpan(lastUs + 1), sbKey.HashedSecret).Should().BeTrue();
        }

        // ApiKeyValidator guards, timing dummy verify, CIDR, length bounds, and structural prefix checks
        var apiStore = new FakeApiKeyStore();
        using var spyHasher = new SpyTokenHasher();
        Action v1 = () => _ = new ApiKeyValidator(apiStore, spyHasher, "  ");
        Action v2 = () => _ = new ApiKeyValidator(apiStore, spyHasher, "___");
        v1.Should().Throw<ArgumentException>().WithMessage("*cannot be empty or whitespace*");
        v2.Should().Throw<ArgumentException>().WithMessage("*non-underscore characters*");

        var validator = new ApiKeyValidator(apiStore, spyHasher, "ek-1_live");
        (await validator.ValidateApiKeyAsync(new string('a', 4097))).IsFailure.Should().BeTrue();
        // Exact length 4096 with valid structure reaches store lookup (and timing-equalizing hash on miss)
        string valid4096 = "ek-1_live_1_" + new string('x', 4096 - 12);
        (await validator.ValidateApiKeyAsync(valid4096)).Error.Code.Should().Be("Security.InvalidToken");
        spyHasher.VerifyCalls.Should().Be(1);
        // Prefix mismatch STILL invokes VerifyToken timing-equalization without hitting store
        (await validator.ValidateApiKeyAsync("other_live_1_" + new string('x', 32))).IsFailure.Should().BeTrue();
        spyHasher.VerifyCalls.Should().Be(2);

        // Structural edge cases
        (await validator.ValidateApiKeyAsync("ek\x1F_secret")).IsFailure.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("ek\x7F_secret")).IsFailure.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("_ek_secret")).IsFailure.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("ek__live_secret")).IsFailure.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("ek$live_secret")).IsFailure.Should().BeTrue();

        var emptyCidrKey = new ApiKey(new ApiKeyId("ek-1_live_1"), "o", "n", "d", spyHasher.HashToken("secret"), DateTimeOffset.UtcNow) { AllowedCidrs = [] };
        apiStore.Add(emptyCidrKey);
        (await validator.ValidateApiKeyAsync("ek-1_live_1_secret", clientIpAddress: null)).IsSuccess.Should().BeTrue();

        // VersionedCredentialHmacOptions + VersionedCredentialHmacService + ServiceCredentialEvaluator
        var hmacOpts = new VersionedCredentialHmacOptions();
        Action hOpt1 = () => hmacOpts.AddPepperKeyFromEncoded(0, new string('a', 32));
        Action hOpt2 = () => hmacOpts.AddPepperKeyFromEncoded(1, "  ");
        Action hOpt3 = () => hmacOpts.AddPepperKeyFromEncoded(1, "short");
        hOpt1.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Pepper version must be at least 1.*");
        hOpt2.Should().Throw<ArgumentException>().WithMessage("*cannot be null or whitespace.*");
        hOpt3.Should().Throw<ArgumentException>().WithMessage("*at least 32 bytes (256 bits) of material.*");

        Action hSvc1 = () => _ = new VersionedCredentialHmacService(new VersionedCredentialHmacOptions { HkdfDomainPrefix = " " });
        Action hSvc2 = () => _ = new VersionedCredentialHmacService(new VersionedCredentialHmacOptions());
        hSvc1.Should().Throw<ArgumentException>().WithMessage("*HkdfDomainPrefix cannot be null or whitespace.*");
        hSvc2.Should().Throw<ArgumentException>().WithMessage("*At least one 256-bit HMAC pepper key must be configured.*");
        var badVerHmacOpts = new VersionedCredentialHmacOptions();
        badVerHmacOpts.PepperKeys[0] = new byte[32];
        Action hSvc3 = () => _ = new VersionedCredentialHmacService(badVerHmacOpts);
        hSvc3.Should().Throw<ArgumentException>().WithMessage("*Pepper key version '0' must be at least 1.*");
        var shortKeyHmacOpts = new VersionedCredentialHmacOptions();
        shortKeyHmacOpts.PepperKeys[1] = new byte[16];
        Action hSvc4 = () => _ = new VersionedCredentialHmacService(shortKeyHmacOpts);
        hSvc4.Should().Throw<ArgumentException>().WithMessage("*Pepper key version '1' must contain at least 32 bytes.*");
        var missingActOpts = new VersionedCredentialHmacOptions { ActivePepperVersion = 9 };
        missingActOpts.PepperKeys[1] = new byte[32];
        Action hSvc5 = () => _ = new VersionedCredentialHmacService(missingActOpts);
        hSvc5.Should().Throw<ArgumentException>().WithMessage("*Configured ActivePepperVersion '9' does not exist in PepperKeys.*");

        hmacOpts.AddPepperKeyFromEncoded(1, Convert.ToBase64String(pepper));
        using var hmacSvc = new VersionedCredentialHmacService(hmacOpts);
        Action hp1 = () => hmacSvc.ComputeHmac(" ", "cred");
        Action hp2 = () => hmacSvc.VerifyHmac(" ", "cred", new string('0', 64));
        hp1.Should().Throw<ArgumentException>().WithMessage("*Domain purpose cannot be null or whitespace.*");
        hp2.Should().Throw<ArgumentException>().WithMessage("*Domain purpose cannot be null or whitespace.*");
        hmacSvc.VerifyHmac("p", "", new string('0', 64)).Should().BeFalse();
        hmacSvc.VerifyHmac("p", "cred", "short").Should().BeFalse();
        hmacSvc.GenerateBackupCodes(1).Count.Should().Be(1);
        hmacSvc.GenerateBackupCodes(256).Count.Should().Be(256);
        Action bc0 = () => hmacSvc.GenerateBackupCodes(0);
        Action bc257 = () => hmacSvc.GenerateBackupCodes(257);
        bc0.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Backup code count must be between 1 and 256.*");
        bc257.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Backup code count must be between 1 and 256.*");
        hmacSvc.VerifyBackupCode("---", new string('0', 64)).Should().BeFalse();
        Action pTag1 = () => hmacSvc.IssueServiceCredential(" ");
        Action pTag2 = () => hmacSvc.IssueServiceCredential("a__b");
        pTag1.Should().Throw<ArgumentException>().WithMessage("*Prefix tag cannot be null or whitespace.*");
        pTag2.Should().Throw<ArgumentException>().WithMessage("*only ASCII letters, digits, and single internal underscores.*");

        // ServiceCredentialEvaluator boundaries & timing-oracle spy
        var spyHmac = new SpyVersionedHmacService();
        var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);
        var evalSpy = new ServiceCredentialEvaluator(spyHmac, clock);
        evalSpy.TryExtractKeyPrefix(new string('a', 513), out _).Should().BeFalse();
        evalSpy.TryExtractKeyPrefix("sk_12345678_" + new string('a', 32), out _).Should().BeTrue(); // total len = 44 min valid!
        evalSpy.TryExtractKeyPrefix("sk_12345678_" + new string('a', 31), out _).Should().BeFalse(); // len 43 (secret 31 < 32)
        evalSpy.TryExtractKeyPrefix("a_12345678_" + new string('b', 32), out _).Should().BeFalse(); // firstUnderscore < 2
        evalSpy.TryExtractKeyPrefix("abcdefghijklmnop_12345678_" + new string('b', 32), out _).Should().BeTrue(); // firstUnderscore == 16
        evalSpy.TryExtractKeyPrefix("abcdefghijklmnopq_12345678_" + new string('b', 32), out _).Should().BeFalse(); // firstUnderscore == 17
        evalSpy.TryExtractKeyPrefix("sk__12345678_" + new string('b', 32), out _).Should().BeFalse(); // secondUnderscoreRel == 0
        evalSpy.TryExtractKeyPrefix("sk_live_12345678_" + new string('b', 32), out var ext3).Should().BeTrue();
        ext3.Should().Be("sk_live_12345678");
        evalSpy.TryExtractKeyPrefix("sk_live_12345678_" + new string('b', 64), out _).Should().BeTrue();
        evalSpy.TryExtractKeyPrefix("sk_live_12345678_" + new string('b', 65), out _).Should().BeFalse();

        evalSpy.Evaluate(new string('a', 513), null).IsFailure.Should().BeTrue();
        evalSpy.Evaluate("bad", null).IsFailure.Should().BeTrue();
        string valid3Part = "sk_live_12345678_" + new string('b', 32);
        evalSpy.Evaluate(valid3Part, null).IsFailure.Should().BeTrue();
        spyHmac.VerifyCalls.Count.Should().Be(3);
        spyHmac.VerifyCalls[0].Cred.Should().Be("invalid-format-probe");
        spyHmac.VerifyCalls[1].Cred.Should().Be("invalid-format-probe");
        spyHmac.VerifyCalls[2].Cred.Should().Be(valid3Part);

        // IPv4-mapped IPv6 CIDR checks on real hmacSvc
        var evaluator = new ServiceCredentialEvaluator(hmacSvc, clock);
        var issuedCred = hmacSvc.IssueServiceCredential("sk_live");
        var rec = new ServiceCredentialRecord("c1", "p1", issuedCred.KeyPrefix, issuedCred.SecretHmacHex, issuedCred.PepperVersion, clock.GetUtcNow().AddHours(1), AllowedCidrs: ["10.0.0.0/8"]);
        evaluator.Evaluate(issuedCred.PlaintextCredential, rec, "::ffff:10.1.2.3").IsSuccess.Should().BeTrue();
        var recV6 = rec with { AllowedCidrs = ["::ffff:10.0.0.0/104"] };
        evaluator.Evaluate(issuedCred.PlaintextCredential, recV6, "::ffff:10.1.2.3").IsSuccess.Should().BeTrue();

        // Hyphen in KeyId & exact ' ' whitespace boundary + ActivePepperVersion=null picks highest version
        var hyphenKey = new ApiKey(new ApiKeyId("ek-1_live_ab-cd"), "o", "n", "d", spyHasher.HashToken("secret"), DateTimeOffset.UtcNow);
        apiStore.Add(hyphenKey);
        (await validator.ValidateApiKeyAsync("ek-1_live_ab-cd_secret")).IsSuccess.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("ek-1_livex_secret")).IsFailure.Should().BeTrue();
        (await validator.ValidateApiKeyAsync("ek-1_live_ab cd_secret")).IsFailure.Should().BeTrue();

        var multiHmacOpts = new VersionedCredentialHmacOptions();
        multiHmacOpts.PepperKeys[1] = pepper;
        multiHmacOpts.PepperKeys[2] = pepper;
        using var multiHmac = new VersionedCredentialHmacService(multiHmacOpts);
        multiHmac.ActivePepperVersion.Should().Be(2);

        // ServiceCredentialEvaluator exact 512 length & multi-CIDR break
        string valid512 = "sk_live_12345678_" + new string('b', 64);
        evalSpy.TryExtractKeyPrefix(valid512.PadRight(512), out _).Should().BeTrue();
        evaluator.Evaluate(issuedCred.PlaintextCredential, rec with { AllowedCidrs = ["10.0.0.0/8", "192.168.0.0/16"] }, "10.0.0.1").IsSuccess.Should().BeTrue();

        hmacSvc.Dispose();
        hmacSvc.Dispose();
        Action actHmacDisposed = () => hmacSvc.VerifyBackupCode("AAAA-BBBB-CCCC", new string('0', 64));
        actHmacDisposed.Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void PasswordHashers_ValidationCrossTierTelemetryAndUnicodeGuards_KillAllGaps()
    {
        SecurityMeter.Argon2idHashingDurationMs.Description.Should().Be("Duration of Argon2id password hashing operations in milliseconds.");

        // Argon2idPasswordHasher constructor boundaries & spoofed legacy fallback telemetry
        Action a0 = () => _ = new Argon2idPasswordHasher(memorySizeKb: 1023);
        Action a1 = () => _ = new Argon2idPasswordHasher(memorySizeKb: 65537);
        Action a2 = () => _ = new Argon2idPasswordHasher(iterations: 0);
        Action a3 = () => _ = new Argon2idPasswordHasher(iterations: 11);
        Action a4 = () => _ = new Argon2idPasswordHasher(parallelism: 0);
        Action a5 = () => _ = new Argon2idPasswordHasher(parallelism: 17);
        Action a6 = () => _ = new Argon2idPasswordHasher(saltSizeBytes: 7);
        Action a7 = () => _ = new Argon2idPasswordHasher(saltSizeBytes: 65);
        foreach (var act in new[] { a0, a1, a2, a3, a4, a5, a6, a7 }) act.Should().Throw<ArgumentOutOfRangeException>();

        var fastArgon = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1, saltSizeBytes: 8);
        _ = new Argon2idPasswordHasher(memorySizeKb: 65536, iterations: 10, parallelism: 16, saltSizeBytes: 64);
        Action actArgonLong = () => fastArgon.HashPassword(new string('p', 257));
        actArgonLong.Should().Throw<ArgumentOutOfRangeException>();

        long rehashMetricCount = 0;
        long failMetricCount = 0;
        using var meterListener = new MeterListener
        {
            InstrumentPublished = (inst, l) => { if (inst.Meter.Name == SecurityMeter.MeterName) l.EnableMeasurementEvents(inst); }
        };
        meterListener.SetMeasurementEventCallback<long>((inst, val, tags, _) =>
        {
            if (inst.Name == "security.password.verifications_total")
            {
                foreach (var t in tags)
                {
                    if (t.Key == SecurityActivitySource.TagResult && Equals(t.Value, "rehash_needed")) rehashMetricCount += val;
                    if (t.Key == SecurityActivitySource.TagResult && Equals(t.Value, "failure")) failMetricCount += val;
                }
            }
        });
        meterListener.Start();

        byte[] salt16 = new byte[16];
        RandomNumberGenerator.Fill(salt16);
        byte[] derived120k = Rfc2898DeriveBytes.Pbkdf2("Secret123!"u8, salt16, 120_000, HashAlgorithmName.SHA512, 32);
        string spoofedArgonHash = $"$argon2id$v=19$m=65536,t=120000,p=4${Convert.ToBase64String(salt16)}${Convert.ToBase64String(derived120k)}";
        fastArgon.VerifyPassword("Secret123!", spoofedArgonHash).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        fastArgon.VerifyPassword("WrongPass!", spoofedArgonHash).Should().Be(PasswordVerificationResult.Failed);
        rehashMetricCount.Should().BeGreaterThanOrEqualTo(1);
        failMetricCount.Should().BeGreaterThanOrEqualTo(1);

        // LegacyPbkdf2PasswordHasher Unicode surrogate throw + length boundaries
        var legacy = LegacyPbkdf2PasswordHasher.Default;
        Action actSurrogate = () => legacy.HashPassword("\uD800");
        actSurrogate.Should().Throw<ArgumentException>().WithMessage("*Password contains invalid Unicode characters.*");
        legacy.VerifyPassword("x", new string('a', 513)).Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword("x", "$legacy-pbkdf2$v=19$m=65536,t=120000,p=4$AAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword("x", "$argon2id$v=19$m=65536,t=1,p=4$AAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword("x", $"$legacy-pbkdf2$v=19$m=65536,t=1,p=4${new string('A', 7)}$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword("x", $"$legacy-pbkdf2$v=19$m=65536,t=1,p=4${new string('A', 129)}$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword("x", $"$legacy-pbkdf2$v=19$m=65536,t=1,p=4$AAAAAAAAAAAA${new string('A', 15)}").Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword("x", $"$legacy-pbkdf2$v=19$m=65536,t=1,p=4$AAAAAAAAAAAA${new string('A', 129)}").Should().Be(PasswordVerificationResult.Failed);
        // Decoded bytes boundaries in LegacyPbkdf2: 6B salt (<8), 12B hash (<16)
        legacy.VerifyPassword("x", $"$legacy-pbkdf2$v=19$m=65536,t=1,p=4${Convert.ToBase64String(new byte[7])}${Convert.ToBase64String(new byte[16])}").Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword("x", $"$legacy-pbkdf2$v=19$m=65536,t=1,p=4${Convert.ToBase64String(new byte[8])}${Convert.ToBase64String(new byte[15])}").Should().Be(PasswordVerificationResult.Failed);

        // Pbkdf2PasswordHasher Unicode surrogate throw + $pbkdf2-sha512$ & PBKDF2.V1$ exact boundaries
        var pbkdf2 = new Pbkdf2PasswordHasher(10_000, 8, 16);
        Action actPbkSurr = () => pbkdf2.HashPassword("\uD800");
        actPbkSurr.Should().Throw<ArgumentException>().WithMessage("*Password contains invalid Unicode characters.*");
        pbkdf2.VerifyPassword("x", new string('a', 513)).Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("x", "$pbkdf2-sha512$i=600001$s=AAAAAAAAAAA=$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("x", $"$pbkdf2-sha512$i=10000$s={new string('A', 10)}$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed); // parts[2].Len == 12 < 13
        pbkdf2.VerifyPassword("x", $"$pbkdf2-sha512$i=10000$s={new string('A', 129)}$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed); // parts[2].Len == 131 > 130
        pbkdf2.VerifyPassword("x", $"$pbkdf2-sha512$i=10000$s=AAAAAAAAAAAA${new string('A', 21)}").Should().Be(PasswordVerificationResult.Failed); // parts[3].Len == 21 < 22
        pbkdf2.VerifyPassword("x", $"$pbkdf2-sha512$i=10000$s=AAAAAAAAAAAA${new string('A', 129)}").Should().Be(PasswordVerificationResult.Failed); // parts[3].Len == 129 > 128

        // PBKDF2.V1$ exact 8B salt / 64B salt + 16B / 64B hash + 1000 / 600000 iters via CompositePasswordHasher & Pbkdf2PasswordHasher
        byte[] salt8 = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] hash64 = Rfc2898DeriveBytes.Pbkdf2("Secret123!"u8, salt8, 1000, HashAlgorithmName.SHA512, 64);
        string v1Min = $"PBKDF2.V1$1000${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash64)}";
        byte[] salt64 = new byte[64];
        RandomNumberGenerator.Fill(salt64);
        byte[] hash16 = Rfc2898DeriveBytes.Pbkdf2("Secret123!"u8, salt64, 600_000, HashAlgorithmName.SHA512, 16);
        string v1Max = $"PBKDF2.V1$600000${Convert.ToBase64String(salt64)}${Convert.ToBase64String(hash16)}";

        var composite = new CompositePasswordHasher(fastArgon);
        composite.VerifyPassword("Secret123!", spoofedArgonHash).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        composite.VerifyPassword("Secret123!", v1Min).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        composite.VerifyPassword("Secret123!", v1Max).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        composite.VerifyPassword("x", $"PBKDF2.V1$999${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash16)}").Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("x", $"PBKDF2.V1$600001${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash16)}").Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("x", $"PBKDF2.V1$1000${Convert.ToBase64String(new byte[7])}${Convert.ToBase64String(hash16)}").Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("x", $"PBKDF2.V1$1000${Convert.ToBase64String(new byte[65])}${Convert.ToBase64String(hash16)}").Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("x", $"PBKDF2.V1$1000${new string('A', 7)}${Convert.ToBase64String(hash16)}").Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("x", $"PBKDF2.V1$1000${new string('A', 129)}${Convert.ToBase64String(hash16)}").Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("x", $"PBKDF2.V1$1000${Convert.ToBase64String(salt8)}${new string('A', 15)}").Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("x", $"PBKDF2.V1$1000${Convert.ToBase64String(salt8)}${new string('A', 129)}").Should().Be(PasswordVerificationResult.Failed);

        // PBKDF2 $pbkdf2-sha512$i=600000 and $legacy-pbkdf2$t=5 max boundary
        byte[] hash600k = Rfc2898DeriveBytes.Pbkdf2("Secret123!"u8, salt8, 600_000, HashAlgorithmName.SHA512, 32);
        string phc600k = $"$pbkdf2-sha512$i=600000$s={Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash600k)}";
        pbkdf2.VerifyPassword("Secret123!", phc600k).Should().Be(PasswordVerificationResult.Success);
        byte[] hashLegMax = Rfc2898DeriveBytes.Pbkdf2("Secret123!"u8, salt8, 5 * 70_000, HashAlgorithmName.SHA512, 32);
        string legMax = $"$legacy-pbkdf2$v=19$m=65536,t=5,p=4${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hashLegMax)}";
        pbkdf2.VerifyPassword("x", legMax).Should().Be(PasswordVerificationResult.Failed);
        composite.VerifyPassword("Secret123!", legMax).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        // Pbkdf2PasswordHasher PBKDF2.V1$ direct checks (<=600000 vs >600000, <11 / >128 / <22 / >128)
        pbkdf2.VerifyPassword("Secret123!", v1Max).Should().Be(PasswordVerificationResult.Success);
        pbkdf2.VerifyPassword("x", $"PBKDF2.V1$600001${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash16)}").Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("x", $"PBKDF2.V1$1000${new string('A', 10)}$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("x", $"PBKDF2.V1$1000${new string('A', 129)}$AAAAAAAAAAAAAAAAAAAAAA").Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("x", $"PBKDF2.V1$1000${Convert.ToBase64String(salt8)}${new string('A', 21)}").Should().Be(PasswordVerificationResult.Failed);
        pbkdf2.VerifyPassword("x", $"PBKDF2.V1$1000${Convert.ToBase64String(salt8)}${new string('A', 129)}").Should().Be(PasswordVerificationResult.Failed);
    }

    [Fact]
    public async Task DependencyInjectionExtensions_NullGuardsPepperDerivationAndFailClosedDefaults_KillAllGaps()
    {
        IServiceCollection nullSvc = null!;
        Action d1 = () => nullSvc.AddSecurityCore();
        Action d2 = () => new ServiceCollection().AddDistributedKeyRevocationNotifier((Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask>)null!);
        Action d3 = () => nullSvc.AddPasswordSecurity();
        Action d4 = () => new ServiceCollection().AddTokenSecurity(new byte[16]);
        Action d5 = () => nullSvc.AddVersionedSecretProtection(_ => { });
        Action d6 = () => new ServiceCollection().AddVersionedSecretProtection(null!);
        Action d7 = () => nullSvc.AddVersionedCredentialHmac(_ => { });
        Action d8 = () => new ServiceCollection().AddVersionedCredentialHmac(null!);
        Action d9 = () => nullSvc.AddRsaKeyRing(_ => RsaKeyRing.CreateEphemeral());
        Action d10 = () => new ServiceCollection().AddRsaKeyRing(null!);
        Action d11 = () => nullSvc.AddLocalKmsKeyWrapping(new byte[32]);
        Action d12 = () => nullSvc.AddRsaKeyEnvelopeProtector();
        foreach (var act in new[] { d1, d2, d3, d5, d6, d7, d8, d9, d10, d11, d12 }) act.Should().Throw<ArgumentNullException>();
        Assert.Throws<ArgumentNullException>("factory", d10);
        Assert.Throws<ArgumentNullException>("configure", d6);
        d4.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*HMAC-SHA256 token pepper key must be at least 256 bits (32 bytes).*");

        // Fail-closed ITokenHasher resolution when no pepper & no active key in KeyRing
        var noPepperServices = new ServiceCollection();
        noPepperServices.AddKeyManagement();
        noPepperServices.AddTokenSecurity();
        using (var spNoPepper = noPepperServices.BuildServiceProvider())
        {
            Action actResolve = () => spNoPepper.GetRequiredService<ITokenHasher>();
            actResolve.Should().Throw<InvalidOperationException>().WithMessage("*Silent keyless or ephemeral random peppers are prohibited.*");
        }

        // KeyPurpose.Encryption HKDF fallback creates an isolated pepper DIFFERENT from raw key AND non-zero!
        var encFallbackServices = new ServiceCollection();
        encFallbackServices.AddKeyManagement();
        encFallbackServices.AddTokenSecurity();
        byte[] rawEncKeyBytes = new byte[32];
        RandomNumberGenerator.Fill(rawEncKeyBytes);
        using (var spEncFallback = encFallbackServices.BuildServiceProvider())
        {
            var store = spEncFallback.GetRequiredService<IKeyStore>();
            await store.SaveKeyAsync(new CryptographicKey(
                new KeyMetadata(new KeyIdentifier("enc-1"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", DateTimeOffset.UtcNow),
                SecretBuffer.FromSpan(rawEncKeyBytes)));

            var hasher = spEncFallback.GetRequiredService<ITokenHasher>();
            using var directRawHasher = new HmacSha256TokenHasher(rawEncKeyBytes);
            using var allZeroHasher = new HmacSha256TokenHasher(new byte[32]);
            hasher.HashToken("probe").Should().NotBe(directRawHasher.HashToken("probe"));
            hasher.HashToken("probe").Should().NotBe(allZeroHasher.HashToken("probe"));
        }

        // AddEricksonLopezSecurity registers password security + secret protection (allowRawSecrets: false) + LocalKms concrete + interface
        var fullServices = new ServiceCollection();
        fullServices.AddEricksonLopezSecurity();
        fullServices.AddLocalKmsKeyWrapping(new byte[32], requireAssociatedData: true);
        fullServices.AddRsaKeyEnvelopeProtector();
        using var fullSp = fullServices.BuildServiceProvider();
        fullSp.GetRequiredService<IPasswordHasher>().Should().NotBeNull();
        var resolver = fullSp.GetRequiredService<ISecretResolver>();
        (await resolver.ResolveAsync("raw:forbidden")).Error.Message.Should().Contain("RawSecretsDisabled");
        ReferenceEquals(
            fullSp.GetRequiredService<LocalAesGcmKmsKeyWrappingProvider>(),
            fullSp.GetRequiredService<IKmsKeyWrappingProvider>()).Should().BeTrue();
        fullSp.GetRequiredService<RsaKeyEnvelopeProtector>().Should().NotBeNull();
    }
}
