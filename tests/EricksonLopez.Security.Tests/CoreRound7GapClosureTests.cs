// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreRound7GapClosureTests
{
    private static readonly string[] AllowedMappedCidrs = ["192.168.100.0/24", "::ffff:10.0.0.0/120"];

    private static readonly Lazy<(RSAParameters Priv, string PubPem)> LazyRsa8192 = new(() =>
    {
        using var rsa = RSA.Create(8192);
        return (rsa.ExportParameters(includePrivateParameters: true), rsa.ExportSubjectPublicKeyInfoPem());
    });

    private sealed class ClockProvider : TimeProvider
    {
        private DateTimeOffset _now;
        public ClockProvider(DateTimeOffset start) => _now = start;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class TestRevocationNotifier : IKeyRevocationNotifier
    {
        private readonly List<Action<KeyIdentifier, KeyVersion, KeyPurpose>> _subs = [];

        public void Raise(KeyIdentifier id, KeyVersion v, KeyPurpose p)
        {
            foreach (var s in _subs.ToArray()) s(id, v, p);
        }

        public ValueTask NotifyRevokedAsync(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose, CancellationToken cancellationToken = default)
        {
            Raise(keyId, version, purpose);
            return ValueTask.CompletedTask;
        }

        public IDisposable Subscribe(Action<KeyIdentifier, KeyVersion, KeyPurpose> handler)
        {
            _subs.Add(handler);
            return new Sub(() => _subs.Remove(handler));
        }

        private sealed class Sub(Action a) : IDisposable { public void Dispose() => a(); }
    }

    private sealed class SpyStore : IKeyStore
    {
        private readonly InMemoryKeyStore _inner = new();
        public int GetKeyCalls { get; private set; }
        public bool InjectOtherPurposeOnList { get; set; }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            _inner.SaveKeyAsync(key, cancellationToken);

        public ValueTask<Result<CryptographicKey>> GetKeyAsync(KeyIdentifier keyId, KeyVersion version, CancellationToken cancellationToken = default)
        {
            GetKeyCalls++;
            return _inner.GetKeyAsync(keyId, version, cancellationToken);
        }

        public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(KeyPurpose? purpose = null, CancellationToken cancellationToken = default)
        {
            var r = await _inner.ListMetadataAsync(purpose, cancellationToken);
            if (r.IsSuccess && InjectOtherPurposeOnList && purpose.HasValue)
            {
                var list = r.Value.ToList();
                list.Add(new KeyMetadata(
                    new KeyIdentifier("foreign-purpose"),
                    new KeyVersion(50),
                    purpose.Value == KeyPurpose.Signing ? KeyPurpose.Encryption : KeyPurpose.Signing,
                    KeyStatus.Active,
                    "AES-256-GCM",
                    DateTimeOffset.UtcNow.AddDays(-1)));
                return Result<IReadOnlyList<KeyMetadata>>.Success(list);
            }

            return r;
        }

        public ValueTask<Result> UpdateStatusAsync(KeyIdentifier keyId, KeyVersion version, KeyStatus newStatus, CancellationToken cancellationToken = default) =>
            _inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
    }

    private sealed class SpyApiKeyRepo : IApiKeyStore
    {
        private readonly InMemoryApiKeyStore _inner = new();
        public int GetCalls { get; private set; }

        public ValueTask<Result> SaveAsync(ApiKey apiKey, CancellationToken cancellationToken = default) =>
            _inner.SaveAsync(apiKey, cancellationToken);

        public ValueTask<Result<ApiKey>> GetByIdAsync(ApiKeyId keyId, CancellationToken cancellationToken = default)
        {
            GetCalls++;
            return _inner.GetByIdAsync(keyId, cancellationToken);
        }

        public ValueTask<Result> RevokeAsync(ApiKeyId keyId, CancellationToken cancellationToken = default) =>
            _inner.RevokeAsync(keyId, cancellationToken);
    }

    private sealed class ThrowingNonSeekableStream : Stream
    {
        public bool WasDisposed { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("boom");
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("boom"));
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { WasDisposed = true; base.Dispose(disposing); }
    }

    private sealed class FaultingUnknownLengthContent(Stream s) : HttpContent
    {
        public bool WasDisposed { get; private set; }
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => s.CopyToAsync(stream);
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(s);
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
        protected override void Dispose(bool disposing) { WasDisposed = true; if (disposing) s.Dispose(); base.Dispose(disposing); }
    }

    private sealed class TrackingNoLenStream(byte[] data, int chunk) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(Math.Min(count, chunk), data.Length - _pos);
            Buffer.BlockCopy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int n = Math.Min(Math.Min(buffer.Length, chunk), data.Length - _pos);
            data.AsMemory(_pos, n).CopyTo(buffer);
            _pos += n;
            return ValueTask.FromResult(n);
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class TrackingUnknownContent(Stream s) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => s.CopyToAsync(stream);
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(s);
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
    }

    private sealed class InspectHandler(Func<HttpRequestMessage, HttpResponseMessage> onSend) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(onSend(request));
    }

    private delegate void ComputeMacDelegate(ReadOnlySpan<byte> payload, Span<byte> destination);

    [Fact]
    public void SecurityServiceCollectionExtensions_NullArguments_ThrowArgumentNullException()
    {
        IServiceCollection? nullServices = null;
        var validServices = new ServiceCollection();

        Assert.Throws<ArgumentNullException>(() => nullServices!.AddSecurityCore());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddKeyManagement());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddDistributedKeyRevocationNotifier((_, _, _, _) => ValueTask.CompletedTask));
        Assert.Throws<ArgumentNullException>(() => validServices.AddDistributedKeyRevocationNotifier((Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask>)null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddDistributedKeyRevocationNotifier(_ => (_, _, _, _) => ValueTask.CompletedTask));
        Assert.Throws<ArgumentNullException>(() => validServices.AddDistributedKeyRevocationNotifier((Func<IServiceProvider, Func<KeyIdentifier, KeyVersion, KeyPurpose, CancellationToken, ValueTask>>)null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddPasswordSecurity());
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddVersionedSecretProtection(_ => { }));
        Assert.Throws<ArgumentNullException>(() => validServices.AddVersionedSecretProtection(null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddVersionedCredentialHmac(_ => { }));
        Assert.Throws<ArgumentNullException>(() => validServices.AddVersionedCredentialHmac(null!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddRsaKeyRing(_ => throw new NotSupportedException()));
        Assert.Throws<ArgumentNullException>(() => validServices.AddRsaKeyRing(null!));
        Assert.Throws<ArgumentNullException>(() => CallNullAddLocalKms(nullServices!));
        Assert.Throws<ArgumentNullException>(() => nullServices!.AddRsaKeyEnvelopeProtector());

        static void CallNullAddLocalKms(IServiceCollection s) => s.AddLocalKmsKeyWrapping(new byte[32]);
    }

    [Fact]
    public void HmacSha256TokenHasher_HexDecodingBoundariesAndLongTokens_KillsSurvivors()
    {
        using var hasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        string longTok = new('a', 300); // > 256 UTF-8 bytes -> exercises ArrayPool.Rent & Return
        string digest = hasher.HashToken(longTok);

        hasher.VerifyToken(longTok, digest).Should().BeTrue();
        hasher.VerifyToken(longTok, digest.ToUpperInvariant()).Should().BeTrue();

        // Single invalid nibble in hi or lo (kills hi & lo, ^=, &=) + '@' ('A'-1) + '`' ('a'-1) (kills 'F'+x, 'f'+x)
        string valid64 = digest;
        hasher.VerifyToken(longTok, string.Concat("0z", valid64.AsSpan(2))).Should().BeFalse();
        hasher.VerifyToken(longTok, string.Concat("z0", valid64.AsSpan(2))).Should().BeFalse();
        hasher.VerifyToken(longTok, string.Concat("@0", valid64.AsSpan(2))).Should().BeFalse();
        hasher.VerifyToken(longTok, string.Concat("`0", valid64.AsSpan(2))).Should().BeFalse();
        hasher.VerifyToken(longTok, string.Concat("0G", valid64.AsSpan(2))).Should().BeFalse();
        hasher.VerifyToken(longTok, string.Concat("0g", valid64.AsSpan(2))).Should().BeFalse();

        hasher.Dispose();
        hasher.Dispose();
        Action afterDispose = () => hasher.VerifyToken("x", digest);
        afterDispose.Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task ApiKeyValidator_UnprefixedAndPrefixedStructuralChecks_KillsSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var hasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        var store = new SpyApiKeyRepo();
        var unprefixedValidator = new ApiKeyValidator(store, hasher, expectedPrefix: null);

        string[] structuralInvalid =
        [
            "_secret",
            "id__secret",
            "a__b_secret",
            "a!b_secret",
            "a b_secret",
            "a\x1Fb_secret",
            "a\x7Fb_secret",
            "a\u00A0b_secret"
        ];

        foreach (string bad in structuralInvalid)
        {
            (await unprefixedValidator.ValidateApiKeyAsync(bad)).IsFailure.Should().BeTrue();
        }

        store.GetCalls.Should().Be(0);

        // Valid structure (single underscore inside keyId, valid chars) hits store!
        (await unprefixedValidator.ValidateApiKeyAsync("ek_live-1_secretval")).IsFailure.Should().BeTrue();
        store.GetCalls.Should().Be(1);

        // Prefixed validator checks exact trailing "_" delimiter
        var prefixed = new ApiKeyValidator(store, hasher, expectedPrefix: "ek_live", timeProvider: new ClockProvider(t0));
        var key = new ApiKey(new ApiKeyId("ek_live_9"), "own", "n", "ek_live", hasher.HashToken("sec9"), t0, t0.AddDays(1));
        await store.SaveAsync(key);
        (await prefixed.ValidateApiKeyAsync("ek_live_9_sec9")).IsSuccess.Should().BeTrue();
        (await prefixed.ValidateApiKeyAsync("ek_live9_sec9")).IsFailure.Should().BeTrue();
        store.GetCalls.Should().Be(2);
    }

    [Fact]
    public void ServiceCredentialEvaluator_VersionedHmac_And_ApiKeyGenerator_KillSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var clock = new ClockProvider(t0);

        // VersionedCredentialHmacService picks max pepper version regardless of dictionary insertion order
        var hmacOpts = new VersionedCredentialHmacOptions();
        hmacOpts.PepperKeys[2] = RandomNumberGenerator.GetBytes(32);
        hmacOpts.PepperKeys[1] = RandomNumberGenerator.GetBytes(32);
        using var hmacSvc = new VersionedCredentialHmacService(hmacOpts);
        var issuedCred = hmacSvc.IssueServiceCredential("sk_live");
        issuedCred.PepperVersion.Should().Be(2);

        // ServiceCredentialEvaluator: ::ffff:10.0.0.5 matches IPv6-mapped IPv4 CIDR ::ffff:10.0.0.0/120!
        var eval = new ServiceCredentialEvaluator(hmacSvc, clock);
        var rec = new ServiceCredentialRecord(
            "cred-1",
            "principal-1",
            issuedCred.KeyPrefix,
            issuedCred.SecretHmacHex,
            issuedCred.PepperVersion,
            t0.AddHours(1),
            IsRevoked: false,
            AllowedCidrs: AllowedMappedCidrs);
        eval.Evaluate(issuedCred.PlaintextCredential, rec, "::ffff:10.0.0.5").IsSuccess.Should().BeTrue();

        // Length 42 (<43) vs >=43, "a_b..." with secondUnderscoreRel == 0 ("ab__..." -> afterFirst starts with '_')
        eval.Evaluate("ab_12345678_" + new string('A', 31), null).Error.Code.Should().Be("Security.InvalidToken");
        eval.Evaluate("ab__12345678_" + new string('A', 40), null).Error.Code.Should().Be("Security.InvalidToken");
        eval.Evaluate(new string('a', 513), null).Error.Code.Should().Be("Security.InvalidToken");

        // Dispose blocks VerifyBackupCode
        hmacSvc.Dispose();
        Action backupAfterDispose = () => hmacSvc.VerifyBackupCode("ABCD-1234", new string('0', 64));
        backupAfterDispose.Should().Throw<ObjectDisposedException>();

        // ApiKeyGenerator: lifetime: null defaults to ~365 days; whitespace prefix throws
        using var tokHasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        var gen = new ApiKeyGenerator(tokHasher);
        var defaultLife = gen.GenerateApiKey("owner-1", "name-1", prefix: "ak_test", lifetime: null);
        defaultLife.Key.ExpiresAtUtc.Should().NotBeNull();
        (defaultLife.Key.ExpiresAtUtc!.Value - defaultLife.Key.CreatedAtUtc).Should().BeCloseTo(TimeSpan.FromDays(365), TimeSpan.FromSeconds(5));
        Action badPrefix = () => gen.GenerateApiKey("owner-1", "name-1", prefix: "   ");
        badPrefix.Should().Throw<ArgumentException>();
    }

    [Fact]
    public async Task ConcurrentTokenRefreshHttpHandler_FaultingStreamAndCanWrite_KillsSurvivors()
    {
        var faultingStream = new ThrowingNonSeekableStream();
        var faultingContent = new FaultingUnknownLengthContent(faultingStream);
        using var h1 = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"),
            null,
            (_, _) => ValueTask.FromResult(false))
        {
            InnerHandler = new InspectHandler(_ => new HttpResponseMessage(HttpStatusCode.OK))
        };
        using var c1 = new HttpClient(h1);
        using var reqFault = new HttpRequestMessage(HttpMethod.Post, "https://example.test/fault") { Content = faultingContent };
        Func<Task> act = async () => await c1.SendAsync(reqFault);
        await act.Should().ThrowAsync<IOException>();
        faultingStream.WasDisposed.Should().BeTrue();
        faultingContent.WasDisposed.Should().BeTrue();

        // Capture CombinedReadStream properties directly (CanWrite == false, synchronous Read)
        bool canWriteObserved = true;
        byte[] syncReadBytes = [];
        using var h2 = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("t"),
            null,
            (_, _) => ValueTask.FromResult(false),
            maxBufferedContentBytes: 50)
        {
            InnerHandler = new InspectHandler(req =>
            {
                using var s = req.Content!.ReadAsStream();
                canWriteObserved = s.CanWrite;
                using var ms = new MemoryStream();
                s.CopyTo(ms);
                syncReadBytes = ms.ToArray();
                return new HttpResponseMessage(HttpStatusCode.OK);
            })
        };
        using var c2 = new HttpClient(h2);
        byte[] data300 = new byte[300];
        Array.Fill(data300, (byte)0x42);
        using var reqSync = new HttpRequestMessage(HttpMethod.Post, "https://example.test/sync")
        {
            Content = new TrackingUnknownContent(new TrackingNoLenStream(data300, 100))
        };
        var r2 = await c2.SendAsync(reqSync);
        r2.StatusCode.Should().Be(HttpStatusCode.OK);
        canWriteObserved.Should().BeFalse();
        syncReadBytes.Should().Equal(data300);
    }

    [Fact]
    public async Task KeyRingAndLifecycle_CapacitySingleRingWeakRefAndExpiry_KillsSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var clock = new ClockProvider(t0);
        var store = new SpyStore { InjectOtherPurposeOnList = true };
        var notifier = new TestRevocationNotifier();

        // 1. GC dead WeakReference pruning in StoreRingRegistry
        CreateUndisposedRing(store, clock);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        // 2. Single ring attached (index 0) invalidated by KeyLifecycleManager.GenerateAndActivateKeyAsync / Rotate / Revoke
        var singleRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2), TimeProvider = clock }, notifier);
        using var mgr = new KeyLifecycleManager(store, null, false, notifier, keyRing: null, timeProvider: clock);

        // First prime singleRing with a short-expiring active key so ActiveKeyCache has an entry before GenerateAndActivateKeyAsync
        var expId = new KeyIdentifier("exp-seed");
        using var expSeed = new CryptographicKey(
            new KeyMetadata(expId, new KeyVersion(1), KeyPurpose.Signing, KeyStatus.Active, "AES-256-GCM", t0, t0.AddSeconds(30)),
            SecretBuffer.CreateRandom(32));
        await store.SaveKeyAsync(expSeed);

        // GetActiveKeyAsync short expiry check: ExpiresAtUtc = t0 + 30s < CacheTtl 2m
        (await singleRing.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        singleRing.ActiveKeyCacheCount.Should().Be(1);
        clock.Advance(TimeSpan.FromSeconds(30));
        (await singleRing.GetActiveKeyAsync(KeyPurpose.Signing)).IsFailure.Should().BeTrue();

        // GenerateAndActivateKeyAsync ignores foreign purpose in store (L108) & clears index-0 singleRing!
        var genRes = await mgr.GenerateAndActivateKeyAsync(KeyPurpose.Signing, "AES-256-GCM", TimeSpan.FromHours(1));
        genRes.IsSuccess.Should().BeTrue();
        genRes.Value.Dispose();
        (await singleRing.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        singleRing.ActiveKeyCacheCount.Should().Be(1);

        var rotRes = await mgr.RotateKeyAsync(KeyPurpose.Signing, TimeSpan.FromHours(1));
        rotRes.IsSuccess.Should().BeTrue();
        singleRing.ActiveKeyCacheCount.Should().Be(0); // Index 0 invalidated!

        (await singleRing.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        singleRing.ActiveKeyCacheCount.Should().Be(1);
        (await mgr.RevokeKeyAsync(rotRes.Value.Metadata.KeyId, rotRes.Value.Metadata.Version, "rev")).IsSuccess.Should().BeTrue();
        singleRing.ActiveKeyCacheCount.Should().Be(0); // Index 0 revoked!
        rotRes.Value.Dispose();

        // 3. MaxCacheCapacity = 4 triggers key & tombstone eviction (L455, 458, 477, 487, 497)
        singleRing.ClearCache();
        singleRing.MaxCacheCapacity = 4;
        for (int i = 1; i <= 5; i++)
        {
            var id = new KeyIdentifier($"cap-{i}");
            using var k = new CryptographicKey(
                new KeyMetadata(id, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", t0.AddMinutes(1)),
                SecretBuffer.CreateRandom(32));
            await store.SaveKeyAsync(k);
            (await singleRing.GetKeyAsync(id, new KeyVersion(1))).Value.Dispose();
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        singleRing.KeyCacheCount.Should().BeLessThanOrEqualTo(4);

        for (int i = 1; i <= 5; i++)
        {
            notifier.Raise(new KeyIdentifier($"cap-{i}"), new KeyVersion(1), KeyPurpose.Encryption);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        singleRing.PruneKeyCache(clock.GetUtcNow());

        // 4. CacheTtl == Zero -> tombstone lasts 5m via notifier (kills L130)
        using var zeroRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.Zero, TimeProvider = clock }, notifier);
        var zId = new KeyIdentifier("zero-tomb");
        using var zKey = new CryptographicKey(
            new KeyMetadata(zId, new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", clock.GetUtcNow()),
            SecretBuffer.CreateRandom(32));
        await store.SaveKeyAsync(zKey);
        notifier.Raise(zId, new KeyVersion(1), KeyPurpose.Encryption);
        clock.Advance(TimeSpan.FromMinutes(4));
        zeroRing.PruneKeyCache(clock.GetUtcNow());
        (await zeroRing.GetKeyAsync(zId, new KeyVersion(1))).IsFailure.Should().BeTrue();

        // Dispose clears caches on singleRing (kills L287)
        singleRing.Dispose();
        singleRing.ActiveKeyCacheCount.Should().Be(0);
        singleRing.KeyCacheCount.Should().Be(0);

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void CreateUndisposedRing(IKeyStore s, TimeProvider tp)
        {
            _ = new KeyRing(s, new KeyRingOptions { TimeProvider = tp });
        }
    }

    [Fact]
    public async Task RsaKeyRingProvider_ConcurrencyAndDispose_KillsSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var clock = new ClockProvider(t0);

        Action badCreateId = () => RsaKeyRing.CreateEphemeral("   ");
        badCreateId.Should().Throw<ArgumentException>();

        // previousKeyOverlapWindow: TimeSpan.Zero immediately removes previous key
        using var rotRing = RsaKeyRing.CreateEphemeral("r1", 2048, clock);
        Action badRotId = () => rotRing.GenerateAndActivateKey("   ");
        badRotId.Should().Throw<ArgumentException>();

        rotRing.GenerateAndActivateKey("r2", 2048, previousKeyOverlapWindow: TimeSpan.Zero);
        rotRing.GetValidationKeys().Should().ContainSingle(k => k.KeyId == "r2");

        // Concurrent RsaKeyRingProvider signing while rotating (kills !disposeNow at L142/152/153/264/269)
        using var provider = new RsaKeyRingProvider(rotRing);
        byte[] big = new byte[64 * 1024];
        using var stop = new CancellationTokenSource();
        var signers = Enumerable.Range(0, 2).Select(idx => Task.Run(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                _ = provider.SignDataWithActiveKeySha256(big);
                Thread.Yield();
            }
        })).ToArray();

        using var altRsa = RSA.Create(2048);
        var altParams = altRsa.ExportParameters(true);
        for (int i = 0; i < 4; i++)
        {
            await Task.Delay(2);
            provider.RotateSigningKey(i % 2 == 0 ? "r-same" : "r-alt", altParams);
        }

        stop.Cancel();
        await Task.WhenAll(signers);

        Action badRotate = () => provider.RotateSigningKey("bad", new RSAParameters());
        badRotate.Should().Throw<ArgumentException>();

        provider.Dispose();
        Assert.Throws<ObjectDisposedException>(() => provider.GetActiveSigningKey());
        Assert.Throws<ObjectDisposedException>(() => provider.SignDataSha256("x"u8));
        Assert.Throws<ObjectDisposedException>(() => provider.RotateSigningKey("z", altParams));

        using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var envProtector = new RsaKeyEnvelopeProtector(kms, clock);
        using var canceledCts = new CancellationTokenSource();
        canceledCts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await envProtector.GenerateAndWrapKeyAsync("c1", 2048, cancellationToken: canceledCts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await envProtector.UnwrapToRsaParametersAsync("c1", new byte[32], cancellationToken: canceledCts.Token));
    }

    [Fact]
    public async Task RsaKeyRing_8192BitKeyBounds_Succeeds()
    {
        var t0 = new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var clock = new ClockProvider(t0);
        var (priv8192, pubPem8192) = LazyRsa8192.Value;

        using var ring8192 = new RsaKeyRing("k8192", priv8192, clock);
        ring8192.RegisterPublicValidationKeyPem("pub-8192", pubPem8192, t0.AddMinutes(5));
        clock.Advance(TimeSpan.FromMinutes(5)); // Exact == ExpiresAtUtc!
        ring8192.GetValidationKeys().Should().NotContain(k => k.KeyId == "pub-8192");

        using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var envProtector = new RsaKeyEnvelopeProtector(kms, clock);
        using var rsa8192Obj = RSA.Create();
        rsa8192Obj.ImportParameters(priv8192);
        var wrapped8192 = await envProtector.WrapExistingKeyAsync("k8192", rsa8192Obj);
        wrapped8192.IsSuccess.Should().BeTrue();
        var unwrap8192 = await envProtector.UnwrapToRsaParametersAsync("k8192", wrapped8192.Value.WrappedPrivateKeyPkcs8);
        unwrap8192.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task RsaKeyEnvelopeProtector_GenerateAndWrap8192BitKey_Succeeds()
    {
        using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var envProtector = new RsaKeyEnvelopeProtector(kms);
        var gen8192 = await envProtector.GenerateAndWrapKeyAsync("g8192", 8192);
        gen8192.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task SecretsAndSerializer_PurgeOverwriteDisposeAndMaxCiphertext_KillsSurvivors()
    {
        var k1 = RandomNumberGenerator.GetBytes(32);
        var k2 = RandomNumberGenerator.GetBytes(32);
        var k2New = RandomNumberGenerator.GetBytes(32);
        var k3 = RandomNumberGenerator.GetBytes(32);

        var opts = new VersionedSecretProtectorOptions { ActiveKeyVersion = 1, MinimumDecryptionKeyVersion = 1 };
        opts.MasterKeys[1] = k1;
        opts.MasterKeys[2] = k2;
        using var protector = new VersionedAesGcmSecretProtector(opts);

        var optsOnly2Old = new VersionedSecretProtectorOptions { ActiveKeyVersion = 2, MinimumDecryptionKeyVersion = 1 };
        optsOnly2Old.MasterKeys[2] = k2;
        using var oldV2Only = new VersionedAesGcmSecretProtector(optsOnly2Old);
        string tokOldV2 = oldV2Only.ProtectString("sec2", "p", "aad").Value.Ciphertext;
        string tokV1 = protector.ProtectString("sec1", "p", "aad").Value.Ciphertext;

        // Rotate to existing v2 overwrites old k2 -> tokOldV2 fails!
        protector.RotateMasterKey(2, k2New, purgeRetiredKeys: false);
        protector.Unprotect(tokOldV2, "p", "aad").IsFailure.Should().BeTrue();

        // Purge retired keys on v3, then lower minimum floor to 1 and verify v1 & v2 were physically removed!
        protector.RotateMasterKey(3, k3, purgeRetiredKeys: true);
        protector.SetMinimumDecryptionKeyVersion(1);
        protector.Unprotect(tokV1, "p", "aad").IsFailure.Should().BeTrue();

        // Purpose empty on UnprotectFromBytes
        byte[] dummyBytes = new byte[40];
        var badP = protector.UnprotectFromBytes(dummyBytes, "   ", "aad"u8);
        badP.Error.Code.Should().Be("Security.PolicyViolation");
        badP.Error.Message.Should().Contain("SecretProtection.Purpose").And.Contain("Cryptographic purpose");

        protector.Dispose();
        Assert.Throws<ObjectDisposedException>(() => protector.Unprotect(tokV1, "p", "aad"));
        Assert.Throws<ObjectDisposedException>(() => protector.UnprotectFromBytes(dummyBytes, "p", "aad"u8));
        Assert.Throws<ObjectDisposedException>(() => protector.RotateMasterKey(4, k1));
        Assert.Throws<ObjectDisposedException>(() => protector.SetMinimumDecryptionKeyVersion(1));

        // LocalAesGcmKmsKeyWrappingProvider unsupported version exact error message & post-Dispose
        using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
        var badVerBytes = new byte[32];
        badVerBytes[0] = 0x09;
        var badVer = await kms.UnwrapKeyAsync(badVerBytes);
        badVer.Error.Code.Should().Be("Security.UnsupportedAlgorithm");
        badVer.Error.Message.Should().Contain("0x09");
        kms.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await kms.UnwrapKeyAsync(new byte[] { 0x01 }));
        Assert.Throws<ObjectDisposedException>(() => kms.RotateKek(RandomNumberGenerator.GetBytes(32)));

        // BinarySecurityEnvelopeSerializer: strict UTF-8
        var ser = BinarySecurityEnvelopeSerializer.Shared;
        var validEnv = new SecurityEnvelope(2, AeadAlgorithm.Aes256Gcm, new KeyIdentifier("valid-id"), KeyVersion.Initial, new byte[12], new byte[16], new byte[] { 1, 2 });
        byte[] serialized = ser.Serialize(validEnv);
        serialized[8] = 0xFF; // Corrupt UTF-8 inside KeyId
        ser.Deserialize(serialized).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void BinarySecurityEnvelopeSerializer_OverMaxCiphertext_ThrowsInvalidOperationException()
    {
        var ser = BinarySecurityEnvelopeSerializer.Shared;
        var validEnv = new SecurityEnvelope(2, AeadAlgorithm.Aes256Gcm, new KeyIdentifier("valid-id"), KeyVersion.Initial, new byte[12], new byte[16], new byte[] { 1, 2 });
        byte[] overMaxCipher = new byte[BinarySecurityEnvelopeSerializer.MaxCiphertextPayloadBytes + 1];
        Assert.Throws<InvalidOperationException>(() =>
            ser.Serialize(validEnv with { Ciphertext = overMaxCipher }));
    }

    [Fact]
    public void BinaryImageInspector_ExactErrorMessagesAndPolyglotCaseAndPe_KillsSurvivors()
    {
        var policy = new ImageSecurityPolicy();

        // PNG chunk length overflow -> exact error code & message
        byte[] overflowPng =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, (byte)'I', (byte)'H', (byte)'D', (byte)'R',
            0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0x90, 0x77, 0x53, 0xDE,
            0x7F, 0xFF, 0xFF, 0xFF, (byte)'t', (byte)'E', (byte)'X', (byte)'t',
            0, 0, 0, 0, (byte)'I', (byte)'E', (byte)'N', (byte)'D', 0xAE, 0x42, 0x60, 0x82
        ];
        BinaryImageInspector.Inspect(overflowPng, policy).Error.Code.Should().Be("ImageSecurity.MalformedPng");

        // JPEG segment swallowing EOI & length 1
        byte[] jpegSwallow = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD9];
        BinaryImageInspector.Inspect(jpegSwallow, policy).Error.Code.Should().Be("ImageSecurity.MalformedJpeg");

        // WebP overflows
        byte[] vp8FirstOver = Encoding.ASCII.GetBytes("RIFF\x20\x00\x00\x00WEBPVP8X\xFF\x00\x00\x00" + new string('A', 20));
        BinaryImageInspector.Inspect(vp8FirstOver, policy).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        // Valid 1x1 VP8X followed by truncated 5-byte trailing second chunk header -> MalformedWebP
        byte[] vp8SecondTrunc = new byte[35];
        Encoding.ASCII.GetBytes("RIFF\x1B\x00\x00\x00WEBPVP8X").CopyTo(vp8SecondTrunc, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8SecondTrunc.AsSpan(16, 4), 10); // VP8X size 10 (ends at 30)
        Encoding.ASCII.GetBytes("ICCP").CopyTo(vp8SecondTrunc, 30); // only 5 bytes left (< 8!)
        BinaryImageInspector.Inspect(vp8SecondTrunc, policy).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        // Valid 1x1 VP8X followed by second chunk whose size overflows end
        byte[] vp8SecondOver = new byte[40];
        Encoding.ASCII.GetBytes("RIFF\x20\x00\x00\x00WEBPVP8X").CopyTo(vp8SecondOver, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(vp8SecondOver.AsSpan(16, 4), 10);
        Encoding.ASCII.GetBytes("EXIF\x7F\x00\x00\x00").CopyTo(vp8SecondOver, 30);
        BinaryImageInspector.Inspect(vp8SecondOver, policy).Error.Code.Should().Be("ImageSecurity.MalformedWebP");

        // Uppercase "THIS PROGRAM" & mixed-case polyglot -> rejected!
        byte[] basePng =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, (byte)'I', (byte)'H', (byte)'D', (byte)'R',
            0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0x90, 0x77, 0x53, 0xDE,
            0x00, 0x00, 0x00, 0x01, (byte)'I', (byte)'D', (byte)'A', (byte)'T', 0x00, 0, 0, 0, 0
        ];
        byte[] iend = [0, 0, 0, 0, (byte)'I', (byte)'E', (byte)'N', (byte)'D', 0xAE, 0x42, 0x60, 0x82];

        byte[] upperDos = new byte[64];
        upperDos[0] = (byte)'M'; upperDos[1] = (byte)'Z';
        Encoding.ASCII.GetBytes("THIS PROGRAM").CopyTo(upperDos, 10);
        BinaryImageInspector.Inspect(WrapTextPng(basePng, iend, upperDos), policy).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // "MZ" + peOffset = 64 -> "PE\0\0" WITHOUT "This program" -> MaliciousPolyglot!
        byte[] pePoly = new byte[80];
        pePoly[0] = (byte)'M'; pePoly[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(pePoly.AsSpan(60, 4), 64);
        Encoding.ASCII.GetBytes("PE\0\0").CopyTo(pePoly, 64);
        BinaryImageInspector.Inspect(WrapTextPng(basePng, iend, pePoly), policy).Error.Code.Should().Be("ImageSecurity.MaliciousPolyglot");

        // Safe "MZ" without PE or "This program" -> Allowed!
        byte[] safeMz = new byte[64];
        safeMz[0] = (byte)'M'; safeMz[1] = (byte)'Z';
        Encoding.ASCII.GetBytes("THIS PROGRAX").CopyTo(safeMz, 10);
        BinaryImageInspector.Inspect(WrapTextPng(basePng, iend, safeMz), policy).IsSuccess.Should().BeTrue();

        static byte[] WrapTextPng(byte[] head, byte[] tail, byte[] txt)
        {
            using var ms = new MemoryStream();
            ms.Write(head);
            Span<byte> len = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(len, txt.Length);
            ms.Write(len); ms.Write("tEXt"u8); ms.Write(txt); ms.Write([0, 0, 0, 0]);
            ms.Write(tail);
            return ms.ToArray();
        }
    }

    [Fact]
    public async Task MakerCheckerGrantValidator_RemainingBinaryAndSelfApprovalBounds_KillsSurvivors()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var t0 = new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var clock = new ClockProvider(t0);
        using var mc = new MakerCheckerGrantValidator(key, clock);
        string ph = new('b', 64);

        (await mc.ValidateGrantAsync("mcg2..a.sig", "maker-1", "s", "r", ph)).Error.Code.Should().Be("MakerChecker.MalformedToken");
        (await mc.ValidateGrantAsync(" " + new string('a', MakerCheckerGrantValidator.MaxTokenLengthChars), "m", "s", "r", ph))
            .Error.Code.Should().Be("MakerChecker.MalformedToken");

        var macMi = typeof(MakerCheckerGrantValidator).GetMethod("ComputeLengthPrefixedMac", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var signMac = (ComputeMacDelegate)Delegate.CreateDelegate(typeof(ComputeMacDelegate), mc, macMi);
        byte ver = CanonicalBase64Url.DecodeStrict(mc.IssueGrant("m", "c", "s").Value.Split('.')[1])[0];

        string Sign(byte[] p)
        {
            byte[] m = new byte[32];
            signMac(p, m);
            return $"mcg2.{CanonicalBase64Url.Encode(p)}.{CanonicalBase64Url.Encode(m)}";
        }

        byte[] pSelfIndep = RawMcg2(ver, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 1, "parsed-m"u8.ToArray(), "Parsed-M"u8.ToArray(), "scope"u8.ToArray(), "r"u8.ToArray(), Encoding.ASCII.GetBytes(ph));
        (await mc.ValidateGrantAsync(Sign(pSelfIndep), "different-m", "scope", "r", ph)).Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");

        byte[] pBadUtf8 = RawMcg2(ver, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 1, "maker"u8.ToArray(), "checker"u8.ToArray(), [0xFF, 0xFE], "r"u8.ToArray(), Encoding.ASCII.GetBytes(ph));
        (await mc.ValidateGrantAsync(Sign(pBadUtf8), "maker", "scope", "r", ph)).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        byte[] pZeroField = RawMcg2(ver, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 1, [], "checker"u8.ToArray(), "scope"u8.ToArray(), "r"u8.ToArray(), Encoding.ASCII.GetBytes(ph));
        (await mc.ValidateGrantAsync(Sign(pZeroField), "maker", "scope", "r", ph)).Error.Code.Should().Be("MakerChecker.MalformedPayload");
        (await mc.ValidateGrantAsync(Sign(new byte[101]), "maker", "scope", "r", ph)).Error.Code.Should().Be("MakerChecker.MalformedPayload");

        mc.Dispose();
        mc.Dispose();

        static byte[] RawMcg2(byte v, Guid g, Guid c, Guid ap, Guid ac, long i, long e, byte b, byte[] m, byte[] ch, byte[] sc, byte[] tr, byte[] dg)
        {
            using var ms = new MemoryStream();
            ms.WriteByte(v);
            Span<byte> b16 = stackalloc byte[16];
            g.TryWriteBytes(b16); ms.Write(b16);
            c.TryWriteBytes(b16); ms.Write(b16);
            ap.TryWriteBytes(b16); ms.Write(b16);
            ac.TryWriteBytes(b16); ms.Write(b16);
            Span<byte> b8 = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(b8, i); ms.Write(b8);
            BinaryPrimitives.WriteInt64LittleEndian(b8, e); ms.Write(b8);
            ms.WriteByte(b);
            WriteRaw(ms, m); WriteRaw(ms, ch); WriteRaw(ms, sc); WriteRaw(ms, tr); WriteRaw(ms, dg);
            return ms.ToArray();

            static void WriteRaw(MemoryStream s, byte[] data)
            {
                Span<byte> l = stackalloc byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(l, data.Length);
                s.Write(l); s.Write(data);
            }
        }
    }

    [Fact]
    public void Passwords_LegacySpoofedAndMissingTimeCost_KillsSurvivors()
    {
        const string pw = "round7-pw!";
        byte[] salt16 = new byte[16];
        new Random(11).NextBytes(salt16);
        byte[] hSpoof = Rfc2898DeriveBytes.Pbkdf2(pw, salt16, 120_000, HashAlgorithmName.SHA512, 48);
        string spoofNoEqualsEnd = $"$argon2id$v=19$m=65536,t=120000,p=4${Convert.ToBase64String(salt16)}${Convert.ToBase64String(hSpoof)}";

        Argon2idPasswordHasher.Default.VerifyPassword(pw, spoofNoEqualsEnd).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        Argon2idPasswordHasher.Default.VerifyPassword("nope", spoofNoEqualsEnd).Should().Be(PasswordVerificationResult.Failed);

        using var argon = new Argon2idPasswordHasher(1024, 1, 1);
        var compNoLegacyArg = new CompositePasswordHasher(argon, [argon]);
        var legacyDef = LegacyPbkdf2PasswordHasher.Default;
        compNoLegacyArg.VerifyPassword(pw, legacyDef.HashPassword(pw)).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        compNoLegacyArg.VerifyPassword(pw, spoofNoEqualsEnd).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        byte[] s8 = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] h16 = Rfc2898DeriveBytes.Pbkdf2(pw, s8, 1000, HashAlgorithmName.SHA512, 16);
        compNoLegacyArg.VerifyPassword(pw, $"PBKDF2.V1$1000${Convert.ToBase64String(s8)}${Convert.ToBase64String(h16)}").Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        byte[] h70k = Rfc2898DeriveBytes.Pbkdf2(pw, salt16, 70_000, HashAlgorithmName.SHA512, 32);
        string missingT = $"$argon2id$v=19$m=65536,p=4${Convert.ToBase64String(salt16)}${Convert.ToBase64String(h70k)}";
        legacyDef.VerifyPassword(pw, missingT).Should().Be(PasswordVerificationResult.Failed);

        string legT120k = $"$legacy-pbkdf2$v=19$m=1024,t=120000,p=1${Convert.ToBase64String(salt16)}${Convert.ToBase64String(hSpoof)}";
        legacyDef.VerifyPassword(pw, legT120k).Should().Be(PasswordVerificationResult.Failed);
    }

    [Fact]
    public void PciDataGuard_Pan19AndTrack1AtEnd_KillsSurvivors()
    {
        const string validPan19 = "4000000000000000006";
        PciDataGuard.ContainsLuhnPan(validPan19).Should().BeTrue();
        PciDataGuard.RedactPanSequences($"p:{validPan19}:s").Should().Be("p:[REDACTED-PAN]:s");
        PciDataGuard.ContainsLuhnPan("40000000000000000061").Should().BeFalse();

        PciDataGuard.RedactPanSequences("x %B4111111111111111^SMITH/JOHN?TAIL").Should().Be("x [REDACTED-PAN]TAIL");
        PciDataGuard.RedactPanSequences("%B123456789012345").Should().Be("%B123456789012345");
    }
}
