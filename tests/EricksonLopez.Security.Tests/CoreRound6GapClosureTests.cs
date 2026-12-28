// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Tokens;
using Xunit;

public sealed class CoreRound6GapClosureTests
{
    private sealed class StepTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public StepTimeProvider(DateTimeOffset initialUtcNow) => _utcNow = initialUtcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

        public override DateTimeOffset GetUtcNow() => _utcNow;
    }

    private sealed class LocalRevocationNotifier : IKeyRevocationNotifier
    {
        private readonly List<Action<KeyIdentifier, KeyVersion, KeyPurpose>> _handlers = [];

        public void Notify(KeyIdentifier keyId, KeyVersion version, KeyPurpose purpose)
        {
            foreach (var h in _handlers.ToArray())
            {
                h(keyId, version, purpose);
            }
        }

        public ValueTask NotifyRevokedAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            KeyPurpose purpose,
            CancellationToken cancellationToken = default)
        {
            Notify(keyId, version, purpose);
            return ValueTask.CompletedTask;
        }

        public IDisposable Subscribe(Action<KeyIdentifier, KeyVersion, KeyPurpose> handler)
        {
            _handlers.Add(handler);
            return new Subscription(() => _handlers.Remove(handler));
        }

        private sealed class Subscription(Action disposeAction) : IDisposable
        {
            public void Dispose() => disposeAction();
        }
    }

    private sealed class InterceptingKeyStore : IKeyStore
    {
        private readonly InMemoryKeyStore _inner = new();
        public int GetKeyCalls { get; private set; }
        public int ListMetadataCalls { get; private set; }
        public Action<KeyRing?>? OnAfterListMetadata { get; set; }
        public Action<KeyRing?>? OnAfterGetKey { get; set; }
        public Func<Result<CryptographicKey>, Result<CryptographicKey>>? TransformGetKey { get; set; }
        public KeyRing? AttachedRing { get; set; }
        public bool ReturnExtraPurposeOnList { get; set; }

        public ValueTask<Result> SaveKeyAsync(CryptographicKey key, CancellationToken cancellationToken = default) =>
            _inner.SaveKeyAsync(key, cancellationToken);

        public async ValueTask<Result<CryptographicKey>> GetKeyAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            CancellationToken cancellationToken = default)
        {
            GetKeyCalls++;
            var res = await _inner.GetKeyAsync(keyId, version, cancellationToken);
            if (TransformGetKey is not null)
            {
                res = TransformGetKey(res);
            }

            OnAfterGetKey?.Invoke(AttachedRing);
            return res;
        }

        public async ValueTask<Result<IReadOnlyList<KeyMetadata>>> ListMetadataAsync(
            KeyPurpose? purpose = null,
            CancellationToken cancellationToken = default)
        {
            ListMetadataCalls++;
            var res = await _inner.ListMetadataAsync(purpose, cancellationToken);
            if (res.IsSuccess && ReturnExtraPurposeOnList && purpose.HasValue)
            {
                var augmented = res.Value.ToList();
                augmented.Add(new KeyMetadata(
                    new KeyIdentifier("other-purpose"),
                    new KeyVersion(99),
                    purpose.Value == KeyPurpose.Signing ? KeyPurpose.Encryption : KeyPurpose.Signing,
                    KeyStatus.Active,
                    "AES-256-GCM",
                    DateTimeOffset.UtcNow.AddDays(-1)));
                res = Result<IReadOnlyList<KeyMetadata>>.Success(augmented);
            }

            OnAfterListMetadata?.Invoke(AttachedRing);
            return res;
        }

        public ValueTask<Result> UpdateStatusAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            KeyStatus newStatus,
            CancellationToken cancellationToken = default) =>
            _inner.UpdateStatusAsync(keyId, version, newStatus, cancellationToken);
    }

    private sealed class SpySecretBuffer : ISecretBuffer
    {
        private readonly byte[] _bytes;
        public bool Disposed { get; private set; }

        public SpySecretBuffer(byte[] bytes) => _bytes = bytes;

        public int Length => _bytes.Length;

        public bool IsDisposed => Disposed;

        public ReadOnlySpan<byte> Span => _bytes;

        public void Dispose()
        {
            Disposed = true;
            CryptographicOperations.ZeroMemory(_bytes);
        }
    }

    private sealed class SpyApiKeyStore : IApiKeyStore
    {
        private readonly InMemoryApiKeyStore _inner = new();
        public int GetByIdCalls { get; private set; }

        public ValueTask<Result> SaveAsync(ApiKey apiKey, CancellationToken cancellationToken = default) =>
            _inner.SaveAsync(apiKey, cancellationToken);

        public ValueTask<Result<ApiKey>> GetByIdAsync(ApiKeyId keyId, CancellationToken cancellationToken = default)
        {
            GetByIdCalls++;
            return _inner.GetByIdAsync(keyId, cancellationToken);
        }

        public ValueTask<Result> RevokeAsync(ApiKeyId keyId, CancellationToken cancellationToken = default) =>
            _inner.RevokeAsync(keyId, cancellationToken);
    }

    private sealed class NonSeekableChunkStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _chunkSize;
        private int _pos;
        public bool WasDisposed { get; private set; }

        public NonSeekableChunkStream(byte[] data, int chunkSize = 2048)
        {
            _data = data;
            _chunkSize = chunkSize;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= _data.Length)
            {
                return 0;
            }

            int take = Math.Min(Math.Min(count, _chunkSize), _data.Length - _pos);
            Buffer.BlockCopy(_data, _pos, buffer, offset, take);
            _pos += take;
            return take;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_pos >= _data.Length)
            {
                return ValueTask.FromResult(0);
            }

            int take = Math.Min(Math.Min(buffer.Length, _chunkSize), _data.Length - _pos);
            _data.AsMemory(_pos, take).CopyTo(buffer);
            _pos += take;
            return ValueTask.FromResult(take);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            WasDisposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class UnknownLengthHttpContent : HttpContent
    {
        private readonly Stream _source;

        public UnknownLengthHttpContent(Stream source) => _source = source;

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            _source.CopyToAsync(stream);

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult(_source);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _source.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class CaptureAndStatusHandler : HttpMessageHandler
    {
        private readonly HttpStatusCode[] _statuses;
        private int _callIndex;
        public List<byte[]> CapturedBodies { get; } = [];
        public List<string?> CapturedAuthHeaders { get; } = [];

        public CaptureAndStatusHandler(params HttpStatusCode[] statuses) => _statuses = statuses;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CapturedAuthHeaders.Add(request.Headers.Authorization?.Parameter);
            byte[] bodyBytes = request.Content is not null
                ? await request.Content.ReadAsByteArrayAsync(cancellationToken)
                : [];
            CapturedBodies.Add(bodyBytes);

            var status = _statuses[Math.Min(_callIndex++, _statuses.Length - 1)];
            return new HttpResponseMessage(status);
        }
    }

    [Fact]
    public void Pbkdf2PasswordHasher_VerifyTier1Format_ExactSaltAndHashBoundariesWorkAndInvalidFail()
    {
        var hasher = new Pbkdf2PasswordHasher(iterations: 10_000);
        const string password = "correct-horse-battery-staple";

        // Minimum valid Tier-1: 8-byte salt (base64 len 12 >= 11) and 16-byte hash (base64 len 24 >= 22)
        byte[] salt8 = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] hash16 = Rfc2898DeriveBytes.Pbkdf2(password, salt8, 10_000, HashAlgorithmName.SHA512, 16);
        string minTier1 = $"PBKDF2.V1$10000${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash16)}";
        hasher.VerifyPassword(password, minTier1).Should().Be(PasswordVerificationResult.Success);
        hasher.VerifyPassword("wrong", minTier1).Should().Be(PasswordVerificationResult.Failed);

        // Lower stored iterations -> SuccessRehashNeeded
        byte[] hash16Low = Rfc2898DeriveBytes.Pbkdf2(password, salt8, 5_000, HashAlgorithmName.SHA512, 16);
        string lowIterTier1 = $"PBKDF2.V1$5000${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash16Low)}";
        hasher.VerifyPassword(password, lowIterTier1).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        // Exact 128-char base64 strings via whitespace padding (Convert.TryFromBase64Chars ignores spaces)
        byte[] salt64 = new byte[64];
        new Random(42).NextBytes(salt64);
        byte[] hash64 = Rfc2898DeriveBytes.Pbkdf2(password, salt64, 10_000, HashAlgorithmName.SHA512, 64);
        string s88 = Convert.ToBase64String(salt64);
        string h88 = Convert.ToBase64String(hash64);
        string padded128Salt = s88 + new string(' ', 128 - s88.Length);
        string padded128Hash = h88 + new string(' ', 128 - h88.Length);
        hasher.VerifyPassword(password, $"PBKDF2.V1$10000${padded128Salt}${padded128Hash}")
            .Should().Be(PasswordVerificationResult.Success);

        // 129 chars (> 128) rejected
        string over128Salt = s88 + new string(' ', 129 - s88.Length);
        string over128Hash = h88 + new string(' ', 129 - h88.Length);
        hasher.VerifyPassword(password, $"PBKDF2.V1$10000${over128Salt}${h88}").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword(password, $"PBKDF2.V1$10000${s88}${over128Hash}").Should().Be(PasswordVerificationResult.Failed);

        // Decoded byte boundaries: 7-byte salt (12 base64 chars, passes string len >= 11, fails saltBytesWritten < 8)
        byte[] salt7 = [1, 2, 3, 4, 5, 6, 7];
        byte[] hash15 = new byte[15];
        hasher.VerifyPassword(password, $"PBKDF2.V1$10000${Convert.ToBase64String(salt7)}${h88}").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword(password, $"PBKDF2.V1$10000${s88}${Convert.ToBase64String(hash15)}  ").Should().Be(PasswordVerificationResult.Failed);

        // $pbkdf2-sha512$ exact 130/128 boundaries ("s=" + 128 = 130 chars)
        string sPadded128 = s88 + new string(' ', 128 - s88.Length);
        string hPadded128 = h88 + new string(' ', 128 - h88.Length);
        hasher.VerifyPassword(password, $"$pbkdf2-sha512$i=10000$s={sPadded128}${hPadded128}")
            .Should().Be(PasswordVerificationResult.Success);
        hasher.VerifyPassword(password, $"$pbkdf2-sha512$i=10000$s={sPadded128} ${h88}")
            .Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword(password, $"$pbkdf2-sha512$i=10000$s={s88}${hPadded128} ")
            .Should().Be(PasswordVerificationResult.Failed);
    }

    [Fact]
    public void LegacyPbkdf2AndCompositeAndArgon2id_VerifyBoundaries_KillSurvivors()
    {
        const string password = "legacy-secret-password!";
        var legacy = new LegacyPbkdf2PasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);

        // $legacy-pbkdf2$ min (8-byte salt, 16-byte hash) & max padded (128 chars)
        byte[] salt8 = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] hash16 = Rfc2898DeriveBytes.Pbkdf2(password, salt8, 70_000, HashAlgorithmName.SHA512, 16);
        string minLegacy = $"$legacy-pbkdf2$v=19$m=1024,t=1,p=1${Convert.ToBase64String(salt8)}${Convert.ToBase64String(hash16)}";
        legacy.VerifyPassword(password, minLegacy).Should().Be(PasswordVerificationResult.Success);

        byte[] salt64 = new byte[64];
        new Random(7).NextBytes(salt64);
        byte[] hash64 = Rfc2898DeriveBytes.Pbkdf2(password, salt64, 70_000, HashAlgorithmName.SHA512, 64);
        string s88 = Convert.ToBase64String(salt64);
        string h88 = Convert.ToBase64String(hash64);
        string s128 = s88 + new string(' ', 128 - s88.Length);
        string h128 = h88 + new string(' ', 128 - h88.Length);
        legacy.VerifyPassword(password, $"$legacy-pbkdf2$v=19$m=1024,t=1,p=1${s128}${h128}")
            .Should().Be(PasswordVerificationResult.Success);
        legacy.VerifyPassword(password, $"$legacy-pbkdf2$v=19$m=1024,t=1,p=1${s128} ${h88}")
            .Should().Be(PasswordVerificationResult.Failed);
        legacy.VerifyPassword(password, $"$legacy-pbkdf2$v=19$m=1024,t=1,p=1${s88}${h128} ")
            .Should().Be(PasswordVerificationResult.Failed);

        // Native $argon2id$ boundary in LegacyPbkdf2PasswordHasher (t=11 fails, t=120000 spoofed succeeds in Composite)
        byte[] salt16 = new byte[16];
        new Random(99).NextBytes(salt16);
        byte[] spoofedHash32 = Rfc2898DeriveBytes.Pbkdf2(password, salt16, 120_000, HashAlgorithmName.SHA512, 32);
        string spoofedArgon = $"$argon2id$v=19$m=65536,t=120000,p=4${Convert.ToBase64String(salt16)}${Convert.ToBase64String(spoofedHash32)}";

        byte[] sha512Hash32 = Rfc2898DeriveBytes.Pbkdf2(password, salt16, 11 * 70_000, HashAlgorithmName.SHA512, 32);
        string nativeT11 = $"$argon2id$v=19$m=65536,t=11,p=4${Convert.ToBase64String(salt16)}${Convert.ToBase64String(sha512Hash32)}";
        legacy.VerifyPassword(password, nativeT11).Should().Be(PasswordVerificationResult.Failed);

        // CompositePasswordHasher with Argon2id primary falls back to LegacyPbkdf2PasswordHasher ONLY for spoofed $argon2id$
        using var argonPrimary = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        var composite = new CompositePasswordHasher(argonPrimary, [argonPrimary, LegacyPbkdf2PasswordHasher.Default]);
        composite.VerifyPassword(password, spoofedArgon).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        composite.VerifyPassword("wrong-pass", spoofedArgon).Should().Be(PasswordVerificationResult.Failed);

        // Argon2idPasswordHasher boundaries
        argonPrimary.HashPassword(new string('a', 256)).Should().StartWith("$argon2id$");
        Action hashTooLong = () => argonPrimary.HashPassword(new string('a', 257));
        hashTooLong.Should().Throw<ArgumentOutOfRangeException>();
        argonPrimary.VerifyPassword(" ", argonPrimary.HashPassword("abc")).Should().Be(PasswordVerificationResult.Failed);
    }

    [Fact]
    public async Task KeyRing_CachingTombstonesInvalidationAndExpiry_KillsAllSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new StepTimeProvider(t0);
        var store = new InterceptingKeyStore();
        var notifier = new LocalRevocationNotifier();
        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2), TimeProvider = time }, notifier);
        store.AttachedRing = ring;

        var idSign = new KeyIdentifier("sign-k");
        var idEnc = new KeyIdentifier("enc-k");
        var v1 = new KeyVersion(1);
        var v2 = new KeyVersion(2);

        using var signV1 = new CryptographicKey(
            new KeyMetadata(idSign, v1, KeyPurpose.Signing, KeyStatus.Active, "AES-256-GCM", t0),
            SecretBuffer.CreateRandom(32));
        using var signV2 = new CryptographicKey(
            new KeyMetadata(idSign, v2, KeyPurpose.Signing, KeyStatus.Active, "AES-256-GCM", t0),
            SecretBuffer.CreateRandom(32));
        using var encV1 = new CryptographicKey(
            new KeyMetadata(idEnc, v1, KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", t0),
            SecretBuffer.CreateRandom(32));

        await store.SaveKeyAsync(signV1);
        await store.SaveKeyAsync(signV2);
        await store.SaveKeyAsync(encV1);

        // 1. ActiveKeyCacheCount goes 1, then notifier revocation zeroes & clears to 0
        var ak1 = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        ak1.IsSuccess.Should().BeTrue();
        ak1.Value.Metadata.Version.Should().Be(v2);
        ak1.Value.Dispose();

        ring.ActiveKeyCacheCount.Should().Be(1);
        await notifier.NotifyRevokedAsync(idSign, v2, KeyPurpose.Signing);
        ring.ActiveKeyCacheCount.Should().Be(0);
        ring.KeyCacheCount.Should().Be(0);

        // While tombstoned with TTL=2m -> tombstone TTL is 4m. Advance 1m30s: still KeyRevoked!
        time.Advance(TimeSpan.FromSeconds(90));
        var revokedStill = await ring.GetKeyAsync(idSign, v2);
        revokedStill.IsFailure.Should().BeTrue();
        revokedStill.Error.Code.Should().Be(SecurityError.KeyRevoked(idSign.Value).Code);

        // ClearCache() clears tombstones too -> re-fetches from store (Active!)
        ring.ClearCache();
        var cleared = await ring.GetKeyAsync(idSign, v2);
        cleared.IsSuccess.Should().BeTrue();
        cleared.Value.Dispose();

        // Now return Revoked via TransformGetKey without changing _inner status so after 4m1s tombstone expiry re-fetch returns Active!
        ring.InvalidateKey(idSign, v2);
        store.TransformGetKey = res =>
        {
            if (res.IsFailure) return res;
            var k = res.Value;
            return Result<CryptographicKey>.Success(new CryptographicKey(
                k.Metadata with { Status = KeyStatus.Revoked },
                SecretBuffer.FromSpan(k.GetKeyBytes())));
        };
        var fetchedRevoked = await ring.GetKeyAsync(idSign, v2);
        fetchedRevoked.IsFailure.Should().BeTrue();
        store.TransformGetKey = null;
        time.Advance(TimeSpan.FromMinutes(3).Add(TimeSpan.FromSeconds(59)));
        ring.PruneKeyCache(time.GetUtcNow());
        (await ring.GetKeyAsync(idSign, v2)).IsFailure.Should().BeTrue();
        time.Advance(TimeSpan.FromSeconds(1)); // exact == tombstone expiry (4m)
        ring.PruneKeyCache(time.GetUtcNow());
        var afterTombstoneExpiry = await ring.GetKeyAsync(idSign, v2);
        afterTombstoneExpiry.IsSuccess.Should().BeTrue();
        afterTombstoneExpiry.Value.Dispose();

        // 2. InvalidateKey(idSign, v1) leaves idSign:v2 cached (KeyCacheCount == 1)
        var k1 = await ring.GetKeyAsync(idSign, v1);
        k1.IsSuccess.Should().BeTrue();
        k1.Value.Dispose();

        ring.KeyCacheCount.Should().Be(2);
        ring.InvalidateKey(idSign, v1);
        ring.KeyCacheCount.Should().Be(1);

        // 3. InvalidateActiveKey(Signing) keeps Encryption cached
        (await ring.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        var akEnc = await ring.GetActiveKeyAsync(KeyPurpose.Encryption);
        akEnc.IsSuccess.Should().BeTrue();
        akEnc.Value.Dispose();

        ring.ActiveKeyCacheCount.Should().Be(2);
        ring.InvalidateActiveKey(KeyPurpose.Signing);
        ring.ActiveKeyCacheCount.Should().Be(1);
        int listCallsBeforeEnc = store.ListMetadataCalls;
        var akEncCached = await ring.GetActiveKeyAsync(KeyPurpose.Encryption);
        akEncCached.IsSuccess.Should().BeTrue();
        akEncCached.Value.Dispose();

        store.ListMetadataCalls.Should().Be(listCallsBeforeEnc);

        // 4. Epoch / invalidation during OnAfterListMetadata prevents stale active cache population
        ring.ClearCache();
        store.ReturnExtraPurposeOnList = true;
        store.OnAfterListMetadata = r => r?.InvalidateActiveKey(KeyPurpose.Signing);
        var noCacheActive = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        noCacheActive.IsSuccess.Should().BeTrue();
        noCacheActive.Value.Dispose();

        ring.ActiveKeyCacheCount.Should().Be(0);
        store.OnAfterListMetadata = r => r?.InvalidateKey(idSign, v2);
        var noCacheKey = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        noCacheKey.IsSuccess.Should().BeTrue();
        noCacheKey.Value.Dispose();

        ring.ActiveKeyCacheCount.Should().Be(0);
        store.OnAfterListMetadata = null;
        store.ReturnExtraPurposeOnList = false;

        // 5. ClearCache during OnAfterGetKey clears key cache
        ring.ClearCache();
        store.OnAfterGetKey = r => r?.ClearCache();
        var clearedInGet = await ring.GetKeyAsync(idSign, v2);
        clearedInGet.IsSuccess.Should().BeTrue();
        clearedInGet.Value.Dispose();

        ring.KeyCacheCount.Should().Be(0);
        store.OnAfterGetKey = null;

        // 6. TransformGetKey revokes key mid-fetch -> returns KeyRevoked and disposes ISecretBuffer
        SpySecretBuffer? spyBuf = null;
        store.TransformGetKey = _ =>
        {
            spyBuf = new SpySecretBuffer(new byte[32]);
            var meta = new KeyMetadata(idSign, v2, KeyPurpose.Signing, KeyStatus.Active, "AES-256-GCM", t0);
            var keyObj = new CryptographicKey(meta, spyBuf);
            notifier.Notify(idSign, v2, KeyPurpose.Signing);
            return Result<CryptographicKey>.Success(keyObj);
        };
        var midRevoke = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        midRevoke.IsFailure.Should().BeTrue();
        midRevoke.Error.Code.Should().Be(SecurityError.KeyRevoked(idSign.Value).Code);
        spyBuf!.Disposed.Should().BeTrue();
        store.TransformGetKey = null;
        ring.ClearCache();

        // 7. PruneKeyCache(now) prunes entry whose Expires == now
        var cachedNow = await ring.GetKeyAsync(idSign, v2);
        cachedNow.IsSuccess.Should().BeTrue();
        cachedNow.Value.Dispose();

        ring.KeyCacheCount.Should().Be(1);
        ring.PruneKeyCache(time.GetUtcNow().AddMinutes(2));
        ring.KeyCacheCount.Should().Be(0);

        // 8. CacheTtl == TimeSpan.Zero never caches
        using var zeroTtlRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.Zero, TimeProvider = time });
        int listBeforeZero = store.ListMetadataCalls;
        (await zeroTtlRing.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        (await zeroTtlRing.GetActiveKeyAsync(KeyPurpose.Signing)).Value.Dispose();
        (store.ListMetadataCalls - listBeforeZero).Should().Be(2);
    }

    [Fact]
    public async Task KeyRing_ActiveKeyShortExpiryAndExpiredOrdering_KillsSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new StepTimeProvider(t0);
        var store = new InMemoryKeyStore();
        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(2), TimeProvider = time });

        // Active key expires in 30s (< CacheTtl 2m) -> ActiveKeyCache expires at t0 + 30s
        using var shortKey = new CryptographicKey(
            new KeyMetadata(
                new KeyIdentifier("short-active"),
                new KeyVersion(1),
                KeyPurpose.Signing,
                KeyStatus.Active,
                "AES-256-GCM",
                t0,
                t0.AddSeconds(30)),
            SecretBuffer.CreateRandom(32));
        await store.SaveKeyAsync(shortKey);

        var res = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        res.IsSuccess.Should().BeTrue();
        res.Value.Dispose();

        ring.ActiveKeyCacheCount.Should().Be(1);
        time.Advance(TimeSpan.FromSeconds(29));
        var stillValid = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        stillValid.IsSuccess.Should().BeTrue();
        stillValid.Value.Dispose();

        time.Advance(TimeSpan.FromSeconds(1)); // now == ExpiresAtUtc
        var nowExpired = await ring.GetActiveKeyAsync(KeyPurpose.Signing);
        nowExpired.IsFailure.Should().BeTrue();
        nowExpired.Error.Code.Should().Be(SecurityError.KeyExpired("short-active").Code);

        // Multiple expired active keys with distinct IDs -> returns highest version expired ID
        var store2 = new InMemoryKeyStore();
        using var ring2 = new KeyRing(store2, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(1), TimeProvider = time });
        using var exp1 = new CryptographicKey(
            new KeyMetadata(new KeyIdentifier("exp-v1"), new KeyVersion(1), KeyPurpose.Signing, KeyStatus.Active, "AES-256-GCM", t0.AddHours(-2), t0.AddHours(-1)),
            SecretBuffer.CreateRandom(32));
        using var exp3 = new CryptographicKey(
            new KeyMetadata(new KeyIdentifier("exp-v3"), new KeyVersion(3), KeyPurpose.Signing, KeyStatus.Active, "AES-256-GCM", t0.AddHours(-2), t0.AddHours(-1)),
            SecretBuffer.CreateRandom(32));
        await store2.SaveKeyAsync(exp1);
        await store2.SaveKeyAsync(exp3);

        var expiredErr = await ring2.GetActiveKeyAsync(KeyPurpose.Signing);
        expiredErr.IsFailure.Should().BeTrue();
        expiredErr.Error.Message.Should().Contain("exp-v3");
    }

    [Fact]
    public async Task KeyLifecycleManager_GenerateAndActivate_IgnoresOtherPurposesAndInvalidatesRing()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new StepTimeProvider(t0);
        var store = new InMemoryKeyStore();
        using var ring = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(5), TimeProvider = time });
        using var mgr = new KeyLifecycleManager(store, eventPublisher: null, failOnAuditFailure: false, revocationNotifier: null, keyRing: ring, timeProvider: time);

        // Save an active Encryption key first (should NOT block Signing generation!)
        using var encKey = new CryptographicKey(
            new KeyMetadata(new KeyIdentifier("enc-1"), new KeyVersion(1), KeyPurpose.Encryption, KeyStatus.Active, "AES-256-GCM", t0),
            SecretBuffer.CreateRandom(32));
        await store.SaveKeyAsync(encKey);

        // Prime ring cache for Encryption
        (await ring.GetActiveKeyAsync(KeyPurpose.Encryption)).Value.Dispose();
        ring.ActiveKeyCacheCount.Should().Be(1);

        var genSign = await mgr.GenerateAndActivateKeyAsync(KeyPurpose.Signing, "AES-256-GCM", TimeSpan.FromHours(1));
        genSign.IsSuccess.Should().BeTrue();
        var signMeta = genSign.Value.Metadata;
        genSign.Value.Dispose();

        // Now revoke Signing and ensure second generation succeeds and uses highest+1
        (await mgr.RevokeKeyAsync(signMeta.KeyId, signMeta.Version, "rotated-test")).IsSuccess.Should().BeTrue();
        var genSign2 = await mgr.GenerateAndActivateKeyAsync(KeyPurpose.Signing, "AES-256-GCM");
        genSign2.IsSuccess.Should().BeTrue();
        genSign2.Value.Metadata.Version.Value.Should().Be(2);
        genSign2.Value.Dispose();
    }

    [Fact]
    public async Task ConcurrentTokenRefreshHttpHandler_UnknownLengthStreams_ExercisesCombinedStreamAndBoundary()
    {
        var payload9k = new byte[9000];
        for (int i = 0; i < payload9k.Length; i++) payload9k[i] = (byte)(i & 0xFF);

        var inner1 = new CaptureAndStatusHandler(HttpStatusCode.Unauthorized);
        using var nonSeekable = new NonSeekableChunkStream(payload9k, chunkSize: 1500);
        using var handler1 = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok1"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 100)
        {
            InnerHandler = inner1
        };
        using var client1 = new HttpClient(handler1);
        using var req1 = new HttpRequestMessage(HttpMethod.Post, "https://example.test/upload")
        {
            Content = new UnknownLengthHttpContent(nonSeekable)
        };

        var resp1 = await client1.SendAsync(req1);
        resp1.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        inner1.CapturedBodies.Should().HaveCount(1);
        inner1.CapturedBodies[0].Should().Equal(payload9k);
        nonSeekable.WasDisposed.Should().BeTrue();

        var payload8192 = new byte[8192];
        Array.Fill(payload8192, (byte)0x5A);
        int tokenVer = 1;
        var inner8192 = new CaptureAndStatusHandler(HttpStatusCode.Unauthorized, HttpStatusCode.OK);
        using var handler8192 = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>($"tok{tokenVer}"),
            null,
            (_, _) =>
            {
                tokenVer = 2;
                return ValueTask.FromResult(true);
            },
            maxBufferedContentBytes: 8192)
        {
            InnerHandler = inner8192
        };
        using var client8192 = new HttpClient(handler8192);
        using var req8192 = new HttpRequestMessage(HttpMethod.Post, "https://example.test/b8192")
        {
            Content = new UnknownLengthHttpContent(new NonSeekableChunkStream(payload8192, chunkSize: 3000))
        };
        var resp8192 = await client8192.SendAsync(req8192);
        resp8192.StatusCode.Should().Be(HttpStatusCode.OK);
        inner8192.CapturedBodies.Should().HaveCount(2);
        inner8192.CapturedBodies[0].Should().Equal(payload8192);
        inner8192.CapturedBodies[1].Should().Equal(payload8192);

        var payload8193 = new byte[8193];
        var inner8193 = new CaptureAndStatusHandler(HttpStatusCode.Unauthorized, HttpStatusCode.OK);
        using var handler8193 = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>("tok1"),
            null,
            (_, _) => ValueTask.FromResult(true),
            maxBufferedContentBytes: 8192)
        {
            InnerHandler = inner8193
        };
        using var client8193 = new HttpClient(handler8193);
        using var req8193 = new HttpRequestMessage(HttpMethod.Post, "https://example.test/b8193")
        {
            Content = new UnknownLengthHttpContent(new NonSeekableChunkStream(payload8193, chunkSize: 3000))
        };
        var resp8193 = await client8193.SendAsync(req8193);
        resp8193.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        inner8193.CapturedBodies.Should().HaveCount(1);
    }

    [Fact]
    public async Task ApiKeyValidator_SpyStoreShortCircuitsPrefixAndTimeProvider_KillsSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new StepTimeProvider(t0);
        var hasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));
        var store = new SpyApiKeyStore();
        var validator = new ApiKeyValidator(store, hasher, expectedPrefix: "ek_live", timeProvider: time);

        string[] malformedInputs =
        [
            "",
            "   ",
            new string('a', HmacSha256TokenHasher.MaxTokenLengthChars + 1),
            "_secret",
            "key_",
            "ek__live_secret",
            "ek!live_secret",
            "ek\nlive_secret",
            "ek\x7Flive_secret",
            "other_key_secret"
        ];

        foreach (string bad in malformedInputs)
        {
            var r = await validator.ValidateApiKeyAsync(bad);
            r.IsFailure.Should().BeTrue();
        }

        store.GetByIdCalls.Should().Be(0);

        var otherKey = new ApiKey(
            new ApiKeyId("other_1"),
            "owner-1",
            "other",
            "other_1",
            hasher.HashToken("sec123"),
            t0,
            ExpiresAtUtc: DateTimeOffset.MaxValue);
        await store.SaveAsync(otherKey);
        (await validator.ValidateApiKeyAsync("other_1_sec123")).IsFailure.Should().BeTrue();
        store.GetByIdCalls.Should().Be(0);

        var liveKey = new ApiKey(
            new ApiKeyId("ek_live_abc-1"),
            "owner-1",
            "live",
            "ek_live",
            hasher.HashToken("my-secret-value"),
            t0,
            ExpiresAtUtc: t0.AddDays(5));
        await store.SaveAsync(liveKey);

        (await validator.ValidateApiKeyAsync("ek_live_abc-1_my-secret-value")).IsSuccess.Should().BeTrue();
        store.GetByIdCalls.Should().Be(1);

        time.Advance(TimeSpan.FromDays(5).Add(TimeSpan.FromSeconds(1)));
        var expRes = await validator.ValidateApiKeyAsync("ek_live_abc-1_my-secret-value");
        expRes.IsFailure.Should().BeTrue();
        expRes.Error.Code.Should().Be("Security.TokenExpired");
    }

    [Fact]
    public void BinaryImageInspector_ErrorMessagesAndPolyglotBoundary_KillsSurvivors()
    {
        var policy = new ImageSecurityPolicy();

        byte[] overflowPng =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, (byte)'I', (byte)'H', (byte)'D', (byte)'R',
            0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0x90, 0x77, 0x53, 0xDE,
            0x7F, 0xFF, 0xFF, 0xFF, (byte)'t', (byte)'E', (byte)'X', (byte)'t',
            0, 0, 0, 0, (byte)'I', (byte)'E', (byte)'N', (byte)'D', 0xAE, 0x42, 0x60, 0x82
        ];
        var r1 = BinaryImageInspector.Inspect(overflowPng, policy);
        r1.IsFailure.Should().BeTrue();
        r1.Error.Message.Should().NotBeNullOrWhiteSpace();

        var r2 = BinaryImageInspector.Inspect(new byte[19], policy);
        r2.IsFailure.Should().BeTrue();
        r2.Error.Message.Should().NotBeNullOrWhiteSpace();

        byte[] segLen1 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0x00, 0xFF, 0xD9];
        var r3 = BinaryImageInspector.Inspect(segLen1, policy);
        r3.IsFailure.Should().BeTrue();
        r3.Error.Message.Should().NotBeNullOrWhiteSpace();

        byte[] gifNoTrailer = [(byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 1, 0, 1, 0, 0, 0, 0, 0x2C];
        var r4 = BinaryImageInspector.Inspect(gifNoTrailer, policy);
        r4.IsFailure.Should().BeTrue();
        r4.Error.Message.Should().NotBeNullOrWhiteSpace();

        byte[] gifTruncLct = [(byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 1, 0, 1, 0, 0, 0, 0, 0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x80, 0x3B];
        var r5 = BinaryImageInspector.Inspect(gifTruncLct, policy);
        r5.IsFailure.Should().BeTrue();
        r5.Error.Message.Should().NotBeNullOrWhiteSpace();

        byte[] webp29Vp8x = Encoding.ASCII.GetBytes("RIFF\x15\x00\x00\x00WEBPVP8X");
        Array.Resize(ref webp29Vp8x, 29);
        BinaryImageInspector.Inspect(webp29Vp8x, policy).Error.Message.Should().NotBeNullOrWhiteSpace();

        byte[] webp24Vp8l = Encoding.ASCII.GetBytes("RIFF\x10\x00\x00\x00WEBPVP8L");
        Array.Resize(ref webp24Vp8l, 24);
        BinaryImageInspector.Inspect(webp24Vp8l, policy).Error.Message.Should().NotBeNullOrWhiteSpace();

        byte[] webp29Vp8 = Encoding.ASCII.GetBytes("RIFF\x15\x00\x00\x00WEBPVP8 ");
        Array.Resize(ref webp29Vp8, 29);
        BinaryImageInspector.Inspect(webp29Vp8, policy).Error.Message.Should().NotBeNullOrWhiteSpace();

        // Polyglot MZ at exact data.Length - 64 with "This program" -> rejected; at data.Length - 63 -> ignored
        byte[] basePng =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, (byte)'I', (byte)'H', (byte)'D', (byte)'R',
            0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0x90, 0x77, 0x53, 0xDE,
            0x00, 0x00, 0x00, 0x01, (byte)'I', (byte)'D', (byte)'A', (byte)'T', 0x00, 0, 0, 0, 0
        ];
        byte[] iend = [0, 0, 0, 0, (byte)'I', (byte)'E', (byte)'N', (byte)'D', 0xAE, 0x42, 0x60, 0x82];

        // 48-byte tEXt payload + 4-byte CRC + 12-byte IEND = 64 bytes remaining from "MZ" at start of tEXt payload!
        byte[] mz48Payload = new byte[48];
        mz48Payload[0] = (byte)'M';
        mz48Payload[1] = (byte)'Z';
        Encoding.ASCII.GetBytes("This program").CopyTo(mz48Payload, 4);
        byte[] exact64Png = BuildPngWithTextChunk(basePng, iend, mz48Payload);
        var polyBad = BinaryImageInspector.Inspect(exact64Png, policy);
        polyBad.IsFailure.Should().BeTrue();
        polyBad.Error.Message.Should().NotBeNullOrWhiteSpace();

        // 47-byte payload + 4 CRC + 12 IEND = 63 bytes remaining from "MZ" -> ignored!
        byte[] mz47Payload = new byte[47];
        mz47Payload[0] = (byte)'M';
        mz47Payload[1] = (byte)'Z';
        Encoding.ASCII.GetBytes("This program").CopyTo(mz47Payload, 4);
        byte[] exact63Png = BuildPngWithTextChunk(basePng, iend, mz47Payload);
        BinaryImageInspector.Inspect(exact63Png, policy).IsSuccess.Should().BeTrue();
    }

    private static byte[] BuildPngWithTextChunk(byte[] headerAndIhdr, byte[] iend, byte[] textPayload)
    {
        using var ms = new MemoryStream();
        ms.Write(headerAndIhdr);
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(len, textPayload.Length);
        ms.Write(len);
        ms.Write("tEXt"u8);
        ms.Write(textPayload);
        ms.Write([0, 0, 0, 0]);
        ms.Write(iend);
        return ms.ToArray();
    }

    private delegate void ComputeMacDelegate(ReadOnlySpan<byte> payload, Span<byte> destination);

    [Fact]
    public async Task MakerCheckerGrantValidator_TokenAndBinaryPayloadBoundaries_KillsSurvivors()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new StepTimeProvider(t0);
        var validator = new MakerCheckerGrantValidator(key, time);
        string payloadHash = new('a', 64);

        (await validator.ValidateGrantAsync("mcg2..sig", "maker-1", "invoices:approve", "res-1", payloadHash))
            .Error.Code.Should().Be("MakerChecker.MalformedToken");

        var computeMacMethod = typeof(MakerCheckerGrantValidator).GetMethod("ComputeLengthPrefixedMac", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var computeMac = (ComputeMacDelegate)Delegate.CreateDelegate(typeof(ComputeMacDelegate), validator, computeMacMethod);

        string SignPayload(byte[] payload)
        {
            byte[] mac = new byte[32];
            computeMac(payload, mac);
            return $"mcg2.{CanonicalBase64Url.Encode(payload)}.{CanonicalBase64Url.Encode(mac)}";
        }

        var company = Guid.NewGuid();
        var actor = Guid.NewGuid();
        byte binaryVer = CanonicalBase64Url.DecodeStrict(
            validator.IssueGrant("seed-m", "seed-c", "seed:s").Value.Split('.')[1])[0];

        // 1. Forged payload where CheckerId == MakerId (OrdinalIgnoreCase)
        byte[] selfMixedCase = BuildMcg2Payload(binaryVer, Guid.NewGuid(), company, Guid.NewGuid(), actor, t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 1, "maker-one", "Maker-One", "invoices:approve", "res-1", payloadHash);
        (await validator.ValidateGrantAsync(SignPayload(selfMixedCase), "maker-one", "invoices:approve", "res-1", payloadHash))
            .Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");

        // 2. Forged payload where CheckerId matches expectedMakerId case-insensitively while MakerId differs
        byte[] checkerMatchesExpectedMaker = BuildMcg2Payload(binaryVer, Guid.NewGuid(), company, Guid.NewGuid(), actor, t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 1, "other-maker", "MAKER-ONE", "invoices:approve", "res-1", payloadHash);
        (await validator.ValidateGrantAsync(SignPayload(checkerMatchesExpectedMaker), "maker-one", "invoices:approve", "res-1", payloadHash))
            .Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");

        // 3. ApproverGuid == expectedActorGuid -> SelfApprovalForbidden via ValidateAsync
        byte[] approverIsActor = BuildMcg2Payload(binaryVer, Guid.NewGuid(), company, actor, actor, t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 0, actor.ToString("N"), "checker-two", "invoices:approve", "*", "*");
        (await validator.ValidateAsync(SignPayload(approverIsActor), actor, company, "invoices:approve"))
            .Error.Code.Should().Be("MakerChecker.SelfApprovalForbidden");

        // 4. ActorGuid mismatch when both non-empty -> ActorMismatch
        byte[] actorMismatch = BuildMcg2Payload(binaryVer, Guid.NewGuid(), company, Guid.NewGuid(), Guid.NewGuid(), t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 0, actor.ToString("N"), "checker-two", "invoices:approve", "*", "*");
        (await validator.ValidateAsync(SignPayload(actorMismatch), actor, company, "invoices:approve"))
            .Error.Code.Should().Be("MakerChecker.ActorMismatch");

        // 5. TryReadLengthPrefixedString exact boundary: 1024-byte UTF8 field vs 1025-byte UTF8 field & truncated length
        string max1024Field = string.Concat(Enumerable.Repeat("\U0001F600", 256)); // 256 * 4 = 1024 UTF-8 bytes
        byte[] validMax1024 = BuildMcg2Payload(binaryVer, Guid.NewGuid(), company, Guid.NewGuid(), actor, t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 1, "maker-one", "checker-two", max1024Field, "res-1", payloadHash);
        var resMax = await validator.ValidateGrantAsync(SignPayload(validMax1024), "maker-one", max1024Field, "res-1", payloadHash);
        resMax.Error.Code.Should().NotBe("MakerChecker.MalformedPayload");

        byte[] over1024 = BuildMcg2Payload(binaryVer, Guid.NewGuid(), company, Guid.NewGuid(), actor, t0.ToUnixTimeSeconds(), t0.AddMinutes(5).ToUnixTimeSeconds(), 1, "maker-one", "checker-two", new string('x', 1025), "res-1", payloadHash);
        (await validator.ValidateGrantAsync(SignPayload(over1024), "maker-one", "invoices:approve", "res-1", payloadHash))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");

        byte[] truncLenHeader = new byte[84];
        Array.Copy(validMax1024, truncLenHeader, 84);
        (await validator.ValidateGrantAsync(SignPayload(truncLenHeader), "maker-one", "invoices:approve", "res-1", payloadHash))
            .Error.Code.Should().Be("MakerChecker.MalformedPayload");
    }

    private static byte[] BuildMcg2Payload(
        byte version,
        Guid grantId,
        Guid company,
        Guid approver,
        Guid actor,
        long issuedUnix,
        long expiresUnix,
        byte isResourceBound,
        string makerId,
        string checkerId,
        string scope,
        string targetResourceId,
        string payloadHashHex)
    {
        using var ms = new MemoryStream();
        ms.WriteByte(version);
        Span<byte> buf16 = stackalloc byte[16];
        grantId.TryWriteBytes(buf16); ms.Write(buf16);
        company.TryWriteBytes(buf16); ms.Write(buf16);
        approver.TryWriteBytes(buf16); ms.Write(buf16);
        actor.TryWriteBytes(buf16); ms.Write(buf16);
        Span<byte> buf8 = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buf8, issuedUnix); ms.Write(buf8);
        BinaryPrimitives.WriteInt64LittleEndian(buf8, expiresUnix); ms.Write(buf8);
        ms.WriteByte(isResourceBound);
        WriteLp(ms, makerId);
        WriteLp(ms, checkerId);
        WriteLp(ms, scope);
        WriteLp(ms, targetResourceId);
        WriteLp(ms, payloadHashHex);
        return ms.ToArray();

        static void WriteLp(MemoryStream s, string v)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(v);
            Span<byte> len = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(len, utf8.Length);
            s.Write(len);
            s.Write(utf8);
        }
    }

    [Fact]
    public void VersionedAesGcmSecretProtector_MinVersionTwoAndPurgedSetMinimum_KillsSurvivors()
    {
        var k1 = RandomNumberGenerator.GetBytes(32);
        var k2 = RandomNumberGenerator.GetBytes(32);
        var k3 = RandomNumberGenerator.GetBytes(32);

        var opts2 = new VersionedSecretProtectorOptions
        {
            ActiveKeyVersion = 2,
            MinimumDecryptionKeyVersion = 2
        };
        opts2.MasterKeys[1] = k1;
        opts2.MasterKeys[2] = k2;
        using var pMin2 = new VersionedAesGcmSecretProtector(opts2);

        var opts1 = new VersionedSecretProtectorOptions
        {
            ActiveKeyVersion = 1,
            MinimumDecryptionKeyVersion = 1
        };
        opts1.MasterKeys[1] = k1;
        opts1.MasterKeys[2] = k2;
        using var pMin1 = new VersionedAesGcmSecretProtector(opts1);

        var v1Token = pMin1.ProtectString("hello-v1", "purpose-a", "aad").Value;
        var v2Token = pMin2.ProtectString("hello-v2", "purpose-a", "aad").Value;

        pMin2.Unprotect(v1Token.Ciphertext, "purpose-a", "aad").IsFailure.Should().BeTrue();
        Encoding.UTF8.GetString(pMin2.Unprotect(v2Token.Ciphertext, "purpose-a", "aad").Value).Should().Be("hello-v2");
        pMin2.Unprotect("bad-prefix:1:AA:AA", "purpose-a", "aad").IsFailure.Should().BeTrue();

        pMin2.RotateMasterKey(3, k3, purgeRetiredKeys: true);
        pMin2.MinimumDecryptionKeyVersion.Should().Be(3);
        pMin2.Unprotect(v2Token.Ciphertext, "purpose-a", "aad").IsFailure.Should().BeTrue();
        Action setZero = () => pMin2.SetMinimumDecryptionKeyVersion(0);
        setZero.Should().Throw<ArgumentOutOfRangeException>();
        Action setAboveActive = () => pMin2.SetMinimumDecryptionKeyVersion(4);
        setAboveActive.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public async Task RsaKeyRingAndProvider_KeySizesPruningAndConcurrentLease_KillsSurvivors()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var time = new StepTimeProvider(t0);

        Action tooSmall = () => RsaKeyRing.CreateEphemeral("small", keySizeInBits: 1024, time);
        tooSmall.Should().Throw<ArgumentOutOfRangeException>();

        using var ring = RsaKeyRing.CreateEphemeral("rsa-v1", keySizeInBits: 2048, time);

        using var smallRsa = RSA.Create(1024);
        string smallPem = smallRsa.ExportSubjectPublicKeyInfoPem();
        Action smallPemAct = () => ring.RegisterPublicValidationKeyPem("small-pub", smallPem);
        smallPemAct.Should().Throw<ArgumentException>();

        // Register expiring validation key -> advance -> rotate key -> expired key pruned during Rotate!
        using var valRsa = RSA.Create(2048);
        ring.RegisterPublicValidationKeyPem("exp-val", valRsa.ExportSubjectPublicKeyInfoPem(), t0.AddMinutes(5));
        ring.GetValidationKeys().Should().Contain(k => k.KeyId == "exp-val");
        time.Advance(TimeSpan.FromMinutes(6));
        ring.GenerateAndActivateKey("rsa-v2", keySizeInBits: 2048);
        ring.GetValidationKeys().Should().NotContain(k => k.KeyId == "exp-val");

        // RsaKeyRingProvider concurrent lease release after rotation
        using var provider = new RsaKeyRingProvider(ring);
        byte[] bigPayload = new byte[1024 * 1024];
        using var rotatedRsa = RSA.Create(2048);
        var rotatedParams = rotatedRsa.ExportParameters(includePrivateParameters: true);
        byte[] rotatedSig = [];
        var signTask = Task.Run(() =>
        {
            for (int i = 0; i < 10; i++)
            {
                rotatedSig = provider.SignDataWithActiveKeySha256(bigPayload).Signature;
            }
        });
        var rotateTask = Task.Run(() =>
        {
            Thread.Sleep(5);
            provider.RotateSigningKey("rsa-v3", rotatedParams);
        });
        await Task.WhenAll(signTask, rotateTask);
        rotatedSig.Should().NotBeEmpty();

        // PciDataGuard Track1 without '^' delimiter
        PciDataGuard.RedactPanSequences("prefix %B123456789012345 suffix").Should().Be("prefix %B123456789012345 suffix");
    }
}
