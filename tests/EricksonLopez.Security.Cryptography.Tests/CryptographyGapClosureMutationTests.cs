// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests;

using System;
using System.Buffers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Randomness;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Cryptography.Passwords;
using EricksonLopez.Security.Cryptography.Randomness;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class CryptographyGapClosureMutationTests
{
    private sealed class TrackingComparer : IConstantTimeComparer
    {
        public int FixedTimeEqualsCalls { get; private set; }

        public bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
        {
            FixedTimeEqualsCalls++;
            return CryptographicOperations.FixedTimeEquals(left, right);
        }

        public bool FixedTimeEquals(ReadOnlySpan<char> left, ReadOnlySpan<char> right)
            => ConstantTimeComparer.Shared.FixedTimeEquals(left, right);

        public bool FixedTimeEqualsSecure(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
            => ConstantTimeComparer.Shared.FixedTimeEqualsSecure(left, right);

        public bool FixedTimeEqualsSecure(ReadOnlySpan<char> left, ReadOnlySpan<char> right)
            => ConstantTimeComparer.Shared.FixedTimeEqualsSecure(left, right);
    }

    private sealed class DeterministicRng(byte fillValue = 0x5A) : ICryptographicRandomNumberGenerator
    {
        public int FillCalls { get; private set; }

        public void Fill(Span<byte> data)
        {
            FillCalls++;
            data.Fill(fillValue);
        }

        public byte[] GetBytes(int count)
        {
            var buf = new byte[count];
            Fill(buf);
            return buf;
        }

        public int GetInt32(int toExclusive) => 0;

        public int GetInt32(int fromInclusive, int toExclusive) => fromInclusive;
    }

    private sealed class SpyDisposablePasswordHasher : IPasswordHasher, IDisposable
    {
        private readonly ManualResetEventSlim? _entered;
        private readonly ManualResetEventSlim? _release;

        public SpyDisposablePasswordHasher(ManualResetEventSlim? entered = null, ManualResetEventSlim? release = null)
        {
            _entered = entered;
            _release = release;
        }

        public int DisposeCount { get; private set; }

        public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Pbkdf2HmacSha512;

        public string HashPassword(ReadOnlySpan<char> password)
        {
            _entered?.Set();
            _release?.Wait(TimeSpan.FromSeconds(5));
            return $"hash:{password.ToString()}";
        }

        public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
            => hashedPassword == $"hash:{password.ToString()}"
                ? PasswordVerificationResult.Success
                : PasswordVerificationResult.Failed;

        public bool NeedsRehash(string hashedPassword) => false;

        public void Dispose() => DisposeCount++;
    }

    [Fact]
    public void BoundedPasswordHasherOptions_DefaultValues_MatchExpectedBounds()
    {
        var options = new BoundedPasswordHasherOptions();

        options.MaxConcurrency.Should().Be(Math.Clamp(Environment.ProcessorCount * 2, 2, 16));
        options.AcquireTimeout.Should().Be(TimeSpan.FromSeconds(15));
    }

    [Fact]
    public async Task BoundedPasswordHasher_ValidationTimeoutMessagesAndDisposal_EnforcesAllInvariants()
    {
        var spyNonOwned = new SpyDisposablePasswordHasher();
        Assert.Throws<ArgumentNullException>(() => new BoundedPasswordHasher(null!));
        var badConcurrency = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new BoundedPasswordHasher(spyNonOwned, new BoundedPasswordHasherOptions { MaxConcurrency = 0 }));
        badConcurrency.ParamName.Should().Contain("MaxConcurrency");
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new BoundedPasswordHasher(spyNonOwned, new BoundedPasswordHasherOptions { MaxConcurrency = -1 }));

        var badTimeout = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new BoundedPasswordHasher(spyNonOwned, new BoundedPasswordHasherOptions { AcquireTimeout = TimeSpan.Zero }));
        badTimeout.Message.Should().Contain("AcquireTimeout must be greater than zero.");

        // ownsInner: false default must NOT dispose inner
        var nonOwned = new BoundedPasswordHasher(spyNonOwned);
        nonOwned.AvailableSlots.Should().BeGreaterThanOrEqualTo(2);
        nonOwned.Dispose();
        spyNonOwned.DisposeCount.Should().Be(0);
        Assert.Throws<ObjectDisposedException>(() => _ = nonOwned.AvailableSlots);
        Assert.Throws<ObjectDisposedException>(() => nonOwned.HashPassword("pw"));
        Assert.Throws<ObjectDisposedException>(() => nonOwned.HashPassword((string)null!));
        Assert.Throws<ObjectDisposedException>(() => nonOwned.VerifyPassword("pw", "hash:pw"));
        Assert.Throws<ObjectDisposedException>(() => nonOwned.VerifyPassword((string)null!, "hash:pw"));

        // Sequential slot release and exact null/disposal validation
        var spyOwned = new SpyDisposablePasswordHasher();
        var bounded = new BoundedPasswordHasher(
            spyOwned,
            new BoundedPasswordHasherOptions { MaxConcurrency = 1, AcquireTimeout = TimeSpan.FromMilliseconds(50) },
            ownsInner: true);

        Assert.Throws<ArgumentNullException>(() => bounded.HashPassword((string)null!));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await bounded.HashPasswordAsync(null!));
        Assert.Throws<ArgumentNullException>(() => bounded.VerifyPassword((string)null!, "h"));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await bounded.VerifyPasswordAsync(null!, "h"));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await bounded.VerifyPasswordAsync("p", null!));

        // Verify semaphore slots are always released across every path
        bounded.AvailableSlots.Should().Be(1);
        var h1 = bounded.HashPassword("pw1");
        var h2 = bounded.HashPassword("pw2".AsSpan());
        bounded.VerifyPassword("pw1", h1).Should().Be(PasswordVerificationResult.Success);
        bounded.VerifyPassword("pw2".AsSpan(), h2).Should().Be(PasswordVerificationResult.Success);
        (await bounded.VerifyPasswordAsync("pw1", h1)).Should().Be(PasswordVerificationResult.Success);
        bounded.AvailableSlots.Should().Be(1);

        // Concurrent Dispose + double Dispose must wait for active user and throw on late entry
        using var entered = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        var blockingInner = new SpyDisposablePasswordHasher(entered, release);
        var raceBounded = new BoundedPasswordHasher(
            blockingInner,
            new BoundedPasswordHasherOptions { MaxConcurrency = 1, AcquireTimeout = TimeSpan.FromMilliseconds(20) },
            ownsInner: true);

        var inflight = Task.Run(() => raceBounded.HashPassword("busy"));
        entered.Wait(TimeSpan.FromSeconds(5)).Should().BeTrue();

        // Exact TimeoutException messages on saturated gate
        var syncHashTimeout = Assert.Throws<TimeoutException>(() => raceBounded.HashPassword("blocked".AsSpan()));
        syncHashTimeout.Message.Should().Contain("Password hashing concurrency gate timed out under heavy load.");
        var asyncHashTimeout = await Assert.ThrowsAsync<TimeoutException>(async () => await raceBounded.HashPasswordAsync("blocked"));
        asyncHashTimeout.Message.Should().Contain("Password hashing concurrency gate timed out under heavy load.");
        var syncVerifyTimeout = Assert.Throws<TimeoutException>(() => raceBounded.VerifyPassword("blocked".AsSpan(), "h"));
        syncVerifyTimeout.Message.Should().Contain("Password verification concurrency gate timed out under heavy load.");
        var asyncVerifyTimeout = await Assert.ThrowsAsync<TimeoutException>(async () => await raceBounded.VerifyPasswordAsync("blocked", "h"));
        asyncVerifyTimeout.Message.Should().Contain("Password verification concurrency gate timed out under heavy load.");

        // Double Dispose while active operation holds _activeUsers == 2 must not dispose gate/inner prematurely
        raceBounded.Dispose();
        raceBounded.Dispose();
        blockingInner.DisposeCount.Should().Be(0);

        release.Set();
        (await inflight).Should().Be("hash:busy");
        blockingInner.DisposeCount.Should().Be(1);

        var gateField = typeof(BoundedPasswordHasher).GetField("_gate", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var gate = (SemaphoreSlim)gateField.GetValue(raceBounded)!;
        Assert.Throws<ObjectDisposedException>(() => gate.Wait(0));

        // Verify AvailableSlots calls ExitOperation properly
        _ = bounded.AvailableSlots;
        bounded.Dispose();
        spyOwned.DisposeCount.Should().Be(1);
    }

    [Fact]
    public void ServiceCollectionExtensions_NullServicesCustomDependenciesAndDisposal_WorkCorrectly()
    {
        var coreNullEx = Assert.Throws<ArgumentNullException>(() => ((IServiceCollection)null!).AddEricksonLopezCryptographyCore());
        coreNullEx.ParamName.Should().Be("services");
        var boundedNullEx = Assert.Throws<ArgumentNullException>(() => ((IServiceCollection)null!).AddBoundedArgon2PasswordHasher());
        boundedNullEx.ParamName.Should().Be("services");

        var comparer = new TrackingComparer();
        var rng = new DeterministicRng(0x33);

        var services = new ServiceCollection();
        services.AddSingleton<IConstantTimeComparer>(comparer);
        services.AddSingleton<ICryptographicRandomNumberGenerator>(rng);
        services.AddBoundedArgon2PasswordHasher(opts => opts.MaxConcurrency = 3);

        var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<BoundedPasswordHasherOptions>();
        options.MaxConcurrency.Should().Be(3);

        var bounded = provider.GetRequiredService<BoundedPasswordHasher>();
        bounded.AvailableSlots.Should().Be(3);

        // Verify custom comparer/rng and internal Argon2id useInternalThrottle == false
        var innerField = typeof(BoundedPasswordHasher).GetField("_inner", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var inner = (Argon2idPasswordHasher)innerField.GetValue(bounded)!;
        var throttleField = typeof(Argon2idPasswordHasher).GetField("_throttle", BindingFlags.Instance | BindingFlags.NonPublic)!;
        throttleField.GetValue(inner).Should().BeNull();

        string diHash = bounded.HashPassword("di-test-pwd".AsSpan());
        rng.FillCalls.Should().Be(1);
        bounded.VerifyPassword("di-test-pwd".AsSpan(), diHash).Should().Be(PasswordVerificationResult.Success);
        comparer.FixedTimeEqualsCalls.Should().Be(1);

        // Check default fallback dependencies work when not pre-registered
        var defaultServices = new ServiceCollection();
        defaultServices.AddBoundedArgon2PasswordHasher();
        using var defaultProvider = defaultServices.BuildServiceProvider();
        var defaultBounded = defaultProvider.GetRequiredService<BoundedPasswordHasher>();
        defaultBounded.AvailableSlots.Should().Be(Math.Clamp(Environment.ProcessorCount * 2, 2, 16));

        provider.Dispose();
        Assert.Throws<ObjectDisposedException>(() => inner.HashPassword("after-provider-dispose".AsSpan()));
    }

    [Fact]
    public void PasswordNormalization_EmbeddedNullAtZeroAndNormalizedInput_HandledAccurately()
    {
        PasswordNormalization.ContainsEmbeddedNull(['\0', 'a']).Should().BeTrue();
        PasswordNormalization.ContainsEmbeddedNull(['a', '\0']).Should().BeTrue();
        PasswordNormalization.ContainsEmbeddedNull("clean".AsSpan()).Should().BeFalse();

        PasswordNormalization.TryNormalizeToFormC("AlreadyNfc123".AsSpan(), out string? normalized).Should().BeTrue();
        normalized.Should().Be("AlreadyNfc123");

        if (PasswordNormalization.TryNormalizeToFormC("\uFFFE".AsSpan(), out string? nonCharNorm))
        {
            nonCharNorm.Should().NotBeNull();
        }
        else
        {
            nonCharNorm.Should().BeNull();
        }
    }

    [Fact]
    public void ConstantTimeComparer_Utf8BoundaryAndInvalidSurrogateLargeBuffers_PreventOverflowAndMatchExactly()
    {
        var comparer = ConstantTimeComparer.Shared;

        // Exact boundary 256 bytes = 1 + 85 * 3 (uses stackalloc) vs 86 * 3 = 259 > 256 (uses ArrayPool)
        string atLimit85 = new('a', 85);
        comparer.FixedTimeEqualsSecure(atLimit85.AsSpan(), atLimit85.AsSpan()).Should().BeTrue();

        // 200 3-byte UTF-8 chars = 601 bytes: breaks if maxUtf8Bytes uses /3 instead of *3
        string multiByteValid = new('\uFFFF', 200);
        comparer.FixedTimeEqualsSecure(multiByteValid.AsSpan(), multiByteValid.AsSpan()).Should().BeTrue();
        comparer.FixedTimeEqualsSecure(multiByteValid.AsSpan(), (multiByteValid + "x").AsSpan()).Should().BeFalse();

        // 200 invalid UTF-16 chars = 401 raw UTF-16 bytes: breaks if rawUtf16Bytes or rentSize under-allocates
        char[] longInvalidA = new char[200];
        char[] longInvalidB = new char[200];
        Array.Fill(longInvalidA, '\uD800');
        Array.Fill(longInvalidB, '\uD800');
        comparer.FixedTimeEqualsSecure(longInvalidA, longInvalidB).Should().BeTrue();
        longInvalidB[199] = '\uD801';
        comparer.FixedTimeEqualsSecure(longInvalidA, longInvalidB).Should().BeFalse();

        // Null vs empty string must return false (kills || -> && mutation)
        ConstantTimeComparer.Equals(null, "").Should().BeFalse();
        ConstantTimeComparer.Equals("", null).Should().BeFalse();
    }

    [Fact]
    public void HmacBlindIndexService_ConstructorValidationGoldenVectorsAndBoundaries_KillMutants()
    {
        Assert.Throws<ArgumentNullException>(() => new HmacBlindIndexService(null!));
        Assert.Throws<ArgumentNullException>(() => new HmacBlindIndexService(new byte[32], null!));

        var badInfo = Assert.Throws<ArgumentException>(() => new HmacBlindIndexService(new byte[32], "   "));
        badInfo.Message.Should().Contain("HKDF domain info label cannot be empty or whitespace.");

        var badKey = Assert.Throws<ArgumentException>(() => new HmacBlindIndexService(new byte[16]));
        badKey.Message.Should().Contain("Master key must be exactly 32 bytes (256 bits).");

        byte[] masterKey = new byte[32];
        for (int i = 0; i < masterKey.Length; i++)
        {
            masterKey[i] = (byte)(i + 1);
        }

        using var service = new HmacBlindIndexService(masterKey, "Test.Hkdf.Info");
        byte[] expectedDerivedKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, 32, info: Encoding.UTF8.GetBytes("Test.Hkdf.Info"));

        var badDomain1 = Assert.Throws<ArgumentException>(() => service.ComputeBlindIndex("x", "   "));
        badDomain1.Message.Should().Contain("Domain context cannot be null or whitespace.");
        var badDomain2 = Assert.Throws<ArgumentException>(() => service.ComputeExactBlindIndex("x", "   "));
        badDomain2.Message.Should().Contain("Domain context cannot be null or whitespace.");

        // Golden vectors at stackalloc limit (domain = 249 -> framed = 256; value = 256) and ArrayPool (> 256)
        foreach (int domLen in new[] { 12, 249, 250 })
        {
            foreach (int valLen in new[] { 16, 256, 257 })
            {
                string dom = new('d', domLen);
                string val = new('a', valLen);

                byte[] subkey = HKDF.DeriveKey(
                    HashAlgorithmName.SHA256,
                    expectedDerivedKey,
                    32,
                    salt: Array.Empty<byte>(),
                    info: Encoding.UTF8.GetBytes("domain:" + dom));
                byte[] expectedUpperMac = HMACSHA256.HashData(subkey, Encoding.UTF8.GetBytes(val.ToUpperInvariant()));
                byte[] expectedExactMac = HMACSHA256.HashData(subkey, Encoding.UTF8.GetBytes(val));

                service.ComputeBlindIndex(val, dom).Should().Be(Convert.ToHexString(expectedUpperMac));
                service.ComputeExactBlindIndex(val, dom).Should().Be(Convert.ToHexString(expectedExactMac).ToLowerInvariant());
            }
        }

        // Verify caller-visible Dispose scrubbing clears private _derivedHmacKey on FIRST Dispose and blocks subsequent calls
        var keyField = typeof(HmacBlindIndexService).GetField("_derivedHmacKey", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var internalKey = (byte[])keyField.GetValue(service)!;
        service.Dispose();
        internalKey.Should().OnlyContain(b => b == 0);
        service.Dispose();
        Assert.Throws<ObjectDisposedException>(() => service.ComputeBlindIndex("x"));
    }

    [Fact]
    public void Pbkdf2PasswordHasher_LengthGuardsUnicodeDummyCompareAndTier2Boundaries_KillMutants()
    {
        var comparer = new TrackingComparer();
        var rng = new DeterministicRng(0x11);
        var hasher = new Pbkdf2PasswordHasher(comparer, rng, 1_000);

        var unicodeEx = Assert.Throws<ArgumentException>(() => hasher.HashPassword(['a', '\uD800']));
        unicodeEx.Message.Should().Contain("Password contains invalid Unicode characters.");

        string validV1 = hasher.HashPassword("StrongPwd#1".AsSpan());
        hasher.VerifyPassword("StrongPwd#1".AsSpan(), validV1).Should().Be(PasswordVerificationResult.Success);
        comparer.FixedTimeEqualsCalls.Should().Be(1);

        // Invalid surrogate during VerifyPassword must still invoke constant-time dummy compare
        hasher.VerifyPassword(['a', '\uD800'], validV1).Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(2);

        // Boundary input lengths on VerifyPassword
        hasher.VerifyPassword("pw".AsSpan(), null!).Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), new string('A', 513)).Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword(new string('p', 257).AsSpan(), validV1).Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(2);

        // Exact padded-whitespace base64 length boundaries (V1: 128 allowed, 129 rejected early; Tier2: 130 allowed, 131 rejected early)
        string salt64B64 = Convert.ToBase64String(new byte[64]); // 88 chars
        string hash64B64 = Convert.ToBase64String(new byte[64]); // 88 chars
        string salt128 = salt64B64 + new string(' ', 40);
        string salt129 = salt64B64 + new string(' ', 41);
        string hash128 = hash64B64 + new string(' ', 40);
        string hash129 = hash64B64 + new string(' ', 41);

        hasher.VerifyPassword("pw".AsSpan(), $"PBKDF2.V1$1000${salt129}${hash64B64}").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), $"PBKDF2.V1$1000${salt64B64}${hash129}").Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(2);

        hasher.VerifyPassword("pw".AsSpan(), $"PBKDF2.V1$1000${salt128}${hash128}").Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(3);

        string tier2Salt130 = "s=" + salt64B64 + new string(' ', 40);
        string tier2Salt131 = "s=" + salt64B64 + new string(' ', 41);
        hasher.VerifyPassword("pw".AsSpan(), $"$pbkdf2-sha512$i=1000${tier2Salt131}${hash64B64}").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), $"$pbkdf2-sha512$i=1000$s={salt64B64}${hash129}").Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(3);

        hasher.VerifyPassword("pw".AsSpan(), $"$pbkdf2-sha512$i=1000${tier2Salt130}${hash128}").Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(4);
    }

    [Fact]
    public void Argon2idPasswordHasher_ConstructorBoundsPhcGrammarBase64AndRehash_KillMutants()
    {
        // SharedThrottle concurrency ceiling check (tolerate transient concurrent Argon2id test slots in parallel xUnit collections)
        var sharedThrottleField = typeof(Argon2idPasswordHasher).GetField("SharedThrottle", BindingFlags.Static | BindingFlags.NonPublic)!;
        var sharedThrottle = (SemaphoreSlim)sharedThrottleField.GetValue(null)!;
        int expectedFloor = Math.Max(2, Environment.ProcessorCount * 2);
        SpinWait.SpinUntil(() => sharedThrottle.CurrentCount >= expectedFloor, TimeSpan.FromSeconds(2));
        sharedThrottle.CurrentCount.Should().BeGreaterThanOrEqualTo(expectedFloor);

        // Constructor parameter validation boundaries
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(iterations: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(iterations: 11));
        var lowMaxMem = Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(maxAllowedMemoryCost: 1023));
        lowMaxMem.ParamName.Should().Be("maxAllowedMemoryCost");
        var highMaxMem = Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(maxAllowedMemoryCost: 262145));
        highMaxMem.ParamName.Should().Be("maxAllowedMemoryCost");
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(memorySizeKb: 1023, maxAllowedMemoryCost: 2048));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(memorySizeKb: 2049, maxAllowedMemoryCost: 2048));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(parallelism: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(parallelism: 17));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(saltSizeBytes: 7));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(saltSizeBytes: 65));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idPasswordHasher(maxConcurrency: -1));

        // maxAllowedMemoryCost <= 0 falls back to DefaultMaxAllowedMemoryCost (65536)
        using var fallbackMaxMem = new Argon2idPasswordHasher(memorySizeKb: 65536, iterations: 1, parallelism: 1, maxAllowedMemoryCost: 0);
        fallbackMaxMem.Should().NotBeNull();

        // Dispose behavior with owned throttle vs unowned (useInternalThrottle: false)
        var ownedThrottleHasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1, maxConcurrency: 1);
        var throttleField = typeof(Argon2idPasswordHasher).GetField("_throttle", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var ownsThrottleField = typeof(Argon2idPasswordHasher).GetField("_ownsThrottle", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var ownedSem = (SemaphoreSlim)throttleField.GetValue(ownedThrottleHasher)!;
        ((bool)ownsThrottleField.GetValue(ownedThrottleHasher)!).Should().BeTrue();
        ownedThrottleHasher.Dispose();
        Assert.Throws<ObjectDisposedException>(() => ownedSem.Wait(0));

        var noThrottleHasher = new Argon2idPasswordHasher(1024, 1, 1, 16, 2048, 2, null, null, useInternalThrottle: false);
        ((bool)ownsThrottleField.GetValue(noThrottleHasher)!).Should().BeFalse();
        noThrottleHasher.Dispose();

        var comparer = new TrackingComparer();
        var rng = new DeterministicRng(0xAB);
        using var hasher = new Argon2idPasswordHasher(
            memorySizeKb: 1024,
            iterations: 1,
            parallelism: 1,
            saltSizeBytes: 8,
            maxAllowedMemoryCost: 2048,
            maxConcurrency: 2,
            comparer: comparer,
            random: rng);

        // Password length 256 allowed, 257 throws exact message, invalid surrogate throws exact message
        var lenEx = Assert.Throws<ArgumentOutOfRangeException>(() => hasher.HashPassword(new string('p', 257).AsSpan()));
        lenEx.Message.Should().Contain("Password length cannot exceed 256 characters.");
        var uniEx = Assert.Throws<ArgumentException>(() => hasher.HashPassword(['p', '\uD800']));
        uniEx.Message.Should().Contain("Password contains invalid Unicode characters.");

        string maxPwd = new('x', 256);
        string maxHash = hasher.HashPassword(maxPwd.AsSpan());
        rng.FillCalls.Should().Be(1);
        hasher.VerifyPassword(maxPwd.AsSpan(), maxHash).Should().Be(PasswordVerificationResult.Success);
        comparer.FixedTimeEqualsCalls.Should().Be(1);

        // VerifyPassword guard & dummy constant-time compare on invalid UTF-16
        hasher.VerifyPassword(['p', '\uD800'], maxHash).Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(2);

        hasher.VerifyPassword("pw".AsSpan(), new string('a', 513)).Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword(new string('p', 257).AsSpan(), maxHash).Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "not-argon2id$v=19$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "prefix$argon2id$v=19$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$other$v=19$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=18$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=0,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=11,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1023,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=2049,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=0$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=17$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY").Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(2);

        // High-cost boundary (t=10, p=16, m=1024 -> reaches Argon2 and comparer)
        string validSalt64 = Convert.ToBase64String(new byte[64]).TrimEnd('=');
        string validHash64 = Convert.ToBase64String(new byte[64]).TrimEnd('=');
        hasher.VerifyPassword("pw".AsSpan(), $"$argon2id$v=19$m=1024,t=10,p=16${validSalt64}${validHash64}").Should().Be(PasswordVerificationResult.Failed);
        comparer.FixedTimeEqualsCalls.Should().Be(3);

        // Legacy padded Base64 verification returning SuccessRehashNeeded & Base64 sextet coverage ('0'..'9', '+', '/')
        byte[] variedSalt = new byte[8] { 0xFB, 0xFF, 0x3E, 0x10, 0x20, 0x4F, 0x89, 0xC3 }; // 8 bytes -> padded 12 chars ending with "="
        using var k15 = new Konscious.Security.Cryptography.Argon2id(Encoding.UTF8.GetBytes("legacy-pwd"))
        {
            Salt = variedSalt,
            DegreeOfParallelism = 1,
            Iterations = 1,
            MemorySize = 1024
        };
        byte[] hash31 = k15.GetBytes(31); // 31 bytes -> padded 44 chars ending with "="
        string paddedSaltB64 = Convert.ToBase64String(variedSalt);
        string paddedHashB64 = Convert.ToBase64String(hash31);
        paddedSaltB64.Should().EndWith("=");
        paddedHashB64.Should().EndWith("=");

        string paddedPhc = $"$argon2id$v=19$m=1024,t=1,p=1${paddedSaltB64}${paddedHashB64}";
        hasher.NeedsRehash(paddedPhc).Should().BeTrue();
        hasher.VerifyPassword("legacy-pwd".AsSpan(), paddedPhc).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        // Also test padCount == 2 ("==") on a 10-byte salt
        byte[] salt10 = new byte[10] { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x20 };
        using var k10 = new Konscious.Security.Cryptography.Argon2id(Encoding.UTF8.GetBytes("legacy-pwd-10"))
        {
            Salt = salt10,
            DegreeOfParallelism = 1,
            Iterations = 1,
            MemorySize = 1024
        };
        byte[] hash32 = k10.GetBytes(32);
        string salt10B64 = Convert.ToBase64String(salt10);
        salt10B64.Should().EndWith("==");
        string paddedPhc10 = $"$argon2id$v=19$m=1024,t=1,p=1${salt10B64}${Convert.ToBase64String(hash32)}";
        hasher.NeedsRehash(paddedPhc10).Should().BeTrue();
        hasher.VerifyPassword("legacy-pwd-10".AsSpan(), paddedPhc10).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        // Unpadded salt with 11 chars (8 bytes -> remainder 3) and 86 chars (64 bytes) & base64 all-alphabet sextet bytes
        string unpaddedSalt8B = paddedSaltB64.TrimEnd('='); // length 11
        string unpaddedHash31B = paddedHashB64.TrimEnd('='); // length 43
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeFalse();

        // Hash with cost change triggers NeedsRehash + VerifyPassword SuccessRehashNeeded
        using var diffIterHasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 2, parallelism: 1);
        using var diffMemHasher = new Argon2idPasswordHasher(memorySizeKb: 2048, iterations: 1, parallelism: 1);
        using var diffParHasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 2);
        string baseHash = hasher.HashPassword("rehash-test".AsSpan());
        diffIterHasher.NeedsRehash(baseHash).Should().BeTrue();
        diffMemHasher.NeedsRehash(baseHash).Should().BeTrue();
        diffParHasher.NeedsRehash(baseHash).Should().BeTrue();
        diffIterHasher.VerifyPassword("rehash-test".AsSpan(), baseHash).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        diffMemHasher.VerifyPassword("rehash-test".AsSpan(), baseHash).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
        diffParHasher.VerifyPassword("rehash-test".AsSpan(), baseHash).Should().Be(PasswordVerificationResult.SuccessRehashNeeded);

        // NeedsRehash malformed branches (lengths, prefixes, parameters, decimals, base64 padding/bits)
        hasher.NeedsRehash(null!).Should().BeTrue();
        hasher.NeedsRehash("   ").Should().BeTrue();
        hasher.NeedsRehash(new string('x', 513)).Should().BeTrue();
        hasher.NeedsRehash(new string('x', 512)).Should().BeTrue();
        hasher.NeedsRehash($"x$argon2id$v=19$m=1024,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$other$v=19$m=1024,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$x=1024,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,x=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,x=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$m=01024,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$m=10000000000,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue(); // 11 digits
        hasher.NeedsRehash($"$argon2id$v=19$m=9999999999,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();  // 10 digits > int.Max
        hasher.NeedsRehash($"$argon2id$v=19$m=102/4,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();       // char < '0'
        hasher.NeedsRehash($"$argon2id$v=19$m=102:4,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();       // char > '9'
        hasher.NeedsRehash($"$argon2id$v=19$m=,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}").Should().BeTrue();            // empty digits
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAA${unpaddedHash31B}").Should().BeTrue();                // 8 chars = 6B < 8B
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${new string('A', 129)}${unpaddedHash31B}").Should().BeTrue();   // 129 > 128
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${new string('A', 87)}${unpaddedHash31B}").Should().BeTrue();    // 87 chars = 65B > 64B
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${validSalt64}${new string('A', 21)}").Should().BeTrue();       // 21 chars = 15B < 16B
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${unpaddedSalt8B}${'$'}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1$AAAAAAA_AAA${unpaddedHash31B}").Should().BeTrue();
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1$AAA+09/AAB${unpaddedHash31B}").Should().BeTrue(); // 10 chars (7B < 8B)
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1$AAA+09/AAAAAAB${unpaddedHash31B}").Should().BeTrue(); // 14 chars: remainder=2 non-zero padding bits (>= 8B)
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAAAAAAAAB${unpaddedHash31B}").Should().BeTrue(); // remainder=3 non-zero padding bits
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${unpaddedSalt8B}").Should().BeTrue(); // 5 parts
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${unpaddedSalt8B}${unpaddedHash31B}$extra").Should().BeTrue(); // 7 parts

        // Verify TryParseCanonicalParameters accepts 10-digit integers up to int.MaxValue
        var tryParseParamsMethod = typeof(Argon2idPasswordHasher).GetMethod("TryParseCanonicalParameters", BindingFlags.Static | BindingFlags.NonPublic)!;
        object?[] parse10Args = ["m=1000000000,t=1,p=1", 0, 0, 0];
        ((bool)tryParseParamsMethod.Invoke(null, parse10Args)!).Should().BeTrue();
        ((int)parse10Args[1]!).Should().Be(1_000_000_000);

        // Valid '+' '/' '0'..'9' unpadded 86-char (64B) salt + hash
        byte[] allDigitsPlusSlash = new byte[64];
        for (int i = 0; i < allDigitsPlusSlash.Length; i++)
        {
            allDigitsPlusSlash[i] = (byte)((i * 37) ^ 0xFF);
        }

        string b64_64 = Convert.ToBase64String(allDigitsPlusSlash).TrimEnd('='); // 86 chars
        b64_64.Should().HaveLength(86);
        hasher.NeedsRehash($"$argon2id$v=19$m=1024,t=1,p=1${b64_64}${b64_64}").Should().BeFalse();

        // Explicit Dispose check on NeedsRehash and VerifyPassword
        var disposable = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        disposable.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposable.NeedsRehash(baseHash));
        Assert.Throws<ObjectDisposedException>(() => disposable.VerifyPassword("pw".AsSpan(), baseHash));

        // Direct internal helper checks covering Span-based decoders and edge bounds
        var encodeMethod = typeof(Argon2idPasswordHasher).GetMethod("EncodeUnpaddedBase64", BindingFlags.Static | BindingFlags.NonPublic)!;
        var encodeDel = (EncodeUnpaddedDelegate)Delegate.CreateDelegate(typeof(EncodeUnpaddedDelegate), encodeMethod);
        encodeDel(ReadOnlySpan<byte>.Empty).Should().BeEmpty();
        encodeDel(new byte[97]).Should().Be(Convert.ToBase64String(new byte[97]).TrimEnd('='));

        ((bool)tryParseParamsMethod.Invoke(null, ["", 0, 0, 0])!).Should().BeFalse();
        ((bool)tryParseParamsMethod.Invoke(null, ["m=1024,t=1", 0, 0, 0])!).Should().BeFalse();

        var parseDecMethod = typeof(Argon2idPasswordHasher).GetMethod("TryParseStrictPositiveDecimal", BindingFlags.Static | BindingFlags.NonPublic)!;
        var parseDecDel = (TryParseStrictPositiveDecimalDelegate)Delegate.CreateDelegate(typeof(TryParseStrictPositiveDecimalDelegate), parseDecMethod);
        parseDecDel("".AsSpan(), out _).Should().BeFalse();
        parseDecDel("01".AsSpan(), out _).Should().BeFalse();
        parseDecDel("9".AsSpan(), out int val9).Should().BeTrue();
        val9.Should().Be(9);
        parseDecDel("1/2".AsSpan(), out _).Should().BeFalse();
        parseDecDel("1000000000".AsSpan(), out int val10).Should().BeTrue();
        val10.Should().Be(1_000_000_000);

        var decodeMethod = typeof(Argon2idPasswordHasher).GetMethod("TryDecodePhcBase64", BindingFlags.Static | BindingFlags.NonPublic)!;
        var decodeDel = (TryDecodePhcBase64Delegate)Delegate.CreateDelegate(typeof(TryDecodePhcBase64Delegate), decodeMethod);
        Span<byte> scratch = new byte[128];
        decodeDel("AAAAAAA".AsSpan(), scratch, 1, 96, out _, out _).Should().BeFalse();          // 7 < 8 (with minBytes=1 so only L484 rejects!)
        decodeDel("AAAA    AAAA".AsSpan(), scratch, 6, 96, out _, out _).Should().BeFalse();     // whitespace accepted by TryFromBase64Chars, rejected only by DecodeBase64Sextet loop!
        decodeDel("AAAAAAAAA0".AsSpan(), scratch, 6, 96, out _, out _).Should().BeFalse();       // remainder=2 ending in '0' (52 & 0x0F != 0 vs ('0'+'0') & 0x0F == 0)
        decodeDel("AAAAAAAA".AsSpan(), scratch, 6, 96, out int bw6, out bool pad6).Should().BeTrue(); // 8 == min, remainder == 0 -> neededPad = 0
        bw6.Should().Be(6);
        pad6.Should().BeFalse();
        decodeDel("01234567".AsSpan(), scratch, 6, 96, out int bwDigits, out _).Should().BeTrue();
        bwDigits.Should().Be(6);
        scratch[..6].ToArray().Should().Equal(Convert.FromBase64String("01234567"));
        decodeDel(new string('A', 128).AsSpan(), scratch, 6, 96, out int bw96, out _).Should().BeTrue(); // 128 == max encoded len
        bw96.Should().Be(96);
        decodeDel(new string('A', 129).AsSpan(), scratch, 6, 96, out _, out _).Should().BeFalse();
        decodeDel("========".AsSpan(), scratch, 6, 96, out _, out _).Should().BeFalse();         // padCount > 2 & loop bounds
        decodeDel("AAAAAAAA=".AsSpan(), scratch, 6, 96, out _, out _).Should().BeFalse();        // (len & 3) != 0 with pad
        decodeDel("!!!!!!!A".AsSpan(), scratch, 6, 96, out _, out _).Should().BeFalse();         // invalid char returning -1
        decodeDel("AAAAAAAAAAA".AsSpan(), new byte[7], 8, 64, out _, out _).Should().BeFalse();  // destination too small (8 > 7)
        decodeDel("AAAAAAAA".AsSpan(), scratch, 4, 5, out _, out _).Should().BeFalse();          // decoded (6) > maxBytes (5) while <= destination.Length
        decodeDel("AAAAAAAAAAA".AsSpan(), scratch, 8, 8, out int bw8, out _).Should().BeTrue();  // bytesWritten == minBytes == maxBytes
        bw8.Should().Be(8);

        var sextetMethod = typeof(Argon2idPasswordHasher).GetMethod("DecodeBase64Sextet", BindingFlags.Static | BindingFlags.NonPublic)!;
        ((int)sextetMethod.Invoke(null, ['!'])!).Should().Be(-1);
        ((int)sextetMethod.Invoke(null, ['#'])!).Should().Be(-1);
        ((int)sextetMethod.Invoke(null, ['a'])!).Should().Be(26);
        ((int)sextetMethod.Invoke(null, ['0'])!).Should().Be(52);
        ((int)sextetMethod.Invoke(null, ['9'])!).Should().Be(61);
        ((int)sextetMethod.Invoke(null, ['+'])!).Should().Be(62);
        ((int)sextetMethod.Invoke(null, ['/'])!).Should().Be(63);
    }

    private delegate string EncodeUnpaddedDelegate(ReadOnlySpan<byte> bytes);
    private delegate bool TryParseStrictPositiveDecimalDelegate(ReadOnlySpan<char> digits, out int value);
    private delegate bool TryDecodePhcBase64Delegate(
        ReadOnlySpan<char> encoded,
        Span<byte> destination,
        int minBytes,
        int maxBytes,
        out int bytesWritten,
        out bool hadLegacyPadding);

    [Fact]
    public void AesGcmAuthenticatedEncryptionEngine_KeyRotationAliasingFramingAndZeroMemory_KillMutants()
    {
        AesGcmAuthenticatedEncryptionEngine.PurgeCurrentThreadCache();
        var engine = AesGcmAuthenticatedEncryptionEngine.Shared;

        // Exact binary layout and 65536-byte boundary of PackAssociatedData
        var emptyPackEx = Assert.Throws<ArgumentException>(() => AesGcmAuthenticatedEncryptionEngine.PackAssociatedData(ReadOnlySpan<string>.Empty));
        emptyPackEx.Message.Should().Contain("At least one associated data segment must be provided.");
        var nullPackEx = Assert.Throws<ArgumentException>(() => AesGcmAuthenticatedEncryptionEngine.PackAssociatedData(["ok", null!]));
        nullPackEx.Message.Should().Contain("Associated data segments cannot contain null values.");

        byte[] packedExact = AesGcmAuthenticatedEncryptionEngine.PackAssociatedData("ab", "cde");
        packedExact.Should().Equal([
            2, 0, 0, 0,
            2, 0, 0, 0, (byte)'a', (byte)'b',
            3, 0, 0, 0, (byte)'c', (byte)'d', (byte)'e'
        ]);

        // 4 (count) + 4 (len) + 65528 = 65536 (allowed), 65529 -> 65537 (throws)
        AesGcmAuthenticatedEncryptionEngine.PackAssociatedData(new string('s', 65528)).Length.Should().Be(65536);
        var limitEx = Assert.Throws<ArgumentException>(() => AesGcmAuthenticatedEncryptionEngine.PackAssociatedData(new string('s', 65529)));
        limitEx.Message.Should().Contain("Packed associated data cannot exceed 65536 bytes.");

        // Thread-local key cache hit, 1-bit last-byte key mismatch, 1-bit first-byte mismatch, epoch bump, and cache purge
        var slotField = typeof(AesGcmAuthenticatedEncryptionEngine).GetField("t_slot", BindingFlags.Static | BindingFlags.NonPublic)!;
        byte[] keyA = new byte[32];
        RandomNumberGenerator.Fill(keyA);
        byte[] keyB = (byte[])keyA.Clone();
        keyB[31] ^= 0x01; // Only last byte differs (exercises full 32-byte key check!)
        byte[] keyC = (byte[])keyB.Clone();
        keyC[0] ^= 0x01;

        var encA1 = engine.Encrypt("alpha"u8, keyA, "aad"u8);
        var slot = slotField.GetValue(null)!;
        var handleProp = slot.GetType().GetField("Handle")!;
        var epochProp = slot.GetType().GetField("ObservedEpoch")!;
        var blindedProp = slot.GetType().GetField("BlindedKey")!;
        var maskProp = slot.GetType().GetField("Mask")!;
        var handleA1 = (AesGcm)handleProp.GetValue(slot)!;

        var encA2 = engine.Encrypt("alpha2"u8, keyA, "aad"u8);
        var handleA2 = (AesGcm)handleProp.GetValue(slot)!;
        object.ReferenceEquals(handleA1, handleA2).Should().BeTrue(); // Cache hit must reuse exact AesGcm handle!

        var encB = engine.Encrypt("bravo"u8, keyB, "aad"u8);
        var handleB = (AesGcm)handleProp.GetValue(slot)!;
        object.ReferenceEquals(handleA2, handleB).Should().BeFalse(); // 1-bit diff at [31] must evict handleA2!
        ((byte[])maskProp.GetValue(slot)!).Should().Contain(b => b != 0);
        ((byte[])blindedProp.GetValue(slot)!).Should().NotEqual(keyB);
        Assert.Throws<ObjectDisposedException>(() => handleA2.Encrypt(encA2.Value.Nonce.Span, "x"u8, new byte[1], new byte[16]));

        var encC = engine.Encrypt("charlie"u8, keyC, "aad"u8);
        encA1.IsSuccess.Should().BeTrue();
        encA2.IsSuccess.Should().BeTrue();
        encB.IsSuccess.Should().BeTrue();
        encC.IsSuccess.Should().BeTrue();

        // Independently verify encrypted outputs with fresh BCL AesGcm instances (cannot mask broken cache!)
        byte[] decBuf = new byte[32];
        using (var bclA = new AesGcm(keyA, 16))
        {
            bclA.Decrypt(encA1.Value.Nonce.Span, encA1.Value.Ciphertext.Span, encA1.Value.Tag.Span, decBuf.AsSpan(0, encA1.Value.Ciphertext.Length), "aad"u8);
            Encoding.UTF8.GetString(decBuf, 0, encA1.Value.Ciphertext.Length).Should().Be("alpha");
            bclA.Decrypt(encA2.Value.Nonce.Span, encA2.Value.Ciphertext.Span, encA2.Value.Tag.Span, decBuf.AsSpan(0, encA2.Value.Ciphertext.Length), "aad"u8);
            Encoding.UTF8.GetString(decBuf, 0, encA2.Value.Ciphertext.Length).Should().Be("alpha2");
        }
        using (var bclB = new AesGcm(keyB, 16))
        {
            bclB.Decrypt(encB.Value.Nonce.Span, encB.Value.Ciphertext.Span, encB.Value.Tag.Span, decBuf.AsSpan(0, encB.Value.Ciphertext.Length), "aad"u8);
            Encoding.UTF8.GetString(decBuf, 0, encB.Value.Ciphertext.Length).Should().Be("bravo");
        }
        using (var bclC = new AesGcm(keyC, 16))
        {
            bclC.Decrypt(encC.Value.Nonce.Span, encC.Value.Ciphertext.Span, encC.Value.Tag.Span, decBuf.AsSpan(0, encC.Value.Ciphertext.Length), "aad"u8);
            Encoding.UTF8.GetString(decBuf, 0, encC.Value.Ciphertext.Length).Should().Be("charlie");
        }

        engine.Decrypt(encB.Value.Ciphertext.Span, keyB, encB.Value.Nonce.Span, encB.Value.Tag.Span, "aad"u8, decBuf, out int writtenB).IsSuccess.Should().BeTrue();
        Encoding.UTF8.GetString(decBuf, 0, writtenB).Should().Be("bravo");

        engine.Decrypt(encC.Value.Ciphertext.Span, keyC, encC.Value.Nonce.Span, encC.Value.Tag.Span, "aad"u8, decBuf, out int writtenC).IsSuccess.Should().BeTrue();
        Encoding.UTF8.GetString(decBuf, 0, writtenC).Should().Be("charlie");

        // Bump invalidation epoch -> stale cached handle with same key must re-key without error
        var handleBeforeEpoch = (AesGcm)handleProp.GetValue(slot)!;
        CryptographicKey.BumpInvalidationEpoch();
        engine.Decrypt(encC.Value.Ciphertext.Span, keyC, encC.Value.Nonce.Span, encC.Value.Tag.Span, "aad"u8, decBuf, out int writtenCEpoch).IsSuccess.Should().BeTrue();
        Encoding.UTF8.GetString(decBuf, 0, writtenCEpoch).Should().Be("charlie");
        object.ReferenceEquals(handleBeforeEpoch, handleProp.GetValue(slot)).Should().BeFalse();

        engine.Decrypt(encA1.Value.Ciphertext.Span, keyA, encA1.Value.Nonce.Span, encA1.Value.Tag.Span, "aad"u8, decBuf, out int writtenA).IsSuccess.Should().BeTrue();
        Encoding.UTF8.GetString(decBuf, 0, writtenA).Should().Be("alpha");

        // Caller-visible zeroization of destination buffer on Decrypt tag mismatch
        Array.Fill(decBuf, (byte)0xAA);
        byte[] badTag = new byte[16];
        var tamperedRes = engine.Decrypt(encA1.Value.Ciphertext.Span, keyA, encA1.Value.Nonce.Span, badTag, "aad"u8, decBuf, out int failWritten);
        tamperedRes.IsFailure.Should().BeTrue();
        failWritten.Should().Be(0);
        decBuf.AsSpan(0, encA1.Value.Ciphertext.Length).ToArray().Should().OnlyContain(b => b == 0);

        // Exact error messages & codes on packed Base64 validation
        var emptyPlainB64 = engine.EncryptToPackedBase64("", keyA, "aad"u8);
        emptyPlainB64.IsFailure.Should().BeTrue();
        emptyPlainB64.Error.Code.Should().Be("Security.PolicyViolation");
        emptyPlainB64.Error.Description.Should().Contain("AesGcm.Plaintext").And.Contain("Plaintext string cannot be null or empty.");

        var segEmptyB64 = engine.EncryptToPackedBase64WithSegments("hi", keyA, ReadOnlySpan<string>.Empty);
        segEmptyB64.Error.Description.Should().Be("At least one associated data segment must be provided.");
        var validPacked = engine.EncryptToPackedBase64WithSegments("hi", keyA, "s1");
        validPacked.IsSuccess.Should().BeTrue();
        var decSegEmptyB64 = engine.DecryptFromPackedBase64WithSegments(validPacked.Value, keyA, ReadOnlySpan<string>.Empty);
        decSegEmptyB64.Error.Description.Should().Be("At least one associated data segment must be provided.");

        // Buffer overlap checks across ALL encrypt & decrypt branches
        byte[] shared = new byte[128];
        // Encrypt: nonce vs tag
        engine.Encrypt("abcd"u8, keyA, shared.AsSpan(0, 12), shared.AsSpan(40, 4), shared.AsSpan(4, 16), "aad"u8).Error.Code.Should().Be("Security.PolicyViolation");
        // Encrypt: nonce vs cipher
        engine.Encrypt("abcd"u8, keyA, shared.AsSpan(0, 12), shared.AsSpan(4, 4), shared.AsSpan(40, 16), "aad"u8).Error.Code.Should().Be("Security.PolicyViolation");
        // Encrypt: nonce vs plaintext
        engine.Encrypt(shared.AsSpan(4, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(40, 4), shared.AsSpan(60, 16), "aad"u8).Error.Code.Should().Be("Security.PolicyViolation");
        // Encrypt: nonce vs aad
        engine.Encrypt("abcd"u8, keyA, shared.AsSpan(0, 12), shared.AsSpan(40, 4), shared.AsSpan(60, 16), shared.AsSpan(4, 4)).Error.Code.Should().Be("Security.PolicyViolation");
        // Encrypt: tag vs plaintext
        engine.Encrypt(shared.AsSpan(24, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(60, 4), shared.AsSpan(20, 16), "aad"u8).Error.Code.Should().Be("Security.PolicyViolation");
        // Encrypt: tag vs aad
        engine.Encrypt("abcd"u8, keyA, shared.AsSpan(0, 12), shared.AsSpan(60, 4), shared.AsSpan(20, 16), shared.AsSpan(24, 4)).Error.Code.Should().Be("Security.PolicyViolation");
        // Encrypt: exact in-place plaintext == cipher MUST SUCCEED, partial overlap MUST FAIL
        "test".AsSpan().ToString();
        Encoding.UTF8.GetBytes("test", shared.AsSpan(40, 4));
        var inPlaceEnc = engine.Encrypt(shared.AsSpan(40, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(40, 4), shared.AsSpan(16, 16), "aad"u8);
        inPlaceEnc.IsSuccess.Should().BeTrue();
        var partialEnc = engine.Encrypt(shared.AsSpan(40, 4), keyA, shared.AsSpan(80, 12), shared.AsSpan(41, 4), shared.AsSpan(96, 16), "aad"u8);
        partialEnc.Error.Code.Should().Be("Security.PolicyViolation");
        partialEnc.Error.Description.Should().Contain("AeadBufferAliasing").And.Contain("Input and output buffers must not overlap unsafely.");

        // Decrypt: plain vs nonce / tag / aad / partial cipher MUST FAIL; exact in-place cipher == plain MUST SUCCEED
        var decOverlapNonce = engine.Decrypt(shared.AsSpan(40, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(16, 16), "aad"u8, shared.AsSpan(2, 4), out _);
        decOverlapNonce.Error.Code.Should().Be("Security.PolicyViolation");
        decOverlapNonce.Error.Description.Should().Contain("AeadBufferAliasing").And.Contain("Plaintext destination buffer must not alias");

        var decOverlapTag = engine.Decrypt(shared.AsSpan(40, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(16, 16), "aad"u8, shared.AsSpan(18, 4), out _);
        decOverlapTag.Error.Code.Should().Be("Security.PolicyViolation");

        Encoding.UTF8.GetBytes("aada", shared.AsSpan(90, 4));
        var decOverlapAad = engine.Decrypt(shared.AsSpan(40, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(16, 16), shared.AsSpan(90, 4), shared.AsSpan(91, 4), out _);
        decOverlapAad.Error.Code.Should().Be("Security.PolicyViolation");

        var decPartialCipher = engine.Decrypt(shared.AsSpan(40, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(16, 16), "aad"u8, shared.AsSpan(41, 4), out _);
        decPartialCipher.Error.Code.Should().Be("Security.PolicyViolation");

        var inPlaceDec = engine.Decrypt(shared.AsSpan(40, 4), keyA, shared.AsSpan(0, 12), shared.AsSpan(16, 16), "aad"u8, shared.AsSpan(40, 4), out int inPlaceWritten);
        inPlaceDec.IsSuccess.Should().BeTrue();
        inPlaceWritten.Should().Be(4);
        Encoding.UTF8.GetString(shared.AsSpan(40, 4)).Should().Be("test");

        // PurgeCurrentThreadCache scrubs private ThreadHandleSlot Handle, ObservedEpoch, BlindedKey, Mask and disposes old handle
        var activeHandle = (AesGcm)handleProp.GetValue(slot)!;
        activeHandle.Should().NotBeNull();
        AesGcmAuthenticatedEncryptionEngine.PurgeCurrentThreadCache();
        handleProp.GetValue(slot).Should().BeNull();
        ((long)epochProp.GetValue(slot)!).Should().Be(0);
        ((byte[])blindedProp.GetValue(slot)!).Should().OnlyContain(b => b == 0);
        ((byte[])maskProp.GetValue(slot)!).Should().OnlyContain(b => b == 0);
        Assert.Throws<ObjectDisposedException>(() => activeHandle.Encrypt(shared.AsSpan(0, 12), "x"u8, shared.AsSpan(40, 1), shared.AsSpan(16, 16)));

        // Exact MaxRecommendedPayloadBytes (256 MiB) boundary checks (allowed; must NOT return PayloadTooLarge)
        int exactMaxLen = AesGcmAuthenticatedEncryptionEngine.MaxRecommendedPayloadBytes;
        byte[] maxRented = ArrayPool<byte>.Shared.Rent(exactMaxLen);
        try
        {
            Span<byte> exactSpan = maxRented.AsSpan(0, exactMaxLen);
            byte[] maxNonce = new byte[12];
            byte[] maxTag = new byte[16];
            var maxEncAlloc = engine.Encrypt(exactSpan, keyA);
            maxEncAlloc.IsSuccess.Should().BeTrue();
            var maxEnc = engine.Encrypt(exactSpan, keyA, maxNonce, exactSpan, maxTag);
            maxEnc.IsSuccess.Should().BeTrue();
            var maxDec = engine.Decrypt(exactSpan, keyA, maxNonce, maxTag, default, exactSpan, out int maxWritten);
            maxDec.IsSuccess.Should().BeTrue();
            maxWritten.Should().Be(exactMaxLen);
            var maxDecDec = engine.DecryptDecimal(new EncryptedData(maxRented.AsMemory(0, exactMaxLen), maxTag, maxNonce), keyA);
            maxDecDec.IsFailure.Should().BeTrue();
            maxDecDec.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(maxRented);
        }

        // Exact MaxRecommendedPayloadBytes in DecryptFromPackedBase64: 12 + 16 + 268,435,456 = 268,435,484 bytes (remainder 2 -> "=")
        int exactPackedChars = ((12 + 16 + exactMaxLen + 2) / 3) * 4;
        var maxPackedDec = engine.DecryptFromPackedBase64(new string('A', exactPackedChars - 1) + "=", keyA, "aad"u8);
        maxPackedDec.IsFailure.Should().BeTrue();
        maxPackedDec.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }
}
