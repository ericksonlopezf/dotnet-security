// Copyright © Erickson Lopez. MIT License.

using System;
using System.Buffers;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Cryptography.Passwords;
using EricksonLopez.Security.Cryptography.Randomness;
using Xunit;

namespace EricksonLopez.Security.Cryptography.Tests;

public sealed class Wave2CoverageCompletionTests
{
    [Fact]
    public void BoundedPasswordHasher_OptionsValidationHashingAndDisposal_BehavesAsExpected()
    {
        var inner = new Pbkdf2PasswordHasher(ConstantTimeComparer.Shared, new CryptographicRandomNumberGenerator(), 1_000);

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new BoundedPasswordHasher(inner, new BoundedPasswordHasherOptions { AcquireTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new BoundedPasswordHasher(inner, new BoundedPasswordHasherOptions { AcquireTimeout = TimeSpan.FromMilliseconds(-5) }));

        using var bounded = new BoundedPasswordHasher(inner);
        Assert.Equal(PasswordHashAlgorithm.Pbkdf2HmacSha512, bounded.Algorithm);

        string hashed = bounded.HashPassword("ValidPassword123!");
        Assert.False(bounded.NeedsRehash(hashed));
        Assert.True(bounded.NeedsRehash("invalid-hash"));
        Assert.Equal(PasswordVerificationResult.Success, bounded.VerifyPassword("ValidPassword123!", hashed));
        Assert.Equal(PasswordVerificationResult.Failed, bounded.VerifyPassword("WrongPassword!".AsSpan(), hashed));

        Assert.Throws<ArgumentNullException>(() => bounded.VerifyPassword(null!, hashed));

        bounded.Dispose();
        bounded.Dispose();
        Assert.Throws<ObjectDisposedException>(() => bounded.VerifyPassword("ValidPassword123!", hashed));
        Assert.Throws<ObjectDisposedException>(() => bounded.NeedsRehash(hashed));
    }

    [Fact]
    public async Task BoundedPasswordHasher_SaturatedConcurrencyAndOwnedInner_EnforcesTimeoutsAndDisposesInner()
    {
        using var gateEntered = new ManualResetEventSlim(false);
        using var releaseGate = new ManualResetEventSlim(false);
        var blockingInner = new BlockingDisposablePasswordHasher(gateEntered, releaseGate);
        var options = new BoundedPasswordHasherOptions
        {
            MaxConcurrency = 1,
            AcquireTimeout = TimeSpan.FromMilliseconds(25)
        };

        var bounded = new BoundedPasswordHasher(blockingInner, options, ownsInner: true);
        Task<string> backgroundTask = Task.Run(() => bounded.HashPassword("hold-slot".AsSpan()));
        Assert.True(gateEntered.Wait(TimeSpan.FromSeconds(5)));

        try
        {
            Assert.Throws<TimeoutException>(() => bounded.HashPassword("blocked".AsSpan()));
            await Assert.ThrowsAsync<TimeoutException>(async () =>
                await bounded.HashPasswordAsync("blocked", CancellationToken.None));
            Assert.Throws<TimeoutException>(() => bounded.VerifyPassword("blocked".AsSpan(), "stored-hash"));
            await Assert.ThrowsAsync<TimeoutException>(async () =>
                await bounded.VerifyPasswordAsync("blocked", "stored-hash", CancellationToken.None));
        }
        finally
        {
            releaseGate.Set();
        }

        string completed = await backgroundTask;
        Assert.Equal("hashed", completed);

        bounded.Dispose();
        Assert.True(blockingInner.Disposed);
    }

    [Fact]
    public void BoundedPasswordHasher_ConcurrentSlotAccessDuringDispose_HandlesRaceSafely()
    {
        var inner = new FastNoOpPasswordHasher();
        for (int i = 0; i < 1500; i++)
        {
            var bounded = new BoundedPasswordHasher(inner);
            using var start = new ManualResetEventSlim(false);
            Task[] workers = new Task[4];
            for (int w = 0; w < workers.Length; w++)
            {
                workers[w] = Task.Run(() =>
                {
                    start.Wait();
                    for (int spin = 0; spin < 32; spin++)
                    {
                        try
                        {
                            _ = bounded.AvailableSlots;
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }
                    }
                });
            }

            start.Set();
            Thread.SpinWait(64);
            bounded.Dispose();
            Task.WaitAll(workers);
        }
    }

    [Fact]
    public void HmacBlindIndexService_ValidationExactOverloadsAndLargeBuffers_BehavesAsExpected()
    {
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);

        Assert.Throws<ArgumentException>(() => new HmacBlindIndexService(masterKey, "   "));

        var service = new HmacBlindIndexService(masterKey);
        Assert.False(service.IsDisposed);

        Assert.Throws<ArgumentException>(() => service.ComputeExactBlindIndex("user@example.com", ""));
        Assert.Throws<ArgumentException>(() => service.ComputeExactBlindIndex("user@example.com", "   "));
        Assert.Equal(string.Empty, service.ComputeExactBlindIndex(null, "users.email"));
        Assert.Equal(string.Empty, service.ComputeExactBlindIndex("   ", "users.email"));

        string digestA = service.ComputeExactBlindIndex("user@example.com", "users.email");
        string digestB = service.ComputeExactBlindIndex("USER@example.com", "users.email");
        string digestOtherDomain = service.ComputeExactBlindIndex("user@example.com", "admins.email");

        Assert.Equal(64, digestA.Length);
        Assert.NotEqual(digestA, digestB);
        Assert.NotEqual(digestA, digestOtherDomain);

        // Exercise ArrayPool paths (> 256 UTF-8 bytes) for both domain subkey derivation and HMAC payload
        string largeDomain = new('d', 320);
        string largeValue = new('v', 320);
        string largeDigest1 = service.ComputeExactBlindIndex(largeValue, largeDomain);
        string largeDigest2 = service.ComputeBlindIndex(largeValue, largeDomain);

        Assert.Equal(64, largeDigest1.Length);
        Assert.Equal(64, largeDigest2.Length);

        service.Dispose();
        Assert.True(service.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => service.ComputeExactBlindIndex("user@example.com", "users.email"));
    }

    [Fact]
    public void PasswordNormalization_SurrogatesAndNonCharacters_HandlesEdgeCasesSafely()
    {
        Assert.True(PasswordNormalization.IsValidUtf16("Valid-\uD83D\uDE00-Emoji".AsSpan()));
        Assert.False(PasswordNormalization.IsValidUtf16(['a', '\uD83D']));
        Assert.False(PasswordNormalization.IsValidUtf16(['\uD83D', 'x']));
        Assert.False(PasswordNormalization.IsValidUtf16(['\uDE00', 'a']));

        Assert.True(PasswordNormalization.TryNormalizeToFormC("e\u0301".AsSpan(), out string? normalized));
        Assert.Equal("\u00E9", normalized);

        // Noncharacter U+FFFE passes UTF-16 surrogate checks and exercises NormalizationForm.FormC ArgumentException handling
        bool nonCharResult = PasswordNormalization.TryNormalizeToFormC("\uFFFE".AsSpan(), out string? nonCharNormalized);
        if (!nonCharResult)
        {
            Assert.Null(nonCharNormalized);
        }
    }

    [Fact]
    public void Pbkdf2PasswordHasher_InvalidUtf16Surrogates_RejectsInHashAndVerify()
    {
        var hasher = new Pbkdf2PasswordHasher(ConstantTimeComparer.Shared, new CryptographicRandomNumberGenerator(), 1_000);
        string validHash = hasher.HashPassword("ValidPassword123!".AsSpan());
        char[] invalidUtf16 = ['b', 'a', 'd', '\uD800'];

        Assert.Throws<ArgumentException>(() => hasher.HashPassword(invalidUtf16));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyPassword(invalidUtf16, validHash));
    }

    [Fact]
    public void ConstantTimeComparer_ByteStringLargeAndInvalidSurrogateInputs_ComparesInConstantTime()
    {
        var comparer = ConstantTimeComparer.Shared;

        Assert.True(comparer.FixedTimeEqualsSecure("abc"u8, "abc"u8));
        Assert.False(comparer.FixedTimeEqualsSecure("abc"u8, "abcd"u8));

        Assert.True(ConstantTimeComparer.Equals(null, null));
        Assert.False(ConstantTimeComparer.Equals(null, "secret"));
        Assert.False(ConstantTimeComparer.Equals("secret", null));
        Assert.True(ConstantTimeComparer.Equals("secret", "secret"));
        Assert.False(ConstantTimeComparer.Equals("secret", "different"));

        string largeA = new('k', 200);
        string largeB = new('k', 200);
        string largeC = new('m', 200);
        Assert.True(comparer.FixedTimeEqualsSecure(largeA.AsSpan(), largeB.AsSpan()));
        Assert.False(comparer.FixedTimeEqualsSecure(largeA.AsSpan(), largeC.AsSpan()));

        char[] invalid1 = ['p', '\uD800', 'q'];
        char[] invalid2 = ['p', '\uD800', 'q'];
        char[] invalid3 = ['p', '\uD801', 'q'];
        Assert.True(comparer.FixedTimeEqualsSecure(invalid1, invalid2));
        Assert.False(comparer.FixedTimeEqualsSecure(invalid1, invalid3));
    }

    [Fact]
    public void Argon2idPasswordHasher_MalformedPhcThrottleAndDisposal_EnforcesContract()
    {
        Assert.True(Argon2idPasswordHasher.IsMemoryHard);
        Assert.Equal("Argon2id (RFC 9106)", Argon2idPasswordHasher.SubstrateDescription);

        var hasher = new Argon2idPasswordHasher(
            memorySizeKb: 1024,
            iterations: 1,
            parallelism: 1,
            saltSizeBytes: 16,
            maxAllowedMemoryCost: 2048,
            maxConcurrency: 2);

        Assert.Equal(PasswordHashAlgorithm.Argon2id, hasher.Algorithm);
        Assert.Throws<ArgumentOutOfRangeException>(() => hasher.HashPassword(new string('p', 257).AsSpan()));

        string validHash = hasher.HashPassword("CorrectHorseBatteryStaple!".AsSpan());
        Assert.Equal(PasswordVerificationResult.Success, hasher.VerifyPassword("CorrectHorseBatteryStaple!".AsSpan(), validHash));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyPassword("WrongPassword!".AsSpan(), validHash));

        // Malformed PHC strings exercising parameter & base64 decoder branches
        Assert.True(hasher.NeedsRehash("$argon2id$v=18$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.True(hasher.NeedsRehash("$argon2id$v=19$invalid$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.True(hasher.NeedsRehash("$argon2id$v=19$m=1024,t=1,p=1$short$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=18$m=1024,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=999999,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=102a,t=1,p=1$c2FsdDEyMzQ1Njc4$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAA===$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAA=$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAAA$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=1$////////$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAAAAAAAB$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));
        Assert.Equal(
            PasswordVerificationResult.Failed,
            hasher.VerifyPassword("pw".AsSpan(), "$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAAAAAAAAB$aGFzaDEyMzQ1Njc4OTAxMjM0NTY"));

        hasher.Dispose();
        hasher.Dispose();
        Assert.Throws<ObjectDisposedException>(() => hasher.HashPassword("pw".AsSpan()));

        // Also dispose an instance that uses SharedThrottle (_ownsThrottle == false)
        var sharedThrottleHasher = new Argon2idPasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1, maxConcurrency: 0);
        sharedThrottleHasher.Dispose();
    }

    [Fact]
    public void AesGcmAuthenticatedEncryptionEngine_PackedSegmentsAndOverlapGuards_EnforcesValidation()
    {
        var engine = AesGcmAuthenticatedEncryptionEngine.Shared;
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] shortKey = [1, 2, 3];
        byte[] nonce = new byte[12];
        byte[] tag = new byte[16];
        string oversizedSegment = new('s', 70_000);

        Assert.Throws<ArgumentException>(() => AesGcmAuthenticatedEncryptionEngine.PackAssociatedData(ReadOnlySpan<string>.Empty));
        Assert.Throws<ArgumentException>(() => AesGcmAuthenticatedEncryptionEngine.PackAssociatedData(["ok", null!]));
        Assert.Throws<ArgumentException>(() => AesGcmAuthenticatedEncryptionEngine.PackAssociatedData(oversizedSegment));

        // TryPackSegments failure & success paths through public APIs
        var encPackedEmpty = engine.EncryptWithPackedAssociatedData("hello"u8, key, ReadOnlySpan<string>.Empty);
        Assert.True(encPackedEmpty.IsFailure);
        Assert.Equal("Security.AssociatedDataMismatch", encPackedEmpty.Error.Code);

        var encPackedNull = engine.EncryptWithPackedAssociatedData("hello"u8, key, ["seg", null!]);
        Assert.True(encPackedNull.IsFailure);
        Assert.Equal("Security.AssociatedDataMismatch", encPackedNull.Error.Code);

        var encPackedLarge = engine.EncryptWithPackedAssociatedData("hello"u8, key, oversizedSegment);
        Assert.True(encPackedLarge.IsFailure);
        Assert.Equal("Security.PayloadTooLarge", encPackedLarge.Error.Code);

        Span<byte> plainOut = stackalloc byte[16];
        var decPackedEmpty = engine.DecryptWithPackedAssociatedData("hello"u8, key, nonce, tag, plainOut, out _, ReadOnlySpan<string>.Empty);
        Assert.True(decPackedEmpty.IsFailure);
        Assert.Equal("Security.AssociatedDataMismatch", decPackedEmpty.Error.Code);

        var b64ShortKey = engine.EncryptToPackedBase64("secret", shortKey, "aad"u8);
        Assert.True(b64ShortKey.IsFailure);
        Assert.Equal("Security.InvalidKey", b64ShortKey.Error.Code);

        var b64SegFail = engine.EncryptToPackedBase64WithSegments("secret", key, ReadOnlySpan<string>.Empty);
        Assert.True(b64SegFail.IsFailure);
        Assert.Equal("Security.AssociatedDataMismatch", b64SegFail.Error.Code);

        var b64SegOk = engine.EncryptToPackedBase64WithSegments("secret-payload", key, "tenant-1", "users.ssn");
        Assert.True(b64SegOk.IsSuccess);

        var decB64SegFail = engine.DecryptFromPackedBase64WithSegments(b64SegOk.Value, key, ReadOnlySpan<string>.Empty);
        Assert.True(decB64SegFail.IsFailure);
        Assert.Equal("Security.AssociatedDataMismatch", decB64SegFail.Error.Code);

        var decB64SegOk = engine.DecryptFromPackedBase64WithSegments(b64SegOk.Value, key, "tenant-1", "users.ssn");
        Assert.True(decB64SegOk.IsSuccess);
        Assert.Equal("secret-payload", decB64SegOk.Value);

        Assert.Throws<CryptographicException>(() => engine.DecryptFromPackedBase64("%%%not-valid-base64%%%", key));

        var decEmptyB64 = engine.DecryptFromPackedBase64("   ", key, "aad"u8);
        Assert.True(decEmptyB64.IsFailure);
        Assert.Equal("Security.InvalidCiphertext", decEmptyB64.Error.Code);

        var decEmptyCtx = engine.DecryptFromPackedBase64(b64SegOk.Value, key, "   ");
        Assert.True(decEmptyCtx.IsFailure);
        Assert.Equal("Security.AssociatedDataMismatch", decEmptyCtx.Error.Code);

        // Buffer aliasing overlap checks (tag overlapping ciphertext, ciphertext overlapping associatedData)
        byte[] sharedBuffer = new byte[64];
        var tagOverlapsCipher = engine.Encrypt(
            "abcd"u8,
            key,
            sharedBuffer.AsSpan(0, 12),
            sharedBuffer.AsSpan(20, 4),
            sharedBuffer.AsSpan(22, 16),
            "aad"u8);
        Assert.True(tagOverlapsCipher.IsFailure);
        Assert.Equal("Security.PolicyViolation", tagOverlapsCipher.Error.Code);

        var cipherOverlapsAad = engine.Encrypt(
            "abcd"u8,
            key,
            sharedBuffer.AsSpan(0, 12),
            sharedBuffer.AsSpan(40, 4),
            sharedBuffer.AsSpan(12, 16),
            sharedBuffer.AsSpan(42, 4));
        Assert.True(cipherOverlapsAad.IsFailure);
        Assert.Equal("Security.PolicyViolation", cipherOverlapsAad.Error.Code);
    }

    [Fact]
    public void AesGcmAuthenticatedEncryptionEngine_OversizedPayloads_ReturnsPayloadTooLarge()
    {
        var engine = AesGcmAuthenticatedEncryptionEngine.Shared;
        byte[] key = RandomNumberGenerator.GetBytes(32);
        int oversizedLen = AesGcmAuthenticatedEncryptionEngine.MaxRecommendedPayloadBytes + 1;
        byte[] rented = ArrayPool<byte>.Shared.Rent(oversizedLen + 32);

        try
        {
            ReadOnlySpan<byte> oversizedSpan = rented.AsSpan(0, oversizedLen);
            byte[] nonce = new byte[12];
            byte[] tag = new byte[16];

            var enc1 = engine.Encrypt(oversizedSpan, key);
            Assert.True(enc1.IsFailure);
            Assert.Equal("Security.PayloadTooLarge", enc1.Error.Code);

            var enc2 = engine.Encrypt(oversizedSpan, key, nonce, rented.AsSpan(0, oversizedLen), tag);
            Assert.True(enc2.IsFailure);
            Assert.Equal("Security.PayloadTooLarge", enc2.Error.Code);

            var dec1 = engine.Decrypt(oversizedSpan, key, nonce, tag, default, Span<byte>.Empty, out _);
            Assert.True(dec1.IsFailure);
            Assert.Equal("Security.PayloadTooLarge", dec1.Error.Code);

            var decDecimal = engine.DecryptDecimal(new EncryptedData(rented.AsMemory(0, oversizedLen), tag, nonce), key);
            Assert.True(decDecimal.IsFailure);
            Assert.Equal("Security.PayloadTooLarge", decDecimal.Error.Code);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }

        // Packed Base64 payload exceeding MaxRecommendedPayloadBytes: (12 + 16 + 268,435,457) = 268,435,485 bytes = 357,913,980 Base64 chars
        int packedBytes = 12 + 16 + oversizedLen;
        int base64Chars = (packedBytes / 3) * 4;
        string oversizedBase64 = new('A', base64Chars);
        var decPacked = engine.DecryptFromPackedBase64(oversizedBase64, key, "aad"u8);
        Assert.True(decPacked.IsFailure);
        Assert.Equal("Security.PayloadTooLarge", decPacked.Error.Code);
    }

    private sealed class FastNoOpPasswordHasher : IPasswordHasher
    {
        public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Pbkdf2HmacSha512;

        public string HashPassword(ReadOnlySpan<char> password) => "hash";

        public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword) =>
            PasswordVerificationResult.Success;

        public bool NeedsRehash(string hashedPassword) => false;
    }

    private sealed class BlockingDisposablePasswordHasher(
        ManualResetEventSlim gateEntered,
        ManualResetEventSlim releaseGate) : IPasswordHasher, IDisposable
    {
        public bool Disposed { get; private set; }

        public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Argon2id;

        public string HashPassword(ReadOnlySpan<char> password)
        {
            gateEntered.Set();
            releaseGate.Wait(TimeSpan.FromSeconds(5));
            return "hashed";
        }

        public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword) =>
            PasswordVerificationResult.Success;

        public bool NeedsRehash(string hashedPassword) => false;

        public void Dispose() => Disposed = true;
    }
}
