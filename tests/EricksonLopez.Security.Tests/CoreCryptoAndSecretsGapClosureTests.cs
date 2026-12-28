// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Diagnostics;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Secrets;
using Microsoft.Extensions.Options;
using Xunit;

[Collection("SecurityDiagnosticsTelemetry")]
public sealed class CoreCryptoAndSecretsGapClosureTests
{
    private sealed class StaticKeyProvider : IEncryptionKeyProvider
    {
        private readonly byte[] _keyBytes;
        private readonly KeyIdentifier _keyId;
        private readonly KeyVersion _keyVersion;
        private readonly KeyPurpose _purpose;

        public StaticKeyProvider(byte[] keyBytes, string keyId = "key-a", int keyVersion = 1, KeyPurpose purpose = KeyPurpose.SecretProtection)
        {
            _keyBytes = keyBytes;
            _keyId = new KeyIdentifier(keyId);
            _keyVersion = new KeyVersion(keyVersion);
            _purpose = purpose;
        }

        public ValueTask<Result<CryptographicKey>> GetActiveEncryptionKeyAsync(
            KeyPurpose purpose = KeyPurpose.Encryption,
            CancellationToken cancellationToken = default)
        {
            var metadata = new KeyMetadata(
                _keyId,
                _keyVersion,
                _purpose,
                KeyStatus.Active,
                "AES-256-GCM",
                DateTimeOffset.UtcNow);
            return ValueTask.FromResult(Result<CryptographicKey>.Success(new CryptographicKey(metadata, SecretBuffer.FromSpan(_keyBytes))));
        }

        public ValueTask<Result<CryptographicKey>> GetDecryptionKeyAsync(
            KeyIdentifier keyId,
            KeyVersion version,
            CancellationToken cancellationToken = default)
        {
            var metadata = new KeyMetadata(
                keyId,
                version,
                _purpose,
                KeyStatus.Active,
                "AES-256-GCM",
                DateTimeOffset.UtcNow);
            return ValueTask.FromResult(Result<CryptographicKey>.Success(new CryptographicKey(metadata, SecretBuffer.FromSpan(_keyBytes))));
        }
    }

    private sealed class StubSecretStore : ISecretStore
    {
        public ValueTask<Result<Redacted<string>>> GetSecretAsync(string name, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<Redacted<string>>.Failure(Error.NotFound("Secret.NotFound", "Missing")));

        public ValueTask<Result> SetSecretAsync(string name, string secretValue, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success());

        public ValueTask<Result> DeleteSecretAsync(string name, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success());

        public ValueTask<Result<bool>> ExistsAsync(string name, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result<bool>.Success(false));
    }

    private sealed class TrackingDisposable : IDisposable
    {
        public int DisposeCount { get; private set; }
        public void Dispose() => DisposeCount++;
    }

    [Fact]
    public void AesGcmEncryptionEngine_CacheEvictionPurgeAndTelemetry_KillsAllObservableGaps()
    {
        var engine = AesGcmEncryptionEngine.Shared;
        var keyA = new byte[32];
        RandomNumberGenerator.Fill(keyA);
        var keyB = (byte[])keyA.Clone();
        keyB[0] ^= 0x55;
        keyB[1] ^= 0x55;

        var slotField = typeof(AesGcmEncryptionEngine).GetField("t_slot", BindingFlags.Static | BindingFlags.NonPublic)!;
        AesGcmEncryptionEngine.PurgeCurrentThreadCache();

        var activities = new List<Activity>();
        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => { lock (activities) { activities.Add(activity); } }
        };
        ActivitySource.AddActivityListener(activityListener);

        long encryptMetrics = 0;
        long decryptMetrics = 0;
        using var meterListener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == SecurityMeter.MeterName)
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            }
        };
        meterListener.SetMeasurementEventCallback<long>((instrument, measurement, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == SecurityActivitySource.TagAlgorithm && Equals(tag.Value, "aes-256-gcm"))
                {
                    if (instrument.Name == "security.encrypt.total") encryptMetrics += measurement;
                    if (instrument.Name == "security.decrypt.total") decryptMetrics += measurement;
                }
            }
        });
        meterListener.Start();

        var plaintext = "hello-aes-gcm"u8.ToArray();
        var enc1 = engine.Encrypt(plaintext, keyA, "aad"u8).Value;
        var slot = slotField.GetValue(null)!;
        var handleField = slot.GetType().GetField("Handle")!;
        var epochField = slot.GetType().GetField("ObservedEpoch")!;
        var blindedField = slot.GetType().GetField("BlindedKey")!;
        var maskField = slot.GetType().GetField("Mask")!;

        var handle1 = handleField.GetValue(slot);
        handle1.Should().NotBeNull();
        ((long)epochField.GetValue(slot)!).Should().Be(CryptographicKey.InvalidationEpoch);
        ((byte[])maskField.GetValue(slot)!).Should().Contain(b => b != 0);

        Span<byte> nonce = stackalloc byte[12];
        Span<byte> cipher = stackalloc byte[plaintext.Length];
        Span<byte> tag = stackalloc byte[16];
        engine.Encrypt(plaintext, keyA, nonce, cipher, tag, "aad"u8).IsSuccess.Should().BeTrue();
        var handle2 = handleField.GetValue(slot);
        ReferenceEquals(handle1, handle2).Should().BeTrue();

        var decOut = new byte[plaintext.Length];
        engine.Decrypt(cipher, keyA, nonce, tag, "aad"u8, decOut, out int written).IsSuccess.Should().BeTrue();
        written.Should().Be(plaintext.Length);
        decOut.Should().Equal(plaintext);

        // Two-byte equal XOR diff defeats `diff ^= ...` mutation
        var encB = engine.Encrypt(plaintext, keyB, "aad"u8).Value;
        var decB = new byte[plaintext.Length];
        engine.Decrypt(encB.Ciphertext.Span, keyB, encB.Nonce.Span, encB.Tag.Span, "aad"u8, decB, out _).IsSuccess.Should().BeTrue();
        decB.Should().Equal(plaintext);
        ReferenceEquals(handle1, handleField.GetValue(slot)).Should().BeFalse();

        // Bump epoch forces cache eviction even with same key
        var handleBeforeEpoch = handleField.GetValue(slot);
        CryptographicKey.BumpInvalidationEpoch();
        engine.Encrypt(plaintext, keyB, "aad"u8).IsSuccess.Should().BeTrue();
        ReferenceEquals(handleBeforeEpoch, handleField.GetValue(slot)).Should().BeFalse();

        // Purge clears handle, epoch, blinded key, and mask
        AesGcmEncryptionEngine.PurgeCurrentThreadCache();
        handleField.GetValue(slot).Should().BeNull();
        ((long)epochField.GetValue(slot)!).Should().Be(0);
        ((byte[])blindedField.GetValue(slot)!).Should().AllSatisfy(b => b.Should().Be(0));
        ((byte[])maskField.GetValue(slot)!).Should().AllSatisfy(b => b.Should().Be(0));

        // Overlap checks: in-place offset=0 succeeds; offset!=0 fails with exact error
        byte[] overlapBuf = new byte[64];
        plaintext.CopyTo(overlapBuf, 0);
        engine.Encrypt(overlapBuf.AsSpan(0, plaintext.Length), keyA, nonce, overlapBuf.AsSpan(0, plaintext.Length), tag, "aad"u8)
            .IsSuccess.Should().BeTrue();
        engine.Decrypt(overlapBuf.AsSpan(0, plaintext.Length), keyA, nonce, tag, "aad"u8, overlapBuf.AsSpan(0, plaintext.Length), out _)
            .IsSuccess.Should().BeTrue();

        var aliasEncErr = engine.Encrypt(overlapBuf.AsSpan(0, 10), keyA, nonce, overlapBuf.AsSpan(1, 10), tag, "aad"u8);
        aliasEncErr.IsFailure.Should().BeTrue();
        aliasEncErr.Error.Code.Should().Be("Security.PolicyViolation");
        aliasEncErr.Error.Message.Should().Be("Security policy 'AeadBufferAliasing' violation: Input and output buffers must not overlap unsafely.");

        var aliasDecErr = engine.Decrypt(overlapBuf.AsSpan(0, 10), keyA, nonce, tag, "aad"u8, overlapBuf.AsSpan(1, 10), out _);
        aliasDecErr.IsFailure.Should().BeTrue();
        aliasDecErr.Error.Code.Should().Be("Security.PolicyViolation");
        aliasDecErr.Error.Message.Should().Be("Security policy 'AeadBufferAliasing' violation: Plaintext destination buffer must not alias nonce, tag, associated data, or partially overlap ciphertext.");

        // Caller-visible zeroization on auth failure
        byte[] callerPlain = new byte[enc1.Ciphertext.Length];
        callerPlain.AsSpan().Fill(0xAA);
        byte[] badTag = enc1.Tag.ToArray();
        badTag[0] ^= 0xFF;
        engine.Decrypt(enc1.Ciphertext.Span, keyA, enc1.Nonce.Span, badTag, "aad"u8, callerPlain, out int badWritten).IsFailure.Should().BeTrue();
        badWritten.Should().Be(0);
        callerPlain.Should().AllSatisfy(b => b.Should().Be(0));

        encryptMetrics.Should().BeGreaterThanOrEqualTo(3);
        decryptMetrics.Should().BeGreaterThanOrEqualTo(2);
        activities.Should().Contain(a => a.OperationName == SecurityActivitySource.EncryptOperation);
        activities.Should().Contain(a => a.OperationName == SecurityActivitySource.DecryptOperation && Equals(a.GetTagItem(SecurityActivitySource.TagResult), "failure"));
    }

    [Fact]
    public void ChaCha20Poly1305EncryptionEngine_CacheOverlapTelemetryAndZeroMemory_KillsAllObservableGaps()
    {
        if (!ChaCha20Poly1305EncryptionEngine.IsSupported)
        {
            return;
        }

        var engine = ChaCha20Poly1305EncryptionEngine.Shared;
        var keyA = new byte[32];
        RandomNumberGenerator.Fill(keyA);
        var keyB = (byte[])keyA.Clone();
        keyB[0] ^= 0x3C;
        keyB[1] ^= 0x3C;

        var slotField = typeof(ChaCha20Poly1305EncryptionEngine).GetField("t_slot", BindingFlags.Static | BindingFlags.NonPublic)!;
        ChaCha20Poly1305EncryptionEngine.PurgeCurrentThreadCache();

        var activities = new List<Activity>();
        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => { lock (activities) { activities.Add(activity); } }
        };
        ActivitySource.AddActivityListener(activityListener);

        long encryptMetrics = 0;
        long decryptMetrics = 0;
        using var meterListener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == SecurityMeter.MeterName)
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            }
        };
        meterListener.SetMeasurementEventCallback<long>((instrument, measurement, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == SecurityActivitySource.TagAlgorithm && Equals(tag.Value, "chacha20-poly1305"))
                {
                    if (instrument.Name == "security.encrypt.total") encryptMetrics += measurement;
                    if (instrument.Name == "security.decrypt.total") decryptMetrics += measurement;
                }
            }
        });
        meterListener.Start();

        var plaintext = "hello-chacha20"u8.ToArray();
        var enc1 = engine.Encrypt(plaintext, keyA, "aad"u8).Value;
        var slot = slotField.GetValue(null)!;
        var handleField = slot.GetType().GetField("Handle")!;
        var epochField = slot.GetType().GetField("ObservedEpoch")!;
        var blindedField = slot.GetType().GetField("BlindedKey")!;
        var maskField = slot.GetType().GetField("Mask")!;

        var handle1 = handleField.GetValue(slot);
        handle1.Should().NotBeNull();
        ((long)epochField.GetValue(slot)!).Should().Be(CryptographicKey.InvalidationEpoch);
        ((byte[])maskField.GetValue(slot)!).Should().Contain(b => b != 0);

        Span<byte> nonce = stackalloc byte[12];
        Span<byte> cipher = stackalloc byte[plaintext.Length];
        Span<byte> tag = stackalloc byte[16];
        engine.Encrypt(plaintext, keyA, nonce, cipher, tag, "aad"u8).IsSuccess.Should().BeTrue();
        ReferenceEquals(handle1, handleField.GetValue(slot)).Should().BeTrue();

        var decOut = new byte[plaintext.Length];
        engine.Decrypt(cipher, keyA, nonce, tag, "aad"u8, decOut, out _).IsSuccess.Should().BeTrue();
        decOut.Should().Equal(plaintext);

        // Two-byte equal XOR diff
        var encB = engine.Encrypt(plaintext, keyB, "aad"u8).Value;
        var decB = new byte[plaintext.Length];
        engine.Decrypt(encB.Ciphertext.Span, keyB, encB.Nonce.Span, encB.Tag.Span, "aad"u8, decB, out _).IsSuccess.Should().BeTrue();
        decB.Should().Equal(plaintext);
        ReferenceEquals(handle1, handleField.GetValue(slot)).Should().BeFalse();

        // Epoch eviction
        var handleBeforeEpoch = handleField.GetValue(slot);
        CryptographicKey.BumpInvalidationEpoch();
        engine.Encrypt(plaintext, keyB, "aad"u8).IsSuccess.Should().BeTrue();
        ReferenceEquals(handleBeforeEpoch, handleField.GetValue(slot)).Should().BeFalse();

        ChaCha20Poly1305EncryptionEngine.PurgeCurrentThreadCache();
        handleField.GetValue(slot).Should().BeNull();
        ((long)epochField.GetValue(slot)!).Should().Be(0);
        ((byte[])blindedField.GetValue(slot)!).Should().AllSatisfy(b => b.Should().Be(0));
        ((byte[])maskField.GetValue(slot)!).Should().AllSatisfy(b => b.Should().Be(0));

        // Exhaustive individual buffer overlap pairs for ChaCha20Poly1305
        byte[] shared = new byte[64];
        // nonce overlaps tag
        engine.Encrypt(new byte[8], keyA, shared.AsSpan(0, 12), new byte[8], shared.AsSpan(0, 16), default).Error.Message.Should().Contain("AeadBufferAliasing");
        // nonce overlaps cipher
        engine.Encrypt(new byte[8], keyA, shared.AsSpan(0, 12), shared.AsSpan(0, 8), new byte[16], default).Error.Message.Should().Contain("AeadBufferAliasing");
        // nonce overlaps plaintext
        engine.Encrypt(shared.AsSpan(0, 8), keyA, shared.AsSpan(0, 12), new byte[8], new byte[16], default).Error.Message.Should().Contain("AeadBufferAliasing");
        // nonce overlaps aad
        engine.Encrypt(new byte[8], keyA, shared.AsSpan(0, 12), new byte[8], new byte[16], shared.AsSpan(0, 4)).Error.Message.Should().Contain("AeadBufferAliasing");
        // tag overlaps cipher
        engine.Encrypt(new byte[8], keyA, new byte[12], shared.AsSpan(0, 8), shared.AsSpan(0, 16), default).Error.Message.Should().Contain("AeadBufferAliasing");
        // tag overlaps plaintext
        engine.Encrypt(shared.AsSpan(0, 8), keyA, new byte[12], new byte[8], shared.AsSpan(0, 16), default).Error.Message.Should().Contain("AeadBufferAliasing");
        // tag overlaps aad
        engine.Encrypt(new byte[8], keyA, new byte[12], new byte[8], shared.AsSpan(0, 16), shared.AsSpan(0, 4)).Error.Message.Should().Contain("AeadBufferAliasing");
        // cipher overlaps aad
        engine.Encrypt(new byte[8], keyA, new byte[12], shared.AsSpan(0, 8), new byte[16], shared.AsSpan(0, 4)).Error.Message.Should().Contain("AeadBufferAliasing");
        // partial overlap plaintext/cipher (offset != 0)
        var aliasEnc = engine.Encrypt(shared.AsSpan(0, 8), keyA, new byte[12], shared.AsSpan(1, 8), new byte[16], default);
        aliasEnc.IsFailure.Should().BeTrue();
        aliasEnc.Error.Code.Should().Be("Security.PolicyViolation");
        aliasEnc.Error.Message.Should().Be("Security policy 'AeadBufferAliasing' violation: Input and output buffers must not overlap unsafely.");
        // in-place (offset == 0) allowed
        plaintext.CopyTo(shared, 0);
        engine.Encrypt(shared.AsSpan(0, plaintext.Length), keyA, nonce, shared.AsSpan(0, plaintext.Length), tag, "aad"u8).IsSuccess.Should().BeTrue();
        engine.Decrypt(shared.AsSpan(0, plaintext.Length), keyA, nonce, tag, "aad"u8, shared.AsSpan(0, plaintext.Length), out _).IsSuccess.Should().BeTrue();
        // decrypt partial overlap rejected
        var aliasDec = engine.Decrypt(shared.AsSpan(0, 8), keyA, new byte[12], new byte[16], default, shared.AsSpan(1, 8), out _);
        aliasDec.IsFailure.Should().BeTrue();
        aliasDec.Error.Code.Should().Be("Security.PolicyViolation");
        aliasDec.Error.Message.Should().Be("Security policy 'AeadBufferAliasing' violation: Plaintext destination buffer must not alias nonce, tag, associated data, or partially overlap ciphertext.");

        // Caller-visible zeroization on decrypt auth failure
        byte[] callerPlain = new byte[enc1.Ciphertext.Length];
        callerPlain.AsSpan().Fill(0xAA);
        byte[] badTag = enc1.Tag.ToArray();
        badTag[0] ^= 0xFF;
        engine.Decrypt(enc1.Ciphertext.Span, keyA, enc1.Nonce.Span, badTag, "aad"u8, callerPlain, out _).IsFailure.Should().BeTrue();
        callerPlain.Should().AllSatisfy(b => b.Should().Be(0));

        activityListener.Dispose();
        meterListener.Dispose();
        Activity[] activitySnapshot;
        lock (activities)
        {
            activitySnapshot = [.. activities];
        }

        encryptMetrics.Should().BeGreaterThanOrEqualTo(3);
        decryptMetrics.Should().BeGreaterThanOrEqualTo(2);
        activitySnapshot.Should().Contain(a => a.OperationName == SecurityActivitySource.EncryptOperation && Equals(a.GetTagItem(SecurityActivitySource.TagAlgorithm), "chacha20-poly1305"));
        activitySnapshot.Should().Contain(a => a.OperationName == SecurityActivitySource.DecryptOperation && Equals(a.GetTagItem(SecurityActivitySource.TagAlgorithm), "chacha20-poly1305") && Equals(a.GetTagItem(SecurityActivitySource.TagResult), "failure"));
    }

    [Fact]
    public void HkdfAesGcmEncryptionEngine_StrictAadAliasingZeroLengthAndZeroMemory_KillsGaps()
    {
        var strict = new HkdfAesGcmEncryptionEngine(requireAssociatedData: true);
        strict.RequireAssociatedData.Should().BeTrue();

        var key = new byte[32];
        RandomNumberGenerator.Fill(key);

        strict.Encrypt("hi"u8, key, ReadOnlySpan<byte>.Empty).IsFailure.Should().BeTrue();

        var engine = HkdfAesGcmEncryptionEngine.Shared;
        // Empty plaintext exact 28-byte packed payload round-trip vs 27-byte truncated payload
        var packedEmpty = engine.EncryptWithAssociatedData(ReadOnlySpan<byte>.Empty, key, "aad"u8);
        packedEmpty.IsSuccess.Should().BeTrue();
        packedEmpty.Value.Length.Should().Be(28);
        var unpackedEmpty = engine.DecryptWithAssociatedData(packedEmpty.Value, key, "aad"u8);
        unpackedEmpty.IsSuccess.Should().BeTrue();
        unpackedEmpty.Value.Length.Should().Be(0);
        engine.DecryptWithAssociatedData(packedEmpty.Value.AsSpan(0, 27), key, "aad"u8).IsFailure.Should().BeTrue();

        var emptyStrErr = engine.EncryptStringWithAssociatedData("", key, "aad"u8);
        emptyStrErr.IsFailure.Should().BeTrue();
        emptyStrErr.Error.Code.Should().Be("Security.PolicyViolation");
        emptyStrErr.Error.Message.Should().Be("Security policy 'HkdfAesGcm.Plaintext' violation: Plaintext string cannot be null or empty.");

        byte[] shared = new byte[64];
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> tag = stackalloc byte[16];
        "hkdf"u8.CopyTo(shared);
        engine.Encrypt(shared.AsSpan(0, 4), key, nonce, shared.AsSpan(0, 4), tag, "aad"u8).IsSuccess.Should().BeTrue();
        engine.Decrypt(shared.AsSpan(0, 4), key, nonce, tag, "aad"u8, shared.AsSpan(0, 4), out _).IsSuccess.Should().BeTrue();

        var aliasEnc = engine.Encrypt(shared.AsSpan(0, 4), key, nonce, shared.AsSpan(1, 4), tag, "aad"u8);
        aliasEnc.IsFailure.Should().BeTrue();
        aliasEnc.Error.Code.Should().Be("Security.PolicyViolation");
        aliasEnc.Error.Message.Should().Be("Security policy 'AeadBufferAliasing' violation: Input and output buffers must not overlap unsafely.");

        var aliasDec = engine.Decrypt(shared.AsSpan(0, 4), key, nonce, tag, "aad"u8, shared.AsSpan(1, 4), out _);
        aliasDec.IsFailure.Should().BeTrue();
        aliasDec.Error.Code.Should().Be("Security.PolicyViolation");
        aliasDec.Error.Message.Should().Be("Security policy 'AeadBufferAliasing' violation: Plaintext destination buffer must not alias nonce, tag, associated data, or partially overlap ciphertext.");

        byte[] badTag = tag.ToArray();
        badTag[0] ^= 0xFF;
        byte[] callerPlain = new byte[4];
        callerPlain.AsSpan().Fill(0xAA);
        engine.Decrypt(shared.AsSpan(0, 4), key, nonce, badTag, "aad"u8, callerPlain, out _).IsFailure.Should().BeTrue();
        callerPlain.Should().AllSatisfy(b => b.Should().Be(0));
    }

    [Fact]
    public async Task LargePayloadExactBoundaries_AllCryptoAndProtectorEngines_EnforceExactLimits()
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);

        // Allocate once at 256 MiB + 28 bytes so exact 256 MiB / 64 MiB boundaries are verified cleanly without multiple huge arrays
        const int aeadMax = 256 * 1024 * 1024;
        const int envMax = 64 * 1024 * 1024;
        byte[] buffer = new byte[aeadMax + 28];
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> tag = stackalloc byte[16];

        // 1. AesGcm exact 256 MiB vs 256 MiB + 1
        AesGcmEncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax + 1), key).IsFailure.Should().BeTrue();
        AesGcmEncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax + 1), key, nonce, buffer.AsSpan(0, aeadMax + 1), tag).IsFailure.Should().BeTrue();
        AesGcmEncryptionEngine.Shared.Decrypt(buffer.AsSpan(0, aeadMax + 1), key, nonce, tag, default, buffer.AsSpan(0, aeadMax + 1), out _).IsFailure.Should().BeTrue();

        AesGcmEncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax), key, nonce, buffer.AsSpan(0, aeadMax), tag, "aad"u8).IsSuccess.Should().BeTrue();
        AesGcmEncryptionEngine.Shared.Decrypt(buffer.AsSpan(0, aeadMax), key, nonce, tag, "aad"u8, buffer.AsSpan(0, aeadMax), out _).IsSuccess.Should().BeTrue();

        // 2. ChaCha20 exact 256 MiB vs 256 MiB + 1
        if (ChaCha20Poly1305EncryptionEngine.IsSupported)
        {
            ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax + 1), key).IsFailure.Should().BeTrue();
            ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax + 1), key, nonce, buffer.AsSpan(0, aeadMax + 1), tag).IsFailure.Should().BeTrue();
            ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(buffer.AsSpan(0, aeadMax + 1), key, nonce, tag, default, buffer.AsSpan(0, aeadMax + 1), out _).IsFailure.Should().BeTrue();

            ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax), key, nonce, buffer.AsSpan(0, aeadMax), tag, "aad"u8).IsSuccess.Should().BeTrue();
            ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(buffer.AsSpan(0, aeadMax), key, nonce, tag, "aad"u8, buffer.AsSpan(0, aeadMax), out _).IsSuccess.Should().BeTrue();
        }

        // 3. HkdfAesGcm exact 256 MiB vs 256 MiB + 1 (and packed 28 + 256 MiB)
        HkdfAesGcmEncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax + 1), key).IsFailure.Should().BeTrue();
        HkdfAesGcmEncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax + 1), key, nonce, buffer.AsSpan(0, aeadMax + 1), tag).IsFailure.Should().BeTrue();
        HkdfAesGcmEncryptionEngine.Shared.Decrypt(buffer.AsSpan(0, aeadMax + 1), key, nonce, tag, default, buffer.AsSpan(0, aeadMax + 1), out _).IsFailure.Should().BeTrue();
        HkdfAesGcmEncryptionEngine.Shared.EncryptWithAssociatedData(buffer.AsSpan(0, aeadMax + 1), key, "aad"u8).IsFailure.Should().BeTrue();
        HkdfAesGcmEncryptionEngine.Shared.DecryptWithAssociatedData(buffer.AsSpan(0, aeadMax + 28), key, "aad"u8).IsFailure.Should().BeTrue();

        HkdfAesGcmEncryptionEngine.Shared.Encrypt(buffer.AsSpan(0, aeadMax), key, nonce, buffer.AsSpan(0, aeadMax), tag, "aad"u8).IsSuccess.Should().BeTrue();
        HkdfAesGcmEncryptionEngine.Shared.Decrypt(buffer.AsSpan(0, aeadMax), key, nonce, tag, "aad"u8, buffer.AsSpan(0, aeadMax), out _).IsSuccess.Should().BeTrue();

        // 4. BinarySecurityEnvelopeSerializer & AesGcmSecretProtector & VersionedAesGcmSecretProtector exact 64 MiB + 64 KiB AAD
        var maxAadBytes = new byte[BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes];
        var tooLargeAadBytes = new byte[BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes + 1];
        var envSerializer = BinarySecurityEnvelopeSerializer.Shared;
        var exactEnv = new SecurityEnvelope(
            SecurityEnvelope.CurrentFormatVersion,
            AeadAlgorithm.Aes256Gcm,
            new KeyIdentifier("kid"),
            new KeyVersion(1),
            new byte[12],
            new byte[16],
            buffer.AsMemory(0, envMax),
            maxAadBytes);
        var serializedExact = envSerializer.Serialize(exactEnv);
        serializedExact.Length.Should().BeGreaterThan(envMax);
        envSerializer.TrySerialize(exactEnv, serializedExact, out int exactWritten).Should().BeTrue();
        exactWritten.Should().Be(serializedExact.Length);
        envSerializer.Deserialize(serializedExact).IsSuccess.Should().BeTrue();

        var overCipherEnv = exactEnv with { Ciphertext = buffer.AsMemory(0, envMax + 1) };
        Action actOverCipher = () => envSerializer.Serialize(overCipherEnv);
        actOverCipher.Should().Throw<InvalidOperationException>();
        envSerializer.TrySerialize(overCipherEnv, serializedExact, out _).Should().BeFalse();
        var overAadEnv = exactEnv with { Ciphertext = ReadOnlyMemory<byte>.Empty, AssociatedData = tooLargeAadBytes };
        Action actOverAad = () => envSerializer.Serialize(overAadEnv);
        actOverAad.Should().Throw<InvalidOperationException>();
        envSerializer.TrySerialize(overAadEnv, serializedExact, out _).Should().BeFalse();

        var protector = new AesGcmSecretProtector(new StaticKeyProvider(key));
        (await protector.ProtectAsync(buffer.AsMemory(0, envMax + 1))).IsFailure.Should().BeTrue();
        (await protector.ProtectAsync(ReadOnlyMemory<byte>.Empty, expectedAssociatedData: AuthenticatedContext.FromBytes(tooLargeAadBytes))).IsFailure.Should().BeTrue();
        protector.Protect(buffer.AsSpan(0, envMax + 1)).IsFailure.Should().BeTrue();
        protector.Protect(ReadOnlySpan<byte>.Empty, expectedAssociatedData: AuthenticatedContext.FromBytes(tooLargeAadBytes)).IsFailure.Should().BeTrue();

        (await protector.ProtectAsync(buffer.AsMemory(0, envMax), expectedAssociatedData: AuthenticatedContext.FromBytes(maxAadBytes))).IsSuccess.Should().BeTrue();
        protector.Protect(buffer.AsSpan(0, envMax), expectedAssociatedData: AuthenticatedContext.FromBytes(maxAadBytes)).IsSuccess.Should().BeTrue();

        var versionedOpts = new VersionedSecretProtectorOptions { RequireAssociatedData = false };
        versionedOpts.MasterKeys[65535] = key;
        using var versioned = new VersionedAesGcmSecretProtector(versionedOpts);
        versioned.ProtectToBytes(buffer.AsSpan(0, envMax + 1), "purpose", ReadOnlySpan<byte>.Empty).IsFailure.Should().BeTrue();
        var protected64 = versioned.ProtectToBytes(buffer.AsSpan(0, envMax), "purpose", ReadOnlySpan<byte>.Empty);
        protected64.IsSuccess.Should().BeTrue();
        versioned.UnprotectFromBytes(protected64.Value, "purpose", ReadOnlySpan<byte>.Empty).Value.Length.Should().Be(envMax);
        // CipherLen + 31 > envMax + 31 rejected on unprotect too
        byte[] dummyLargePayload = buffer[..(envMax + 3 + 12 + 16 + 1)];
        dummyLargePayload[0] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(dummyLargePayload.AsSpan(1, 2), 65535);
        versioned.UnprotectFromBytes(dummyLargePayload, "purpose", ReadOnlySpan<byte>.Empty).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void BinarySecurityEnvelopeSerializer_EdgeBoundariesAndKeyIdValidation_KillsGaps()
    {
        var serializer = BinarySecurityEnvelopeSerializer.Shared;

        // Default KeyIdentifier empty throws InvalidOperationException on Serialize
        var emptyKidEnv = new SecurityEnvelope(1, AeadAlgorithm.Aes256Gcm, default, new KeyVersion(1), new byte[12], new byte[16], ReadOnlyMemory<byte>.Empty);
        Action actEmptyKid = () => serializer.Serialize(emptyKidEnv);
        actEmptyKid.Should().Throw<InvalidOperationException>().WithMessage("*KeyId cannot be empty*");

        // Zero-length AAD and zero-length ciphertext round-trip
        var emptyEnv = new SecurityEnvelope(1, AeadAlgorithm.Aes256Gcm, new KeyIdentifier("k1"), new KeyVersion(1), new byte[12], new byte[16], ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty);
        var rawEmpty = serializer.Serialize(emptyEnv);
        var parsedEmpty = serializer.Deserialize(rawEmpty);
        parsedEmpty.IsSuccess.Should().BeTrue();
        parsedEmpty.Value.AssociatedData.Length.Should().Be(0);
        parsedEmpty.Value.Ciphertext.Length.Should().Be(0);
        // TrySerialize nonce/tag validation
        serializer.TrySerialize(emptyEnv with { Nonce = new byte[11] }, new byte[256], out _).Should().BeFalse();
        serializer.TrySerialize(emptyEnv with { Tag = new byte[15] }, new byte[256], out _).Should().BeFalse();

        // Max KeyId 65535 bytes valid vs invalid KeyId characters in serialized header
        static byte[] BuildRawEnvelope(byte[] kidBytes, int aadLen = 0, int cipherLen = 0)
        {
            byte[] buf = new byte[1 + 1 + 2 + kidBytes.Length + 4 + 12 + 16 + 4 + aadLen + 4 + cipherLen];
            int o = 0;
            buf[o++] = 1;
            buf[o++] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(o, 2), (ushort)kidBytes.Length); o += 2;
            kidBytes.CopyTo(buf.AsSpan(o)); o += kidBytes.Length;
            BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(o, 4), 1); o += 4;
            o += 12;
            o += 16;
            BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(o, 4), aadLen); o += 4 + aadLen;
            BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(o, 4), cipherLen);
            return buf;
        }

        // Exact 0x20 space inside KeyId allowed; whitespace-only rejected; control/0x7F/slash/backslash/U+FFFD rejected; invalid UTF-8 rejected
        serializer.Deserialize(BuildRawEnvelope("key 1"u8.ToArray())).IsSuccess.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope("   "u8.ToArray())).IsFailure.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope([(byte)'a', 0x1F, (byte)'b'])).IsFailure.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope([(byte)'a', 0x7F, (byte)'b'])).IsFailure.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope("a/b"u8.ToArray())).IsFailure.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope("a\\b"u8.ToArray())).IsFailure.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope(Encoding.UTF8.GetBytes("a\uFFFDb"))).IsFailure.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope([0xFF, 0xFE])).IsFailure.Should().BeTrue();

        // Exact 65536 AAD vs 65537 AAD in serialized bytes
        serializer.Deserialize(BuildRawEnvelope("k"u8.ToArray(), BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes)).IsSuccess.Should().BeTrue();
        serializer.Deserialize(BuildRawEnvelope("k"u8.ToArray(), BinarySecurityEnvelopeSerializer.MaxAssociatedDataBytes + 1)).IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task AesGcmSecretProtector_ZeroByteV1V2HeaderAadAndWireVerification_KillsAllGaps()
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);
        var provider = new StaticKeyProvider(key, "kid-v2", 7);
        var protector = new AesGcmSecretProtector(provider);

        // Zero-byte secret -> UnprotectToSecretBufferAsync returns SecretBuffer.Empty
        var protectedZero = await protector.ProtectAsync(ReadOnlyMemory<byte>.Empty, KeyPurpose.SecretProtection, AuthenticatedContext.Empty);
        protectedZero.IsSuccess.Should().BeTrue();
        var zeroBuf = await protector.UnprotectToSecretBufferAsync(protectedZero.Value, AuthenticatedContext.Empty);
        zeroBuf.IsSuccess.Should().BeTrue();
        zeroBuf.Value.Length.Should().Be(0);
        ReferenceEquals(zeroBuf.Value, SecretBuffer.Empty).Should().BeTrue();
        zeroBuf.Value.Dispose();

        // Verify v2 wire header AAD exact binary layout ("EL.ENV.V2" frame) via raw AesGcm decryption
        var aad = AuthenticatedContext.FromBytes("ctx-v2"u8);
        var payload = "v2-secret"u8.ToArray();
        var protectedV2 = protector.Protect(payload, KeyPurpose.SecretProtection, aad).Value;
        var envV2 = BinarySecurityEnvelopeSerializer.Shared.Deserialize(protectedV2).Value;
        envV2.FormatVersion.Should().Be(AesGcmSecretProtector.HeaderAuthenticatedFormatVersion);

        byte[] kidBytes = Encoding.UTF8.GetBytes(envV2.KeyId.Value);
        byte[] aadBytes = aad.Span.ToArray();
        byte[] expectedFrame = new byte[9 + 1 + 1 + 4 + kidBytes.Length + 4 + 4 + aadBytes.Length];
        int o = 0;
        "EL.ENV.V2"u8.CopyTo(expectedFrame.AsSpan(o)); o += 9;
        expectedFrame[o++] = envV2.FormatVersion;
        expectedFrame[o++] = (byte)envV2.Algorithm;
        BinaryPrimitives.WriteInt32LittleEndian(expectedFrame.AsSpan(o, 4), kidBytes.Length); o += 4;
        kidBytes.CopyTo(expectedFrame.AsSpan(o)); o += kidBytes.Length;
        BinaryPrimitives.WriteInt32LittleEndian(expectedFrame.AsSpan(o, 4), envV2.KeyVersion.Value); o += 4;
        BinaryPrimitives.WriteInt32LittleEndian(expectedFrame.AsSpan(o, 4), aadBytes.Length); o += 4;
        aadBytes.CopyTo(expectedFrame.AsSpan(o));

        byte[] rawPlain = new byte[envV2.Ciphertext.Length];
        using (var rawAes = new AesGcm(key, 16))
        {
            rawAes.Decrypt(envV2.Nonce.Span, envV2.Ciphertext.Span, envV2.Tag.Span, rawPlain, expectedFrame);
        }
        rawPlain.Should().Equal(payload);

        // V2 with empty caller AAD
        var protectedV2EmptyAad = protector.Protect(payload, KeyPurpose.SecretProtection, AuthenticatedContext.Empty).Value;
        protector.Unprotect(protectedV2EmptyAad, AuthenticatedContext.Empty).Value.Should().Equal(payload);

        // Tamper KeyId in V2 envelope with StaticKeyProvider (which ignores KeyId mismatch) -> composite AAD check fails tag!
        var tamperedKidEnv = envV2 with { KeyId = new KeyIdentifier("kid-vX") };
        var tamperedKidBytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(tamperedKidEnv);
        protector.Unprotect(tamperedKidBytes, aad).IsFailure.Should().BeTrue();
        (await protector.UnprotectAsync(tamperedKidBytes, aad)).IsFailure.Should().BeTrue();

        // Tamper KeyVersion in V2 envelope
        var tamperedVerEnv = envV2 with { KeyVersion = new KeyVersion(99) };
        var tamperedVerBytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(tamperedVerEnv);
        protector.Unprotect(tamperedVerBytes, aad).IsFailure.Should().BeTrue();

        // Legacy V1 envelope (both empty and non-empty AAD)
        byte[] v1Nonce = new byte[12];
        RandomNumberGenerator.Fill(v1Nonce);
        byte[] v1Cipher = new byte[payload.Length];
        byte[] v1Tag = new byte[16];
        using (var aes = new AesGcm(key, 16))
        {
            aes.Encrypt(v1Nonce, payload, v1Cipher, v1Tag, aadBytes);
        }
        var v1BytesWithAad = BinarySecurityEnvelopeSerializer.Shared.Serialize(
            new SecurityEnvelope(1, AeadAlgorithm.Aes256Gcm, new KeyIdentifier("kid-v2"), new KeyVersion(7), v1Nonce, v1Tag, v1Cipher, aadBytes));
        protector.Unprotect(v1BytesWithAad, aad).Value.Should().Equal(payload);

        using (var aes = new AesGcm(key, 16))
        {
            aes.Encrypt(v1Nonce, payload, v1Cipher, v1Tag, ReadOnlySpan<byte>.Empty);
        }
        var v1BytesNoAad = BinarySecurityEnvelopeSerializer.Shared.Serialize(
            new SecurityEnvelope(1, AeadAlgorithm.Aes256Gcm, new KeyIdentifier("kid-v2"), new KeyVersion(7), v1Nonce, v1Tag, v1Cipher, ReadOnlyMemory<byte>.Empty));
        protector.Unprotect(v1BytesNoAad, AuthenticatedContext.Empty).Value.Should().Equal(payload);

        // Wrong purpose, wrong algorithm in envelope, and wrong key metadata purpose
        (await protector.ProtectAsync(payload, KeyPurpose.Signing)).Error.Code.Should().Be("Security.KeyPurposeMismatch");
        protector.Protect(payload, KeyPurpose.Signing).Error.Code.Should().Be("Security.KeyPurposeMismatch");
        var wrongAlgBytes = BinarySecurityEnvelopeSerializer.Shared.Serialize(
            new SecurityEnvelope(2, AeadAlgorithm.ChaCha20Poly1305, new KeyIdentifier("kid-v2"), new KeyVersion(7), v1Nonce, v1Tag, v1Cipher, ReadOnlyMemory<byte>.Empty));
        (await protector.UnprotectAsync(wrongAlgBytes)).Error.Code.Should().Be("Security.UnsupportedAlgorithm");
        (await protector.UnprotectToSecretBufferAsync(wrongAlgBytes)).Error.Code.Should().Be("Security.UnsupportedAlgorithm");

        var signingProtector = new AesGcmSecretProtector(new StaticKeyProvider(key, "kid-s", 1, KeyPurpose.Signing));
        (await signingProtector.UnprotectAsync(protectedV2, aad)).Error.Code.Should().Be("Security.KeyPurposeMismatch");
        (await signingProtector.UnprotectToSecretBufferAsync(protectedV2, aad)).Error.Code.Should().Be("Security.KeyPurposeMismatch");
        signingProtector.Unprotect(protectedV2, aad).Error.Code.Should().Be("Security.KeyPurposeMismatch");
    }

    [Fact]
    public void CanonicalBase64Url_StrictRfc4648AndBitShifts_KillsGaps()
    {
        // Multi-byte bit shift round-trips across all length mod 4 values (0, 2 remainder, 1 remainder)
        byte[][] samples =
        [
            [0xFF, 0xFE, 0xFD],
            [0xFF, 0xFE, 0xFD, 0xFC],
            [0xFF, 0xFE, 0xFD, 0xFC, 0xFB],
            [0x80, 0x7F, 0x01, 0xFE, 0xDC, 0xBA]
        ];
        foreach (var sample in samples)
        {
            string encoded = CanonicalBase64Url.Encode(sample);
            CanonicalBase64Url.DecodeStrict(encoded).Should().Equal(sample);
        }

        // Invalid length (mod == 1)
        Action actLen = () => CanonicalBase64Url.DecodeStrict("A");
        actLen.Should().Throw<FormatException>().WithMessage("Invalid Base64Url character length.");

        // Non-alphabet chars
        Action actChar = () => CanonicalBase64Url.DecodeStrict("AA+A");
        actChar.Should().Throw<FormatException>().WithMessage("Input contains characters outside the strict RFC 4648 §5 Base64Url alphabet.");

        // Non-canonical trailing bits:
        // mod == 2: 'E' = 4 (0b000100) -> 4 & 0x0F != 0 throws, whereas mutated 4 & 0x03 == 0 would fail to throw!
        Action actMod2 = () => CanonicalBase64Url.DecodeStrict("AE");
        actMod2.Should().Throw<FormatException>().WithMessage("Base64Url payload contains non-canonical RFC 4648 §3.5 trailing padding bits.");

        // mod == 3: 'B' = 1 (0b000001) -> 1 & 0x03 != 0 throws
        Action actMod3 = () => CanonicalBase64Url.DecodeStrict("AAB");
        actMod3.Should().Throw<FormatException>().WithMessage("Base64Url payload contains non-canonical RFC 4648 §3.5 trailing padding bits.");
    }

    [Fact]
    public async Task CompositeSecretResolver_RawDisabledAndUnsupportedSchemes_AssertsExactErrors()
    {
        var resolver = new CompositeSecretResolver(new StubSecretStore(), allowRawSecrets: false);

        var rawResult = await resolver.ResolveAsync("raw:inline-secret");
        rawResult.IsFailure.Should().BeTrue();
        rawResult.Error.Code.Should().Be("Security.PolicyViolation");
        rawResult.Error.Message.Should().Be("Security policy 'SecretResolver.RawSecretsDisabled' violation: Inline 'raw:' secret references are disabled by security policy.");

        var fooResult = await resolver.ResolveAsync("foo:bar");
        fooResult.IsFailure.Should().BeTrue();
        fooResult.Error.Code.Should().Be("Security.PolicyViolation");
        fooResult.Error.Message.Should().Be("Security policy 'SecretResolver.UnsupportedScheme' violation: Unsupported secret reference scheme 'foo'. Use 'store:' or 'env:'.");

        var emptySchemeResult = await resolver.ResolveAsync(":bar");
        emptySchemeResult.IsFailure.Should().BeTrue();
        emptySchemeResult.Error.Code.Should().Be("Security.PolicyViolation");
        emptySchemeResult.Error.Message.Should().Be("Security policy 'SecretResolver.UnsupportedScheme' violation: Unsupported secret reference scheme '<empty>'. Use 'store:' or 'env:'.");
    }

    [Fact]
    public void VersionedSecretProtectorAndOptions_ValidationRotationPurgeAndDisposal_KillsGaps()
    {
        // VersionedSecretProtectorOptions.AddMasterKeyFromEncoded boundaries & error messages
        var opts = new VersionedSecretProtectorOptions();
        Action actLowVer = () => opts.AddMasterKeyFromEncoded(0, new string('a', 64));
        actLowVer.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Master key version must be between 1 and 65535.*");
        Action actHighVer = () => opts.AddMasterKeyFromEncoded(65536, new string('a', 64));
        actHighVer.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Master key version must be between 1 and 65535.*");
        Action actEmptyMat = () => opts.AddMasterKeyFromEncoded(1, "   ");
        actEmptyMat.Should().Throw<ArgumentException>().WithMessage("*Master encryption key material cannot be null or whitespace.*");
        Action actShortUtf8 = () => opts.AddMasterKeyFromEncoded(1, "too-short");
        actShortUtf8.Should().Throw<ArgumentException>().WithMessage("*Master encryption key must contain at least 256 bits (32 bytes) of material.*");

        // Exact 32-byte vs >32-byte Base64 decoding and max version 65535 + min version 1
        byte[] raw40 = new byte[40];
        RandomNumberGenerator.Fill(raw40);
        opts.AddMasterKeyFromEncoded(1, Convert.ToBase64String(raw40));
        opts.MasterKeys[1].Should().Equal(raw40[..32]);
        opts.AddMasterKeyFromEncoded(65535, Convert.ToBase64String(raw40[..32]));
        opts.MasterKeys[65535].Should().Equal(raw40[..32]);

        // Constructor guards & exact messages
        Action actNullOpts = () => _ = new VersionedAesGcmSecretProtector((VersionedSecretProtectorOptions)null!);
        actNullOpts.Should().Throw<ArgumentNullException>();
        Action actNullIOpts = () => _ = new VersionedAesGcmSecretProtector((IOptions<VersionedSecretProtectorOptions>)null!);
        actNullIOpts.Should().Throw<ArgumentNullException>();

        Action actNoPrefix = () => _ = new VersionedAesGcmSecretProtector(new VersionedSecretProtectorOptions { HkdfDomainPrefix = " " });
        actNoPrefix.Should().Throw<ArgumentException>().WithMessage("*HkdfDomainPrefix cannot be null or whitespace.*");

        Action actNoKeys = () => _ = new VersionedAesGcmSecretProtector(new VersionedSecretProtectorOptions());
        actNoKeys.Should().Throw<ArgumentException>().WithMessage("*At least one 256-bit master encryption key must be configured.*");

        var badVerOpts = new VersionedSecretProtectorOptions();
        badVerOpts.MasterKeys[65536] = new byte[32];
        Action actBadVer = () => _ = new VersionedAesGcmSecretProtector(badVerOpts);
        actBadVer.Should().Throw<ArgumentException>().WithMessage("*Master key version '65536' must be between 1 and 65535.*");

        var badKeyLenOpts = new VersionedSecretProtectorOptions();
        badKeyLenOpts.MasterKeys[1] = new byte[16];
        Action actBadKeyLen = () => _ = new VersionedAesGcmSecretProtector(badKeyLenOpts);
        actBadKeyLen.Should().Throw<ArgumentException>().WithMessage("*Master key version '1' must be exactly 32 bytes (256 bits).*");

        var missingActiveOpts = new VersionedSecretProtectorOptions { ActiveKeyVersion = 9 };
        missingActiveOpts.MasterKeys[1] = new byte[32];
        Action actMissingActive = () => _ = new VersionedAesGcmSecretProtector(missingActiveOpts);
        actMissingActive.Should().Throw<ArgumentException>().WithMessage("*Configured ActiveKeyVersion '9' does not exist in MasterKeys.*");

        var badMinOpts = new VersionedSecretProtectorOptions { MinimumDecryptionKeyVersion = 2 };
        badMinOpts.MasterKeys[1] = new byte[32];
        Action actBadMin = () => _ = new VersionedAesGcmSecretProtector(badMinOpts);
        actBadMin.Should().Throw<ArgumentException>().WithMessage("*MinimumDecryptionKeyVersion '2' must be between 1 and ActiveKeyVersion '1'.*");

        // Operations, rotation, purge, format checks, error messages, and disposal
        byte[] k1 = new byte[32];
        byte[] k2 = new byte[32];
        byte[] k3 = new byte[32];
        RandomNumberGenerator.Fill(k1);
        RandomNumberGenerator.Fill(k2);
        RandomNumberGenerator.Fill(k3);

        var runOpts = new VersionedSecretProtectorOptions { RequireAssociatedData = true };
        runOpts.MasterKeys[1] = k1;
        using var protector = new VersionedAesGcmSecretProtector(Options.Create(runOpts));

        var aad = AuthenticatedContext.FromBytes("tenant-1"u8);
        var env1 = protector.Protect("s1"u8, "p", aad).Value;
        env1.KeyVersion.Should().Be(1);

        // Null/empty plaintext and purpose messages
        var emptyStrRes = protector.ProtectString("", "p", aad);
        emptyStrRes.Error.Code.Should().Be("Security.PolicyViolation");
        emptyStrRes.Error.Message.Should().Be("Security policy 'SecretProtection.Plaintext' violation: Plaintext string cannot be null or empty.");
        var emptyStrBytesRes = protector.ProtectStringToBytes("", "p", aad);
        emptyStrBytesRes.Error.Code.Should().Be("Security.PolicyViolation");
        emptyStrBytesRes.Error.Message.Should().Be("Security policy 'SecretProtection.Plaintext' violation: Plaintext string cannot be null or empty.");
        var emptyPurposeProt = protector.Protect("s1"u8, " ", aad);
        emptyPurposeProt.Error.Code.Should().Be("Security.PolicyViolation");
        emptyPurposeProt.Error.Message.Should().Be("Security policy 'SecretProtection.Purpose' violation: Cryptographic purpose cannot be null or whitespace.");
        var emptyPurposeUnprot = protector.Unprotect(env1.Ciphertext, " ", aad);
        emptyPurposeUnprot.Error.Code.Should().Be("Security.PolicyViolation");
        emptyPurposeUnprot.Error.Message.Should().Be("Security policy 'SecretProtection.Purpose' violation: Cryptographic purpose cannot be null or whitespace.");

        // String AAD context overloads (Protect / ProtectString / ProtectToBytes / ProtectStringToBytes / Unprotect / UnprotectToSecretBuffer / UnprotectFromBytes / UnprotectString / UnprotectStringFromBytes)
        var sEnv = protector.Protect("abc"u8, "p", "ctx-str").Value;
        protector.Unprotect(sEnv.Ciphertext, "p", "ctx-str").Value.Should().Equal("abc"u8.ToArray());
        protector.Unprotect(sEnv.Ciphertext, "p", (string?)null).IsFailure.Should().BeTrue();
        var sStrEnv = protector.ProtectString("hello", "p", "ctx-str").Value;
        protector.UnprotectString(sStrEnv.Ciphertext, "p", "ctx-str").Value.Should().Be("hello");
        protector.UnprotectString(sStrEnv.Ciphertext, "p", (string?)null).IsFailure.Should().BeTrue();
        using var sBuf = protector.UnprotectToSecretBuffer(sStrEnv.Ciphertext, "p", "ctx-str").Value;
        sBuf.Span.SequenceEqual("hello"u8).Should().BeTrue();
        protector.UnprotectToSecretBuffer(sStrEnv.Ciphertext, "p", (string?)null).IsFailure.Should().BeTrue();
        var sBytes = protector.ProtectToBytes("bytes"u8, "p", "ctx-str").Value;
        protector.UnprotectFromBytes(sBytes, "p", "ctx-str").Value.Should().Equal("bytes"u8.ToArray());
        protector.UnprotectFromBytes(sBytes, "p", (string?)null).IsFailure.Should().BeTrue();
        var sStrBytes = protector.ProtectStringToBytes("hi-bytes", "p", "ctx-str").Value;
        protector.UnprotectStringFromBytes(sStrBytes, "p", "ctx-str").Value.Should().Be("hi-bytes");
        protector.UnprotectStringFromBytes(sStrBytes, "p", (string?)null).IsFailure.Should().BeTrue();
        protector.Protect("abc"u8, "p", (string?)null).IsFailure.Should().BeTrue();
        protector.ProtectString("abc", "p", (string?)null).IsFailure.Should().BeTrue();
        protector.ProtectToBytes("abc"u8, "p", (string?)null).IsFailure.Should().BeTrue();
        protector.ProtectStringToBytes("abc", "p", (string?)null).IsFailure.Should().BeTrue();

        // Format errors: invalid prefix, invalid base64url, truncated (<31B), unsupported format byte (0x02), missing key version
        protector.Unprotect("   ", "p", aad).IsFailure.Should().BeTrue();
        protector.Unprotect("v2.abc", "p", aad).IsFailure.Should().BeTrue();
        protector.Unprotect("v1.!!!", "p", aad).IsFailure.Should().BeTrue();
        protector.UnprotectFromBytes(new byte[30], "p", aad).IsFailure.Should().BeTrue();

        byte[] badFormat = new byte[31];
        badFormat[0] = 0x02;
        BinaryPrimitives.WriteUInt16BigEndian(badFormat.AsSpan(1, 2), 1);
        var badFmtRes = protector.UnprotectFromBytes(badFormat, "p", aad);
        badFmtRes.Error.Code.Should().Contain("UnsupportedAlgorithm");
        badFmtRes.Error.Message.Should().Contain("0x02");

        byte[] missingVer = new byte[31];
        missingVer[0] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(missingVer.AsSpan(1, 2), 99);
        var missVerRes = protector.UnprotectFromBytes(missingVer, "p", aad);
        missVerRes.Error.Message.Should().Contain("99");

        // Rotation validation + purge
        Action actBadRotKey = () => protector.RotateMasterKey(2, new byte[16]);
        actBadRotKey.Should().Throw<ArgumentException>().WithMessage("*Master key must be exactly 32 bytes*");
        Action actBadRotVerLow = () => protector.RotateMasterKey(1, k2);
        actBadRotVerLow.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Rotated key version must be greater than current active version 1*");
        Action actBadRotVerHigh = () => protector.RotateMasterKey(65536, k2);
        actBadRotVerHigh.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*at most 65535*");

        Action actBadSetMin = () => protector.SetMinimumDecryptionKeyVersion(2);
        actBadSetMin.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Minimum decryption key version must be between 1 and active key version 1.*");

        protector.RotateMasterKey(2, k2, purgeRetiredKeys: false);
        protector.Unprotect(env1.Ciphertext, "p", aad).IsSuccess.Should().BeTrue();
        protector.RotateMasterKey(65535, k3, purgeRetiredKeys: true);
        protector.ActiveKeyVersion.Should().Be(65535);
        protector.MinimumDecryptionKeyVersion.Should().Be(65535);
        protector.Unprotect(env1.Ciphertext, "p", aad).IsFailure.Should().BeTrue();

        // Disposal blocks every public method BEFORE argument validation
        var disposed = new VersionedAesGcmSecretProtector(runOpts);
        disposed.Dispose();
        disposed.Dispose();
        disposed.IsDisposed.Should().BeTrue();

        Action a1 = () => disposed.Protect("a"u8, "", aad);
        Action a2 = () => disposed.Protect("a"u8, "p", (string?)null);
        Action a3 = () => disposed.ProtectString("", "p", aad);
        Action a4 = () => disposed.ProtectString("a", "p", (string?)null);
        Action a5 = () => disposed.ProtectToBytes("a"u8, "", aad);
        Action a6 = () => disposed.ProtectToBytes("a"u8, "p", (string?)null);
        Action a7 = () => disposed.ProtectStringToBytes("", "p", aad);
        Action a8 = () => disposed.ProtectStringToBytes("a", "p", (string?)null);
        Action a9 = () => disposed.Unprotect(env1.Ciphertext, "", aad);
        Action a10 = () => disposed.Unprotect(env1.Ciphertext, "p", (string?)null);
        Action a11 = () => disposed.UnprotectToSecretBuffer(env1.Ciphertext, "", aad);
        Action a12 = () => disposed.UnprotectToSecretBuffer(env1.Ciphertext, "p", (string?)null);
        Action a13 = () => disposed.UnprotectFromBytes(sBytes, "", aad);
        Action a14 = () => disposed.UnprotectFromBytes(sBytes, "p", (string?)null);
        Action a15 = () => disposed.UnprotectString(env1.Ciphertext, "", aad);
        Action a16 = () => disposed.UnprotectString(env1.Ciphertext, "p", (string?)null);
        Action a17 = () => disposed.UnprotectStringFromBytes(sBytes, "", aad);
        Action a18 = () => disposed.UnprotectStringFromBytes(sBytes, "p", (string?)null);
        Action a19 = () => disposed.SetMinimumDecryptionKeyVersion(1);
        Action a20 = () => disposed.RotateMasterKey(2, k2);
        foreach (var act in new[] { a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20 })
        {
            act.Should().Throw<ObjectDisposedException>();
        }

        // Verify TryEncodeAssociatedDataContext short-circuit returns exact error message on protector (RequireAssociatedData=true)
        protector.Protect("x"u8, "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.ProtectString("x", "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.ProtectToBytes("x"u8, "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.ProtectStringToBytes("x", "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.Unprotect(sEnv.Ciphertext, "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.UnprotectToSecretBuffer(sEnv.Ciphertext, "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.UnprotectFromBytes(sBytes, "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.UnprotectString(sEnv.Ciphertext, "p", (string?)null).Error.Message.Should().Contain("associated data context");
        protector.UnprotectStringFromBytes(sBytes, "p", (string?)null).Error.Message.Should().Contain("associated data context");

        // With RequireAssociatedData = false, null/whitespace string? context succeeds as empty AAD!
        var noAadOpts = new VersionedSecretProtectorOptions { RequireAssociatedData = false };
        noAadOpts.MasterKeys[1] = k1;
        noAadOpts.MasterKeys[2] = k1; // identical master key across v1 and v2 to test HKDF version-salt separation!
        using var noAadProtector = new VersionedAesGcmSecretProtector(noAadOpts);
        var optBytes = noAadProtector.ProtectToBytes(ReadOnlySpan<byte>.Empty, "p", ReadOnlySpan<byte>.Empty);
        optBytes.IsSuccess.Should().BeTrue();
        optBytes.Value.Length.Should().Be(31);
        noAadProtector.UnprotectFromBytes(optBytes.Value, "p", ReadOnlySpan<byte>.Empty).Value.Length.Should().Be(0);
        // 30-byte truncated envelope WITH 0x01 header returns InvalidCiphertext without throwing ArgumentOutOfRange
        byte[] trunc30WithHdr = new byte[30];
        trunc30WithHdr[0] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(trunc30WithHdr.AsSpan(1, 2), 1);
        noAadProtector.UnprotectFromBytes(trunc30WithHdr, "p", ReadOnlySpan<byte>.Empty).Error.Code.Should().Be("Security.InvalidCiphertext");

        // Random nonce verification
        var optBytes2 = noAadProtector.ProtectToBytes(ReadOnlySpan<byte>.Empty, "p", ReadOnlySpan<byte>.Empty).Value;
        optBytes.Value.AsSpan(3, 12).SequenceEqual(optBytes2.AsSpan(3, 12)).Should().BeFalse();

        // Cross-version HKDF salt binding check: same master key at v1 vs v2 cannot decrypt swapped version header!
        var v2Encrypted = noAadProtector.ProtectToBytes("salt-test"u8, "p", ReadOnlySpan<byte>.Empty).Value;
        BinaryPrimitives.WriteUInt16BigEndian(v2Encrypted.AsSpan(1, 2), 1);
        noAadProtector.UnprotectFromBytes(v2Encrypted, "p", ReadOnlySpan<byte>.Empty).IsFailure.Should().BeTrue();

        var optEnv = noAadProtector.Protect("x"u8, "p", (string?)null);
        optEnv.IsSuccess.Should().BeTrue();
        noAadProtector.Unprotect(optEnv.Value.Ciphertext, "p", (string?)null).Value.Should().Equal("x"u8.ToArray());
        missVerRes.Error.Code.Should().Be("Security.KeyNotFound");
    }

    [Fact]
    public async Task MemoryAndRandomnessPrimitives_EmptySentinelsDisposalAndConstantTime_KillsAllGaps()
    {
        // SecretBuffer.Empty sentinel invariants
        SecretBuffer.Empty.IsDisposed.Should().BeFalse();
        SecretBuffer.Empty.Length.Should().Be(0);
        SecretBuffer.Empty.Span.IsEmpty.Should().BeTrue();
        SecretBuffer.Empty.GetWritableSpan().IsEmpty.Should().BeTrue();
        SecretBuffer.Empty.FixedTimeEquals(ReadOnlySpan<byte>.Empty).Should().BeTrue();
        SecretBuffer.Empty.FixedTimeEquals([1]).Should().BeFalse();
        SecretBuffer.Empty.Dispose();
        SecretBuffer.Empty.IsDisposed.Should().BeFalse();

        // Caller/internal-visible ZeroMemory on SecretBuffer.Dispose + finalizer path
        var buf = SecretBuffer.FromSpan([1, 2, 3, 4, 5]);
        byte[] underlying = buf.DangerousRentedBufferForTesting!;
        buf.Dispose();
        underlying.Should().AllSatisfy(b => b.Should().Be(0));
        buf.DisposeCore(fromFinalizer: true);

        // Secret<T>: DisposeCore(disposing: false) vs Dispose() and caller-visible array wiping
        var tracker = new TrackingDisposable();
        var secDisposable = new Secret<TrackingDisposable>(tracker);
        secDisposable.DisposeCore(disposing: false);
        tracker.DisposeCount.Should().Be(0);
        var secDisposable2 = new Secret<TrackingDisposable>(tracker);
        secDisposable2.Dispose();
        secDisposable2.Dispose();
        tracker.DisposeCount.Should().Be(1);

        byte[] mutBytes = [9, 8, 7, 6];
        using (var secBytes = new Secret<byte[]>(mutBytes))
        {
            secBytes.Length.Should().Be(4);
        }
        mutBytes.Should().AllSatisfy(b => b.Should().Be(0));

        // ProtectedSecret: disposal guards, idempotent Dispose, ToString, and caller-visible ciphertext scrubbing
        byte[] cipherCopy = [1, 2, 3, 4];
        var pSecret = new ProtectedSecret(new KeyIdentifier("kid"), new KeyVersion(1), cipherCopy);
        pSecret.ToString().Should().Be("[REDACTED PROTECTED SECRET]");
        var payloadField = typeof(ProtectedSecret).GetField("_encryptedPayload", BindingFlags.Instance | BindingFlags.NonPublic)!;
        byte[] internalPayload = (byte[])payloadField.GetValue(pSecret)!;
        pSecret.Dispose();
        pSecret.Dispose();
        internalPayload.Should().AllSatisfy(b => b.Should().Be(0));

        Func<Task> actAsync1 = async () => await pSecret.UnprotectAsync(new AesGcmSecretProtector(new StaticKeyProvider(new byte[32])));
        Func<Task> actAsync2 = async () => await pSecret.UnprotectToSecretBufferAsync(new AesGcmSecretProtector(new StaticKeyProvider(new byte[32])));
        await actAsync1.Should().ThrowAsync<ObjectDisposedException>();
        await actAsync2.Should().ThrowAsync<ObjectDisposedException>();

        // ConstantTimeComparer: > 256 byte path with 200 \uFFFF (valid 3-byte UTF-8) and 200 \uD800 (invalid surrogate UTF-16 fallback) + null branch
        string longUtf8A = new('\uFFFF', 200);
        string longUtf8B = new string('\uFFFF', 199) + "\uFFFE";
        string exact256Utf8 = new('\uFFFF', 85); // 1 + 85 * 3 == 256 exactly!
        ConstantTimeComparer.Equals(exact256Utf8, exact256Utf8).Should().BeTrue();
        ConstantTimeComparer.Equals(new('\uFFFF', 86), new('\uFFFF', 86)).Should().BeTrue();
        ConstantTimeComparer.Equals(longUtf8A, longUtf8A).Should().BeTrue();
        ConstantTimeComparer.Equals(longUtf8A, longUtf8B).Should().BeFalse();

        string longSurrogateA = new('\uD800', 200);
        string longSurrogateB = new string('\uD800', 199) + "\uD801";
        ConstantTimeComparer.Equals(longSurrogateA, longSurrogateA).Should().BeTrue();
        ConstantTimeComparer.Equals(longSurrogateA, longSurrogateB).Should().BeFalse();
        ConstantTimeComparer.Equals(longUtf8A, null).Should().BeFalse();
        ConstantTimeComparer.Equals(null, longUtf8A).Should().BeFalse();

        // CryptographicRandom boundaries (256 vs 257 stack/heap branch)
        Span<char> dest256 = new char[512];
        CryptographicRandom.Shared.TryGetUrlSafeString(dest256, 256, out int written256).Should().BeTrue();
        written256.Should().BeGreaterThan(0);
        Span<char> dest257 = new char[512];
        CryptographicRandom.Shared.TryGetUrlSafeString(dest257, 257, out int written257).Should().BeTrue();
        written257.Should().BeGreaterThan(0);
    }
}
