// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests.Encryption;

using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Cryptography.Encryption;
using Xunit;

public sealed class ChallengerM06SecurityEmpiricalTests
{
    private static readonly AesGcmAuthenticatedEncryptionEngine Sentry = AesGcmAuthenticatedEncryptionEngine.Shared;

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(16)] // AES-128 rejected
    [InlineData(24)] // AES-192 rejected
    [InlineData(31)] // One byte short of AES-256
    [InlineData(33)] // One byte over
    [InlineData(64)] // AES-512 invalid
    public void Shared_Encrypt_InvalidKeyLengths_ReturnsInvalidKeyError(int keyLength)
    {
        var plaintext = "PII Data to protect"u8;
        var invalidKey = new byte[keyLength];

        // 1. Result<EncryptedData> Encrypt
        var res1 = Sentry.Encrypt(plaintext, invalidKey);
        res1.IsFailure.Should().BeTrue();
        res1.Error.Code.Should().Be("Security.InvalidKey");
        res1.Error.Description.Should().Contain("32-byte key");

        // 2. Result Encrypt (span overload)
        Span<byte> nonceDest = stackalloc byte[12];
        Span<byte> cipherDest = stackalloc byte[plaintext.Length];
        Span<byte> tagDest = stackalloc byte[16];

        var res2 = Sentry.Encrypt(plaintext, invalidKey, nonceDest, cipherDest, tagDest);
        res2.IsFailure.Should().BeTrue();
        res2.Error.Code.Should().Be("Security.InvalidKey");

        // 3. Result<decimal> EncryptDecimal
        var res3 = Sentry.EncryptDecimal(125000.50m, invalidKey);
        res3.IsFailure.Should().BeTrue();
        res3.Error.Code.Should().Be("Security.InvalidKey");

        // 4. EncryptToPackedBase64 throws CryptographicException
        Action actEncryptPacked = () => Sentry.EncryptToPackedBase64("Secret text", invalidKey);
        actEncryptPacked.Should().Throw<CryptographicException>()
            .WithMessage("*32-byte key*");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(31)]
    [InlineData(33)]
    public void Shared_Decrypt_InvalidKeyLengths_ReturnsInvalidKeyError_AndZerosBytesWritten(int keyLength)
    {
        var validKey = new byte[32];
        RandomNumberGenerator.Fill(validKey);
        var plaintext = "Secret payload"u8;
        var enc = Sentry.Encrypt(plaintext, validKey).Value;

        var invalidKey = new byte[keyLength];
        var decrypted = new byte[plaintext.Length];

        // 1. Decrypt span
        var decRes = Sentry.Decrypt(
            enc.Ciphertext.Span,
            invalidKey,
            enc.Nonce.Span,
            enc.Tag.Span,
            default,
            decrypted,
            out var written);

        decRes.IsFailure.Should().BeTrue();
        decRes.Error.Code.Should().Be("Security.InvalidKey");
        written.Should().Be(0);

        // 2. DecryptDecimal
        var decDecRes = Sentry.DecryptDecimal(enc, invalidKey);
        decDecRes.IsFailure.Should().BeTrue();
        decDecRes.Error.Code.Should().Be("Security.InvalidKey");

        // 3. DecryptFromPackedBase64 throws CryptographicException
        var packed = Sentry.EncryptToPackedBase64("Secret text", validKey);
        Action actDecryptPacked = () => Sentry.DecryptFromPackedBase64(packed, invalidKey);
        actDecryptPacked.Should().Throw<CryptographicException>();
    }

    [Fact]
    public void Shared_Decrypt_CorruptedCiphertext_ReturnsTagMismatch_AndZeroesDestinationMemory()
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);
        var plaintext = "Extremely Sensitive Payroll Data 2026"u8;
        var enc = Sentry.Encrypt(plaintext, key).Value;

        // Tamper 1 bit in ciphertext
        var tamperedCiphertext = enc.Ciphertext.ToArray();
        tamperedCiphertext[^1] ^= 0x01; // flip last bit

        var destination = new byte[plaintext.Length];
        // Pre-fill destination with sentinel canary bytes
        destination.AsSpan().Fill(0xEE);

        var result = Sentry.Decrypt(
            tamperedCiphertext,
            key,
            enc.Nonce.Span,
            enc.Tag.Span,
            default,
            destination,
            out var bytesWritten);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
        bytesWritten.Should().Be(0);

        // EMPIRICAL CHALLENGE: Verify destination memory was actively zeroed out to prevent plaintext leakage
        destination.Should().OnlyContain(b => b == 0, "plaintext destination buffer must be zeroed upon authentication tag mismatch");
    }

    [Fact]
    public void Shared_Decrypt_CorruptedTag_ReturnsTagMismatch_AndZeroesDestinationMemory()
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);
        var plaintext = "Financial Ledger Row"u8;
        var enc = Sentry.Encrypt(plaintext, key).Value;

        // Tamper 1 bit in tag
        var tamperedTag = enc.Tag.ToArray();
        tamperedTag[0] ^= 0x80;

        var destination = new byte[plaintext.Length];
        destination.AsSpan().Fill(0xAA);

        var result = Sentry.Decrypt(
            enc.Ciphertext.Span,
            key,
            enc.Nonce.Span,
            tamperedTag,
            default,
            destination,
            out var bytesWritten);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
        bytesWritten.Should().Be(0);
        destination.Should().OnlyContain(b => b == 0);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(11)]
    [InlineData(13)]
    [InlineData(16)]
    public void Shared_Decrypt_InvalidNonceLengths_ReturnsDecryptionFailed(int nonceLength)
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);
        var plaintext = "Valid payload"u8;
        var enc = Sentry.Encrypt(plaintext, key).Value;

        var invalidNonce = new byte[nonceLength];
        var destination = new byte[plaintext.Length];

        var result = Sentry.Decrypt(
            enc.Ciphertext.Span,
            key,
            invalidNonce,
            enc.Tag.Span,
            default,
            destination,
            out var written);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.InvalidNonce");
        written.Should().Be(0);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(32)]
    public void Shared_Decrypt_InvalidTagLengths_ReturnsDecryptionFailed(int tagLength)
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);
        var plaintext = "Valid payload"u8;
        var enc = Sentry.Encrypt(plaintext, key).Value;

        var invalidTag = new byte[tagLength];
        var destination = new byte[plaintext.Length];

        var result = Sentry.Decrypt(
            enc.Ciphertext.Span,
            key,
            enc.Nonce.Span,
            invalidTag,
            default,
            destination,
            out var written);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
        written.Should().Be(0);
    }

    [Fact]
    public void Shared_PackedBase64_AdversarialInputs_ThrowCryptographicException()
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);

        // 1. Truncated base64 envelope (< 28 bytes: 12 nonce + 16 tag = 28 bytes minimum)
        var shortBytes = new byte[27];
        RandomNumberGenerator.Fill(shortBytes);
        var shortBase64 = Convert.ToBase64String(shortBytes);

        Action actTruncated = () => Sentry.DecryptFromPackedBase64(shortBase64, key);
        actTruncated.Should().Throw<CryptographicException>()
            .WithMessage("*invalid or truncated*");

        // 2. Tampered tag/ciphertext in validly encoded base64 envelope
        var validPacked = Sentry.EncryptToPackedBase64("Payload To Corrupt", key);
        var rawPackedBytes = Convert.FromBase64String(validPacked);
        rawPackedBytes[15] ^= 0xFF; // tamper in tag area
        var tamperedPacked = Convert.ToBase64String(rawPackedBytes);

        Action actTampered = () => Sentry.DecryptFromPackedBase64(tamperedPacked, key);
        actTampered.Should().Throw<CryptographicException>()
            .WithMessage("*tampering detected*");

        // 3. Null or empty string returns empty string safely
        Sentry.EncryptToPackedBase64(null, key).Should().BeEmpty();
        Sentry.EncryptToPackedBase64(string.Empty, key).Should().BeEmpty();
        Sentry.DecryptFromPackedBase64(null, key).Should().BeEmpty();
        Sentry.DecryptFromPackedBase64(string.Empty, key).Should().BeEmpty();
    }

    [Fact]
    public void Shared_DecryptDecimal_CorruptedPayloadOrInvalidRepresentation_ReturnsFailure()
    {
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);

        // 1. Decrypting arbitrary non-decimal text (e.g. "not-a-number")
        var nonDecimalBytes = "not-a-number"u8;
        var encNonDecimal = Sentry.Encrypt(nonDecimalBytes, key).Value;

        var resInvalidRepresentation = Sentry.DecryptDecimal(encNonDecimal, key);
        resInvalidRepresentation.IsFailure.Should().BeTrue();
        resInvalidRepresentation.Error.Code.Should().Be("Security.DecryptionFailed");
        resInvalidRepresentation.Error.Description.Should().Contain("valid decimal");

        // 2. Tampered ciphertext in EncryptedData
        var validEncDecimal = Sentry.EncryptDecimal(54321.99m, key).Value;
        var tamperedCipher = validEncDecimal.Ciphertext.ToArray();
        tamperedCipher[0] ^= 0x55;
        var tamperedData = new EncryptedData(tamperedCipher, validEncDecimal.Tag, validEncDecimal.Nonce);

        var resTampered = Sentry.DecryptDecimal(tamperedData, key);
        resTampered.IsFailure.Should().BeTrue();
        resTampered.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Fact]
    public async Task Shared_HighConcurrency_MixedValidInvalidTampered_ZeroStateCrossContamination()
    {
        const int concurrentTasks = 25;
        const int iterationsPerTask = 200;
        var errors = new ConcurrentBag<string>();

        var tasks = new Task[concurrentTasks];
        for (var t = 0; t < concurrentTasks; t++)
        {
            var taskId = t;
            tasks[t] = Task.Run(() =>
            {
                var validKey = new byte[32];
                RandomNumberGenerator.Fill(validKey);
                var invalidKey = new byte[16];

                for (var i = 0; i < iterationsPerTask; i++)
                {
                    // 1. Run invalid key attempt on Shared
                    var invalidRes = Sentry.Encrypt("secret"u8, invalidKey);
                    if (!invalidRes.IsFailure || invalidRes.Error.Code != "Security.InvalidKey")
                    {
                        errors.Add($"[Task {taskId}] Invalid key failed to report error on iteration {i}");
                    }

                    // 2. Run valid encryption on Shared
                    var validPlaintext = $"ThreadSafe-{taskId}-{i}";
                    var validPacked = Sentry.EncryptToPackedBase64(validPlaintext, validKey);

                    // 3. Run tampered decryption attempt on Shared
                    var tamperedBytes = Convert.FromBase64String(validPacked);
                    tamperedBytes[tamperedBytes.Length - 1] ^= 0x01;
                    var tamperedBase64 = Convert.ToBase64String(tamperedBytes);
                    try
                    {
                        Sentry.DecryptFromPackedBase64(tamperedBase64, validKey);
                        errors.Add($"[Task {taskId}] Tampered payload unexpectedly decrypted on iteration {i}");
                    }
                    catch (CryptographicException)
                    {
                        // Expected failure
                    }

                    // 4. Immediately decrypt the valid payload - state must remain unpolluted
                    var decrypted = Sentry.DecryptFromPackedBase64(validPacked, validKey);
                    if (decrypted != validPlaintext)
                    {
                        errors.Add($"[Task {taskId}] State contamination: expected '{validPlaintext}', got '{decrypted}' on iteration {i}");
                    }
                }
            });
        }

        await Task.WhenAll(tasks);
        errors.Should().BeEmpty("no thread state cross-contamination must occur under concurrent adversarial load");
    }

    [Fact]
    public void ParameterlessConstructor_Instance_BehavesIdenticallyToShared()
    {
        var localEngine = new AesGcmAuthenticatedEncryptionEngine();
        var key = new byte[32];
        RandomNumberGenerator.Fill(key);

        var data = "Cross-instance interoperability test"u8;
        var encryptedByLocal = localEngine.Encrypt(data, key).Value;

        // Decrypt with Shared
        var decryptedBuffer = new byte[data.Length];
        var decryptRes = Sentry.Decrypt(
            encryptedByLocal.Ciphertext.Span,
            key,
            encryptedByLocal.Nonce.Span,
            encryptedByLocal.Tag.Span,
            default,
            decryptedBuffer,
            out var written);

        decryptRes.IsSuccess.Should().BeTrue();
        written.Should().Be(data.Length);
        decryptedBuffer.Should().BeEquivalentTo(data.ToArray());
    }
}
