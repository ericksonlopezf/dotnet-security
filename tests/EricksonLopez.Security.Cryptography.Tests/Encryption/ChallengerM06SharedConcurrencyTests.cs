// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests.Encryption;

using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Cryptography.Encryption;
using Xunit;

public sealed class ChallengerM06SharedConcurrencyTests
{
    [Fact]
    public void Shared_IsNotNull_AndUsesDefaultCsprng()
    {
        AesGcmAuthenticatedEncryptionEngine.Shared.Should().NotBeNull();
        AesGcmAuthenticatedEncryptionEngine.Shared.KeySizeBytes.Should().Be(32);
        AesGcmAuthenticatedEncryptionEngine.Shared.NonceSizeBytes.Should().Be(12);
        AesGcmAuthenticatedEncryptionEngine.Shared.TagSizeBytes.Should().Be(16);
    }

    [Fact]
    public async Task Shared_HighConcurrencyStress_ZeroStatePollution_ZeroNonceCollisions()
    {
        const int concurrentTasks = 40;
        const int iterationsPerTask = 500;
        const int totalExpectedOperations = concurrentTasks * iterationsPerTask; // 20,000 operations

        var nonces = new ConcurrentDictionary<string, byte>();
        var errors = new ConcurrentBag<string>();

        var tasks = new Task[concurrentTasks];
        for (var t = 0; t < concurrentTasks; t++)
        {
            var taskId = t;
            tasks[t] = Task.Run(() =>
            {
                var localKey = new byte[32];
                RandomNumberGenerator.Fill(localKey);

                for (var i = 0; i < iterationsPerTask; i++)
                {
                    var plaintextString = $"Task-{taskId}-Iter-{i}-{Guid.NewGuid():N}";
                    var plaintext = Encoding.UTF8.GetBytes(plaintextString);
                    var aadString = $"AAD-{taskId}-{i}";
                    var aad = Encoding.UTF8.GetBytes(aadString);

                    // 1. Concurrent Encrypt using Shared singleton
                    var encryptResult = AesGcmAuthenticatedEncryptionEngine.Shared.Encrypt(plaintext, localKey, aad);
                    if (encryptResult.IsFailure)
                    {
                        errors.Add($"[Task {taskId} Iter {i}] Encryption failed: {encryptResult.Error.Description}");
                        continue;
                    }

                    var encryptedData = encryptResult.Value;
                    var nonceHex = Convert.ToHexString(encryptedData.Nonce.Span);

                    // 2. Check for Nonce Collision
                    if (!nonces.TryAdd(nonceHex, 0))
                    {
                        errors.Add($"[Task {taskId} Iter {i}] CRITICAL: Nonce collision detected for nonce: {nonceHex}");
                    }

                    // 3. Concurrent Decrypt using Shared singleton
                    var decryptedBuffer = new byte[plaintext.Length];
                    var decryptResult = AesGcmAuthenticatedEncryptionEngine.Shared.Decrypt(
                        encryptedData.Ciphertext.Span,
                        localKey,
                        encryptedData.Nonce.Span,
                        encryptedData.Tag.Span,
                        aad,
                        decryptedBuffer,
                        out var bytesWritten);

                    if (decryptResult.IsFailure)
                    {
                        errors.Add($"[Task {taskId} Iter {i}] Decryption failed: {decryptResult.Error.Description}");
                        continue;
                    }

                    if (bytesWritten != plaintext.Length)
                    {
                        errors.Add($"[Task {taskId} Iter {i}] Bytes written mismatch: expected {plaintext.Length}, got {bytesWritten}");
                        continue;
                    }

                    var decryptedString = Encoding.UTF8.GetString(decryptedBuffer);
                    if (decryptedString != plaintextString)
                    {
                        errors.Add($"[Task {taskId} Iter {i}] State pollution: expected '{plaintextString}', got '{decryptedString}'");
                    }
                }
            });
        }

        await Task.WhenAll(tasks);

        errors.Should().BeEmpty("all concurrent encryption/decryption operations must pass without errors or state pollution");
        nonces.Count.Should().Be(totalExpectedOperations, "all generated nonces across threads must be globally unique");
    }

    [Fact]
    public async Task Shared_ConcurrentPackedBase64_SucceedsUnderLoad()
    {
        const int concurrentTasks = 30;
        const int iterationsPerTask = 300;
        var errors = new ConcurrentBag<string>();

        var tasks = new Task[concurrentTasks];
        for (var t = 0; t < concurrentTasks; t++)
        {
            var taskId = t;
            tasks[t] = Task.Run(() =>
            {
                var key = new byte[32];
                RandomNumberGenerator.Fill(key);

                for (var i = 0; i < iterationsPerTask; i++)
                {
                    var secret = $"PII-Secret-{taskId}-{i}-{Guid.NewGuid()}";
                    var packed = AesGcmAuthenticatedEncryptionEngine.Shared.EncryptToPackedBase64(secret, key);
                    var decrypted = AesGcmAuthenticatedEncryptionEngine.Shared.DecryptFromPackedBase64(packed, key);

                    if (decrypted != secret)
                    {
                        errors.Add($"Mismatch in packed base64: expected {secret}, got {decrypted}");
                    }
                }
            });
        }

        await Task.WhenAll(tasks);
        errors.Should().BeEmpty("concurrent packed base64 encryption/decryption must be completely reliable");
    }

    [Fact]
    public async Task Shared_ConcurrentDecimalEncryption_SucceedsUnderLoad()
    {
        const int concurrentTasks = 30;
        const int iterationsPerTask = 300;
        var errors = new ConcurrentBag<string>();

        var testValues = new decimal[]
        {
            0m,
            -1234.56m,
            99999999.99m,
            0.0000001m,
            125000.75m,
            -0.01m
        };

        var tasks = new Task[concurrentTasks];
        for (var t = 0; t < concurrentTasks; t++)
        {
            var taskId = t;
            tasks[t] = Task.Run(() =>
            {
                var key = new byte[32];
                RandomNumberGenerator.Fill(key);

                for (var i = 0; i < iterationsPerTask; i++)
                {
                    var expected = testValues[(taskId + i) % testValues.Length];
                    var encResult = AesGcmAuthenticatedEncryptionEngine.Shared.EncryptDecimal(expected, key);
                    if (encResult.IsFailure)
                    {
                        errors.Add($"EncryptDecimal failed: {encResult.Error.Description}");
                        continue;
                    }

                    var decResult = AesGcmAuthenticatedEncryptionEngine.Shared.DecryptDecimal(encResult.Value, key);
                    if (decResult.IsFailure)
                    {
                        errors.Add($"DecryptDecimal failed: {decResult.Error.Description}");
                        continue;
                    }

                    if (decResult.Value != expected)
                    {
                        errors.Add($"Decimal mismatch: expected {expected}, got {decResult.Value}");
                    }
                }
            });
        }

        await Task.WhenAll(tasks);
        errors.Should().BeEmpty("concurrent decimal encryption must be 100% accurate");
    }

    [Fact]
    public async Task Shared_ConcurrentSpanOverload_WithSharedEngine()
    {
        const int concurrentTasks = 30;
        const int iterationsPerTask = 300;
        var errors = new ConcurrentBag<string>();

        var tasks = new Task[concurrentTasks];
        for (var t = 0; t < concurrentTasks; t++)
        {
            var taskId = t;
            tasks[t] = Task.Run(() =>
            {
                var key = new byte[32];
                RandomNumberGenerator.Fill(key);

                for (var i = 0; i < iterationsPerTask; i++)
                {
                    var plaintext = Encoding.UTF8.GetBytes($"SpanPayload-{taskId}-{i}");
                    var nonce = new byte[12];
                    var cipher = new byte[plaintext.Length];
                    var tag = new byte[16];

                    var encRes = AesGcmAuthenticatedEncryptionEngine.Shared.Encrypt(plaintext, key, nonce, cipher, tag);
                    if (encRes.IsFailure)
                    {
                        errors.Add($"Span Encrypt failed: {encRes.Error.Description}");
                        continue;
                    }

                    var decrypted = new byte[plaintext.Length];
                    var decRes = AesGcmAuthenticatedEncryptionEngine.Shared.Decrypt(cipher, key, nonce, tag, default, decrypted, out var written);
                    if (decRes.IsFailure)
                    {
                        errors.Add($"Span Decrypt failed: {decRes.Error.Description}");
                        continue;
                    }

                    if (Encoding.UTF8.GetString(decrypted) != Encoding.UTF8.GetString(plaintext))
                    {
                        errors.Add("Span decrypted payload mismatch");
                    }
                }
            });
        }

        await Task.WhenAll(tasks);
        errors.Should().BeEmpty("span overloads under concurrency must be reliable");
    }

    [Fact]
    public async Task Shared_TamperedPayloadUnderConcurrency_FailsCleanlyWithoutCorruptingEngineState()
    {
        const int concurrentTasks = 20;
        const int iterationsPerTask = 200;
        var errors = new ConcurrentBag<string>();

        var tasks = new Task[concurrentTasks];
        for (var t = 0; t < concurrentTasks; t++)
        {
            var taskId = t;
            tasks[t] = Task.Run(() =>
            {
                var key = new byte[32];
                RandomNumberGenerator.Fill(key);

                for (var i = 0; i < iterationsPerTask; i++)
                {
                    var plaintext = Encoding.UTF8.GetBytes($"Valid-{taskId}-{i}");
                    var encrypted = AesGcmAuthenticatedEncryptionEngine.Shared.Encrypt(plaintext, key).Value;

                    // Decrypt tampered
                    var tamperedCipher = encrypted.Ciphertext.ToArray();
                    tamperedCipher[0] ^= 0xAA;

                    var dummyOut = new byte[plaintext.Length];
                    var tamperedResult = AesGcmAuthenticatedEncryptionEngine.Shared.Decrypt(
                        tamperedCipher,
                        key,
                        encrypted.Nonce.Span,
                        encrypted.Tag.Span,
                        default,
                        dummyOut,
                        out var written);

                    if (tamperedResult.IsSuccess)
                    {
                        errors.Add($"Expected tampering rejection but got success on iter {i}");
                    }

                    // Immediately decrypt valid payload on the same thread/engine
                    var validResult = AesGcmAuthenticatedEncryptionEngine.Shared.Decrypt(
                        encrypted.Ciphertext.Span,
                        key,
                        encrypted.Nonce.Span,
                        encrypted.Tag.Span,
                        default,
                        dummyOut,
                        out var validWritten);

                    if (validResult.IsFailure)
                    {
                        errors.Add($"Valid decrypt failed following tampered decrypt: {validResult.Error.Description}");
                    }
                }
            });
        }

        await Task.WhenAll(tasks);
        errors.Should().BeEmpty("engine must handle tampered payloads cleanly under concurrent load");
    }
}
