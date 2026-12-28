// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Benchmarks;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Tokens;

[MemoryDiagnoser]
[SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "BenchmarkDotNet requires instance benchmark methods.")]
public class SecurityBenchmarks : IDisposable
{
    private byte[] _key = null!;
    private byte[] _plaintext = null!;

    private byte[] _encryptNonce = null!;
    private byte[] _encryptCiphertext = null!;
    private byte[] _encryptTag = null!;

    private byte[] _decryptNonce = null!;
    private byte[] _decryptCiphertext = null!;
    private byte[] _decryptTag = null!;

    private byte[] _chachaEncryptNonce = null!;
    private byte[] _chachaEncryptCiphertext = null!;
    private byte[] _chachaEncryptTag = null!;

    private byte[] _chachaDecryptNonce = null!;
    private byte[] _chachaDecryptCiphertext = null!;
    private byte[] _chachaDecryptTag = null!;

    private byte[] _decryptedBuffer = null!;
    private string _password = null!;
    private string _token = null!;
    private byte[] _leftBytes = null!;
    private byte[] _rightBytes = null!;
    private Pbkdf2PasswordHasher _fastPbkdf2 = null!;
    private Pbkdf2PasswordHasher _productionPbkdf2 = null!;
    private LegacyPbkdf2PasswordHasher _legacyPbkdf2 = null!;
    private CompositePasswordHasher _compositeHasher = null!;
    private HmacSha256TokenHasher _tokenHasher = null!;
    private string _legacyPbkdf2Hash = null!;
    private SecurityEnvelope _envelope = null!;
    private byte[] _serializedEnvelope = null!;
    private byte[] _envelopeDestination = null!;

    [GlobalSetup]
    public void Setup()
    {
        _key = new byte[32];
        RandomNumberGenerator.Fill(_key);

        _plaintext = Encoding.UTF8.GetBytes("Realistic JSON confidential payload with 128 bytes of data to benchmark throughput.");
        _decryptedBuffer = new byte[_plaintext.Length];

        _encryptNonce = new byte[12];
        _encryptCiphertext = new byte[_plaintext.Length];
        _encryptTag = new byte[16];

        _decryptNonce = new byte[12];
        _decryptCiphertext = new byte[_plaintext.Length];
        _decryptTag = new byte[16];

        _chachaEncryptNonce = new byte[12];
        _chachaEncryptCiphertext = new byte[_plaintext.Length];
        _chachaEncryptTag = new byte[16];

        _chachaDecryptNonce = new byte[12];
        _chachaDecryptCiphertext = new byte[_plaintext.Length];
        _chachaDecryptTag = new byte[16];

        AesGcmEncryptionEngine.Shared.Encrypt(_plaintext, _key, _decryptNonce, _decryptCiphertext, _decryptTag);
        AesGcmEncryptionEngine.Shared.Decrypt(_decryptCiphertext, _key, _decryptNonce, _decryptTag, ReadOnlySpan<byte>.Empty, _decryptedBuffer, out _);

        ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(_plaintext, _key, _chachaDecryptNonce, _chachaDecryptCiphertext, _chachaDecryptTag);
        ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(_chachaDecryptCiphertext, _key, _chachaDecryptNonce, _chachaDecryptTag, ReadOnlySpan<byte>.Empty, _decryptedBuffer, out _);

        _password = "Password123!Secure";
        _token = "user-refresh-token-session-9876543210";

        _leftBytes = new byte[32];
        _rightBytes = new byte[32];
        RandomNumberGenerator.Fill(_leftBytes);
        Array.Copy(_leftBytes, _rightBytes, 32);

        _fastPbkdf2 = new Pbkdf2PasswordHasher(iterations: 10_000);
        _productionPbkdf2 = new Pbkdf2PasswordHasher(iterations: 210_000);
        _legacyPbkdf2 = new LegacyPbkdf2PasswordHasher(memorySizeKb: 1024, iterations: 1, parallelism: 1);
        _compositeHasher = new CompositePasswordHasher(
            primaryHasher: _fastPbkdf2,
            additionalHashers: [_legacyPbkdf2]);

        _legacyPbkdf2Hash = _legacyPbkdf2.HashPassword(_password);
        _tokenHasher = new HmacSha256TokenHasher(RandomNumberGenerator.GetBytes(32));

        _envelope = new SecurityEnvelope(
            FormatVersion: SecurityEnvelope.CurrentFormatVersion,
            Algorithm: AeadAlgorithm.Aes256Gcm,
            KeyId: KeyIdentifier.Prefixed("bench"),
            KeyVersion: KeyVersion.Initial,
            Nonce: _decryptNonce,
            Tag: _decryptTag,
            Ciphertext: _decryptCiphertext,
            AssociatedData: Encoding.UTF8.GetBytes("tenant:benchmark-tenant"));

        _serializedEnvelope = BinarySecurityEnvelopeSerializer.Shared.Serialize(_envelope);
        _envelopeDestination = new byte[_serializedEnvelope.Length + 64];
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        Dispose();
    }

    [Benchmark(Description = "AES-GCM 256-bit Encrypt (Span, Zero-Alloc)")]
    public void AesGcm_Encrypt_Span()
    {
        AesGcmEncryptionEngine.Shared.Encrypt(_plaintext, _key, _encryptNonce, _encryptCiphertext, _encryptTag);
    }

    [Benchmark(Description = "AES-GCM 256-bit Decrypt (Span, Zero-Alloc)")]
    public void AesGcm_Decrypt_Span()
    {
        AesGcmEncryptionEngine.Shared.Decrypt(_decryptCiphertext, _key, _decryptNonce, _decryptTag, ReadOnlySpan<byte>.Empty, _decryptedBuffer, out _);
    }

    [Benchmark(Description = "ChaCha20-Poly1305 Encrypt (Span, Zero-Alloc)")]
    public void ChaCha20_Encrypt_Span()
    {
        ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(_plaintext, _key, _chachaEncryptNonce, _chachaEncryptCiphertext, _chachaEncryptTag);
    }

    [Benchmark(Description = "ChaCha20-Poly1305 Decrypt (Span, Zero-Alloc)")]
    public void ChaCha20_Decrypt_Span()
    {
        ChaCha20Poly1305EncryptionEngine.Shared.Decrypt(_chachaDecryptCiphertext, _key, _chachaDecryptNonce, _chachaDecryptTag, ReadOnlySpan<byte>.Empty, _decryptedBuffer, out _);
    }

    [Benchmark(Description = "AES-GCM Parallel Concurrent Throughput (100 ops)")]
    public void AesGcm_Concurrent_Throughput()
    {
        var payloadLength = _plaintext.Length;
        Parallel.For(0, 100, _ =>
        {
            Span<byte> nonce = stackalloc byte[12];
            Span<byte> cipher = stackalloc byte[payloadLength];
            Span<byte> tag = stackalloc byte[16];
            AesGcmEncryptionEngine.Shared.Encrypt(_plaintext, _key, nonce, cipher, tag);
        });
    }

    [Benchmark(Description = "PBKDF2-SHA512 Password Hash (10k iters)")]
    public string Pbkdf2_HashPassword()
    {
        return _fastPbkdf2.HashPassword(_password);
    }

    [Benchmark(Description = "PBKDF2-SHA512 Password Hash (210K iters — PRODUCTION COST)")]
    public string Pbkdf2_HashPassword_Production()
    {
        return _productionPbkdf2.HashPassword(_password);
    }

    [Benchmark(Description = "LegacyPbkdf2 Password Hash (Fast Config)")]
    public string LegacyPbkdf2_HashPassword()
    {
        return _legacyPbkdf2.HashPassword(_password);
    }

    [Benchmark(Description = "CompositePasswordHasher Verify & Rehash Check")]
    public PasswordVerificationResult Composite_VerifyPassword()
    {
        return _compositeHasher.VerifyPassword(_password, _legacyPbkdf2Hash);
    }

    [Benchmark(Description = "SecurityEnvelope Serialize (Span, Zero-Alloc)")]
    public bool Envelope_Serialize_Span()
    {
        return BinarySecurityEnvelopeSerializer.Shared.TrySerialize(_envelope, _envelopeDestination, out _);
    }

    [Benchmark(Description = "SecurityEnvelope Deserialize")]
    public EricksonLopez.Result.Result<SecurityEnvelope> Envelope_Deserialize()
    {
        return BinarySecurityEnvelopeSerializer.Shared.Deserialize(_serializedEnvelope);
    }

    [Benchmark(Description = "ConstantTime FixedTimeEquals (32 bytes)")]
    public bool ConstantTime_Compare()
    {
        return ConstantTimeComparer.Shared.FixedTimeEquals(_leftBytes, _rightBytes);
    }

    [Benchmark(Description = "Token Generation (URL-Safe 32 bytes)")]
    public string Token_Generate()
    {
        return OpaqueTokenGenerator.Shared.GenerateUrlSafeToken(32);
    }

    [Benchmark(Description = "Token Hash (HMAC-SHA-256)")]
    public string Token_Hash()
    {
        return _tokenHasher.HashToken(_token);
    }

    [Benchmark(Description = "SecretBuffer Allocate & Dispose (ZeroMemory)")]
    public void SecretBuffer_RentAndScrub()
    {
        using var buffer = new SecretBuffer(32);
    }

    public void Dispose()
    {
        _tokenHasher?.Dispose();
        GC.SuppressFinalize(this);
    }
}
