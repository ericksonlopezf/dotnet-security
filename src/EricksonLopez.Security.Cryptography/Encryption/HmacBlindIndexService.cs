// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Encryption;

using System;
using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using EricksonLopez.Security.Abstractions.Cryptography;

/// <summary>
/// Provides HKDF-SHA256 + HMAC-SHA256 deterministic blind indexing for encrypted PII lookup columns
/// with domain-separated subkey derivation and deterministic key zeroization on disposal.
/// </summary>
/// <remarks>
/// Low-Entropy PII Warning: Deterministic blind indexes enable equality lookups over encrypted columns,
/// which inherently permits frequency analysis and dictionary enumeration over small input spaces (such as
/// ZIP codes, dates of birth, or short numeric identifiers). Always bind indexes to a narrow tenant and
/// column <c>domainContext</c> and restrict blind indexing to high-selectivity lookups.
/// </remarks>
public sealed class HmacBlindIndexService : IBlindIndexService, IDisposable
{
    private const int KeySizeBytes = 32;
    private const int StackBufferLimit = 256;

    /// <summary>
    /// Specifies the default HKDF context info string for deriving the blind index subkey.
    /// </summary>
    public const string DefaultHkdfInfo = "EricksonLopez.Security.PII.BlindIndex";

    private readonly byte[] _derivedHmacKey;
    private int _disposed;

    /// <summary>
    /// Gets a value indicating whether this blind index service has been disposed.
    /// </summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>
    /// Initializes a new instance of the <see cref="HmacBlindIndexService"/> class by deriving a 256-bit
    /// subkey from the provided 256-bit master key via HKDF-SHA256.
    /// </summary>
    /// <param name="masterKey">The 32-byte (256-bit) master key.</param>
    /// <param name="hkdfInfo">The non-empty HKDF info domain-separation label.</param>
    /// <exception cref="ArgumentNullException"><paramref name="masterKey"/> or <paramref name="hkdfInfo"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="masterKey"/> is not 32 bytes long or <paramref name="hkdfInfo"/> is empty/whitespace.</exception>
    public HmacBlindIndexService(byte[] masterKey, string hkdfInfo = DefaultHkdfInfo)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        ArgumentNullException.ThrowIfNull(hkdfInfo);

        if (string.IsNullOrWhiteSpace(hkdfInfo))
        {
            throw new ArgumentException("HKDF domain info label cannot be empty or whitespace.", nameof(hkdfInfo));
        }

        if (masterKey.Length != KeySizeBytes)
        {
            throw new ArgumentException($"Master key must be exactly {KeySizeBytes} bytes (256 bits).", nameof(masterKey));
        }

        _derivedHmacKey = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            masterKey,
            KeySizeBytes,
            info: Encoding.UTF8.GetBytes(hkdfInfo.Trim()));
    }

    /// <summary>
    /// Computes an uppercase hexadecimal HMAC-SHA256 blind index for the normalized plaintext.
    /// Returns <see cref="string.Empty"/> when the input is <see langword="null"/> or whitespace.
    /// </summary>
    /// <param name="normalizedPlaintext">The plaintext value to normalize and hash.</param>
    /// <returns>A 64-character uppercase hexadecimal HMAC-SHA256 digest, or <see cref="string.Empty"/>.</returns>
    /// <exception cref="ObjectDisposedException">This service instance has been disposed.</exception>
    public string ComputeBlindIndex(string? normalizedPlaintext)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(normalizedPlaintext))
        {
            return string.Empty;
        }

        string canonical = NormalizeCanonical(normalizedPlaintext);
        Span<byte> mac = stackalloc byte[KeySizeBytes];
        ComputeHmacUtf8(_derivedHmacKey, canonical.AsSpan(), mac);
        string hex = Convert.ToHexString(mac);
        // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(mac);
        return hex;
    }

    /// <summary>
    /// Computes a domain-separated uppercase hexadecimal HMAC-SHA256 blind index bound to a specific
    /// entity, column, or tenant context, preventing cross-column or cross-tenant correlation of identical PII values.
    /// </summary>
    /// <param name="normalizedPlaintext">The plaintext value to normalize and hash.</param>
    /// <param name="domainContext">Non-empty domain separation context binding the blind index to its target scope.</param>
    /// <returns>A 64-character uppercase hexadecimal HMAC-SHA256 digest, or <see cref="string.Empty"/> when <paramref name="normalizedPlaintext"/> is <see langword="null"/> or whitespace.</returns>
    /// <exception cref="ObjectDisposedException">This service instance has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="domainContext"/> is <see langword="null"/> or whitespace.</exception>
    public string ComputeBlindIndex(string? normalizedPlaintext, string domainContext)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(domainContext))
        {
            throw new ArgumentException("Domain context cannot be null or whitespace.", nameof(domainContext));
        }

        if (string.IsNullOrWhiteSpace(normalizedPlaintext))
        {
            return string.Empty;
        }

        string canonical = NormalizeCanonical(normalizedPlaintext);
        Span<byte> domainKey = stackalloc byte[KeySizeBytes];
        Span<byte> mac = stackalloc byte[KeySizeBytes];
        try
        {
            DeriveDomainSubkey(domainContext.Trim(), domainKey);
            ComputeHmacUtf8(domainKey, canonical.AsSpan(), mac);
            return Convert.ToHexString(mac);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(domainKey);
            CryptographicOperations.ZeroMemory(mac);
        }
    }

    /// <summary>
    /// Computes a deterministic 64-character lowercase hexadecimal HKDF+HMAC-SHA256 blind index over the exact trimmed NFC UTF-8 string
    /// without altering character case (ideal for caller-normalized identifiers).
    /// </summary>
    /// <param name="normalizedValue">The caller-normalized value (for example, <c>email.Trim().ToLowerInvariant()</c>).</param>
    /// <returns>A 64-character lowercase hexadecimal HMAC-SHA256 digest, or <see cref="string.Empty"/> when null or whitespace.</returns>
    /// <exception cref="ObjectDisposedException">This service instance has been disposed.</exception>
    public string ComputeExactBlindIndex(string? normalizedValue)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(normalizedValue))
        {
            return string.Empty;
        }

        string trimmed = normalizedValue.Trim().Normalize(NormalizationForm.FormC);
        Span<byte> mac = stackalloc byte[KeySizeBytes];
        ComputeHmacUtf8(_derivedHmacKey, trimmed.AsSpan(), mac);
        string hex = Convert.ToHexString(mac).ToLowerInvariant();
        // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(mac);
        return hex;
    }

    /// <summary>
    /// Computes a domain-separated 64-character lowercase hexadecimal HKDF+HMAC-SHA256 blind index over the exact trimmed NFC UTF-8 string.
    /// </summary>
    /// <param name="normalizedValue">The caller-normalized value.</param>
    /// <param name="domainContext">Non-empty domain separation context binding the blind index to its target scope.</param>
    /// <returns>A 64-character lowercase hexadecimal HMAC-SHA256 digest, or <see cref="string.Empty"/> when <paramref name="normalizedValue"/> is null or whitespace.</returns>
    /// <exception cref="ObjectDisposedException">This service instance has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="domainContext"/> is null or whitespace.</exception>
    public string ComputeExactBlindIndex(string? normalizedValue, string domainContext)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(domainContext))
        {
            throw new ArgumentException("Domain context cannot be null or whitespace.", nameof(domainContext));
        }

        if (string.IsNullOrWhiteSpace(normalizedValue))
        {
            return string.Empty;
        }

        string trimmed = normalizedValue.Trim().Normalize(NormalizationForm.FormC);
        Span<byte> domainKey = stackalloc byte[KeySizeBytes];
        Span<byte> mac = stackalloc byte[KeySizeBytes];
        try
        {
            DeriveDomainSubkey(domainContext.Trim(), domainKey);
            ComputeHmacUtf8(domainKey, trimmed.AsSpan(), mac);
            return Convert.ToHexString(mac).ToLowerInvariant();
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(domainKey);
            CryptographicOperations.ZeroMemory(mac);
        }
    }

    /// <summary>
    /// Scrubs the HKDF-derived HMAC blind index key from memory.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent; subsequent calls after disposal complete immediately.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_derivedHmacKey);
        }
    }

    private static string NormalizeCanonical(string value) =>
        value.Trim().Normalize(NormalizationForm.FormC).ToUpperInvariant();

    private void DeriveDomainSubkey(string trimmedDomain, Span<byte> destination)
    {
        int domainByteCount = Encoding.UTF8.GetByteCount(trimmedDomain);
        int framedLen = 7 + domainByteCount; // "domain:" prefix ensures disjoint HKDF info domain
        if (framedLen <= StackBufferLimit)
        {
            Span<byte> info = stackalloc byte[framedLen];
            "domain:"u8.CopyTo(info);
            Encoding.UTF8.GetBytes(trimmedDomain.AsSpan(), info[7..]);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, _derivedHmacKey, destination, salt: ReadOnlySpan<byte>.Empty, info: info);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(info);
        }
        else
        {
            byte[] rented = ArrayPool<byte>.Shared.Rent(framedLen);
            try
            {
                "domain:"u8.CopyTo(rented);
                Encoding.UTF8.GetBytes(trimmedDomain.AsSpan(), rented.AsSpan(7, domainByteCount));
                HKDF.DeriveKey(HashAlgorithmName.SHA256, _derivedHmacKey, destination, salt: ReadOnlySpan<byte>.Empty, info: rented.AsSpan(0, framedLen));
            }
            finally
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(rented.AsSpan(0, framedLen));
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    private static void ComputeHmacUtf8(ReadOnlySpan<byte> key, ReadOnlySpan<char> value, Span<byte> destination)
    {
        int byteCount = Encoding.UTF8.GetByteCount(value);
        if (byteCount <= StackBufferLimit)
        {
            Span<byte> utf8 = stackalloc byte[byteCount];
            Encoding.UTF8.GetBytes(value, utf8);
            HMACSHA256.HashData(key, utf8, destination);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(utf8);
        }
        else
        {
            byte[] rented = ArrayPool<byte>.Shared.Rent(byteCount);
            try
            {
                int written = Encoding.UTF8.GetBytes(value, rented);
                HMACSHA256.HashData(key, rented.AsSpan(0, written), destination);
            }
            finally
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(rented.AsSpan(0, byteCount));
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }
}
