// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tokens;

using System;
using System.Buffers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using EricksonLopez.Security.Abstractions.Tokens;

/// <summary>
/// Provides a token hasher implementation using keyed HMAC-SHA256 to produce secure,
/// deterministic hash digests for database token lookup without storing reversible token plaintext.
/// </summary>
public sealed class HmacSha256TokenHasher : ITokenHasher, IDisposable
{
    /// <summary>
    /// Specifies the maximum token character length accepted by <see cref="HmacSha256TokenHasher"/> to bound memory and CPU consumption.
    /// </summary>
    public const int MaxTokenLengthChars = 4096;

    private readonly byte[] _pepperKey;
    private int _disposed;

    /// <summary>
    /// Gets a value indicating whether this instance has been disposed.
    /// </summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>
    /// Initializes a new instance of the <see cref="HmacSha256TokenHasher"/> class with an HMAC pepper key.
    /// </summary>
    /// <param name="pepperKey">The secret pepper key bytes (must be at least 32 bytes / 256 bits).</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="pepperKey"/> is less than 32 bytes.</exception>
    public HmacSha256TokenHasher(ReadOnlySpan<byte> pepperKey)
    {
        if (pepperKey.Length < 32)
        {
            throw new ArgumentOutOfRangeException(nameof(pepperKey), pepperKey.Length, "HMAC-SHA256 token key must be at least 256 bits (32 bytes).");
        }

        _pepperKey = pepperKey.ToArray();
    }

    internal byte[] PepperKey => _pepperKey;

    /// <summary>
    /// Scrubs the in-memory HMAC pepper key bytes and marks this hasher as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Subsequent hashing or verification calls
    /// throw <see cref="ObjectDisposedException"/>.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_pepperKey);
    }

    /// <summary>
    /// Computes the cryptographic hash of a token into a destination character span without heap allocations for typical tokens.
    /// </summary>
    /// <param name="token">The token character span to hash (1 to <see cref="MaxTokenLengthChars"/> characters).</param>
    /// <param name="destination">The destination buffer which must be at least 64 characters in length.</param>
    /// <param name="charsWritten">When this method returns, contains the number of characters written to <paramref name="destination"/>.</param>
    /// <returns><see langword="true"/> if the hash was successfully written; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">This hasher has been disposed.</exception>
    public bool TryHashToken(ReadOnlySpan<char> token, Span<char> destination, out int charsWritten)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        charsWritten = 0;
        if (token.IsEmpty || token.Length > MaxTokenLengthChars || destination.Length < 64)
        {
            return false;
        }

        Span<byte> hash = stackalloc byte[32];
        try
        {
            ComputeHmacBytes(token, hash);
            FormatHexLower(hash, destination[..64]);
            charsWritten = 64;
            return true;
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public string HashToken(ReadOnlySpan<char> token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (token.IsEmpty)
        {
            throw new ArgumentException("Token cannot be empty.", nameof(token));
        }

        if (token.Length > MaxTokenLengthChars)
        {
            throw new ArgumentOutOfRangeException(
                nameof(token),
                token.Length,
                $"Token length cannot exceed {MaxTokenLengthChars} characters.");
        }

        Span<char> hexChars = stackalloc char[64];
        try
        {
            TryHashToken(token, hexChars, out _);
            return new string(hexChars);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(hexChars));
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public bool VerifyToken(ReadOnlySpan<char> token, string expectedHash)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (token.IsEmpty ||
            token.Length > MaxTokenLengthChars ||
            string.IsNullOrEmpty(expectedHash) ||
            expectedHash.Length != 64)
        {
            return false;
        }

        Span<byte> actualBytes = stackalloc byte[32];
        Span<byte> expectedBytes = stackalloc byte[32];
        try
        {
            ComputeHmacBytes(token, actualBytes);
            bool validHex = TryDecodeHexConstantTime(expectedHash.AsSpan(), expectedBytes);
            bool matches = CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
            return validHex & matches;
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(actualBytes);
            CryptographicOperations.ZeroMemory(expectedBytes);
        }
        // Stryker restore all
    }

    private void ComputeHmacBytes(ReadOnlySpan<char> token, Span<byte> destination32)
    {
        int maxByteCount = Encoding.UTF8.GetMaxByteCount(token.Length);
        byte[]? rented = null;
        Span<byte> tokenBytes = maxByteCount <= 256
            ? stackalloc byte[maxByteCount]
            : (rented = ArrayPool<byte>.Shared.Rent(maxByteCount));

        try
        {
            int actualBytes = Encoding.UTF8.GetBytes(token, tokenBytes);
            HMACSHA256.HashData(_pepperKey, tokenBytes[..actualBytes], destination32);
        }
        finally
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(tokenBytes);
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool TryDecodeHexConstantTime(ReadOnlySpan<char> hex64, Span<byte> destination32)
    {
        int invalidAccumulator = 0;
        for (int i = 0; i < 32; i++)
        {
            int hi = DecodeHexNibbleConstantTime(hex64[i * 2]);
            int lo = DecodeHexNibbleConstantTime(hex64[i * 2 + 1]);
            invalidAccumulator |= hi | lo;
            destination32[i] = (byte)(((hi & 0x0F) << 4) | (lo & 0x0F));
        }

        return (invalidAccumulator & ~0xFF) == 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int DecodeHexNibbleConstantTime(char c)
    {
        int x = c;
        // Branchless range checks for '0'..'9', 'A'..'F', 'a'..'f'
        int isDigit = ((x - '0') | ('9' - x)) >> 31; // 0 if digit, -1 otherwise
        int isUpper = ((x - 'A') | ('F' - x)) >> 31; // 0 if upper, -1 otherwise
        int isLower = ((x - 'a') | ('f' - x)) >> 31; // 0 if lower, -1 otherwise

        int digitVal = (x - '0') & ~isDigit;
        int upperVal = (x - 'A' + 10) & ~isUpper;
        int lowerVal = (x - 'a' + 10) & ~isLower;

        int invalidMask = isDigit & isUpper & isLower; // -1 if none matched, 0 if valid
        return digitVal | upperVal | lowerVal | invalidMask;
    }

    private static void FormatHexLower(ReadOnlySpan<byte> bytes, Span<char> destination)
    {
        const string hexAlphabet = "0123456789abcdef";
        for (int i = 0; i < bytes.Length; i++)
        {
            byte b = bytes[i];
            destination[i * 2] = hexAlphabet[b >> 4];
            destination[i * 2 + 1] = hexAlphabet[b & 0x0F];
        }
    }
}
