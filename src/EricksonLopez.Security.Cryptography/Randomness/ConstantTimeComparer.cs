// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Randomness;

using System;
using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Unicode;
using EricksonLopez.Security.Abstractions.Randomness;

/// <summary>
/// Provides side-channel resistant constant-time comparisons over sensitive buffers using
/// <see cref="CryptographicOperations.FixedTimeEquals"/> and per-process keyed HMAC-SHA256 length-blinding.
/// </summary>
public sealed class ConstantTimeComparer : IConstantTimeComparer
{
    private const int StackUtf8BufferLimit = 256;
    private static readonly byte[] s_blindKey = RandomNumberGenerator.GetBytes(32);

    /// <summary>
    /// Initializes a new instance of the <see cref="ConstantTimeComparer"/> class.
    /// </summary>
    public ConstantTimeComparer()
    {
    }

    /// <summary>
    /// Gets the shared singleton instance of <see cref="ConstantTimeComparer"/>.
    /// </summary>
    public static readonly ConstantTimeComparer Shared = new();

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right) =>
        CryptographicOperations.FixedTimeEquals(left, right);

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public bool FixedTimeEquals(ReadOnlySpan<char> left, ReadOnlySpan<char> right) =>
        FixedTimeEqualsSecure(left, right);

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public bool FixedTimeEqualsSecure(ReadOnlySpan<char> left, ReadOnlySpan<char> right)
    {
        Span<byte> leftHash = stackalloc byte[32];
        Span<byte> rightHash = stackalloc byte[32];

        ComputeUtf8KeyedHash(left, leftHash);
        ComputeUtf8KeyedHash(right, rightHash);

        bool matches = CryptographicOperations.FixedTimeEquals(leftHash, rightHash);

        // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(leftHash);
        // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(rightHash);

        return matches;
    }

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public bool FixedTimeEqualsSecure(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        Span<byte> leftHash = stackalloc byte[32];
        Span<byte> rightHash = stackalloc byte[32];

        HMACSHA256.HashData(s_blindKey, left, leftHash);
        HMACSHA256.HashData(s_blindKey, right, rightHash);

        bool matches = CryptographicOperations.FixedTimeEquals(leftHash, rightHash);

        // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(leftHash);
        // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(rightHash);

        return matches;
    }

    /// <summary>
    /// Compares two strings in constant time without leaking target secret length or null-branch timing differences.
    /// </summary>
    /// <param name="left">The left string.</param>
    /// <param name="right">The right string.</param>
    /// <returns><see langword="true"/> if strings are identical in constant time; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public static bool Equals(string? left, string? right)
    {
        if (left is null && right is null)
        {
            return true;
        }

        if (left is null || right is null)
        {
            ReadOnlySpan<char> nonNullSpan = (left ?? right).AsSpan();
            _ = Shared.FixedTimeEqualsSecure(nonNullSpan, ReadOnlySpan<char>.Empty);
            return false;
        }

        return Shared.FixedTimeEqualsSecure(left.AsSpan(), right.AsSpan());
    }

    private static void ComputeUtf8KeyedHash(ReadOnlySpan<char> chars, Span<byte> destination)
    {
        long maxUtf8Bytes = 1L + ((long)chars.Length * 3L);
        if (maxUtf8Bytes <= StackUtf8BufferLimit)
        {
            Span<byte> utf8Buffer = stackalloc byte[StackUtf8BufferLimit];
            int length = EncodeCanonicalChars(chars, utf8Buffer);
            HMACSHA256.HashData(s_blindKey, utf8Buffer[..length], destination);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(utf8Buffer[..length]);
        }
        else
        {
            int rentSize = checked((int)maxUtf8Bytes);
            byte[] rented = ArrayPool<byte>.Shared.Rent(rentSize);
            try
            {
                int length = EncodeCanonicalChars(chars, rented);
                HMACSHA256.HashData(s_blindKey, rented.AsSpan(0, length), destination);
            }
            finally
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(rented.AsSpan(0, rentSize));
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    private static int EncodeCanonicalChars(ReadOnlySpan<char> chars, Span<byte> destination)
    {
        OperationStatus status = Utf8.FromUtf16(chars, destination[1..], out _, out int bytesWritten, replaceInvalidSequences: false);
        if (status == OperationStatus.Done)
        {
            destination[0] = 0x01;
            return 1 + bytesWritten;
        }

        ReadOnlySpan<byte> rawUtf16 = MemoryMarshal.AsBytes(chars);
        destination[0] = 0x02;
        rawUtf16.CopyTo(destination[1..]);
        return 1 + rawUtf16.Length;
    }
}
