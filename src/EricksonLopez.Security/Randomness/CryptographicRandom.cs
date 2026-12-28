// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Randomness;

using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Randomness;

/// <summary>
/// Provides a thread-safe implementation of <see cref="ICryptographicRandomNumberGenerator"/>
/// utilizing the underlying operating system Cryptographically Secure Pseudo-Random Number Generator (CSPRNG).
/// </summary>
public sealed class CryptographicRandom : ICryptographicRandomNumberGenerator
{
    /// <summary>
    /// Initializes a new instance of the <see cref="CryptographicRandom"/> class.
    /// </summary>
    public CryptographicRandom()
    {
    }

    /// <summary>
    /// Gets the shared singleton instance of <see cref="CryptographicRandom"/>.
    /// </summary>
    public static readonly CryptographicRandom Shared = new();

    /// <inheritdoc />
    public void Fill(Span<byte> destination) => RandomNumberGenerator.Fill(destination);

    /// <inheritdoc />
    public int GetInt32(int fromInclusive, int toExclusive) => RandomNumberGenerator.GetInt32(fromInclusive, toExclusive);

    /// <inheritdoc />
    public byte[] GetBytes(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        return RandomNumberGenerator.GetBytes(count);
    }

    /// <summary>
    /// Generates a cryptographically random URL-safe base64 string with the specified byte entropy.
    /// </summary>
    /// <param name="byteLength">The entropy byte count.</param>
    /// <returns>A URL-safe random string.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="byteLength"/> is less than or equal to zero.</exception>
    public string GetUrlSafeString(int byteLength = 32)
    {
        if (byteLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(byteLength), byteLength, "Byte length must be greater than zero.");
        }

        var randomBytes = GetBytes(byteLength);
        try
        {
            return Base64Url.EncodeToString(randomBytes);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(randomBytes);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Attempts to generate a cryptographically random URL-safe base64 string into the specified destination span.
    /// </summary>
    /// <param name="destination">The destination character span to receive the encoded string.</param>
    /// <param name="byteLength">The number of random entropy bytes to generate. Must be greater than zero.</param>
    /// <param name="charsWritten">When this method returns, contains the number of characters written to <paramref name="destination"/>.</param>
    /// <returns><see langword="true"/> if the characters were successfully written; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="byteLength"/> is less than or equal to zero.</exception>
    public bool TryGetUrlSafeString(Span<char> destination, int byteLength, out int charsWritten)
    {
        if (byteLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(byteLength), byteLength, "Byte length must be greater than zero.");
        }

        Span<byte> randomBytes = byteLength <= 256 ? stackalloc byte[byteLength] : new byte[byteLength];
        RandomNumberGenerator.Fill(randomBytes);

        try
        {
            if (!Base64Url.TryEncodeToChars(randomBytes, destination, out charsWritten))
            {
                charsWritten = 0;
                return false;
            }

            return true;
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(randomBytes);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Generates a cryptographically random lowercase hex string with the specified byte entropy.
    /// </summary>
    /// <param name="byteLength">The entropy byte count.</param>
    /// <returns>A hex-encoded random string.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="byteLength"/> is less than or equal to zero.</exception>
    public string GetHexString(int byteLength = 32)
    {
        if (byteLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(byteLength), byteLength, "Byte length must be greater than zero.");
        }

        byte[] randomBytes = GetBytes(byteLength);
        try
        {
            return Convert.ToHexStringLower(randomBytes);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(randomBytes);
        }
        // Stryker restore all
    }
}
