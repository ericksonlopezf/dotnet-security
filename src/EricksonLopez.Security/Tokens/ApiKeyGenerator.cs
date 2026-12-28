// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tokens;

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Randomness;

/// <summary>
/// Provides a generator implementation for issuing structured, cryptographically high-entropy API keys.
/// Formats keys as: <c>{prefix}_{idHex16}_{secretBase62_44}</c> carrying over 261 bits of uniform CSPRNG entropy.
/// Persists only the hashed secret while returning the full plaintext key once upon issuance.
/// </summary>
public sealed class ApiKeyGenerator : IApiKeyGenerator
{
    /// <summary>
    /// Specifies the length in characters of the generated Base62 secret segment (44 Base62 chars = 261.98 bits of uniform entropy, &gt;= 256 bits).
    /// </summary>
    public const int SecretSegmentLengthChars = 44;

    private const string Base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    private readonly ITokenHasher _tokenHasher;

    /// <summary>
    /// Initializes a new instance of the <see cref="ApiKeyGenerator"/> class with a specified token hasher.
    /// </summary>
    /// <param name="tokenHasher">The token hasher used to hash issued API key secrets.</param>
    /// <exception cref="ArgumentNullException"><paramref name="tokenHasher"/> is <see langword="null"/>.</exception>
    public ApiKeyGenerator(ITokenHasher tokenHasher)
    {
        _tokenHasher = tokenHasher ?? throw new ArgumentNullException(nameof(tokenHasher));
    }

    /// <inheritdoc />
    public ApiKeyIssuanceResult GenerateApiKey(
        string ownerId,
        string name,
        string prefix = "ek_live",
        TimeSpan? lifetime = null,
        IReadOnlySet<string>? scopes = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerId);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);

        string cleanPrefix = NormalizeAndValidatePrefix(prefix);
        string keyIdPart = CryptographicRandom.Shared.GetHexString(8);

        Span<char> secretChars = stackalloc char[SecretSegmentLengthChars];
        string secretPart;
        string hashedSecret;
        try
        {
            FillUniformBase62Secret(secretChars);
            secretPart = new string(secretChars);
            hashedSecret = _tokenHasher.HashToken(secretChars);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(secretChars));
        }
        // Stryker restore all

        var keyId = new ApiKeyId($"{cleanPrefix}_{keyIdPart}");
        string fullPlaintextApiKey = $"{keyId.Value}_{secretPart}";
        string displayPrefix = $"{keyId.Value}_****";

        var now = DateTimeOffset.UtcNow;
        var effectiveLifetime = lifetime ?? TimeSpan.FromDays(365);
        var expiresAt = now.Add(effectiveLifetime);

        var apiKeyEntity = new ApiKey(
            Id: keyId,
            OwnerId: ownerId.Trim(),
            Name: name.Trim(),
            DisplayPrefix: displayPrefix,
            HashedSecret: hashedSecret,
            CreatedAtUtc: now,
            ExpiresAtUtc: expiresAt,
            Scopes: scopes);

        return new ApiKeyIssuanceResult(apiKeyEntity, fullPlaintextApiKey);
    }

    /// <summary>
    /// Issues a new structured API key and returns the full plaintext secret wrapped inside a zeroizable <see cref="Memory.SecretBuffer"/>,
    /// preventing long-term retention of sensitive credentials in the managed garbage collection heap.
    /// </summary>
    /// <param name="ownerId">The owner or tenant identifier.</param>
    /// <param name="name">The human-readable key name.</param>
    /// <param name="prefix">The key prefix.</param>
    /// <param name="lifetime">Optional key lifetime.</param>
    /// <param name="scopes">Optional authorized scopes.</param>
    /// <returns>A tuple containing the persisted <see cref="ApiKey"/> descriptor and the zeroizable <see cref="Memory.SecretBuffer"/> containing the UTF-8 plaintext key bytes.</returns>
    /// <exception cref="ArgumentException"><paramref name="ownerId"/>, <paramref name="name"/>, or <paramref name="prefix"/> is null, whitespace, or malformed.</exception>
    public (ApiKey Key, Memory.SecretBuffer SecretBuffer) GenerateApiKeySecretBuffer(
        string ownerId,
        string name,
        string prefix = "ek_live",
        TimeSpan? lifetime = null,
        IReadOnlySet<string>? scopes = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerId);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);

        string cleanPrefix = NormalizeAndValidatePrefix(prefix);
        string keyIdPart = CryptographicRandom.Shared.GetHexString(8);
        var keyId = new ApiKeyId($"{cleanPrefix}_{keyIdPart}");
        string displayPrefix = $"{keyId.Value}_****";

        Span<char> secretChars = stackalloc char[SecretSegmentLengthChars];
        try
        {
            FillUniformBase62Secret(secretChars);

            string hashedSecret;
            if (_tokenHasher is HmacSha256TokenHasher hmac)
            {
                Span<char> hashChars = stackalloc char[64];
                try
                {
                    hmac.TryHashToken(secretChars, hashChars, out _);
                    hashedSecret = new string(hashChars);
                }
                // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
                finally
                {
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(hashChars));
                }
                // Stryker restore all
            }
            else
            {
                hashedSecret = _tokenHasher.HashToken(secretChars);
            }

            var now = DateTimeOffset.UtcNow;
            var effectiveLifetime = lifetime ?? TimeSpan.FromDays(365);
            var expiresAt = now.Add(effectiveLifetime);

            var apiKeyEntity = new ApiKey(
                Id: keyId,
                OwnerId: ownerId.Trim(),
                Name: name.Trim(),
                DisplayPrefix: displayPrefix,
                HashedSecret: hashedSecret,
                CreatedAtUtc: now,
                ExpiresAtUtc: expiresAt,
                Scopes: scopes);

            int totalLength = keyId.Value.Length + 1 + SecretSegmentLengthChars;
            var secretBuffer = new Memory.SecretBuffer(totalLength);
            Span<byte> destSpan = secretBuffer.GetWritableSpan();
            int written = Encoding.UTF8.GetBytes(keyId.Value, destSpan);
            destSpan[written++] = (byte)'_';
            Encoding.UTF8.GetBytes(secretChars, destSpan[written..]);

            return (apiKeyEntity, secretBuffer);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(secretChars));
        }
        // Stryker restore all
    }

    private static void FillUniformBase62Secret(Span<char> destination)
    {
        for (int i = 0; i < destination.Length; i++)
        {
            destination[i] = Base62Alphabet[RandomNumberGenerator.GetInt32(Base62Alphabet.Length)];
        }
    }

    private static string NormalizeAndValidatePrefix(string prefix)
    {
        string clean = prefix.Trim().Trim('_');
        if (clean.Length == 0 || clean.Length > 64)
        {
            throw new ArgumentException("API key prefix must contain at least one non-underscore character and at most 64 characters.", nameof(prefix));
        }

        bool prevUnderscore = false;
        for (int i = 0; i < clean.Length; i++)
        {
            char c = clean[i];
            if (c == '_')
            {
                if (prevUnderscore)
                {
                    throw new ArgumentException("API key prefix cannot contain consecutive underscores.", nameof(prefix));
                }

                prevUnderscore = true;
            }
            else if (char.IsAsciiLetterOrDigit(c) || c == '-')
            {
                prevUnderscore = false;
            }
            else
            {
                throw new ArgumentException("API key prefix may only contain ASCII letters, digits, hyphens, and single internal underscores.", nameof(prefix));
            }
        }

        return clean;
    }
}
