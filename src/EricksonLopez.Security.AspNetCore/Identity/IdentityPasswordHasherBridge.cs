// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Identity;

using System;
using System.Buffers.Binary;
using Microsoft.AspNetCore.Identity;
using ElPasswordHasher = EricksonLopez.Security.Abstractions.Passwords.IPasswordHasher;
using ElPasswordVerificationResult = EricksonLopez.Security.Abstractions.Passwords.PasswordVerificationResult;

/// <summary>
/// Bridges ASP.NET Core Identity's <see cref="IPasswordHasher{TUser}"/> to the canonical
/// <see cref="ElPasswordHasher"/> from EricksonLopez.Security, enabling zero-downtime, transparent password migration
/// from ASP.NET Core Identity V2 (<c>0x00</c>) and V3 (<c>0x01</c>) binary hashes.
/// </summary>
/// <typeparam name="TUser">The user entity type.</typeparam>
public sealed class IdentityPasswordHasherBridge<TUser> : IPasswordHasher<TUser>
    where TUser : class
{
    private const int MaxLegacyBase64Length = 1024;
    private const int IdentityV2PayloadLength = 49; // 0x00 + 128-bit salt + 256-bit subkey
    private const int IdentityV3MinPayloadLength = 13; // 0x01 + prf(4) + iterCount(4) + saltLen(4)
    private const uint MaxLegacyV3Iterations = 2_000_000;

    private readonly ElPasswordHasher _hasher;

    /// <summary>
    /// Initializes a new instance of the <see cref="IdentityPasswordHasherBridge{TUser}"/> class.
    /// </summary>
    /// <param name="hasher">The underlying EricksonLopez.Security password hasher.</param>
    /// <exception cref="ArgumentNullException"><paramref name="hasher"/> is <see langword="null"/>.</exception>
    public IdentityPasswordHasherBridge(ElPasswordHasher hasher)
    {
        ArgumentNullException.ThrowIfNull(hasher);
        _hasher = hasher;
    }

    /// <inheritdoc />
    public string HashPassword(TUser user, string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        return _hasher.HashPassword(password.AsSpan());
    }

    /// <inheritdoc />
    public PasswordVerificationResult VerifyHashedPassword(TUser user, string hashedPassword, string providedPassword)
    {
        if (string.IsNullOrEmpty(hashedPassword) || string.IsNullOrEmpty(providedPassword))
        {
            return PasswordVerificationResult.Failed;
        }

        var result = _hasher.VerifyPassword(providedPassword.AsSpan(), hashedPassword);
        if (result == ElPasswordVerificationResult.Failed &&
            !hashedPassword.StartsWith('$') &&
            IsBoundedIdentityBinaryPayload(hashedPassword))
        {
            try
            {
                var identityHasher = new PasswordHasher<TUser>();
                var legacyIdentityResult = identityHasher.VerifyHashedPassword(user, hashedPassword, providedPassword);
                if (legacyIdentityResult != PasswordVerificationResult.Failed)
                {
                    return PasswordVerificationResult.SuccessRehashNeeded;
                }
            }
            catch (FormatException)
            {
                // Non-Identity hash payload; fall through to Failed.
            }
        }

        return result switch
        {
            ElPasswordVerificationResult.Success => PasswordVerificationResult.Success,
            ElPasswordVerificationResult.SuccessRehashNeeded => PasswordVerificationResult.SuccessRehashNeeded,
            _ => PasswordVerificationResult.Failed
        };
    }

    private static bool IsBoundedIdentityBinaryPayload(string candidateBase64)
    {
        if (candidateBase64.Length > MaxLegacyBase64Length)
        {
            return false;
        }

        Span<byte> decoded = stackalloc byte[768];
        if (!Convert.TryFromBase64String(candidateBase64, decoded, out int bytesWritten) || bytesWritten == 0)
        {
            return false;
        }

        if (decoded[0] == 0x00)
        {
            return bytesWritten == IdentityV2PayloadLength;
        }

        if (decoded[0] == 0x01)
        {
            if (bytesWritten < IdentityV3MinPayloadLength)
            {
                return false;
            }

            uint iterCount = BinaryPrimitives.ReadUInt32BigEndian(decoded.Slice(5, 4));
            uint saltLength = BinaryPrimitives.ReadUInt32BigEndian(decoded.Slice(9, 4));
            return iterCount is > 0 and <= MaxLegacyV3Iterations &&
                   saltLength >= 16 &&
                   IdentityV3MinPayloadLength + saltLength < (uint)bytesWritten;
        }

        return false;
    }
}
