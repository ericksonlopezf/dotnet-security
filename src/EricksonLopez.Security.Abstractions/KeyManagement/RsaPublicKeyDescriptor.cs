// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.KeyManagement;

using System;
using System.Security.Cryptography;

/// <summary>
/// Represents an immutable RSA public validation key entry inside an <see cref="IRsaKeyRing"/>,
/// exposing defensive copies of big-endian modulus/exponent bytes alongside RFC 7517 JWKS Base64Url components.
/// </summary>
public sealed record RsaPublicKeyDescriptor
{
    private readonly byte[] _modulus;
    private readonly byte[] _exponent;

    /// <summary>
    /// Initializes a new instance of the <see cref="RsaPublicKeyDescriptor"/> record with defensive clones of key parameters.
    /// </summary>
    /// <param name="keyId">The unique key identifier (<c>kid</c>).</param>
    /// <param name="modulus">The unsigned big-endian RSA modulus (<c>n</c>) bytes.</param>
    /// <param name="exponent">The unsigned big-endian RSA public exponent (<c>e</c>) bytes.</param>
    /// <param name="modulusBase64Url">The RFC 7517 Base64Url-encoded RSA modulus (<c>n</c>).</param>
    /// <param name="exponentBase64Url">The RFC 7517 Base64Url-encoded RSA public exponent (<c>e</c>).</param>
    /// <param name="registeredAtUtc">The UTC timestamp when this validation key entered the key ring.</param>
    /// <param name="expiresAtUtc">Optional UTC expiration timestamp after which retired validation keys are no longer accepted.</param>
    /// <exception cref="ArgumentNullException"><paramref name="modulus"/> or <paramref name="exponent"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="keyId"/>, <paramref name="modulusBase64Url"/>, or <paramref name="exponentBase64Url"/> is <see langword="null"/>, empty, or whitespace.
    /// </exception>
    public RsaPublicKeyDescriptor(
        string keyId,
        byte[] modulus,
        byte[] exponent,
        string modulusBase64Url,
        string exponentBase64Url,
        DateTimeOffset registeredAtUtc,
        DateTimeOffset? expiresAtUtc = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentNullException.ThrowIfNull(modulus);
        ArgumentNullException.ThrowIfNull(exponent);
        ArgumentException.ThrowIfNullOrWhiteSpace(modulusBase64Url);
        ArgumentException.ThrowIfNullOrWhiteSpace(exponentBase64Url);

        KeyId = keyId;
        _modulus = (byte[])modulus.Clone();
        _exponent = (byte[])exponent.Clone();
        ModulusBase64Url = modulusBase64Url;
        ExponentBase64Url = exponentBase64Url;
        RegisteredAtUtc = registeredAtUtc;
        ExpiresAtUtc = expiresAtUtc;
    }

    /// <summary>Gets the unique key identifier (<c>kid</c>).</summary>
    public string KeyId { get; init; }

    /// <summary>Gets a defensive copy of the unsigned big-endian RSA modulus (<c>n</c>) bytes.</summary>
    /// <exception cref="ArgumentNullException">The assigned value is <see langword="null"/>.</exception>
    public byte[] Modulus
    {
        get => (byte[])_modulus.Clone();
        init => _modulus = value is not null ? (byte[])value.Clone() : throw new ArgumentNullException(nameof(value));
    }

    /// <summary>Gets a defensive copy of the unsigned big-endian RSA public exponent (<c>e</c>) bytes.</summary>
    /// <exception cref="ArgumentNullException">The assigned value is <see langword="null"/>.</exception>
    public byte[] Exponent
    {
        get => (byte[])_exponent.Clone();
        init => _exponent = value is not null ? (byte[])value.Clone() : throw new ArgumentNullException(nameof(value));
    }

    /// <summary>Gets the RFC 7517 Base64Url-encoded RSA modulus (<c>n</c>).</summary>
    public string ModulusBase64Url { get; init; }

    /// <summary>Gets the RFC 7517 Base64Url-encoded RSA public exponent (<c>e</c>).</summary>
    public string ExponentBase64Url { get; init; }

    /// <summary>Gets the UTC timestamp when this validation key entered the key ring.</summary>
    public DateTimeOffset RegisteredAtUtc { get; init; }

    /// <summary>Gets the optional UTC expiration timestamp after which retired validation keys are no longer accepted.</summary>
    public DateTimeOffset? ExpiresAtUtc { get; init; }

    /// <summary>
    /// Exports defensive copies of <see cref="Modulus"/> and <see cref="Exponent"/> as <see cref="RSAParameters"/>.
    /// </summary>
    /// <returns>An <see cref="RSAParameters"/> structure containing public key parameters only.</returns>
    public RSAParameters ToRsaParameters() => new()
    {
        Modulus = (byte[])_modulus.Clone(),
        Exponent = (byte[])_exponent.Clone()
    };
}
