// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.KeyManagement;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;

/// <summary>
/// Defines a thread-safe, pure in-memory multi-<c>kid</c> RSA asymmetric key ring supporting zero-downtime
/// RS256/PS256 key rotation, signature verification across active and overlap public keys, and JWKS export
/// without persisting unencrypted PEM files to disk.
/// </summary>
public interface IRsaKeyRing : IDisposable
{
    /// <summary>
    /// Gets the identifier (<c>kid</c>) of the currently active signing key.
    /// </summary>
    string ActiveKeyId { get; }

    /// <summary>
    /// Exports a defensive copy of the currently active signing key's private and public <see cref="RSAParameters"/>.
    /// Callers must scrub private parameter arrays after importing them into ephemeral <see cref="RSA"/> or signing wrappers.
    /// </summary>
    /// <returns>A tuple containing the active <c>kid</c> and its cloned <see cref="RSAParameters"/>.</returns>
    (string KeyId, RSAParameters Parameters) ExportActiveSigningParameters();

    /// <summary>
    /// Exports the public key descriptor for the currently active signing key.
    /// </summary>
    /// <returns>The <see cref="RsaPublicKeyDescriptor"/> of the active key.</returns>
    RsaPublicKeyDescriptor ExportActivePublicKey();

    /// <summary>
    /// Returns all currently valid (non-expired) RSA public verification keys in the key ring.
    /// </summary>
    /// <returns>An immutable snapshot of active and overlap <see cref="RsaPublicKeyDescriptor"/> entries.</returns>
    IReadOnlyList<RsaPublicKeyDescriptor> GetValidationKeys();

    /// <summary>
    /// Computes an RSA-SHA256 digital signature over <paramref name="data"/> using the active private key.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="padding">Optional RSA signature padding (defaults to <see cref="RSASignaturePadding.Pkcs1"/> for RS256).</param>
    /// <returns>The raw RSA signature bytes.</returns>
    byte[] SignDataSha256(ReadOnlySpan<byte> data, RSASignaturePadding? padding = null);

    /// <summary>
    /// Verifies an RSA-SHA256 signature against a specific <paramref name="keyId"/> (when provided) or across all non-expired validation keys in the ring.
    /// </summary>
    /// <param name="data">The signed message bytes.</param>
    /// <param name="signature">The RSA signature bytes to verify.</param>
    /// <param name="keyId">Optional <c>kid</c> header hint restricting verification to that specific key.</param>
    /// <param name="padding">Optional RSA signature padding (defaults to <see cref="RSASignaturePadding.Pkcs1"/> for RS256).</param>
    /// <returns><see langword="true"/> if the signature is cryptographically valid for a non-expired validation key; otherwise, <see langword="false"/>.</returns>
    bool VerifyDataSha256(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        string? keyId = null,
        RSASignaturePadding? padding = null);

    /// <summary>
    /// Generates a new in-memory RSA key pair of at least 2048 bits, promotes it to active signing key,
    /// retains the previous public key in the validation ring for <paramref name="previousKeyOverlapWindow"/>,
    /// and zeroes the superseded private key parameters in memory.
    /// </summary>
    /// <param name="newKeyId">The non-empty <c>kid</c> for the newly generated key.</param>
    /// <param name="keySizeInBits">The RSA modulus size in bits (minimum 2048, default 2048).</param>
    /// <param name="previousKeyOverlapWindow">Optional overlap validity window for the previously active public key (defaults to 24 hours).</param>
    /// <returns>The <see cref="RsaPublicKeyDescriptor"/> of the newly activated key.</returns>
    RsaPublicKeyDescriptor GenerateAndActivateKey(
        string newKeyId,
        int keySizeInBits = 2048,
        TimeSpan? previousKeyOverlapWindow = null);

    /// <summary>
    /// Promotes externally supplied private <see cref="RSAParameters"/> to the active signing key,
    /// retains the previous public key in the validation ring for <paramref name="previousKeyOverlapWindow"/>,
    /// and zeroes the superseded private key parameters in memory.
    /// </summary>
    /// <param name="newKeyId">The non-empty <c>kid</c> for the rotated key.</param>
    /// <param name="fullParameters">The full private and public RSA parameters (minimum 2048-bit modulus).</param>
    /// <param name="previousKeyOverlapWindow">Optional overlap validity window for the previously active public key.</param>
    /// <returns>The <see cref="RsaPublicKeyDescriptor"/> of the newly activated key.</returns>
    RsaPublicKeyDescriptor RegisterRotatedKey(
        string newKeyId,
        RSAParameters fullParameters,
        TimeSpan? previousKeyOverlapWindow = null);

    /// <summary>
    /// Registers an additional public-only RSA key in the validation ring (for example, a historical key during startup overlap).
    /// </summary>
    /// <param name="keyId">The non-empty <c>kid</c> of the public validation key.</param>
    /// <param name="publicKeyPem">The PEM-encoded public key (<c>PUBLIC KEY</c> or <c>RSA PUBLIC KEY</c>).</param>
    /// <param name="expiresAtUtc">Optional UTC expiration timestamp for the overlap key.</param>
    /// <returns>The registered <see cref="RsaPublicKeyDescriptor"/>.</returns>
    RsaPublicKeyDescriptor RegisterPublicValidationKeyPem(
        string keyId,
        ReadOnlySpan<char> publicKeyPem,
        DateTimeOffset? expiresAtUtc = null);

    /// <summary>
    /// Immediately removes a non-active validation key from the public verification ring (for example, upon emergency key revocation).
    /// </summary>
    /// <param name="keyId">The <c>kid</c> to remove. Cannot be the currently active <see cref="ActiveKeyId"/>.</param>
    /// <returns><see langword="true"/> if the validation key was found and removed; otherwise, <see langword="false"/>.</returns>
    bool RemoveValidationKey(string keyId);
}
