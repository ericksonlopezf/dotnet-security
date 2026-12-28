// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;
using EricksonLopez.Security.Abstractions.KeyManagement;

/// <summary>
/// Represents newly generated or wrapped RSA signing key material whose PKCS#8 private key is KMS-envelope encrypted
/// and cryptographically bound to <see cref="KeyId"/> via Authenticated Associated Data (AAD).
/// </summary>
/// <param name="KeyId">The unique key identifier (<c>kid</c>) bound to the wrapped private key.</param>
/// <param name="WrappedPrivateKeyPkcs8">The KMS-wrapped PKCS#8 private key ciphertext bytes.</param>
/// <param name="PublicKeyPem">The SubjectPublicKeyInfo (<c>PUBLIC KEY</c>) PEM representation of the public key.</param>
/// <param name="PublicKeyDescriptor">The JWKS-ready public key descriptor containing modulus and exponent.</param>
/// <param name="KeySizeInBits">The RSA modulus size in bits (for example, 3072 or 4096).</param>
/// <param name="CreatedAtUtc">The UTC timestamp when the key material was generated or wrapped.</param>
public sealed record KmsWrappedRsaKeyMaterial(
    string KeyId,
    byte[] WrappedPrivateKeyPkcs8,
    string PublicKeyPem,
    RsaPublicKeyDescriptor PublicKeyDescriptor,
    int KeySizeInBits,
    DateTimeOffset CreatedAtUtc);
