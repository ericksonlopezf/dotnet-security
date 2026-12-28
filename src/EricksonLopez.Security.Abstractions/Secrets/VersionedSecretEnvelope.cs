// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Secrets;

/// <summary>
/// Represents a compact, versioned AEAD ciphertext text envelope (<c>v1.&lt;base64url&gt;</c>) paired with the master key version used during protection.
/// </summary>
/// <remarks>
/// <c>default(VersionedSecretEnvelope)</c> has <see cref="Ciphertext"/> equal to <see langword="null"/> and <see cref="KeyVersion"/> equal to <c>0</c>.
/// </remarks>
/// <param name="Ciphertext">The URL-safe versioned ciphertext envelope string (<c>v1.&lt;base64url&gt;</c>).</param>
/// <param name="KeyVersion">The positive master key version used to derive the encryption subkey.</param>
public readonly record struct VersionedSecretEnvelope(string Ciphertext, int KeyVersion);
