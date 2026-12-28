// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System.Diagnostics;

/// <summary>
/// Represents a newly issued machine-to-machine (M2M) service credential containing the one-time
/// plaintext API key, indexed lookup prefix, domain-separated HMAC-SHA256 digest, and pepper version.
/// </summary>
/// <remarks>
/// <c>default(IssuedServiceCredential)</c> has <see cref="PlaintextCredential"/>, <see cref="KeyPrefix"/>, and
/// <see cref="SecretHmacHex"/> equal to <see langword="null"/>, and <see cref="PepperVersion"/> equal to <c>0</c>.
/// </remarks>
/// <param name="PlaintextCredential">The full plaintext credential (<c>{prefixTag}_{randomId8}_{base64UrlSecret}</c>) shown once at issuance.</param>
/// <param name="KeyPrefix">The public indexed key prefix (<c>{prefixTag}_{randomId8}</c>) safe for lookup and display.</param>
/// <param name="SecretHmacHex">The 64-character lowercase hexadecimal HMAC-SHA256 digest of the full credential.</param>
/// <param name="PepperVersion">The server HMAC pepper version used to compute <paramref name="SecretHmacHex"/>.</param>
[DebuggerDisplay("IssuedServiceCredential {{ KeyPrefix = {KeyPrefix}, PlaintextCredential = [REDACTED], PepperVersion = {PepperVersion} }}")]
public readonly record struct IssuedServiceCredential(
    string PlaintextCredential,
    string KeyPrefix,
    string SecretHmacHex,
    int PepperVersion)
{
    /// <summary>
    /// Returns a redacted diagnostic representation that omits <see cref="PlaintextCredential"/> and <see cref="SecretHmacHex"/>.
    /// </summary>
    /// <returns>A redacted string representation.</returns>
    public override string ToString() =>
        $"IssuedServiceCredential {{ KeyPrefix = {KeyPrefix}, PlaintextCredential = [REDACTED], SecretHmacHex = [REDACTED], PepperVersion = {PepperVersion} }}";
}
