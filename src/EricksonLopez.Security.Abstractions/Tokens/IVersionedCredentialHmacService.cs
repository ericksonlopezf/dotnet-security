// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System;
using System.Collections.Generic;

/// <summary>
/// Defines a versioned, domain-separated HMAC-SHA256 credential hashing and issuance service
/// using HKDF-SHA256 subkeys derived per pepper version and credential domain purpose.
/// </summary>
public interface IVersionedCredentialHmacService
{
    /// <summary>
    /// Gets the currently active server pepper version used when issuing or hashing new credentials.
    /// </summary>
    int ActivePepperVersion { get; }

    /// <summary>
    /// Computes a domain-separated 64-character lowercase hexadecimal HMAC-SHA256 digest for a high-entropy credential.
    /// </summary>
    /// <param name="domainPurpose">The non-empty domain purpose label (for example, <c>"service-credential"</c> or <c>"refresh-token"</c>).</param>
    /// <param name="credential">The raw credential characters.</param>
    /// <param name="pepperVersion">Optional pepper version (<see langword="null"/> uses <see cref="ActivePepperVersion"/>).</param>
    /// <returns>A 64-character lowercase hexadecimal HMAC-SHA256 digest, or 64 zeros if <paramref name="credential"/> is empty or whitespace.</returns>
    string ComputeHmac(string domainPurpose, ReadOnlySpan<char> credential, int? pepperVersion = null);

    /// <summary>
    /// Verifies a raw credential against an expected 64-character hexadecimal HMAC-SHA256 digest in constant time.
    /// </summary>
    /// <param name="domainPurpose">The non-empty domain purpose label.</param>
    /// <param name="credential">The raw credential characters presented by the caller.</param>
    /// <param name="expectedHexDigest">The stored 64-character hexadecimal HMAC-SHA256 digest.</param>
    /// <param name="pepperVersion">Optional pepper version stored alongside the credential.</param>
    /// <returns><see langword="true"/> if the credential matches <paramref name="expectedHexDigest"/>; otherwise, <see langword="false"/>.</returns>
    bool VerifyHmac(
        string domainPurpose,
        ReadOnlySpan<char> credential,
        ReadOnlySpan<char> expectedHexDigest,
        int? pepperVersion = null);

    /// <summary>
    /// Generates a set of unique, unambiguous single-use emergency backup codes formatted as <c>XXXX-XXXX-XXXX</c>
    /// paired with their normalized domain-separated HMAC-SHA256 digests.
    /// </summary>
    /// <param name="count">The number of unique backup codes to generate (default 8).</param>
    /// <returns>An immutable list of <see cref="GeneratedBackupCode"/> entries.</returns>
    IReadOnlyList<GeneratedBackupCode> GenerateBackupCodes(int count = 8);

    /// <summary>
    /// Computes the domain-separated 64-character lowercase hexadecimal HMAC-SHA256 digest of a backup code
    /// after stripping formatting delimiters and normalizing to uppercase alphanumeric characters.
    /// </summary>
    /// <param name="rawBackupCode">The raw user-supplied backup code.</param>
    /// <param name="pepperVersion">Optional pepper version (<see langword="null"/> uses <see cref="ActivePepperVersion"/>).</param>
    /// <returns>A 64-character lowercase hexadecimal HMAC-SHA256 digest.</returns>
    string ComputeBackupCodeHmac(ReadOnlySpan<char> rawBackupCode, int? pepperVersion = null);

    /// <summary>
    /// Verifies a user-supplied backup code against a stored 64-character hexadecimal HMAC-SHA256 digest in constant time.
    /// </summary>
    /// <param name="rawBackupCode">The raw user-supplied backup code.</param>
    /// <param name="expectedHexDigest">The stored 64-character hexadecimal HMAC-SHA256 digest.</param>
    /// <param name="pepperVersion">Optional pepper version stored alongside the backup code.</param>
    /// <returns><see langword="true"/> if the normalized backup code matches <paramref name="expectedHexDigest"/>; otherwise, <see langword="false"/>.</returns>
    bool VerifyBackupCode(
        ReadOnlySpan<char> rawBackupCode,
        ReadOnlySpan<char> expectedHexDigest,
        int? pepperVersion = null);

    /// <summary>
    /// Issues a structured M2M service API key (<c>{prefixTag}_{randomId8}_{base64UrlSecret}</c>) with 256 bits of CSPRNG entropy,
    /// scrubbing the raw secret byte buffer before returning.
    /// </summary>
    /// <param name="prefixTag">The environment-qualified key prefix tag (for example, <c>"sk_live"</c> or <c>"sk_test"</c>).</param>
    /// <returns>An <see cref="IssuedServiceCredential"/> containing the one-time plaintext key, lookup prefix, HMAC digest, and pepper version.</returns>
    IssuedServiceCredential IssueServiceCredential(string prefixTag = "sk_live");

    /// <summary>
    /// Computes the domain-separated HMAC-SHA256 digest of a full service API key for indexed lookup or verification.
    /// </summary>
    /// <param name="rawApiKey">The raw service API key.</param>
    /// <param name="pepperVersion">Optional pepper version (<see langword="null"/> uses <see cref="ActivePepperVersion"/>).</param>
    /// <returns>A 64-character lowercase hexadecimal HMAC-SHA256 digest.</returns>
    string ComputeServiceCredentialHmac(ReadOnlySpan<char> rawApiKey, int? pepperVersion = null);
}
