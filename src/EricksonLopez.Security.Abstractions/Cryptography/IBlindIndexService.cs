// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Cryptography;

/// <summary>
/// Defines a deterministic blind-indexing contract (HMAC-SHA256 with HKDF-derived subkey)
/// for equality searches over encrypted Personally Identifiable Information (PII).
/// </summary>
public interface IBlindIndexService
{
    /// <summary>
    /// Computes an uppercase hexadecimal HMAC-SHA256 blind index for the normalized plaintext.
    /// Returns <see cref="string.Empty"/> when the input is <see langword="null"/> or whitespace.
    /// </summary>
    /// <param name="normalizedPlaintext">The plaintext value to normalize and hash.</param>
    /// <returns>A 64-character uppercase hexadecimal HMAC-SHA256 digest, or <see cref="string.Empty"/>.</returns>
    string ComputeBlindIndex(string? normalizedPlaintext);

    /// <summary>
    /// Computes a domain-separated uppercase hexadecimal HMAC-SHA256 blind index bound to a specific
    /// entity, column, or tenant context (for example, <c>"tenant:acme|users.email"</c>), preventing cross-column
    /// or cross-tenant correlation of identical PII values.
    /// </summary>
    /// <param name="normalizedPlaintext">The plaintext value to normalize and hash.</param>
    /// <param name="domainContext">Non-empty domain separation context binding the blind index to its target scope.</param>
    /// <returns>A 64-character uppercase hexadecimal HMAC-SHA256 digest, or <see cref="string.Empty"/> when <paramref name="normalizedPlaintext"/> is <see langword="null"/> or whitespace.</returns>
    string ComputeBlindIndex(string? normalizedPlaintext, string domainContext);
}
