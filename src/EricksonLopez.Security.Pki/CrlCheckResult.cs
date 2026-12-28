// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;

/// <summary>
/// Represents the verified result of a Certificate Revocation List (CRL) lookup.
/// </summary>
/// <param name="Status">The verified revocation status of the subject certificate.</param>
/// <param name="CrlUri">The CRL distribution point URI used for the lookup.</param>
/// <param name="ThisUpdate">The issuance timestamp of the verified CRL.</param>
/// <param name="NextUpdate">Optional scheduled expiration/next-update timestamp of the CRL.</param>
/// <param name="RevocationDate">If revoked, the timestamp recorded in the CRL entry.</param>
/// <param name="ETag">The HTTP <c>ETag</c> associated with the cached CRL, if supplied by the server.</param>
/// <param name="FromCache"><see langword="true"/> if satisfied from a fresh cached CRL (including HTTP 304 revalidation).</param>
public sealed record CrlCheckResult(
    CertificateRevocationStatus Status,
    Uri CrlUri,
    DateTimeOffset ThisUpdate,
    DateTimeOffset? NextUpdate,
    DateTimeOffset? RevocationDate,
    string? ETag,
    bool FromCache);
