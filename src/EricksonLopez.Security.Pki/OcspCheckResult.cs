// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;

/// <summary>
/// Represents the cryptographic result of an RFC 6960 OCSP revocation check.
/// </summary>
/// <param name="Status">The verified revocation status of the subject certificate.</param>
/// <param name="ResponderUri">The OCSP responder URI that produced the response.</param>
/// <param name="ThisUpdate">The timestamp at which the responder verified this status.</param>
/// <param name="NextUpdate">Optional timestamp after which newer revocation information is available.</param>
/// <param name="RevocationTime">If revoked, the timestamp at which the certificate was revoked.</param>
/// <param name="RevocationReason">If revoked and specified, the RFC 5280 CRLReason code.</param>
/// <param name="FromCache"><see langword="true"/> if served from the verified bounded in-memory cache.</param>
public sealed record OcspCheckResult(
    CertificateRevocationStatus Status,
    Uri ResponderUri,
    DateTimeOffset ThisUpdate,
    DateTimeOffset? NextUpdate,
    DateTimeOffset? RevocationTime,
    int? RevocationReason,
    bool FromCache);
