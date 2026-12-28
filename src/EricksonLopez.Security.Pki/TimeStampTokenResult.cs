// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Security.Cryptography;

/// <summary>
/// Represents a verified RFC 3161 Time-Stamp Authority (TSA) token.
/// </summary>
/// <param name="EncodedToken">The DER-encoded CMS <c>ContentInfo</c> (<c>TimeStampToken</c>) bytes.</param>
/// <param name="Timestamp">The trusted generation time (<c>genTime</c>) attested by the TSA.</param>
/// <param name="SerialNumber">The unique serial number assigned by the TSA.</param>
/// <param name="HashAlgorithm">The verified message imprint hash algorithm.</param>
/// <param name="SignerSubject">The distinguished name of the verified TSA signing certificate.</param>
/// <param name="PolicyOid">The TSA policy OID embedded in <c>TSTInfo</c>.</param>
public sealed record TimeStampTokenResult(
    byte[] EncodedToken,
    DateTimeOffset Timestamp,
    byte[] SerialNumber,
    HashAlgorithmName HashAlgorithm,
    string SignerSubject,
    string? PolicyOid);
