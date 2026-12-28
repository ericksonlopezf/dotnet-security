// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Abstractions;

using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Defines the contract for retrieving trusted root certificates used to verify WebAuthn attestation statement certificate chains.
/// </summary>
public interface IAttestationTrustStore
{
    /// <summary>
    /// Gets the trusted root certificates for the specified attestation format and optional AAGUID.
    /// </summary>
    /// <param name="format">The attestation statement format (for example, <c>"packed"</c>, <c>"fido-u2f"</c>, <c>"android-safetynet"</c>, or <c>"tpm"</c>).</param>
    /// <param name="aaguid">The optional Authenticator Attestation GUID (AAGUID).</param>
    /// <returns>A read-only list of trusted <see cref="X509Certificate2"/> root certificates, or an empty list if none are known.</returns>
    IReadOnlyList<X509Certificate2> GetTrustAnchors(string format, Guid? aaguid);
}
