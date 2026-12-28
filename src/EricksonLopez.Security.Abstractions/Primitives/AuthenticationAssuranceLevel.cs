// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Defines the authentication assurance level for a principal session aligned with NIST SP 800-63B.
/// </summary>
public enum AuthenticationAssuranceLevel : byte
{
    /// <summary>
    /// Specifies an unauthenticated or anonymous context.
    /// </summary>
    None = 0,

    /// <summary>
    /// Specifies NIST AAL1: Single-factor authentication assurance.
    /// </summary>
    Aal1 = 1,

    /// <summary>
    /// Specifies NIST AAL2: Multi-factor authentication assurance (for example, password plus TOTP or recovery proof).
    /// </summary>
    Aal2 = 2,

    /// <summary>
    /// Specifies NIST AAL3: Hardware-backed cryptographic multi-factor authentication assurance (for example, FIDO2/WebAuthn hardware authenticator).
    /// </summary>
    Aal3 = 3
}
