// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa;

using System.Diagnostics;

/// <summary>
/// Encapsulates the configuration details and URI required to enroll a user in TOTP multi-factor authentication.
/// </summary>
/// <param name="SecretKey">The Base32 encoded secret key.</param>
/// <param name="FormattedSecretKey">The secret key formatted in 4-character chunks for manual entry.</param>
/// <param name="AuthenticatorUri">The standard <c>otpauth://</c> URI for generating QR codes.</param>
[DebuggerDisplay("TotpSetupInfo { SecretKey = [REDACTED], FormattedSecretKey = [REDACTED], AuthenticatorUri = [REDACTED] }")]
public sealed record TotpSetupInfo(
    string SecretKey,
    string FormattedSecretKey,
    string AuthenticatorUri)
{
    /// <summary>
    /// Returns a redacted string representation of the setup info to prevent accidental secret leakage in logs.
    /// </summary>
    /// <returns>A string with sensitive secret and provisioning URI fields redacted.</returns>
    public override string ToString() =>
        "TotpSetupInfo { SecretKey = [REDACTED], FormattedSecretKey = [REDACTED], AuthenticatorUri = [REDACTED] }";
}
