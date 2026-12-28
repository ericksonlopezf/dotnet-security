// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System.Diagnostics;

/// <summary>
/// Represents a newly issued single-use emergency backup code,
/// paired with its normalized domain-separated HMAC-SHA256 digest and active pepper version.
/// </summary>
/// <remarks>
/// <c>default(GeneratedBackupCode)</c> has <see cref="PlaintextCode"/> and <see cref="HmacHexDigest"/> equal to
/// <see langword="null"/>, and <see cref="PepperVersion"/> equal to <c>0</c>.
/// </remarks>
/// <param name="PlaintextCode">The plaintext backup code formatted for one-time user display (for example, <c>ABCD-2345-EFGH-6789</c>).</param>
/// <param name="HmacHexDigest">The 64-character lowercase hexadecimal HMAC-SHA256 digest over the normalized code.</param>
/// <param name="PepperVersion">The server HMAC pepper version used to compute <paramref name="HmacHexDigest"/>.</param>
[DebuggerDisplay("GeneratedBackupCode {{ PlaintextCode = [REDACTED], PepperVersion = {PepperVersion} }}")]
public readonly record struct GeneratedBackupCode(
    string PlaintextCode,
    string HmacHexDigest,
    int PepperVersion)
{
    /// <summary>
    /// Returns a redacted diagnostic representation that omits <see cref="PlaintextCode"/> and <see cref="HmacHexDigest"/>.
    /// </summary>
    /// <returns>A redacted string representation.</returns>
    public override string ToString() =>
        $"GeneratedBackupCode {{ PlaintextCode = [REDACTED], HmacHexDigest = [REDACTED], PepperVersion = {PepperVersion} }}";
}
