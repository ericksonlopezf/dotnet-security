// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa;

/// <summary>
/// Defines a contract for generating cryptographically secure emergency recovery backup codes.
/// </summary>
public interface IRecoveryCodeGenerator
{
    /// <summary>
    /// Generates a collection of unique, formatted recovery codes with at least 80 bits of entropy by default.
    /// </summary>
    /// <param name="count">The number of recovery codes to generate, defaulting to 10.</param>
    /// <param name="codeLength">The length of each code before formatting, defaulting to 16 Base32 characters (80 bits of entropy).</param>
    /// <returns>An array of unique formatted recovery codes (e.g. <c>XXXX-XXXX-XXXX-XXXX</c>).</returns>
    string[] GenerateCodes(int count = 10, int codeLength = 16);
}
