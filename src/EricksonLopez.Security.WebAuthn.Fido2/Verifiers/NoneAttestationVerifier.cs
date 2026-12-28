// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Verifiers;

using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Verifies the "none" attestation statement format (standard for privacy-preserving authenticators and passkeys).
/// </summary>
public sealed class NoneAttestationVerifier : IAttestationVerifier
{
    /// <summary>
    /// Gets the attestation statement format identifier ("none").
    /// </summary>
    public string Format => "none";

    private readonly WebAuthnOptions? _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="NoneAttestationVerifier"/> class.
    /// </summary>
    /// <param name="options">The optional WebAuthn options.</param>
    public NoneAttestationVerifier(Microsoft.Extensions.Options.IOptions<WebAuthnOptions>? options = null)
    {
        _options = options?.Value;
    }

    /// <inheritdoc />
    public Result Verify(AttestationStatement statement, AuthenticatorData authData, byte[] clientDataHash)
    {
        if (_options is not null && !_options.AllowNoneAttestation)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "WebAuthn.Attestation.NoneFormatProhibited",
                "'none' attestation is prohibited by Relying Party policy."));
        }

        if (statement.Signature is { Length: > 0 })
        {
            return Result.Failure(SecurityError.InvalidToken("Attestation format 'none' must not contain a signature."));
        }

        if (statement.X5c is { Count: > 0 })
        {
            return Result.Failure(SecurityError.InvalidToken("Attestation format 'none' must not contain an x5c certificate chain."));
        }

        if (statement.FieldCount > 0 ||
            statement.RawBytes.Length > 0 ||
            statement.Algorithm.HasValue ||
            statement.Version is not null ||
            statement.PubArea is not null)
        {
            return Result.Failure(SecurityError.InvalidToken("Attestation format 'none' requires an empty attStmt CBOR map."));
        }

        return Result.Success();
    }
}
