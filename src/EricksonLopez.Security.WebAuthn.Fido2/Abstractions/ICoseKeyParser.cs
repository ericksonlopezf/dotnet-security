// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Abstractions;

using System;
using EricksonLopez.Result;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Defines the contract for parsing binary CBOR-encoded COSE keys into <see cref="CosePublicKey"/> models.
/// </summary>
public interface ICoseKeyParser
{
    /// <summary>
    /// Parses a CBOR-encoded COSE Key map from a byte span, rejecting any trailing unconsumed bytes.
    /// </summary>
    /// <param name="cborBytes">The raw CBOR byte span.</param>
    /// <returns>A result containing the parsed <see cref="CosePublicKey"/> or an error.</returns>
    Result<CosePublicKey> Parse(ReadOnlySpan<byte> cborBytes);

    /// <summary>
    /// Parses a CBOR-encoded COSE Key map from the beginning of a byte span and reports the exact number of bytes consumed.
    /// </summary>
    /// <param name="cborBytes">The raw CBOR byte span starting with a COSE Key map.</param>
    /// <param name="bytesConsumed">When this method returns, contains the number of bytes consumed by the COSE Key CBOR map.</param>
    /// <returns>A result containing the parsed <see cref="CosePublicKey"/> or an error.</returns>
    Result<CosePublicKey> Parse(ReadOnlySpan<byte> cborBytes, out int bytesConsumed)
    {
        var result = Parse(cborBytes);
        bytesConsumed = result.IsSuccess ? result.Value.RawBytes.Length : 0;
        return result;
    }
}
