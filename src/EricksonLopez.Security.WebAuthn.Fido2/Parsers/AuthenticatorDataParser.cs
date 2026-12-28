// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Parsers;

using System;
using System.Buffers.Binary;
using System.Formats.Cbor;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Parses binary WebAuthn Authenticator Data byte sequences with strict flag, credential length,
/// extension CBOR map, and trailing-byte validation.
/// </summary>
public sealed class AuthenticatorDataParser : IAuthenticatorDataParser
{
    private const int MinAuthenticatorDataBytes = 37;
    private const int MaxAuthenticatorDataBytes = 8192;
    private const int MaxCredentialIdLength = 1023;

    private readonly ICoseKeyParser _coseKeyParser;

    /// <summary>
    /// Initializes a new instance of the <see cref="AuthenticatorDataParser"/> class.
    /// </summary>
    /// <param name="coseKeyParser">The COSE key parser implementation.</param>
    /// <exception cref="ArgumentNullException"><paramref name="coseKeyParser"/> is <see langword="null"/>.</exception>
    public AuthenticatorDataParser(ICoseKeyParser coseKeyParser)
    {
        _coseKeyParser = coseKeyParser ?? throw new ArgumentNullException(nameof(coseKeyParser));
    }

    /// <inheritdoc />
    public Result<AuthenticatorData> Parse(ReadOnlySpan<byte> authDataBytes)
    {
        if (authDataBytes.Length < MinAuthenticatorDataBytes)
        {
            return Result<AuthenticatorData>.Failure(
                SecurityError.InvalidToken($"AuthenticatorData too short: expected at least 37 bytes, got {authDataBytes.Length}."));
        }

        if (authDataBytes.Length > MaxAuthenticatorDataBytes)
        {
            return Result<AuthenticatorData>.Failure(
                SecurityError.PayloadTooLarge($"AuthenticatorData exceeds maximum permitted size of {MaxAuthenticatorDataBytes} bytes."));
        }

        var rpIdHash = authDataBytes.Slice(0, 32).ToArray();
        var flags = (AuthenticatorDataFlags)authDataBytes[32];
        var signCount = BinaryPrimitives.ReadUInt32BigEndian(authDataBytes.Slice(33, 4));

        // W3C WebAuthn Level 3 §6.1 / §6.3.3: BackupState (BS) MUST NOT be set when BackupEligibility (BE) is not set
        var backupEligible = flags.HasFlag(AuthenticatorDataFlags.BackupEligibility);
        var backupState = flags.HasFlag(AuthenticatorDataFlags.BackupState);
        if (!backupEligible && backupState)
        {
            return Result<AuthenticatorData>.Failure(
                SecurityError.InvalidToken("AuthenticatorData contains invalid backup flags: BackupState is set but BackupEligibility is not set (W3C WebAuthn L3 §6.3.3 violation)."));
        }

        AttestedCredentialData? attestedData = null;
        byte[]? extensionData = null;
        var offset = 37;

        if (flags.HasFlag(AuthenticatorDataFlags.AttestedCredentialData))
        {
            if (authDataBytes.Length < offset + 18) // 16 bytes AAGUID + 2 bytes CredentialIdLength
            {
                return Result<AuthenticatorData>.Failure(
                    SecurityError.InvalidToken("AuthenticatorData has AT flag set but payload is truncated before AAGUID / CredentialIdLength."));
            }

            var aaguidBytes = authDataBytes.Slice(offset, 16);
            var aaguid = new Guid(aaguidBytes, bigEndian: true);
            offset += 16;

            var credIdLength = BinaryPrimitives.ReadUInt16BigEndian(authDataBytes.Slice(offset, 2));
            offset += 2;

            if (credIdLength == 0 || credIdLength > MaxCredentialIdLength)
            {
                return Result<AuthenticatorData>.Failure(
                    SecurityError.InvalidToken($"AuthenticatorData contains invalid CredentialId length {credIdLength} (expected 1..{MaxCredentialIdLength})."));
            }

            if (authDataBytes.Length < offset + credIdLength)
            {
                return Result<AuthenticatorData>.Failure(
                    SecurityError.InvalidToken($"AuthenticatorData payload truncated: expected {credIdLength} bytes for CredentialId."));
            }

            var credentialId = authDataBytes.Slice(offset, credIdLength).ToArray();
            offset += credIdLength;

            // The remaining bytes up to extension data represent the COSE public key CBOR map
            var coseBytes = authDataBytes.Slice(offset);
            var coseResult = _coseKeyParser.Parse(coseBytes, out var coseBytesConsumed);

            if (coseResult.IsFailure)
            {
                return Result<AuthenticatorData>.Failure(coseResult.Error);
            }

            var coseKey = coseResult.Value;
            if (coseBytesConsumed <= 0 || offset + coseBytesConsumed > authDataBytes.Length)
            {
                return Result<AuthenticatorData>.Failure(
                    SecurityError.InvalidToken("AuthenticatorData COSE public key consumed an invalid byte range."));
            }

            var attestedRawBytes = authDataBytes.Slice(37, 18 + credIdLength + coseBytesConsumed).ToArray();
            attestedData = new AttestedCredentialData(aaguid, credentialId, coseKey, attestedRawBytes);

            offset += coseBytesConsumed;
        }

        if (flags.HasFlag(AuthenticatorDataFlags.ExtensionData))
        {
            if (offset >= authDataBytes.Length)
            {
                return Result<AuthenticatorData>.Failure(
                    SecurityError.InvalidToken("AuthenticatorData has ExtensionData (ED) flag set but contains no extension CBOR payload."));
            }

            var extSlice = authDataBytes.Slice(offset).ToArray();
            if (!TryValidateExtensionCborMap(extSlice))
            {
                return Result<AuthenticatorData>.Failure(
                    SecurityError.InvalidToken("AuthenticatorData extension payload is not a valid definite-length CBOR map or contains trailing bytes."));
            }

            extensionData = extSlice;
        }
        else if (offset != authDataBytes.Length)
        {
            return Result<AuthenticatorData>.Failure(
                SecurityError.InvalidToken("AuthenticatorData contains unexpected trailing bytes when ExtensionData (ED) flag is not set."));
        }

        var result = new AuthenticatorData(
            rpIdHash,
            flags,
            signCount,
            authDataBytes.ToArray(),
            attestedData,
            extensionData);

        return Result<AuthenticatorData>.Success(result);
    }

    private static bool TryValidateExtensionCborMap(byte[] extensionBytes)
    {
        try
        {
            var reader = new CborReader(extensionBytes, CborConformanceMode.Strict);
            if (reader.PeekState() != CborReaderState.StartMap)
            {
                return false;
            }

            if (!CoseKeyParser.TrySkipDefiniteCborValue(reader, maxDepth: 8, requireUniqueMapKeys: true))
            {
                return false;
            }

            return reader.BytesRemaining == 0;
        }
        catch
        {
            return false;
        }
    }
}
