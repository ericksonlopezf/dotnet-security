// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Parsers;

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Numerics;
using System.Security.Cryptography;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Cryptography;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;

/// <summary>
/// Decodes and cryptographically validates CBOR-encoded COSE Key structures into <see cref="CosePublicKey"/> models.
/// </summary>
public sealed class CoseKeyParser : ICoseKeyParser
{
    private const int MaxCoseKeyBytes = 4096;

    /// <inheritdoc />
    public Result<CosePublicKey> Parse(ReadOnlySpan<byte> cborBytes) =>
        ParseCore(cborBytes, allowTrailingBytes: false, out _);

    /// <inheritdoc />
    public Result<CosePublicKey> Parse(ReadOnlySpan<byte> cborBytes, out int bytesConsumed) =>
        ParseCore(cborBytes, allowTrailingBytes: true, out bytesConsumed);

    private static Result<CosePublicKey> ParseCore(
        ReadOnlySpan<byte> cborBytes,
        bool allowTrailingBytes,
        out int bytesConsumed)
    {
        bytesConsumed = 0;

        if (cborBytes.IsEmpty)
        {
            return Result<CosePublicKey>.Failure(SecurityError.InvalidKey("COSE key CBOR payload is empty."));
        }

        if (!allowTrailingBytes && cborBytes.Length > MaxCoseKeyBytes)
        {
            return Result<CosePublicKey>.Failure(SecurityError.PayloadTooLarge("COSE key CBOR payload exceeds maximum permitted size."));
        }

        try
        {
            var reader = new CborReader(cborBytes.ToArray(), CborConformanceMode.Strict);
            var mapLength = reader.ReadStartMap();
            if (!mapLength.HasValue)
            {
                return Result<CosePublicKey>.Failure(
                    SecurityError.InvalidKey("Indefinite-length CBOR maps are prohibited in CTAP2/WebAuthn COSE keys."));
            }

            if (mapLength.Value > 32)
            {
                return Result<CosePublicKey>.Failure(
                    SecurityError.InvalidKey("COSE key CBOR map contains an excessive number of entries."));
            }

            var seenLabels = new HashSet<long>();
            long? rawKty = null;
            long? rawAlg = null;
            long? rawNeg1Int = null;
            byte[]? rawNeg1Bytes = null;
            byte[]? rawNeg2Bytes = null;
            byte[]? rawNeg3Bytes = null;

            for (int i = 0; i < mapLength.Value; i++)
            {
                var keyState = reader.PeekState();
                if (keyState is not (CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger))
                {
                    return Result<CosePublicKey>.Failure(
                        SecurityError.InvalidKey("COSE key map labels must be CBOR integers."));
                }

                var label = reader.ReadInt64();
                if (!seenLabels.Add(label))
                {
                    return Result<CosePublicKey>.Failure(
                        SecurityError.InvalidKey($"Duplicate COSE key parameter label '{label}' is prohibited."));
                }

                // Reject all COSE private key parameters (-4 is 'd' for EC2/OKP and 'p' for RSA; -5..-12 are RSA CRT private fields)
                if (label <= -4)
                {
                    return Result<CosePublicKey>.Failure(
                        SecurityError.InvalidKey($"COSE public key must not contain private key parameter '{label}'."));
                }

                switch (label)
                {
                    case 1: // kty
                        if (!TryReadInt64(reader, out var ktyVal))
                        {
                            return Result<CosePublicKey>.Failure(SecurityError.InvalidKey("COSE 'kty' parameter (1) must be an integer."));
                        }

                        rawKty = ktyVal;
                        break;

                    case 3: // alg
                        if (!TryReadInt64(reader, out var algVal))
                        {
                            return Result<CosePublicKey>.Failure(SecurityError.InvalidKey("COSE 'alg' parameter (3) must be an integer."));
                        }

                        rawAlg = algVal;
                        break;

                    case -1: // crv (EC2/OKP integer) or n (RSA modulus byte string)
                        var neg1State = reader.PeekState();
                        if (neg1State == CborReaderState.ByteString)
                        {
                            rawNeg1Bytes = reader.ReadByteString();
                        }
                        else if (neg1State is CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger)
                        {
                            rawNeg1Int = reader.ReadInt64();
                        }
                        else
                        {
                            return Result<CosePublicKey>.Failure(
                                SecurityError.InvalidKey("COSE parameter (-1) must be an integer curve ID or definite-length modulus byte string."));
                        }

                        break;

                    case -2: // x (EC2/OKP) or e (RSA exponent)
                        if (reader.PeekState() != CborReaderState.ByteString)
                        {
                            return Result<CosePublicKey>.Failure(
                                SecurityError.InvalidKey("COSE parameter (-2) must be a definite-length byte string."));
                        }

                        rawNeg2Bytes = reader.ReadByteString();
                        break;

                    case -3: // y (EC2) — NOTE: for RSA, -3 is private exponent 'd' and is rejected below!
                        if (reader.PeekState() != CborReaderState.ByteString)
                        {
                            return Result<CosePublicKey>.Failure(
                                SecurityError.InvalidKey("COSE parameter (-3) must be a definite-length byte string."));
                        }

                        rawNeg3Bytes = reader.ReadByteString();
                        break;

                    default:
                        if (!TrySkipDefiniteCborValue(reader, maxDepth: 8))
                        {
                            return Result<CosePublicKey>.Failure(
                                SecurityError.InvalidKey("COSE key contains indefinite-length or excessively nested CBOR value."));
                        }

                        break;
                }
            }

            reader.ReadEndMap();

            var consumed = cborBytes.Length - reader.BytesRemaining;
            if (consumed > MaxCoseKeyBytes)
            {
                return Result<CosePublicKey>.Failure(SecurityError.PayloadTooLarge("COSE key CBOR payload exceeds maximum permitted size."));
            }

            if (!allowTrailingBytes && reader.BytesRemaining != 0)
            {
                return Result<CosePublicKey>.Failure(
                    SecurityError.InvalidKey("COSE key CBOR payload contains unexpected trailing bytes."));
            }

            if (!rawKty.HasValue)
            {
                return Result<CosePublicKey>.Failure(SecurityError.InvalidKey("COSE key is missing required 'kty' parameter."));
            }

            if (!rawAlg.HasValue)
            {
                return Result<CosePublicKey>.Failure(SecurityError.InvalidKey("COSE key is missing required 'alg' parameter."));
            }

            if (rawKty.Value is < int.MinValue or > int.MaxValue || !Enum.IsDefined(typeof(CoseKeyType), (int)rawKty.Value))
            {
                return Result<CosePublicKey>.Failure(SecurityError.InvalidKey($"Unsupported COSE key type '{rawKty.Value}'."));
            }

            if (rawAlg.Value is < int.MinValue or > int.MaxValue || !Enum.IsDefined(typeof(CoseAlgorithmIdentifier), (int)rawAlg.Value))
            {
                return Result<CosePublicKey>.Failure(SecurityError.InvalidKey($"Unsupported COSE algorithm identifier '{rawAlg.Value}'."));
            }

            var keyType = (CoseKeyType)(int)rawKty.Value;
            var algorithm = (CoseAlgorithmIdentifier)(int)rawAlg.Value;
            var rawSlice = cborBytes.Slice(0, consumed).ToArray();

            Result<CosePublicKey> validatedResult = keyType switch
            {
                CoseKeyType.Okp => ValidateOkpKey(algorithm, rawNeg1Int, rawNeg1Bytes, rawNeg2Bytes, seenLabels.Contains(-3), rawSlice),
                CoseKeyType.Ec2 => ValidateEc2Key(algorithm, rawNeg1Int, rawNeg1Bytes, rawNeg2Bytes, rawNeg3Bytes, rawSlice),
                CoseKeyType.Rsa => ValidateRsaKey(algorithm, rawNeg1Int, rawNeg1Bytes, rawNeg2Bytes, seenLabels.Contains(-3), rawSlice),
                _ => Result<CosePublicKey>.Failure(SecurityError.InvalidKey($"Unsupported COSE key type '{keyType}'."))
            };

            if (validatedResult.IsSuccess)
            {
                bytesConsumed = consumed;
            }

            return validatedResult;
        }
        catch (CborContentException ex)
        {
            return Result<CosePublicKey>.Failure(SecurityError.InvalidKey($"Invalid CBOR encoding in COSE key: {ex.Message}"));
        }
        catch (Exception ex)
        {
            return Result<CosePublicKey>.Failure(SecurityError.InvalidKey($"Failed to parse COSE key: {ex.Message}"));
        }
    }

    private static Result<CosePublicKey> ValidateOkpKey(
        CoseAlgorithmIdentifier algorithm,
        long? rawCurve,
        byte[]? unexpectedModulus,
        byte[]? x,
        bool hasNeg3,
        byte[] rawBytes)
    {
        if (hasNeg3)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("OKP COSE key must not contain parameter (-3)."));
        }

        if (unexpectedModulus is not null || !rawCurve.HasValue)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("OKP COSE key is missing required integer curve parameter (-1)."));
        }

        if (algorithm != CoseAlgorithmIdentifier.EdDSA || rawCurve.Value != (long)CoseEllipticCurve.Ed25519)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey($"Invalid OKP (alg, crv) combination: alg={algorithm}, crv={rawCurve.Value}. Expected (EdDSA, Ed25519)."));
        }

        if (x is null || x.Length != 32)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("OKP Ed25519 COSE key requires a 32-byte public key 'x' coordinate (-2)."));
        }

        if (!Ed25519Verifier.IsValidPublicKey(x))
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("OKP Ed25519 public key is non-canonical, not on the curve, or a small-order torsion point."));
        }

        return Result<CosePublicKey>.Success(new CosePublicKey(
            CoseKeyType.Okp,
            algorithm,
            rawBytes,
            CoseEllipticCurve.Ed25519,
            x: x));
    }

    private static Result<CosePublicKey> ValidateEc2Key(
        CoseAlgorithmIdentifier algorithm,
        long? rawCurve,
        byte[]? unexpectedModulus,
        byte[]? x,
        byte[]? y,
        byte[] rawBytes)
    {
        if (unexpectedModulus is not null || !rawCurve.HasValue)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("EC2 COSE key is missing required integer curve parameter (-1)."));
        }

        if (rawCurve.Value is < int.MinValue or > int.MaxValue || !Enum.IsDefined(typeof(CoseEllipticCurve), (int)rawCurve.Value))
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey($"Unsupported EC2 elliptic curve identifier '{rawCurve.Value}'."));
        }

        var curve = (CoseEllipticCurve)(int)rawCurve.Value;
        int expectedCoordLength;
        ECCurve namedCurve;

        switch (algorithm, curve)
        {
            case (CoseAlgorithmIdentifier.ES256, CoseEllipticCurve.P256):
                expectedCoordLength = 32;
                namedCurve = ECCurve.NamedCurves.nistP256;
                break;

            case (CoseAlgorithmIdentifier.ES384, CoseEllipticCurve.P384):
                expectedCoordLength = 48;
                namedCurve = ECCurve.NamedCurves.nistP384;
                break;

            case (CoseAlgorithmIdentifier.ES512, CoseEllipticCurve.P521):
                expectedCoordLength = 66;
                namedCurve = ECCurve.NamedCurves.nistP521;
                break;

            default:
                return Result<CosePublicKey>.Failure(
                    SecurityError.InvalidKey($"Mismatched or unsupported EC2 (alg, crv) bijection: alg={algorithm}, crv={curve}."));
        }

        if (x is null || y is null || x.Length != expectedCoordLength || y.Length != expectedCoordLength)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey($"EC2 {curve} COSE key requires {expectedCoordLength}-byte 'x' and 'y' coordinates."));
        }

        if (IsAllZero(x) && IsAllZero(y))
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("EC2 public key coordinates cannot be the point at infinity (0, 0)."));
        }

        try
        {
            var ecParams = new ECParameters
            {
                Curve = namedCurve,
                Q = new ECPoint { X = x, Y = y }
            };

            ecParams.Validate();
            using var ecdsa = ECDsa.Create(ecParams);
            using var imported = ECDsa.Create();
            imported.ImportParameters(ecParams);
        }
        catch (Exception ex)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey($"EC2 public key failed elliptic curve point validation: {ex.Message}"));
        }

        return Result<CosePublicKey>.Success(new CosePublicKey(
            CoseKeyType.Ec2,
            algorithm,
            rawBytes,
            curve,
            x: x,
            y: y));
    }

    private static Result<CosePublicKey> ValidateRsaKey(
        CoseAlgorithmIdentifier algorithm,
        long? unexpectedCurve,
        byte[]? modulus,
        byte[]? exponent,
        bool hasPrivateExponentD,
        byte[] rawBytes)
    {
        // In RFC 8230 (RSA COSE Key), label -3 is private exponent 'd'
        if (hasPrivateExponentD)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("COSE RSA public key must not contain private exponent parameter (-3)."));
        }

        if (algorithm is not (
            CoseAlgorithmIdentifier.RS256 or
            CoseAlgorithmIdentifier.RS384 or
            CoseAlgorithmIdentifier.RS512 or
            CoseAlgorithmIdentifier.PS256 or
            CoseAlgorithmIdentifier.PS384 or
            CoseAlgorithmIdentifier.PS512))
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey($"Algorithm '{algorithm}' is not valid for RSA COSE keys."));
        }

        if (unexpectedCurve.HasValue || modulus is null || modulus.Length == 0)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("RSA COSE key is missing required modulus 'n' byte string (-1)."));
        }

        if (exponent is null || exponent.Length == 0)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("RSA COSE key is missing required public exponent 'e' byte string (-2)."));
        }

        if (modulus[0] == 0)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("RSA modulus must be canonical unsigned big-endian with a non-zero most significant byte."));
        }

        if ((modulus[^1] & 1) == 0)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("RSA modulus must be an odd integer."));
        }

        int bitLength = ((modulus.Length - 1) * 8) + (32 - BitOperations.LeadingZeroCount(modulus[0]));
        if (bitLength < 2048 || bitLength > 8192)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey($"RSA modulus size ({bitLength} bits) is outside the permitted [2048, 8192] bit range."));
        }

        if (exponent[0] == 0 || (exponent[^1] & 1) == 0 || exponent.Length > modulus.Length)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("RSA public exponent must be a canonical non-zero odd big-endian integer."));
        }

        var expValue = new BigInteger(exponent, isUnsigned: true, isBigEndian: true);
        if (expValue < 65537)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey("RSA public exponent must be at least 65537."));
        }

        try
        {
            var rsaParams = new RSAParameters
            {
                Modulus = modulus,
                Exponent = exponent
            };
            using var rsa = RSA.Create();
            rsa.ImportParameters(rsaParams);
        }
        catch (Exception ex)
        {
            return Result<CosePublicKey>.Failure(
                SecurityError.InvalidKey($"RSA public key failed cryptographic validation: {ex.Message}"));
        }

        return Result<CosePublicKey>.Success(new CosePublicKey(
            CoseKeyType.Rsa,
            algorithm,
            rawBytes,
            modulus: modulus,
            exponent: exponent));
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes)
    {
        byte acc = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            acc |= bytes[i];
        }

        return acc == 0;
    }

    private static bool TryReadInt64(CborReader reader, out long value)
    {
        var state = reader.PeekState();
        if (state is CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger)
        {
            value = reader.ReadInt64();
            return true;
        }

        value = 0;
        return false;
    }

    internal static bool TrySkipDefiniteCborValue(CborReader reader, int maxDepth, bool requireUniqueMapKeys = true)
    {
        if (maxDepth < 0)
        {
            return false;
        }

        var state = reader.PeekState();
        switch (state)
        {
            case CborReaderState.UnsignedInteger:
                _ = reader.ReadUInt64();
                return true;

            case CborReaderState.NegativeInteger:
                _ = reader.ReadInt64();
                return true;

            case CborReaderState.ByteString:
                _ = reader.ReadByteString();
                return true;

            case CborReaderState.TextString:
                _ = reader.ReadTextString();
                return true;

            case CborReaderState.Boolean:
                _ = reader.ReadBoolean();
                return true;

            case CborReaderState.Null:
                reader.ReadNull();
                return true;

            case CborReaderState.SimpleValue:
                _ = reader.ReadSimpleValue();
                return true;

            case CborReaderState.HalfPrecisionFloat:
            case CborReaderState.SinglePrecisionFloat:
            case CborReaderState.DoublePrecisionFloat:
                _ = reader.ReadDouble();
                return true;

            case CborReaderState.Tag:
                _ = reader.ReadTag();
                return TrySkipDefiniteCborValue(reader, maxDepth - 1, requireUniqueMapKeys);

            case CborReaderState.StartArray:
                var arrayLen = reader.ReadStartArray();
                if (!arrayLen.HasValue || arrayLen.Value > 1024)
                {
                    return false;
                }

                for (int i = 0; i < arrayLen.Value; i++)
                {
                    if (!TrySkipDefiniteCborValue(reader, maxDepth - 1, requireUniqueMapKeys))
                    {
                        return false;
                    }
                }

                reader.ReadEndArray();
                return true;

            case CborReaderState.StartMap:
                var mapLen = reader.ReadStartMap();
                if (!mapLen.HasValue || mapLen.Value > 256)
                {
                    return false;
                }

                HashSet<string>? seenKeys = requireUniqueMapKeys ? new HashSet<string>(StringComparer.Ordinal) : null;
                for (int i = 0; i < mapLen.Value; i++)
                {
                    var keyState = reader.PeekState();
                    if (keyState == CborReaderState.TextString)
                    {
                        var k = "s:" + reader.ReadTextString();
                        if (seenKeys is not null && !seenKeys.Add(k))
                        {
                            return false;
                        }
                    }
                    else if (keyState is CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger)
                    {
                        var k = "i:" + reader.ReadInt64();
                        if (seenKeys is not null && !seenKeys.Add(k))
                        {
                            return false;
                        }
                    }
                    else
                    {
                        return false;
                    }

                    if (!TrySkipDefiniteCborValue(reader, maxDepth - 1, requireUniqueMapKeys))
                    {
                        return false;
                    }
                }

                reader.ReadEndMap();
                return true;

            default:
                // Rejects StartIndefiniteLengthByteString, StartIndefiniteLengthTextString, Break, Finished, etc.
                return false;
        }
    }
}
