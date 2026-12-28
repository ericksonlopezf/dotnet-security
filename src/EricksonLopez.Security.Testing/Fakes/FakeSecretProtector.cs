// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Fakes;

using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Memory;

/// <summary>
/// Provides an in-memory test double implementation of <see cref="ISecretProtector"/> that enforces
/// <see cref="KeyPurpose"/> validation, associated-data (AAD) authentication binding, and payload integrity checks.
/// </summary>
/// <remarks>
/// <c>WARNING — TEST DOUBLE ONLY (INV-24):</c> <see cref="FakeSecretProtector"/> uses XOR masking with a
/// deterministic test authentication tag so unit tests catch AAD and purpose mismatches without KMS setup.
/// It provides zero confidentiality against an attacker and must never be used in production environments.
/// </remarks>
public sealed class FakeSecretProtector : ISecretProtector
{
    private const byte MaskByte = 0xAA;
    private const int MagicLength = 4;
    private const int TagLength = 32;
    private const int HeaderLength = MagicLength + 1 + TagLength;

    private static readonly byte[] MagicBytes = [(byte)'F', (byte)'S', (byte)'P', (byte)'1'];

    private static readonly byte[] DefaultTestHmacKey =
    [
        0x54, 0x45, 0x53, 0x54, 0x2D, 0x4F, 0x4E, 0x4C,
        0x59, 0x2D, 0x46, 0x41, 0x4B, 0x45, 0x2D, 0x53,
        0x45, 0x43, 0x52, 0x45, 0x54, 0x2D, 0x50, 0x52,
        0x4F, 0x54, 0x45, 0x43, 0x54, 0x4F, 0x52, 0x21,
    ];

    /// <summary>
    /// Gets or sets an optional simulated error to return on protect and unprotect operations.
    /// </summary>
    public Error? InjectedError { get; set; }

    /// <summary>
    /// Gets or sets an optional expected <see cref="KeyPurpose"/> enforced during unprotect operations.
    /// </summary>
    public KeyPurpose? ExpectedPurpose { get; set; }

    /// <inheritdoc />
    public ValueTask<Result<byte[]>> ProtectAsync(
        ReadOnlyMemory<byte> secret,
        KeyPurpose purpose = KeyPurpose.SecretProtection,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Protect(secret.Span, purpose, expectedAssociatedData));

    /// <inheritdoc />
    public ValueTask<Result<byte[]>> UnprotectAsync(
        ReadOnlyMemory<byte> protectedData,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Unprotect(protectedData.Span, expectedAssociatedData));

    /// <inheritdoc />
    public Result<byte[]> Protect(
        ReadOnlySpan<byte> secret,
        KeyPurpose purpose = KeyPurpose.SecretProtection,
        AuthenticatedContext expectedAssociatedData = default)
    {
        if (InjectedError is not null)
        {
            return InjectedError;
        }

        if (!IsAllowedProtectionPurpose(purpose))
        {
            return SecurityError.KeyPurposeMismatch(KeyPurpose.SecretProtection.ToString(), purpose.ToString());
        }

        var envelope = new byte[HeaderLength + secret.Length];
        MagicBytes.CopyTo(envelope.AsSpan(0, MagicLength));
        envelope[MagicLength] = (byte)purpose;

        var payloadSpan = envelope.AsSpan(HeaderLength, secret.Length);
        for (var i = 0; i < secret.Length; i++)
        {
            payloadSpan[i] = (byte)(secret[i] ^ MaskByte);
        }

        ComputeAuthenticationTag(
            purpose,
            expectedAssociatedData.Span,
            payloadSpan,
            envelope.AsSpan(MagicLength + 1, TagLength));

        return envelope;
    }

    /// <inheritdoc />
    public Result<byte[]> Unprotect(
        ReadOnlySpan<byte> protectedData,
        AuthenticatedContext expectedAssociatedData = default)
    {
        var verifyResult = VerifyEnvelope(protectedData, expectedAssociatedData.Span, out var maskedPayload);
        if (verifyResult.IsFailure)
        {
            return verifyResult.Error;
        }

        var plaintext = new byte[maskedPayload.Length];
        for (var i = 0; i < maskedPayload.Length; i++)
        {
            plaintext[i] = (byte)(maskedPayload[i] ^ MaskByte);
        }

        return plaintext;
    }

    /// <inheritdoc />
    public ValueTask<Result<ISecretBuffer>> UnprotectToSecretBufferAsync(
        ReadOnlyMemory<byte> protectedData,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        var verifyResult = VerifyEnvelope(protectedData.Span, expectedAssociatedData.Span, out var maskedPayload);
        if (verifyResult.IsFailure)
        {
            return ValueTask.FromResult<Result<ISecretBuffer>>(verifyResult.Error);
        }

        if (maskedPayload.IsEmpty)
        {
            return ValueTask.FromResult<Result<ISecretBuffer>>(Result<ISecretBuffer>.Success(SecretBuffer.Empty));
        }

        var buffer = new SecretBuffer(maskedPayload.Length);
        var writable = buffer.GetWritableSpan();
        for (var i = 0; i < maskedPayload.Length; i++)
        {
            writable[i] = (byte)(maskedPayload[i] ^ MaskByte);
        }

        return ValueTask.FromResult<Result<ISecretBuffer>>(Result<ISecretBuffer>.Success(buffer));
    }

    private Result VerifyEnvelope(
        ReadOnlySpan<byte> protectedData,
        ReadOnlySpan<byte> associatedData,
        out ReadOnlySpan<byte> maskedPayload)
    {
        maskedPayload = default;

        if (InjectedError is not null)
        {
            return InjectedError;
        }

        if (protectedData.Length < HeaderLength ||
            !protectedData.Slice(0, MagicLength).SequenceEqual(MagicBytes))
        {
            return SecurityError.InvalidCiphertext("The provided fake secret envelope is truncated or missing the expected header.");
        }

        var storedPurpose = (KeyPurpose)protectedData[MagicLength];
        var storedTag = protectedData.Slice(MagicLength + 1, TagLength);
        var payload = protectedData.Slice(HeaderLength);

        Span<byte> expectedTag = stackalloc byte[TagLength];
        ComputeAuthenticationTag(storedPurpose, associatedData, payload, expectedTag);

        if (!CryptographicOperations.FixedTimeEquals(storedTag, expectedTag))
        {
            return SecurityError.AuthenticationTagMismatch();
        }

        if (!IsAllowedProtectionPurpose(storedPurpose))
        {
            return SecurityError.KeyPurposeMismatch(KeyPurpose.SecretProtection.ToString(), storedPurpose.ToString());
        }

        if (ExpectedPurpose.HasValue && storedPurpose != ExpectedPurpose.Value)
        {
            return SecurityError.KeyPurposeMismatch(ExpectedPurpose.Value.ToString(), storedPurpose.ToString());
        }

        maskedPayload = payload;
        return Result.Success();
    }

    private static bool IsAllowedProtectionPurpose(KeyPurpose purpose) =>
        purpose is KeyPurpose.SecretProtection or KeyPurpose.Encryption or KeyPurpose.TokenProtection;

    private static void ComputeAuthenticationTag(
        KeyPurpose purpose,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> payload,
        Span<byte> destinationTag)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, DefaultTestHmacKey);
        Span<byte> prefix = [(byte)'F', (byte)'S', (byte)'P', (byte)'1', (byte)purpose];
        hmac.AppendData(prefix);
        Span<byte> aadLengthPrefix =
        [
            (byte)associatedData.Length,
            (byte)(associatedData.Length >> 8),
            (byte)(associatedData.Length >> 16),
            (byte)(associatedData.Length >> 24),
        ];
        hmac.AppendData(aadLengthPrefix);
        hmac.AppendData(associatedData);
        hmac.AppendData(payload);
        hmac.GetHashAndReset(destinationTag);
    }
}
