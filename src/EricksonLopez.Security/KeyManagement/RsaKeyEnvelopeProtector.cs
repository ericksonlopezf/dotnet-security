// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Memory;

/// <summary>
/// Generates, wraps, and unwraps PKCS#8 RSA signing key pairs via <see cref="IKmsKeyWrappingProvider"/>
/// with collision-free length-prefixed <c>kid</c> Authenticated Associated Data (AAD) binding, deterministic buffer zeroing,
/// and leak-free native <see cref="RSA"/> handle lifecycle management.
/// </summary>
public sealed class RsaKeyEnvelopeProtector
{
    /// <summary>
    /// Gets the minimum allowed RSA modulus size in bits (2048 bits).
    /// </summary>
    public const int MinimumRsaKeySizeBits = 2048;

    /// <summary>
    /// Gets the default recommended RSA modulus size in bits (3072 bits per NIST SP 800-57).
    /// </summary>
    public const int DefaultRsaKeySizeBits = 3072;

    /// <summary>
    /// Gets the maximum allowed RSA modulus size in bits (8192 bits).
    /// </summary>
    public const int MaximumRsaKeySizeBits = 8192;

    private readonly IKmsKeyWrappingProvider _wrappingProvider;
    private readonly TimeProvider _timeProvider;
    private readonly string _aadDomainPrefix;

    /// <summary>
    /// Initializes a new instance of the <see cref="RsaKeyEnvelopeProtector"/> class.
    /// </summary>
    /// <param name="wrappingProvider">The KMS or AEAD KEK key-wrapping provider.</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <param name="aadDomainPrefix">Domain-separation prefix bound into the <c>kid</c> AAD context.</param>
    /// <exception cref="ArgumentNullException"><paramref name="wrappingProvider"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="aadDomainPrefix"/> is null or whitespace.</exception>
    public RsaKeyEnvelopeProtector(
        IKmsKeyWrappingProvider wrappingProvider,
        TimeProvider? timeProvider = null,
        string aadDomainPrefix = "ericksonlopez.rsa-kek.v1")
    {
        _wrappingProvider = wrappingProvider ?? throw new ArgumentNullException(nameof(wrappingProvider));
        if (string.IsNullOrWhiteSpace(aadDomainPrefix))
        {
            throw new ArgumentException("AAD domain prefix cannot be null or whitespace.", nameof(aadDomainPrefix));
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _aadDomainPrefix = aadDomainPrefix.Trim();
    }

    /// <summary>
    /// Builds a collision-free length-prefixed binary AAD frame binding a wrapped RSA key to its domain prefix,
    /// <paramref name="keyId"/>, and optional <paramref name="additionalAssociatedData"/>
    /// (<c>["EL.RSAKEK.V2" (12B) | domainLen:int32LE | domainUtf8 | kidLen:int32LE | kidUtf8 | ctxLen:int32LE | ctxBytes]</c>).
    /// </summary>
    /// <param name="keyId">The non-empty key identifier (<c>kid</c>).</param>
    /// <param name="additionalAssociatedData">Optional additional context bytes bound into the length-prefixed AAD frame.</param>
    /// <returns>The canonical length-prefixed AAD byte array.</returns>
    /// <exception cref="ArgumentException"><paramref name="keyId"/> is null or whitespace.</exception>
    public byte[] BuildKeyBindingAssociatedData(string keyId, ReadOnlySpan<byte> additionalAssociatedData = default)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            throw new ArgumentException("Key identifier cannot be null or whitespace.", nameof(keyId));
        }

        ReadOnlySpan<byte> magic = "EL.RSAKEK.V2"u8;
        var trimmedKid = keyId.Trim();
        int domainByteCount = Encoding.UTF8.GetByteCount(_aadDomainPrefix);
        int kidByteCount = Encoding.UTF8.GetByteCount(trimmedKid);

        long totalBytesLong = (long)magic.Length + sizeof(int) + domainByteCount + sizeof(int) + kidByteCount + sizeof(int) + additionalAssociatedData.Length;
        if (totalBytesLong > 65536)
        {
            throw new ArgumentException("RSA key binding associated data exceeds maximum 65,536-byte limit.", nameof(additionalAssociatedData));
        }

        var frame = new byte[(int)totalBytesLong];
        int offset = 0;

        magic.CopyTo(frame);
        offset += magic.Length;

        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(offset, sizeof(int)), domainByteCount);
        offset += sizeof(int);
        Encoding.UTF8.GetBytes(_aadDomainPrefix, frame.AsSpan(offset, domainByteCount));
        offset += domainByteCount;

        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(offset, sizeof(int)), kidByteCount);
        offset += sizeof(int);
        Encoding.UTF8.GetBytes(trimmedKid, frame.AsSpan(offset, kidByteCount));
        offset += kidByteCount;

        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(offset, sizeof(int)), additionalAssociatedData.Length);
        offset += sizeof(int);
        if (!additionalAssociatedData.IsEmpty)
        {
            additionalAssociatedData.CopyTo(frame.AsSpan(offset));
        }

        return frame;
    }

    /// <summary>
    /// Generates a new RSA key pair (<paramref name="keySizeInBits"/> &gt;= 2048, default 3072), exports its PKCS#8 private key
    /// into a zeroizable buffer, wraps it via <see cref="IKmsKeyWrappingProvider"/> with <paramref name="keyId"/> AAD binding,
    /// and disposes the native <see cref="RSA"/> handle deterministically.
    /// </summary>
    /// <param name="keyId">The non-empty <c>kid</c> for the new RSA key pair.</param>
    /// <param name="keySizeInBits">The RSA modulus size in bits (minimum 2048, default 3072, maximum 8192).</param>
    /// <param name="additionalAssociatedData">Optional additional context bound into the KMS AAD.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the <see cref="KmsWrappedRsaKeyMaterial"/> on success,
    /// or a typed <see cref="Error"/> on validation or wrapping failure.
    /// </returns>
    public async ValueTask<Result<KmsWrappedRsaKeyMaterial>> GenerateAndWrapKeyAsync(
        string keyId,
        int keySizeInBits = DefaultRsaKeySizeBits,
        ReadOnlyMemory<byte> additionalAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(keyId))
        {
            return SecurityError.InvalidKey("RSA key identifier (kid) cannot be null or whitespace.");
        }

        if (keySizeInBits is < MinimumRsaKeySizeBits or > MaximumRsaKeySizeBits)
        {
            return SecurityError.InvalidKey(
                $"RSA key size must be between {MinimumRsaKeySizeBits} and {MaximumRsaKeySizeBits} bits. Requested {keySizeInBits} bits.");
        }

        using var rsa = RSA.Create(keySizeInBits);
        return await WrapExistingKeyAsync(keyId, rsa, additionalAssociatedData, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Exports the PKCS#8 private key from an existing <paramref name="rsa"/> instance into a zeroizable buffer
    /// and wraps it via <see cref="IKmsKeyWrappingProvider"/> bound to <paramref name="keyId"/> without disposing <paramref name="rsa"/>.
    /// </summary>
    /// <param name="keyId">The non-empty <c>kid</c> to bind into AAD.</param>
    /// <param name="rsa">The existing RSA instance containing private key parameters.</param>
    /// <param name="additionalAssociatedData">Optional additional context bound into the KMS AAD.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the <see cref="KmsWrappedRsaKeyMaterial"/> on success,
    /// or a typed <see cref="Error"/> on validation or wrapping failure.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="rsa"/> is <see langword="null"/>.</exception>
    public async ValueTask<Result<KmsWrappedRsaKeyMaterial>> WrapExistingKeyAsync(
        string keyId,
        RSA rsa,
        ReadOnlyMemory<byte> additionalAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(rsa);

        if (string.IsNullOrWhiteSpace(keyId))
        {
            return SecurityError.InvalidKey("RSA key identifier (kid) cannot be null or whitespace.");
        }

        if (rsa.KeySize < MinimumRsaKeySizeBits || rsa.KeySize > MaximumRsaKeySizeBits)
        {
            return SecurityError.InvalidKey(
                $"RSA key size must be between {MinimumRsaKeySizeBits} and {MaximumRsaKeySizeBits} bits. Received {rsa.KeySize} bits.");
        }

        var trimmedKid = keyId.Trim();
        byte[] aadBytes;
        try
        {
            aadBytes = BuildKeyBindingAssociatedData(trimmedKid, additionalAssociatedData.Span);
        }
        catch (ArgumentException ex)
        {
            return SecurityError.PayloadTooLarge(ex.Message);
        }

        using var pkcs8Scratch = new SecretBuffer(rsa.KeySize);
        int pkcs8Length;
        byte[]? transientPlaintext = null;

        try
        {
            ReadOnlyMemory<byte> plaintextPkcs8;
            if (rsa.TryExportPkcs8PrivateKey(pkcs8Scratch.GetWritableSpan(), out pkcs8Length))
            {
                var exactCopy = new byte[pkcs8Length];
                pkcs8Scratch.Span[..pkcs8Length].CopyTo(exactCopy);
                transientPlaintext = exactCopy;
                plaintextPkcs8 = exactCopy;
            }
            else
            {
                transientPlaintext = rsa.ExportPkcs8PrivateKey();
                plaintextPkcs8 = transientPlaintext;
            }

            var wrapResult = await _wrappingProvider.WrapKeyAsync(plaintextPkcs8, aadBytes, cancellationToken).ConfigureAwait(false);
            if (wrapResult.IsFailure)
            {
                return wrapResult.Error;
            }

            var now = _timeProvider.GetUtcNow();
            var publicPem = rsa.ExportSubjectPublicKeyInfoPem();
            var publicParams = rsa.ExportParameters(includePrivateParameters: false);
            var modCopy = (byte[])publicParams.Modulus!.Clone();
            var expCopy = (byte[])publicParams.Exponent!.Clone();

            var descriptor = new RsaPublicKeyDescriptor(
                keyId: trimmedKid,
                modulus: modCopy,
                exponent: expCopy,
                modulusBase64Url: Base64UrlEncode(modCopy),
                exponentBase64Url: Base64UrlEncode(expCopy),
                registeredAtUtc: now,
                expiresAtUtc: null);

            return new KmsWrappedRsaKeyMaterial(
                KeyId: trimmedKid,
                WrappedPrivateKeyPkcs8: wrapResult.Value,
                PublicKeyPem: publicPem,
                PublicKeyDescriptor: descriptor,
                KeySizeInBits: rsa.KeySize,
                CreatedAtUtc: now);
        }
        catch (CryptographicException ex)
        {
            return SecurityError.InvalidKey($"Failed to export PKCS#8 RSA private key parameters: {ex.Message}");
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(transientPlaintext);
        }
        // Stryker restore all
    }

    /// <summary>
    /// Unwraps KMS-protected PKCS#8 RSA private key bytes verifying <paramref name="keyId"/> AAD binding,
    /// imports them into an ephemeral disposed <see cref="RSA"/> instance, and exports <see cref="RSAParameters"/>.
    /// </summary>
    /// <remarks>
    /// Callers MUST scrub private arrays on the returned <see cref="RSAParameters"/> via <see cref="ScrubPrivateParameters"/>
    /// once imported, or prefer <see cref="UnwrapAndActivateInKeyRingAsync"/> / <see cref="CreateKeyRingFromWrappedAsync"/>.
    /// </remarks>
    /// <param name="keyId">The expected <c>kid</c> bound in AAD.</param>
    /// <param name="wrappedPrivateKeyPkcs8">The KMS-wrapped PKCS#8 private key ciphertext.</param>
    /// <param name="additionalAssociatedData">Optional additional context bound into the KMS AAD.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the unwrapped <see cref="RSAParameters"/> on success,
    /// or a typed <see cref="Error"/> on validation or decryption failure.
    /// </returns>
    [SuppressMessage("Performance", "RESULT001:Result<T> envelope exceeds 32-byte value-copy budget", Justification = "BCL RSAParameters struct is unwrapped once per key lifecycle; avoiding an extra heap wrapper prevents extending unwrapped key parameter lifetime on the GC heap.")]
    public async ValueTask<Result<RSAParameters>> UnwrapToRsaParametersAsync(
        string keyId,
        ReadOnlyMemory<byte> wrappedPrivateKeyPkcs8,
        ReadOnlyMemory<byte> additionalAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(keyId))
        {
            return SecurityError.InvalidKey("RSA key identifier (kid) cannot be null or whitespace.");
        }

        if (wrappedPrivateKeyPkcs8.IsEmpty)
        {
            return SecurityError.InvalidCiphertext("Wrapped PKCS#8 RSA private key ciphertext cannot be empty.");
        }

        var trimmedKid = keyId.Trim();
        byte[] aadBytes;
        try
        {
            aadBytes = BuildKeyBindingAssociatedData(trimmedKid, additionalAssociatedData.Span);
        }
        catch (ArgumentException ex)
        {
            return SecurityError.PayloadTooLarge(ex.Message);
        }

        var unwrapResult = await _wrappingProvider.UnwrapKeyAsync(wrappedPrivateKeyPkcs8, aadBytes, cancellationToken).ConfigureAwait(false);
        if (unwrapResult.IsFailure)
        {
            return unwrapResult.Error;
        }

        using var unwrappedPkcs8 = unwrapResult.Value;
        using var rsa = RSA.Create();

        try
        {
            rsa.ImportPkcs8PrivateKey(unwrappedPkcs8.Span, out int bytesRead);
            if (bytesRead != unwrappedPkcs8.Length)
            {
                return SecurityError.InvalidKey("Unwrapped PKCS#8 RSA private key contains trailing unauthenticated bytes.");
            }

            if (rsa.KeySize < MinimumRsaKeySizeBits || rsa.KeySize > MaximumRsaKeySizeBits)
            {
                return SecurityError.InvalidKey(
                    $"Unwrapped RSA key size ({rsa.KeySize} bits) is outside permitted bounds [{MinimumRsaKeySizeBits}..{MaximumRsaKeySizeBits}].");
            }

            return rsa.ExportParameters(includePrivateParameters: true);
        }
        catch (CryptographicException)
        {
            return SecurityError.InvalidKey("Unwrapped payload is not a valid PKCS#8 RSA private key.");
        }
    }

    /// <summary>
    /// Unwraps KMS-protected PKCS#8 RSA private key material, activates it inside <paramref name="keyRing"/>,
    /// and deterministically zeroes all intermediate private parameter buffers.
    /// </summary>
    /// <param name="keyRing">The target <see cref="IRsaKeyRing"/> to rotate.</param>
    /// <param name="keyId">The non-empty <c>kid</c> bound in AAD.</param>
    /// <param name="wrappedPrivateKeyPkcs8">The KMS-wrapped PKCS#8 private key ciphertext.</param>
    /// <param name="previousKeyOverlapWindow">Optional overlap window for the previously active verification key.</param>
    /// <param name="additionalAssociatedData">Optional additional context bound into the KMS AAD.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the activated <see cref="RsaPublicKeyDescriptor"/> on success,
    /// or a typed <see cref="Error"/> on validation or decryption failure.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="keyRing"/> is <see langword="null"/>.</exception>
    public async ValueTask<Result<RsaPublicKeyDescriptor>> UnwrapAndActivateInKeyRingAsync(
        IRsaKeyRing keyRing,
        string keyId,
        ReadOnlyMemory<byte> wrappedPrivateKeyPkcs8,
        TimeSpan? previousKeyOverlapWindow = null,
        ReadOnlyMemory<byte> additionalAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyRing);

        var paramsResult = await UnwrapToRsaParametersAsync(keyId, wrappedPrivateKeyPkcs8, additionalAssociatedData, cancellationToken).ConfigureAwait(false);
        if (paramsResult.IsFailure)
        {
            return paramsResult.Error;
        }

        var fullParams = paramsResult.Value;
        try
        {
            var descriptor = keyRing.RegisterRotatedKey(keyId.Trim(), fullParams, previousKeyOverlapWindow);
            return descriptor;
        }
        finally
        {
            ScrubPrivateParameters(ref fullParams);
        }
    }

    /// <summary>
    /// Unwraps KMS-protected PKCS#8 RSA private key material and initializes a new in-memory <see cref="IRsaKeyRing"/>,
    /// scrubbing all intermediate private buffers before returning.
    /// </summary>
    /// <param name="keyId">The non-empty <c>kid</c> bound in AAD.</param>
    /// <param name="wrappedPrivateKeyPkcs8">The KMS-wrapped PKCS#8 private key ciphertext.</param>
    /// <param name="additionalAssociatedData">Optional additional context bound into the KMS AAD.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the initialized <see cref="IRsaKeyRing"/> on success,
    /// or a typed <see cref="Error"/> on validation or decryption failure.
    /// </returns>
    public async ValueTask<Result<IRsaKeyRing>> CreateKeyRingFromWrappedAsync(
        string keyId,
        ReadOnlyMemory<byte> wrappedPrivateKeyPkcs8,
        ReadOnlyMemory<byte> additionalAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        var paramsResult = await UnwrapToRsaParametersAsync(keyId, wrappedPrivateKeyPkcs8, additionalAssociatedData, cancellationToken).ConfigureAwait(false);
        if (paramsResult.IsFailure)
        {
            return paramsResult.Error;
        }

        var fullParams = paramsResult.Value;
        try
        {
            IRsaKeyRing ring = new RsaKeyRing(keyId.Trim(), fullParams, _timeProvider);
            return Result<IRsaKeyRing>.Success(ring);
        }
        finally
        {
            ScrubPrivateParameters(ref fullParams);
        }
    }

    /// <summary>
    /// Zeroes all private components (<c>D</c>, <c>P</c>, <c>Q</c>, <c>DP</c>, <c>DQ</c>, <c>InverseQ</c>) of an <see cref="RSAParameters"/> structure.
    /// </summary>
    /// <param name="parameters">The RSA parameters structure to scrub.</param>
    public static void ScrubPrivateParameters(ref RSAParameters parameters)
    {
        ZeroAndClear(ref parameters.D);
        ZeroAndClear(ref parameters.P);
        ZeroAndClear(ref parameters.Q);
        ZeroAndClear(ref parameters.DP);
        ZeroAndClear(ref parameters.DQ);
        ZeroAndClear(ref parameters.InverseQ);
    }

    private static void ZeroAndClear(ref byte[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
            buffer = null;
        }
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
