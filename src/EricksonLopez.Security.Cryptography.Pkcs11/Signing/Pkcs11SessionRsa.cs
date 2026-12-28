// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Signing;

using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography.Pkcs11.Hsm;

/// <summary>
/// Adapts a non-exportable PKCS#11 HSM private key handle to <see cref="RSA"/> so standard .NET JWT (<c>RsaSecurityKey</c>)
/// and XMLDSig (<c>SignedXml</c>) pipelines can generate <c>RS256</c> signatures in hardware without exporting private key material.
/// </summary>
public sealed class Pkcs11SessionRsa : RSA
{
    /// <summary>
    /// Minimum permitted RSA modulus size in bits for hardware-backed PKCS#11 signing.
    /// </summary>
    public const int MinimumKeySizeBits = 2048;

    private readonly Pkcs11DigitalSignatureEngine _signatureEngine;
    private readonly KeyIdentifier _keyId;
    private readonly RSAParameters _publicParameters;
    private volatile bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="Pkcs11SessionRsa"/> class.
    /// </summary>
    /// <param name="sessionManager">The active PKCS#11 HSM session manager.</param>
    /// <param name="keyId">The HSM private/public key label.</param>
    /// <param name="publicParameters">The public RSA modulus (at least 2048 bits) and exponent corresponding to the HSM key.</param>
    /// <exception cref="ArgumentNullException"><paramref name="sessionManager"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="sessionManager"/> has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="publicParameters"/> is missing <c>Modulus</c> or <c>Exponent</c>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The public RSA modulus is smaller than 2048 bits.</exception>
    public Pkcs11SessionRsa(
        Pkcs11SessionManager sessionManager,
        KeyIdentifier keyId,
        RSAParameters publicParameters)
    {
        ArgumentNullException.ThrowIfNull(sessionManager);
        if (publicParameters.Modulus is null || publicParameters.Exponent is null || publicParameters.Exponent.Length == 0)
        {
            throw new ArgumentException("Public Modulus and Exponent are required.", nameof(publicParameters));
        }

        var keySizeBits = publicParameters.Modulus.Length * 8;
        if (keySizeBits < MinimumKeySizeBits)
        {
            throw new ArgumentOutOfRangeException(
                nameof(publicParameters),
                $"PKCS#11 RSA key size must be at least {MinimumKeySizeBits} bits (got {keySizeBits} bits).");
        }

        LegalKeySizesValue = [new KeySizes(MinimumKeySizeBits, 16384, 8)];
        KeySizeValue = keySizeBits;
        _signatureEngine = new Pkcs11DigitalSignatureEngine(sessionManager);
        _keyId = keyId;
        _publicParameters = new RSAParameters
        {
            Modulus = (byte[])publicParameters.Modulus.Clone(),
            Exponent = (byte[])publicParameters.Exponent.Clone()
        };
    }

    /// <summary>
    /// Exports defensive copies of the public <see cref="RSAParameters"/> associated with the HSM key.
    /// </summary>
    /// <param name="includePrivateParameters">Must be <see langword="false"/>; hardware private keys are non-exportable.</param>
    /// <returns>An <see cref="RSAParameters"/> structure containing only the public <c>Modulus</c> and <c>Exponent</c>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="CryptographicException"><paramref name="includePrivateParameters"/> is <see langword="true"/>.</exception>
    public override RSAParameters ExportParameters(bool includePrivateParameters)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (includePrivateParameters)
        {
            throw new CryptographicException("PKCS#11 hardware private key material is non-exportable.");
        }

        return new RSAParameters
        {
            Modulus = (byte[])_publicParameters.Modulus!.Clone(),
            Exponent = (byte[])_publicParameters.Exponent!.Clone()
        };
    }

    /// <summary>
    /// Rejects importing software RSA parameters because this instance wraps a hardware-backed PKCS#11 key.
    /// </summary>
    /// <param name="parameters">The RSA parameters (ignored).</param>
    /// <exception cref="NotSupportedException">Always thrown because software key import is unsupported.</exception>
    public override void ImportParameters(RSAParameters parameters) =>
        throw new NotSupportedException("Cannot import software RSA parameters into a PKCS#11 hardware-backed RSA instance.");

    /// <summary>
    /// Rejects RSA encryption because this instance is dedicated exclusively to digital signatures (<c>CKM_SHA256_RSA_PKCS</c>).
    /// </summary>
    /// <param name="data">The plaintext data (ignored).</param>
    /// <param name="padding">The encryption padding mode (ignored).</param>
    /// <returns>Never returns; always throws <see cref="NotSupportedException"/> or <see cref="ObjectDisposedException"/>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="NotSupportedException">Always thrown when not disposed because encryption is unsupported.</exception>
    public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        throw new NotSupportedException("Pkcs11SessionRsa is dedicated to digital signatures (CKM_SHA256_RSA_PKCS) and rejects RSA encryption.");
    }

    /// <summary>
    /// Rejects RSA decryption because this instance is dedicated exclusively to digital signatures (<c>CKM_SHA256_RSA_PKCS</c>).
    /// </summary>
    /// <param name="data">The ciphertext data (ignored).</param>
    /// <param name="padding">The decryption padding mode (ignored).</param>
    /// <returns>Never returns; always throws <see cref="NotSupportedException"/> or <see cref="ObjectDisposedException"/>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="NotSupportedException">Always thrown when not disposed because decryption is unsupported.</exception>
    public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        throw new NotSupportedException("Pkcs11SessionRsa is dedicated to digital signatures (CKM_SHA256_RSA_PKCS) and rejects RSA decryption.");
    }

    /// <summary>
    /// Signs the specified range of <paramref name="data"/> in hardware using <c>SHA-256</c> and PKCS#1 v1.5 padding (<c>CKM_SHA256_RSA_PKCS</c>).
    /// </summary>
    /// <param name="data">The input byte array containing the message to sign.</param>
    /// <param name="offset">The zero-based starting index within <paramref name="data"/>.</param>
    /// <param name="count">The number of bytes to sign.</param>
    /// <param name="hashAlgorithm">Must be <see cref="HashAlgorithmName.SHA256"/>.</param>
    /// <param name="padding">Must be <see cref="RSASignaturePadding.Pkcs1"/>.</param>
    /// <returns>The RSA-SHA256 signature bytes generated by the HSM.</returns>
    /// <exception cref="ObjectDisposedException">This instance or the underlying PKCS#11 session/library has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="offset"/> or <paramref name="count"/> does not denote a valid range in <paramref name="data"/>.</exception>
    /// <exception cref="CryptographicException">
    /// <paramref name="hashAlgorithm"/> is not <see cref="HashAlgorithmName.SHA256"/>, <paramref name="padding"/> is not
    /// <see cref="RSASignaturePadding.Pkcs1"/>, or the underlying PKCS#11 signing operation failed.
    /// </exception>
    public override byte[] SignData(
        byte[] data,
        int offset,
        int count,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(data);

        if (offset < 0 || count < 0 || offset > data.Length - count)
        {
            throw new ArgumentOutOfRangeException(nameof(offset), "Offset and count must refer to a valid range within the data buffer.");
        }

        if (hashAlgorithm != HashAlgorithmName.SHA256 || padding != RSASignaturePadding.Pkcs1)
        {
            throw new CryptographicException($"Pkcs11SessionRsa supports SHA256 + Pkcs1 only (requested {hashAlgorithm}/{padding}).");
        }

        var buffer = new byte[KeySizeValue / 8];
        var signResult = _signatureEngine.Sign(data.AsSpan(offset, count), _keyId, buffer, out var written);
        if (signResult.IsFailure)
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw new CryptographicException(signResult.Error.Description);
        }

        return written == buffer.Length ? buffer : buffer[..written];
    }

    /// <summary>
    /// Rejects pre-hashed signing because hashing and signing execute atomically in hardware via <c>CKM_SHA256_RSA_PKCS</c>.
    /// </summary>
    /// <param name="hash">The pre-computed hash bytes (ignored).</param>
    /// <param name="hashAlgorithm">The hash algorithm name (ignored).</param>
    /// <param name="padding">The signature padding mode (ignored).</param>
    /// <returns>Never returns; always throws <see cref="NotSupportedException"/> or <see cref="ObjectDisposedException"/>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="NotSupportedException">Always thrown when not disposed; call <see cref="SignData(byte[], int, int, HashAlgorithmName, RSASignaturePadding)"/> instead.</exception>
    public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        throw new NotSupportedException("Use SignData(ReadOnlySpan<byte>, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) so hashing + signing execute via CKM_SHA256_RSA_PKCS.");
    }

    /// <summary>
    /// Verifies that a digital signature is valid for the specified range of <paramref name="data"/> using the configured public <see cref="RSAParameters"/>.
    /// </summary>
    /// <param name="data">The signed data buffer.</param>
    /// <param name="offset">The zero-based starting offset in <paramref name="data"/>.</param>
    /// <param name="count">The number of bytes from <paramref name="data"/> to verify.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="hashAlgorithm">The hash algorithm used to produce the signature.</param>
    /// <param name="padding">The RSA signature padding mode.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    public override bool VerifyData(
        byte[] data,
        int offset,
        int count,
        byte[] signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        using var softwareRsa = Create();
        softwareRsa.ImportParameters(_publicParameters);
        return softwareRsa.VerifyData(data, offset, count, signature, hashAlgorithm, padding);
    }

    /// <summary>
    /// Verifies that a digital signature is valid for the specified pre-computed <paramref name="hash"/> using the configured public <see cref="RSAParameters"/>.
    /// </summary>
    /// <param name="hash">The hash value of the signed data.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="hashAlgorithm">The hash algorithm used to compute <paramref name="hash"/>.</param>
    /// <param name="padding">The RSA signature padding mode.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    public override bool VerifyHash(
        byte[] hash,
        byte[] signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        using var softwareRsa = Create();
        softwareRsa.ImportParameters(_publicParameters);
        return softwareRsa.VerifyHash(hash, signature, hashAlgorithm, padding);
    }

    /// <summary>
    /// Marks this wrapper instance as disposed without closing the caller-managed <see cref="Pkcs11SessionManager"/>.
    /// </summary>
    /// <param name="disposing"><see langword="true"/> to release both managed and unmanaged resources; <see langword="false"/> to release only unmanaged resources.</param>
    protected override void Dispose(bool disposing)
    {
        _disposed = true;
        base.Dispose(disposing);
    }
}
