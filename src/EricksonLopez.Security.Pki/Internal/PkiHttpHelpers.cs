// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki.Internal;

using System;
using System.Formats.Asn1;
using System.IO;
using System.Net.Http;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Network;

internal static class PkiHttpHelpers
{
    private const string OidSha1 = "1.3.14.3.2.26";
    private const string OidSha256 = "2.16.840.1.101.3.4.2.1";
    private const string OidSha384 = "2.16.840.1.101.3.4.2.2";
    private const string OidSha512 = "2.16.840.1.101.3.4.2.3";

    private const string OidRsaSha256 = "1.2.840.113549.1.1.11";
    private const string OidRsaSha384 = "1.2.840.113549.1.1.12";
    private const string OidRsaSha512 = "1.2.840.113549.1.1.13";
    private const string OidRsaPss = "1.2.840.113549.1.1.10";

    private const string OidEcdsaSha256 = "1.2.840.10045.4.3.2";
    private const string OidEcdsaSha384 = "1.2.840.10045.4.3.3";
    private const string OidEcdsaSha512 = "1.2.840.10045.4.3.4";

    internal static HttpClient CreateSafeHttpClient(bool allowPrivateNetworkResponders) =>
        SafeHttpClientFactory.CreateClient(opt =>
        {
            if (allowPrivateNetworkResponders)
            {
                opt.BlockedRanges.Clear();
            }

            opt.AllowInsecureHttp = true;
            opt.MaxRedirects = 0;
        });

    internal static Error? ValidateHttpUri(Uri? uri, string errorCode)
    {
        if (uri is null || !uri.IsAbsoluteUri)
        {
            return Error.Validation(errorCode, "PKI responder URI must be a non-null absolute URI.");
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return Error.Validation(errorCode, $"PKI responder URI scheme '{uri.Scheme}' is not allowed; only HTTP and HTTPS are permitted.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return Error.Validation(errorCode, "PKI responder URI must not contain embedded user credentials.");
        }

        return null;
    }

    internal static async ValueTask<Result<byte[]>> ReadBoundedContentAsync(
        HttpResponseMessage response,
        int maxBytes,
        string errorCode,
        CancellationToken cancellationToken)
    {
        if (maxBytes <= 0)
        {
            return Error.Validation(errorCode, "Maximum response byte limit must be positive.");
        }

        if (response.Content.Headers.ContentLength is { } contentLength && contentLength > maxBytes)
        {
            return Error.Validation(
                errorCode,
                $"PKI response Content-Length ({contentLength} bytes) exceeds maximum allowed limit of {maxBytes} bytes.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        var totalRead = 0;

        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
            if (totalRead > maxBytes)
            {
                return Error.Validation(
                    errorCode,
                    $"PKI response body exceeded maximum allowed limit of {maxBytes} bytes.");
            }

            ms.Write(buffer, 0, read);
        }

        return Result<byte[]>.Success(ms.ToArray());
    }

    internal static string GetDigestAlgorithmOid(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm == HashAlgorithmName.SHA256)
        {
            return OidSha256;
        }

        if (hashAlgorithm == HashAlgorithmName.SHA384)
        {
            return OidSha384;
        }

        if (hashAlgorithm == HashAlgorithmName.SHA512)
        {
            return OidSha512;
        }

        if (hashAlgorithm == HashAlgorithmName.SHA1)
        {
            return OidSha1;
        }

        throw new CryptographicException($"Unsupported hash algorithm '{hashAlgorithm.Name}'.");
    }

    internal static bool TryResolveDigestAlgorithm(string oid, out HashAlgorithmName hashAlgorithm)
    {
        switch (oid)
        {
            case OidSha256:
                hashAlgorithm = HashAlgorithmName.SHA256;
                return true;
            case OidSha384:
                hashAlgorithm = HashAlgorithmName.SHA384;
                return true;
            case OidSha512:
                hashAlgorithm = HashAlgorithmName.SHA512;
                return true;
            case OidSha1:
                hashAlgorithm = HashAlgorithmName.SHA1;
                return true;
            default:
                hashAlgorithm = default;
                return false;
        }
    }

    internal static byte[] ComputeHash(HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data)
    {
        if (hashAlgorithm == HashAlgorithmName.SHA256)
        {
            return SHA256.HashData(data);
        }

        if (hashAlgorithm == HashAlgorithmName.SHA384)
        {
            return SHA384.HashData(data);
        }

        if (hashAlgorithm == HashAlgorithmName.SHA512)
        {
            return SHA512.HashData(data);
        }

        if (hashAlgorithm == HashAlgorithmName.SHA1)
        {
            // SHA-1 is required solely for RFC 6960 CertID hashAlgorithm compatibility when requested.
            using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
            sha1.AppendData(data);
            return sha1.GetHashAndReset();
        }

        throw new CryptographicException($"Unsupported hash algorithm '{hashAlgorithm.Name}'.");
    }

    internal static byte[] GetSubjectPublicKeyBitStringBytes(X509Certificate2 certificate)
    {
        var spki = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        var reader = new AsnReader(spki, AsnEncodingRules.DER);
        var seq = reader.ReadSequence();
        _ = seq.ReadEncodedValue(); // algorithm AlgorithmIdentifier
        var keyBytes = seq.ReadBitString(out _);
        return keyBytes;
    }

    internal static byte[] ComputeSpkiSha1KeyHash(X509Certificate2 certificate)
    {
        // RFC 6960 ResponderID byKey requires SHA-1 over the subjectPublicKey BIT STRING.
        var keyBytes = GetSubjectPublicKeyBitStringBytes(certificate);
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        sha1.AppendData(keyBytes);
        return sha1.GetHashAndReset();
    }

    internal static string NormalizeSerialHex(ReadOnlySpan<byte> bigEndianSerial)
    {
        var trimmed = bigEndianSerial;
        while (trimmed.Length > 1 && trimmed[0] == 0x00)
        {
            trimmed = trimmed.Slice(1);
        }

        if (trimmed.IsEmpty)
        {
            return "00";
        }

        return Convert.ToHexString(trimmed);
    }

    internal static BigInteger ToPositiveBigInteger(ReadOnlySpan<byte> bigEndianUnsigned) =>
        new(bigEndianUnsigned, isUnsigned: true, isBigEndian: true);

    internal static DateTimeOffset ReadAsnTime(AsnReader reader)
    {
        var tag = reader.PeekTag();
        if (tag == Asn1Tag.UtcTime)
        {
            return reader.ReadUtcTime();
        }

        if (tag == Asn1Tag.GeneralizedTime)
        {
            return reader.ReadGeneralizedTime();
        }

        throw new AsnContentException($"Expected UTCTime or GeneralizedTime, found tag {tag}.");
    }

    internal static bool HasExtendedKeyUsage(X509Certificate2 certificate, string requiredEkuOid)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509EnhancedKeyUsageExtension ekuExt)
            {
                foreach (var oid in ekuExt.EnhancedKeyUsages)
                {
                    if (string.Equals(oid.Value, requiredEkuOid, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    internal static bool VerifySignedPayload(
        X509Certificate2 signer,
        string signatureAlgorithmOid,
        ReadOnlyMemory<byte> signatureAlgorithmEncoded,
        ReadOnlySpan<byte> tbsData,
        ReadOnlySpan<byte> signatureBytes)
    {
        if (CertificateChainValidator.IsProhibitedWeakSignatureOid(signatureAlgorithmOid))
        {
            return false;
        }

        switch (signatureAlgorithmOid)
        {
            case OidRsaSha256:
                return VerifyRsa(signer, tbsData, signatureBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            case OidRsaSha384:
                return VerifyRsa(signer, tbsData, signatureBytes, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1);
            case OidRsaSha512:
                return VerifyRsa(signer, tbsData, signatureBytes, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);
            case OidRsaPss:
                if (!TryParseRsaPssHash(signatureAlgorithmEncoded, out var pssHash) ||
                    pssHash == HashAlgorithmName.SHA1 ||
                    pssHash == HashAlgorithmName.MD5)
                {
                    return false;
                }

                return VerifyRsa(signer, tbsData, signatureBytes, pssHash, RSASignaturePadding.Pss);
            case OidEcdsaSha256:
                return VerifyEcdsa(signer, tbsData, signatureBytes, HashAlgorithmName.SHA256);
            case OidEcdsaSha384:
                return VerifyEcdsa(signer, tbsData, signatureBytes, HashAlgorithmName.SHA384);
            case OidEcdsaSha512:
                return VerifyEcdsa(signer, tbsData, signatureBytes, HashAlgorithmName.SHA512);
            default:
                return false;
        }
    }

    private static bool VerifyRsa(
        X509Certificate2 signer,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        using var rsa = signer.GetRSAPublicKey();
        return rsa is not null && rsa.KeySize >= 2048 && rsa.VerifyData(data, signature, hashAlgorithm, padding);
    }

    private static bool VerifyEcdsa(
        X509Certificate2 signer,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm)
    {
        using var ecdsa = signer.GetECDsaPublicKey();
        return ecdsa is not null && ecdsa.KeySize >= 256 && ecdsa.VerifyData(data, signature, hashAlgorithm, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static bool TryParseRsaPssHash(ReadOnlyMemory<byte> algorithmIdentifierEncoded, out HashAlgorithmName hashAlgorithm)
    {
        hashAlgorithm = default;
        try
        {
            var reader = new AsnReader(algorithmIdentifierEncoded, AsnEncodingRules.DER);
            var algSeq = reader.ReadSequence();
            _ = algSeq.ReadObjectIdentifier();
            if (!algSeq.HasData)
            {
                return false; // Default SHA-1 is rejected
            }

            var pssParams = algSeq.ReadSequence();
            var tag0 = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (!pssParams.HasData || !pssParams.PeekTag().HasSameClassAndValue(tag0))
            {
                return false;
            }

            var hashCtx = pssParams.ReadSequence(tag0);
            var hashAlgSeq = hashCtx.ReadSequence();
            var hashOid = hashAlgSeq.ReadObjectIdentifier();
            return TryResolveDigestAlgorithm(hashOid, out hashAlgorithm);
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}
