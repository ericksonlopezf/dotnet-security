// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Result;

/// <summary>
/// Provides X.509 certificate chain validation, cryptographic key/signature policy enforcement,
/// and fail-closed revocation verification using <see cref="X509Chain"/>.
/// </summary>
public sealed class CertificateChainValidator : ICertificateChainValidator
{
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateChainValidator"/> class.
    /// </summary>
    /// <param name="timeProvider">
    /// An optional <see cref="TimeProvider"/> used to evaluate certificate validity windows;
    /// defaults to <see cref="TimeProvider.System"/> when <see langword="null"/>.
    /// </param>
    public CertificateChainValidator(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public Result<bool> ValidateCertificate(X509Certificate2 certificate, CertificateValidationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        var opt = options ?? new CertificateValidationOptions();
        var requiredEkus = CollectRequiredEkus(opt);

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = opt.RevocationMode;
        chain.ChainPolicy.RevocationFlag = opt.RevocationFlag;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.VerificationTime = _timeProvider.GetUtcNow().UtcDateTime;
        chain.ChainPolicy.VerificationTimeIgnored = false;
        chain.ChainPolicy.UrlRetrievalTimeout = opt.UrlRetrievalTimeout;
        chain.ChainPolicy.DisableCertificateDownloads = opt.DisableCertificateDownloads;

        foreach (var ekuOid in requiredEkus)
        {
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ekuOid));
        }

        if (opt.IntermediateCertificates is not null)
        {
            foreach (var intermediate in opt.IntermediateCertificates)
            {
                if (intermediate is not null)
                {
                    chain.ChainPolicy.ExtraStore.Add(intermediate);
                }
            }
        }

        if (opt.CustomTrustAnchors is { Count: > 0 })
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            foreach (var anchor in opt.CustomTrustAnchors)
            {
                if (anchor is not null)
                {
                    chain.ChainPolicy.CustomTrustStore.Add(anchor);
                }
            }
        }

        try
        {
            bool isChainValid;
            try
            {
                isChainValid = chain.Build(certificate);
            }
            catch (CryptographicException ex)
            {
                return Error.Unauthorized(
                    "Pki.CertificateChainInvalid",
                    $"X.509 certificate chain validation failed: {ex.Message}");
            }

            if (!isChainValid)
            {
                if (requiredEkus.Count > 0 && IsStrictlyNotValidForUsage(chain))
                {
                    return Error.Unauthorized(
                        "Pki.CertificateEkuMismatch",
                        $"The certificate chain does not satisfy required Extended Key Usage (EKU) OID(s): '{string.Join(", ", requiredEkus)}'.");
                }

                var errors = new List<string>();
                foreach (var status in chain.ChainStatus)
                {
                    if (status.Status != X509ChainStatusFlags.NoError)
                    {
                        errors.Add(FormatChainStatus(status));
                    }
                }

                return Error.Unauthorized(
                    "Pki.CertificateChainInvalid",
                    $"X.509 certificate chain validation failed: {string.Join("; ", errors)}");
            }

            // Validate public key strength and prohibit weak signature algorithms across every certificate in the chain
            foreach (var element in chain.ChainElements)
            {
                var cryptoError = ValidateCertificateCryptographicPolicy(element.Certificate, opt);
                if (cryptoError is not null)
                {
                    return cryptoError;
                }
            }

            if (!string.IsNullOrWhiteSpace(opt.ExpectedHostName) && !certificate.MatchesHostname(opt.ExpectedHostName))
            {
                return Error.Unauthorized(
                    "Pki.CertificateHostnameMismatch",
                    $"The certificate does not match the expected hostname '{opt.ExpectedHostName}'.");
            }

            var missingEku = FindMissingLeafEku(certificate, requiredEkus);
            if (missingEku is not null)
            {
                return Error.Unauthorized(
                    "Pki.CertificateEkuMismatch",
                    $"The certificate is missing the required Extended Key Usage (EKU) with OID '{missingEku}'.");
            }

            return Result<bool>.Success(true);
        }
        finally
        {
            foreach (var element in chain.ChainElements)
            {
                if (!ReferenceEquals(element.Certificate, certificate))
                {
                    element.Certificate.Dispose();
                }
            }
        }
    }

    internal static Error? ValidateCertificateCryptographicPolicy(X509Certificate2 cert, CertificateValidationOptions opt)
    {
        var minRsaBits = Math.Max(CertificateValidationOptions.AbsoluteMinimumRsaKeySizeBits, opt.MinimumRsaKeySize);
        var minEcdsaBits = Math.Max(CertificateValidationOptions.AbsoluteMinimumEcdsaKeySizeBits, opt.MinimumEcdsaKeySize);

        using var rsa = cert.GetRSAPublicKey();
        if (rsa is not null)
        {
            if (rsa.KeySize < minRsaBits)
            {
                return Error.Unauthorized(
                    "Pki.WeakKeySize",
                    $"Certificate '{cert.Subject}' uses weak RSA key size of {rsa.KeySize} bits (minimum {minRsaBits} bits required).");
            }
        }
        else
        {
            using var ecdsa = cert.GetECDsaPublicKey();
            if (ecdsa is null)
            {
                return Error.Unauthorized(
                    "Pki.UnsupportedKeyAlgorithm",
                    $"Certificate '{cert.Subject}' uses unsupported or prohibited public key algorithm OID '{cert.PublicKey.Oid.Value}'.");
            }

            if (ecdsa.KeySize < minEcdsaBits || !ecdsa.ExportParameters(includePrivateParameters: false).Curve.IsNamed)
            {
                return Error.Unauthorized(
                    "Pki.WeakKeySize",
                    $"Certificate '{cert.Subject}' uses weak or non-named ECDSA key ({ecdsa.KeySize} bits; minimum {minEcdsaBits}-bit named curve required).");
            }
        }

        // Prohibit broken/legacy signature digest algorithms (MD2, MD4, MD5, SHA-1) across all chain elements
        var sigAlgOid = cert.SignatureAlgorithm.Value;
        if (IsProhibitedWeakSignatureOid(sigAlgOid))
        {
            return Error.Unauthorized(
                "Pki.WeakSignatureAlgorithm",
                $"Certificate '{cert.Subject}' uses prohibited weak signature algorithm OID '{sigAlgOid}'.");
        }

        return null;
    }

    internal static bool IsProhibitedWeakSignatureOid(string? oid) =>
        oid is
            "1.2.840.113549.1.1.2" or // md2WithRSAEncryption
            "1.2.840.113549.1.1.3" or // md4WithRSAEncryption
            "1.2.840.113549.1.1.4" or // md5WithRSAEncryption
            "1.2.840.113549.1.1.5" or // sha1WithRSAEncryption
            "1.3.14.3.2.29" or        // OIW sha1WithRSA
            "1.2.840.10045.4.1" or    // ecdsa-with-SHA1
            "1.2.840.10040.4.3" or    // id-dsa-with-sha1
            "1.3.14.3.2.27";          // OIW dsaWithSHA1

    private static List<string> CollectRequiredEkus(CertificateValidationOptions opt)
    {
        var result = new List<string>();
        if (!string.IsNullOrWhiteSpace(opt.RequiredExtendedKeyUsageOid))
        {
            result.Add(opt.RequiredExtendedKeyUsageOid);
        }

        if (opt.RequiredExtendedKeyUsages is not null)
        {
            foreach (var eku in opt.RequiredExtendedKeyUsages)
            {
                if (!string.IsNullOrWhiteSpace(eku) && !result.Contains(eku))
                {
                    result.Add(eku);
                }
            }
        }

        return result;
    }

    private static bool IsStrictlyNotValidForUsage(X509Chain chain)
    {
        var sawNotValidForUsage = false;
        foreach (var status in chain.ChainStatus)
        {
            if (status.Status != X509ChainStatusFlags.NotValidForUsage)
            {
                return false;
            }

            sawNotValidForUsage = true;
        }

        return sawNotValidForUsage;
    }

    private static string? FindMissingLeafEku(X509Certificate2 certificate, List<string> requiredEkus)
    {
        var leafEkus = new HashSet<string>(StringComparer.Ordinal);
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509EnhancedKeyUsageExtension ekuExtension)
            {
                foreach (var oid in ekuExtension.EnhancedKeyUsages)
                {
                    if (!string.IsNullOrEmpty(oid.Value))
                    {
                        leafEkus.Add(oid.Value);
                    }
                }
            }
        }

        foreach (var required in requiredEkus)
        {
            if (!leafEkus.Contains(required))
            {
                return required;
            }
        }

        return null;
    }

    private static string FormatChainStatus(in X509ChainStatus status) =>
        $"{status.Status}: {status.StatusInformation}";
}
