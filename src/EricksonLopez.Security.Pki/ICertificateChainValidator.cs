// Copyright © Erickson Lopez. MIT License.
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Result;

namespace EricksonLopez.Security.Pki;

/// <summary>
/// Defines the contract for X.509 certificate chain verification and trust anchor evaluation.
/// </summary>
public interface ICertificateChainValidator
{
    /// <summary>
    /// Validates an X.509 certificate against the system or custom trust anchors and revocation rules.
    /// </summary>
    /// <param name="certificate">The end-entity X.509 certificate to validate.</param>
    /// <param name="options">Optional chain, key strength, hostname, EKU, and revocation validation options.</param>
    /// <returns>
    /// A <see cref="Result{TValue}"/> containing <see langword="true"/> when the certificate and its chain
    /// satisfy all configured validation and cryptographic policies; otherwise, a failed result containing an unauthorized <see cref="Error"/>.
    /// </returns>
    /// <exception cref="System.ArgumentNullException"><paramref name="certificate"/> is <see langword="null"/>.</exception>
    Result<bool> ValidateCertificate(X509Certificate2 certificate, CertificateValidationOptions? options = null);
}
