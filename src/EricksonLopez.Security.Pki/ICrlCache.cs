// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Defines the contract for retrieving, verifying, caching, and querying X.509 Certificate Revocation Lists (CRLs) via CRL Distribution Points.
/// </summary>
public interface ICrlCache
{
    /// <summary>
    /// Checks whether <paramref name="certificate"/> is listed as revoked in an issuer-signed CRL.
    /// </summary>
    /// <param name="certificate">The subject certificate to check.</param>
    /// <param name="issuerCertificate">The issuing CA certificate that signed the CRL.</param>
    /// <param name="options">Optional CRL fetch and freshness options.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or cached synchronous) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="CrlCheckResult"/> on success,
    /// or a descriptive <see cref="Error"/> on validation, transport, or cryptographic failure.
    /// </returns>
    /// <exception cref="System.ArgumentNullException">
    /// <paramref name="certificate"/> or <paramref name="issuerCertificate"/> is <see langword="null"/>.
    /// </exception>
    ValueTask<Result<CrlCheckResult>> CheckRevocationAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuerCertificate,
        CrlCheckOptions? options = null,
        CancellationToken cancellationToken = default);
}
