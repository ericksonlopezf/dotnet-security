// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Defines the contract for verifying certificate revocation status against an RFC 6960 Online Certificate Status Protocol (OCSP) responder.
/// </summary>
public interface IOcspClient
{
    /// <summary>
    /// Queries an OCSP responder (with nonce anti-replay and bounded caching) for the revocation status of <paramref name="certificate"/>.
    /// </summary>
    /// <param name="certificate">The subject certificate to check.</param>
    /// <param name="issuerCertificate">The issuing CA certificate used to build <c>CertID</c> and verify responder trust.</param>
    /// <param name="options">Optional OCSP request and validation settings.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or cached synchronous) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="OcspCheckResult"/> on success,
    /// or a descriptive <see cref="Error"/> on validation, transport, or cryptographic failure.
    /// </returns>
    /// <exception cref="System.ArgumentNullException">
    /// <paramref name="certificate"/> or <paramref name="issuerCertificate"/> is <see langword="null"/>.
    /// </exception>
    ValueTask<Result<OcspCheckResult>> CheckRevocationAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuerCertificate,
        OcspRequestOptions? options = null,
        CancellationToken cancellationToken = default);
}
