// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;

/// <summary>
/// Defines the contract for requesting and cryptographically verifying RFC 3161 trusted timestamps from a Time-Stamp Authority (TSA).
/// </summary>
public interface ITimeStampClient
{
    /// <summary>
    /// Requests a signed RFC 3161 timestamp token for the supplied <paramref name="dataHash"/> imprint.
    /// </summary>
    /// <param name="dataHash">The cryptographic digest of the payload to timestamp.</param>
    /// <param name="tsaUri">The HTTP or HTTPS endpoint of the Time-Stamp Authority.</param>
    /// <param name="options">Optional RFC 3161 request and signer verification settings.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous timestamp request operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="TimeStampTokenResult"/> on success,
    /// or a descriptive <see cref="Error"/> on validation, transport, or cryptographic failure.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="tsaUri"/> is <see langword="null"/>.</exception>
    ValueTask<Result<TimeStampTokenResult>> RequestTimestampAsync(
        ReadOnlyMemory<byte> dataHash,
        Uri tsaUri,
        TimeStampRequestOptions? options = null,
        CancellationToken cancellationToken = default);
}
