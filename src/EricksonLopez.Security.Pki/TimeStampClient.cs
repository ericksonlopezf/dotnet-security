// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Pki.Internal;

/// <summary>
/// Implements an RFC 3161 Time-Stamp Protocol (TSP) client with CSPRNG nonce verification,
/// message imprint verification, SSRF-safe HTTP transport, and TSA signing chain validation.
/// </summary>
public sealed class TimeStampClient : ITimeStampClient, IDisposable
{
    private const string OidEkuTimeStamping = "1.3.6.1.5.5.7.3.8";
    private const string TimeStampQueryMediaType = "application/timestamp-query";
    private const string TimeStampReplyMediaType = "application/timestamp-reply";

    private readonly SafeClientHolder _clients;
    private readonly TimeProvider _timeProvider;
    private readonly TimeStampRequestOptions _defaultOptions;
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="TimeStampClient"/> class.
    /// </summary>
    /// <param name="httpClient">
    /// An optional externally managed <see cref="HttpClient"/>. When <see langword="null"/>, an SSRF-safe client is created internally.
    /// </param>
    /// <param name="timeProvider">
    /// An optional <see cref="TimeProvider"/> used when validating the TSA signer certificate chain;
    /// defaults to <see cref="TimeProvider.System"/> when <see langword="null"/>.
    /// </param>
    /// <param name="defaultOptions">Optional default timestamping options used when call-site options are omitted.</param>
    public TimeStampClient(
        HttpClient? httpClient = null,
        TimeProvider? timeProvider = null,
        TimeStampRequestOptions? defaultOptions = null)
        : this(httpClient, timeProvider, defaultOptions ?? new TimeStampRequestOptions(), allowPrivateByDefault: false)
    {
    }

    internal TimeStampClient(HttpClient? httpClient, TimeProvider? timeProvider, PkiOptions pkiOptions)
        : this(httpClient, timeProvider ?? pkiOptions.TimeProvider, pkiOptions.TimeStamp, pkiOptions.AllowPrivateNetworkResponders)
    {
    }

    private TimeStampClient(HttpClient? httpClient, TimeProvider? timeProvider, TimeStampRequestOptions defaultOptions, bool allowPrivateByDefault)
    {
        _defaultOptions = defaultOptions;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _clients = new SafeClientHolder(httpClient, allowPrivateByDefault || defaultOptions.AllowPrivateNetworkResponders);
    }

    /// <summary>
    /// Requests a signed RFC 3161 timestamp token for the supplied <paramref name="dataHash"/> imprint.
    /// </summary>
    /// <remarks>
    /// The returned <see cref="ValueTask{TResult}"/> must be awaited at most once and never concurrently.
    /// </remarks>
    /// <param name="dataHash">The cryptographic digest of the payload to timestamp.</param>
    /// <param name="tsaUri">The HTTP or HTTPS endpoint of the Time-Stamp Authority.</param>
    /// <param name="options">Optional RFC 3161 request and signer verification settings; defaults to the instance configuration when <see langword="null"/>.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous timestamp request operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="TimeStampTokenResult"/> on success,
    /// or a descriptive <see cref="Error"/> on validation, transport, or cryptographic failure.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The <see cref="TimeStampClient"/> instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="tsaUri"/> is <see langword="null"/>.</exception>
    public async ValueTask<Result<TimeStampTokenResult>> RequestTimestampAsync(
        ReadOnlyMemory<byte> dataHash,
        Uri tsaUri,
        TimeStampRequestOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(tsaUri);

        var opt = options ?? _defaultOptions;
        if (opt.RequestTimeout <= TimeSpan.Zero || opt.MaxResponseBytes <= 0)
        {
            return Error.Validation("Pki.InvalidTimeStampOptions", "Timestamp options contain invalid timeout or response size limits.");
        }

        var uriError = PkiHttpHelpers.ValidateHttpUri(tsaUri, "Pki.InvalidTsaUri");
        if (uriError is not null)
        {
            return uriError;
        }

        var expectedHashSize = GetExpectedHashLength(opt.HashAlgorithm);
        if (expectedHashSize < 0)
        {
            return Error.Validation(
                "Pki.UnsupportedHashAlgorithm",
                $"Timestamp hash algorithm '{opt.HashAlgorithm.Name}' is prohibited or unsupported; use SHA256, SHA384, or SHA512.");
        }

        if (dataHash.Length != expectedHashSize)
        {
            return Error.Validation(
                "Pki.InvalidHashLength",
                $"Expected a {expectedHashSize}-byte digest for {opt.HashAlgorithm.Name}, but received {dataHash.Length} bytes.");
        }

        Oid? policyOid = null;
        if (!string.IsNullOrWhiteSpace(opt.PolicyOid))
        {
            policyOid = new Oid(opt.PolicyOid);
        }

        var nonceBytes = RandomNumberGenerator.GetBytes(16);
        nonceBytes[0] &= 0x7F; // Ensure positive DER INTEGER without extra leading zero byte
        var tsRequest = Rfc3161TimestampRequest.CreateFromHash(
            dataHash,
            opt.HashAlgorithm,
            requestedPolicyId: policyOid,
            nonce: nonceBytes,
            requestSignerCertificates: opt.RequestSignerCertificates);

        byte[] requestDer = tsRequest.Encode();
        byte[] responseBytes;

        try
        {
            var client = _clients.GetClient(opt.AllowPrivateNetworkResponders);

            using var content = new ByteArrayContent(requestDer);
            content.Headers.ContentType = new MediaTypeHeaderValue(TimeStampQueryMediaType);

            using var httpRequest = new HttpRequestMessage(HttpMethod.Post, tsaUri)
            {
                Content = content,
            };
            httpRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(TimeStampReplyMediaType));

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(opt.RequestTimeout);

            using var response = await client.SendAsync(httpRequest, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return Error.Failure(
                    "Pki.TimeStampRequestFailed",
                    $"TSA '{tsaUri}' returned HTTP status {(int)response.StatusCode}.");
            }

            var readResult = await PkiHttpHelpers.ReadBoundedContentAsync(
                response,
                opt.MaxResponseBytes,
                "Pki.TimeStampResponseTooLarge",
                timeoutCts.Token).ConfigureAwait(false);

            if (readResult.IsFailure)
            {
                return readResult.Error;
            }

            responseBytes = readResult.Value;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            return Error.Failure("Pki.TimeStampRequestFailed", $"TSA request to '{tsaUri}' failed: {ex.Message}");
        }

        Rfc3161TimestampToken token;
        try
        {
            token = tsRequest.ProcessResponse(responseBytes, out _);
        }
        catch (CryptographicException ex)
        {
            return Error.Unauthorized("Pki.TimeStampRejected", $"TSA response failed RFC 3161 validation: {ex.Message}");
        }

        var tokenNonce = token.TokenInfo.GetNonce();
        if (!tokenNonce.HasValue ||
            tokenNonce.Value.Length != nonceBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(tokenNonce.Value.Span, nonceBytes))
        {
            return Error.Unauthorized(
                "Pki.TimeStampNonceMismatch",
                "TSA timestamp token nonce is missing or does not match the cryptographic request nonce.");
        }

        if (!token.VerifySignatureForHash(dataHash.Span, opt.HashAlgorithm, out var signerCert, opt.ExtraCertificates))
        {
            return Error.Unauthorized(
                "Pki.TimeStampSignatureInvalid",
                "TSA timestamp token cryptographic signature or message imprint verification failed.");
        }

        if (signerCert is null)
        {
            return Error.Unauthorized("Pki.TimeStampSignerMissing", "TSA timestamp token did not resolve a signing certificate.");
        }

        using (signerCert)
        {
            if (CertificateChainValidator.IsProhibitedWeakSignatureOid(signerCert.SignatureAlgorithm.Value))
            {
                return Error.Unauthorized(
                    "Pki.WeakSignatureAlgorithm",
                    $"TSA signing certificate '{signerCert.Subject}' uses a prohibited weak signature algorithm.");
            }

            if (!PkiHttpHelpers.HasExtendedKeyUsage(signerCert, OidEkuTimeStamping))
            {
                return Error.Unauthorized(
                    "Pki.TimeStampEkuMissing",
                    $"TSA signing certificate '{signerCert.Subject}' does not contain id-kp-timeStamping EKU ({OidEkuTimeStamping}).");
            }

            if (opt.ValidateSignerChain)
            {
                var chainValidator = new CertificateChainValidator(_timeProvider);
                var chainResult = chainValidator.ValidateCertificate(
                    signerCert,
                    new CertificateValidationOptions
                    {
                        RevocationMode = X509RevocationMode.NoCheck,
                        RequiredExtendedKeyUsageOid = OidEkuTimeStamping,
                        CustomTrustAnchors = opt.CustomTrustAnchors is null ? [] : [.. opt.CustomTrustAnchors],
                        IntermediateCertificates = opt.ExtraCertificates is null ? null : [.. opt.ExtraCertificates],
                        DisableCertificateDownloads = true,
                    });

                if (chainResult.IsFailure)
                {
                    return chainResult.Error;
                }
            }

            var encodedToken = token.AsSignedCms().Encode();
            var serialNumber = token.TokenInfo.GetSerialNumber().ToArray();

            return Result<TimeStampTokenResult>.Success(new TimeStampTokenResult(
                encodedToken,
                token.TokenInfo.Timestamp,
                serialNumber,
                opt.HashAlgorithm,
                signerCert.Subject,
                token.TokenInfo.PolicyId.Value));
        }
    }

    /// <summary>
    /// Releases internally created HTTP client resources held by this <see cref="TimeStampClient"/> instance.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Externally supplied <see cref="HttpClient"/> instances
    /// passed to the constructor are not disposed by this method.
    /// </remarks>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _clients.Dispose();
    }

    private static int GetExpectedHashLength(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm == HashAlgorithmName.SHA256)
        {
            return 32;
        }

        if (hashAlgorithm == HashAlgorithmName.SHA384)
        {
            return 48;
        }

        if (hashAlgorithm == HashAlgorithmName.SHA512)
        {
            return 64;
        }

        return -1;
    }
}
