// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Pki.Internal;

/// <summary>
/// Implements an RFC 6960 Online Certificate Status Protocol (OCSP) client with cryptographic nonce
/// anti-replay validation, responder trust verification, SSRF protections, and bounded caching.
/// </summary>
public sealed class OcspClient : IOcspClient, IDisposable
{
    private const string OidAia = "1.3.6.1.5.5.7.1.1";
    private const string OidOcspAccessMethod = "1.3.6.1.5.5.7.48.1";
    private const string OidOcspBasic = "1.3.6.1.5.5.7.48.1.1";
    private const string OidOcspNonce = "1.3.6.1.5.5.7.48.1.2";
    private const string OidEkuOcspSigning = "1.3.6.1.5.5.7.3.9";
    private const string OcspRequestMediaType = "application/ocsp-request";
    private const string OcspResponseMediaType = "application/ocsp-response";

    private readonly SafeClientHolder _clients;
    private readonly TimeProvider _timeProvider;
    private readonly OcspRequestOptions _defaultOptions;
    private readonly ConcurrentDictionary<string, CachedOcspEntry> _cache = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="OcspClient"/> class.
    /// </summary>
    /// <param name="httpClient">
    /// An optional externally managed <see cref="HttpClient"/>. When <see langword="null"/>, an SSRF-safe client is created internally.
    /// </param>
    /// <param name="timeProvider">
    /// An optional <see cref="TimeProvider"/> for cache and <c>thisUpdate</c>/<c>nextUpdate</c> evaluation;
    /// defaults to <see cref="TimeProvider.System"/> when <see langword="null"/>.
    /// </param>
    /// <param name="defaultOptions">Optional default OCSP options used when call-site options are omitted.</param>
    public OcspClient(
        HttpClient? httpClient = null,
        TimeProvider? timeProvider = null,
        OcspRequestOptions? defaultOptions = null)
        : this(httpClient, timeProvider, defaultOptions ?? new OcspRequestOptions(), allowPrivateByDefault: false)
    {
    }

    internal OcspClient(HttpClient? httpClient, TimeProvider? timeProvider, PkiOptions pkiOptions)
        : this(httpClient, timeProvider ?? pkiOptions.TimeProvider, pkiOptions.Ocsp, pkiOptions.AllowPrivateNetworkResponders)
    {
    }

    private OcspClient(HttpClient? httpClient, TimeProvider? timeProvider, OcspRequestOptions defaultOptions, bool allowPrivateByDefault)
    {
        _defaultOptions = defaultOptions;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _clients = new SafeClientHolder(httpClient, allowPrivateByDefault || defaultOptions.AllowPrivateNetworkResponders);
    }

    /// <summary>
    /// Queries an OCSP responder (with nonce anti-replay and bounded caching) for the revocation status of <paramref name="certificate"/>.
    /// </summary>
    /// <remarks>
    /// The returned <see cref="ValueTask{TResult}"/> must be awaited at most once and never concurrently.
    /// </remarks>
    /// <param name="certificate">The subject certificate to check.</param>
    /// <param name="issuerCertificate">The issuing CA certificate used to build <c>CertID</c> and verify responder trust.</param>
    /// <param name="options">Optional OCSP request and validation settings; defaults to the instance configuration when <see langword="null"/>.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or cached synchronous) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="OcspCheckResult"/> on success,
    /// or a descriptive <see cref="Error"/> on validation, transport, or cryptographic failure.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The <see cref="OcspClient"/> instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="certificate"/> or <paramref name="issuerCertificate"/> is <see langword="null"/>.
    /// </exception>
    public async ValueTask<Result<OcspCheckResult>> CheckRevocationAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuerCertificate,
        OcspRequestOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(issuerCertificate);

        var opt = options ?? _defaultOptions;
        if (opt.ClockSkew < TimeSpan.Zero || opt.RequestTimeout <= TimeSpan.Zero || opt.MaxResponseBytes <= 0 || opt.MaxCacheEntries < 0)
        {
            return Error.Validation("Pki.InvalidOcspOptions", "OCSP options contain invalid timeout, skew, or capacity bounds.");
        }

        Uri? responderUri = opt.ResponderUri;
        if (responderUri is null)
        {
            var extracted = ExtractOcspResponderUris(certificate);
            if (extracted.Count == 0)
            {
                return Error.NotFound(
                    "Pki.OcspResponderNotFound",
                    $"Certificate '{certificate.Subject}' does not contain an Authority Information Access (AIA) OCSP responder URI.");
            }

            responderUri = extracted[0];
        }

        var uriError = PkiHttpHelpers.ValidateHttpUri(responderUri, "Pki.InvalidResponderUri");
        if (uriError is not null)
        {
            return uriError;
        }

        byte[] issuerNameHash;
        byte[] issuerKeyHash;
        string digestOid;
        try
        {
            digestOid = PkiHttpHelpers.GetDigestAlgorithmOid(opt.HashAlgorithm);
            issuerNameHash = PkiHttpHelpers.ComputeHash(opt.HashAlgorithm, issuerCertificate.SubjectName.RawData);
            var issuerKeyBytes = PkiHttpHelpers.GetSubjectPublicKeyBitStringBytes(issuerCertificate);
            issuerKeyHash = PkiHttpHelpers.ComputeHash(opt.HashAlgorithm, issuerKeyBytes);
        }
        catch (CryptographicException ex)
        {
            return Error.Validation("Pki.UnsupportedHashAlgorithm", ex.Message);
        }

        var serialBytes = certificate.SerialNumberBytes.ToArray();
        var serialHex = PkiHttpHelpers.NormalizeSerialHex(serialBytes);
        var cacheKey = $"{responderUri.AbsoluteUri}|{digestOid}|{Convert.ToHexString(issuerNameHash)}|{serialHex}";
        var now = _timeProvider.GetUtcNow();

        if (opt.MaxCacheEntries > 0 && _cache.TryGetValue(cacheKey, out var cached))
        {
            if (cached.ExpiresAt > now)
            {
                return Result<OcspCheckResult>.Success(cached.Result with { FromCache = true });
            }

            _cache.TryRemove(cacheKey, out _);
        }

        byte[]? nonce = opt.RequireNonce ? RandomNumberGenerator.GetBytes(16) : null;
        byte[] requestDer = BuildOcspRequestDer(digestOid, issuerNameHash, issuerKeyHash, serialBytes, nonce);

        byte[] responseBytes;
        try
        {
            var client = _clients.GetClient(opt.AllowPrivateNetworkResponders);

            using var content = new ByteArrayContent(requestDer);
            content.Headers.ContentType = new MediaTypeHeaderValue(OcspRequestMediaType);

            using var request = new HttpRequestMessage(HttpMethod.Post, responderUri)
            {
                Content = content,
            };
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(OcspResponseMediaType));

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(opt.RequestTimeout);

            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return Error.Failure(
                    "Pki.OcspRequestFailed",
                    $"OCSP responder '{responderUri}' returned HTTP status {(int)response.StatusCode}.");
            }

            var readResult = await PkiHttpHelpers.ReadBoundedContentAsync(
                response,
                opt.MaxResponseBytes,
                "Pki.OcspResponseTooLarge",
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
            return Error.Failure("Pki.OcspRequestFailed", $"OCSP request to '{responderUri}' failed: {ex.Message}");
        }

        var parseResult = ParseAndVerifyResponse(
            responseBytes,
            responderUri,
            issuerCertificate,
            digestOid,
            issuerNameHash,
            issuerKeyHash,
            serialHex,
            nonce,
            opt,
            now);

        if (parseResult.IsFailure)
        {
            return parseResult.Error;
        }

        if (opt.MaxCacheEntries > 0)
        {
            CacheResult(cacheKey, parseResult.Value, now, opt);
        }

        return parseResult;
    }

    internal static List<Uri> ExtractOcspResponderUris(X509Certificate2 certificate)
    {
        var uris = new List<Uri>();
        foreach (var ext in certificate.Extensions)
        {
            if (!string.Equals(ext.Oid?.Value, OidAia, StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                var reader = new AsnReader(ext.RawData, AsnEncodingRules.DER);
                var aiaSeq = reader.ReadSequence();
                while (aiaSeq.HasData)
                {
                    var accessDesc = aiaSeq.ReadSequence();
                    var accessMethod = accessDesc.ReadObjectIdentifier();
                    var uriTag = new Asn1Tag(TagClass.ContextSpecific, 6, isConstructed: false);

                    if (string.Equals(accessMethod, OidOcspAccessMethod, StringComparison.Ordinal) &&
                        accessDesc.HasData &&
                        accessDesc.PeekTag().HasSameClassAndValue(uriTag))
                    {
                        var location = accessDesc.ReadCharacterString(UniversalTagNumber.IA5String, uriTag);
                        if (Uri.TryCreate(location, UriKind.Absolute, out var uri) &&
                            (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
                        {
                            uris.Add(uri);
                        }
                    }
                }
            }
            catch (AsnContentException)
            {
                // Ignore malformed extension bytes
            }
        }

        return uris;
    }

    /// <summary>
    /// Releases internally created HTTP client resources held by this <see cref="OcspClient"/> instance.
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

    private static byte[] BuildOcspRequestDer(
        string digestOid,
        byte[] issuerNameHash,
        byte[] issuerKeyHash,
        byte[] serialNumberBytes,
        byte[]? nonce)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) // OCSPRequest
        {
            using (writer.PushSequence()) // TBSRequest
            {
                using (writer.PushSequence()) // requestList
                {
                    using (writer.PushSequence()) // Request
                    {
                        using (writer.PushSequence()) // reqCert (CertID)
                        {
                            using (writer.PushSequence()) // hashAlgorithm AlgorithmIdentifier
                            {
                                writer.WriteObjectIdentifier(digestOid);
                                writer.WriteNull();
                            }

                            writer.WriteOctetString(issuerNameHash);
                            writer.WriteOctetString(issuerKeyHash);
                            writer.WriteInteger(PkiHttpHelpers.ToPositiveBigInteger(serialNumberBytes));
                        }
                    }
                }

                if (nonce is not null)
                {
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true))) // requestExtensions [2]
                    {
                        using (writer.PushSequence()) // Extensions
                        {
                            using (writer.PushSequence()) // Extension
                            {
                                writer.WriteObjectIdentifier(OidOcspNonce);
                                var extWriter = new AsnWriter(AsnEncodingRules.DER);
                                extWriter.WriteOctetString(nonce);
                                writer.WriteOctetString(extWriter.Encode());
                            }
                        }
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static Result<OcspCheckResult> ParseAndVerifyResponse(
        byte[] responseBytes,
        Uri responderUri,
        X509Certificate2 issuerCertificate,
        string expectedDigestOid,
        byte[] expectedIssuerNameHash,
        byte[] expectedIssuerKeyHash,
        string expectedSerialHex,
        byte[]? expectedNonce,
        OcspRequestOptions options,
        DateTimeOffset now)
    {
        try
        {
            var outer = new AsnReader(responseBytes, AsnEncodingRules.DER);
            var ocspResp = outer.ReadSequence();
            if (outer.HasData)
            {
                return Error.Unauthorized("Pki.OcspResponseInvalid", "OCSP response contains unexpected trailing ASN.1 data.");
            }

            var statusEnum = ocspResp.ReadEnumeratedBytes();
            var responseStatus = statusEnum.Length == 1 ? statusEnum.Span[0] : -1;
            if (responseStatus != 0)
            {
                return Error.Unauthorized(
                    "Pki.OcspResponseStatusFailed",
                    $"OCSP responder rejected the query with OCSPResponseStatus code {responseStatus}.");
            }

            var respBytesTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (!ocspResp.HasData || !ocspResp.PeekTag().HasSameClassAndValue(respBytesTag))
            {
                return Error.Unauthorized("Pki.OcspResponseInvalid", "Successful OCSP response is missing ResponseBytes.");
            }

            var respBytesWrapper = ocspResp.ReadSequence(respBytesTag);
            var respBytesSeq = respBytesWrapper.ReadSequence();
            var responseType = respBytesSeq.ReadObjectIdentifier();
            if (!string.Equals(responseType, OidOcspBasic, StringComparison.Ordinal))
            {
                return Error.Unauthorized("Pki.OcspUnsupportedResponseType", $"Unsupported OCSP response type OID '{responseType}'.");
            }

            var basicResponseOctets = respBytesSeq.ReadOctetString();
            return ParseAndVerifyBasicResponse(
                basicResponseOctets,
                responderUri,
                issuerCertificate,
                expectedDigestOid,
                expectedIssuerNameHash,
                expectedIssuerKeyHash,
                expectedSerialHex,
                expectedNonce,
                options,
                now);
        }
        catch (AsnContentException ex)
        {
            return Error.Unauthorized("Pki.OcspResponseInvalid", $"Malformed ASN.1 DER OCSP response: {ex.Message}");
        }
    }

    private static Result<OcspCheckResult> ParseAndVerifyBasicResponse(
        byte[] basicResponseBytes,
        Uri responderUri,
        X509Certificate2 issuerCertificate,
        string expectedDigestOid,
        byte[] expectedIssuerNameHash,
        byte[] expectedIssuerKeyHash,
        string expectedSerialHex,
        byte[]? expectedNonce,
        OcspRequestOptions options,
        DateTimeOffset now)
    {
        var basicReader = new AsnReader(basicResponseBytes, AsnEncodingRules.DER);
        var basicSeq = basicReader.ReadSequence();

        var tbsResponseDataRaw = basicSeq.ReadEncodedValue();

        var sigAlgEncoded = basicSeq.PeekEncodedValue();
        var sigAlgSeq = basicSeq.ReadSequence();
        var sigAlgOid = sigAlgSeq.ReadObjectIdentifier();

        var signatureBits = basicSeq.ReadBitString(out var unusedBits);
        if (unusedBits != 0)
        {
            return Error.Unauthorized("Pki.OcspSignatureInvalid", "OCSP signature BIT STRING contains non-zero unused bits.");
        }

        var embeddedCerts = new List<X509Certificate2>();
        var certsTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        if (basicSeq.HasData && basicSeq.PeekTag().HasSameClassAndValue(certsTag))
        {
            var certsWrapper = basicSeq.ReadSequence(certsTag);
            var certsSeq = certsWrapper.ReadSequence();
            while (certsSeq.HasData)
            {
                var certDer = certsSeq.ReadEncodedValue();
                embeddedCerts.Add(X509CertificateLoader.LoadCertificate(certDer.Span));
            }
        }

        try
        {
            var tbsReader = new AsnReader(tbsResponseDataRaw, AsnEncodingRules.DER);
            var tbsSeq = tbsReader.ReadSequence();

            var versionTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (tbsSeq.HasData && tbsSeq.PeekTag().HasSameClassAndValue(versionTag))
            {
                var verWrapper = tbsSeq.ReadSequence(versionTag);
                if (!verWrapper.TryReadInt32(out var version) || version != 0)
                {
                    return Error.Unauthorized("Pki.OcspResponseInvalid", "Unsupported OCSP ResponseData version.");
                }
            }

            // ResponderID CHOICE: [1] EXPLICIT Name OR [2] EXPLICIT KeyHash
            byte[]? responderByName = null;
            byte[]? responderByKey = null;
            var byNameTag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);
            var byKeyTag = new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true);
            var nextTag = tbsSeq.PeekTag();

            if (nextTag.HasSameClassAndValue(byNameTag))
            {
                var nameWrapper = tbsSeq.ReadSequence(byNameTag);
                responderByName = nameWrapper.ReadEncodedValue().ToArray();
            }
            else if (nextTag.HasSameClassAndValue(byKeyTag))
            {
                var keyWrapper = tbsSeq.ReadSequence(byKeyTag);
                responderByKey = keyWrapper.ReadOctetString();
            }
            else
            {
                return Error.Unauthorized("Pki.OcspResponseInvalid", "OCSP ResponseData contains invalid ResponderID.");
            }

            // Verify cryptographic signature against issuer or delegated responder certificate
            var signerCert = ResolveAndValidateResponderCert(
                issuerCertificate,
                embeddedCerts,
                responderByName,
                responderByKey,
                now);

            if (signerCert is null)
            {
                return Error.Unauthorized(
                    "Pki.OcspUntrustedResponder",
                    "OCSP responder certificate could not be matched or trusted under the issuing CA.");
            }

            if (!PkiHttpHelpers.VerifySignedPayload(
                    signerCert,
                    sigAlgOid,
                    sigAlgEncoded,
                    tbsResponseDataRaw.Span,
                    signatureBits))
            {
                return Error.Unauthorized("Pki.OcspSignatureInvalid", "OCSP response cryptographic signature verification failed.");
            }

            _ = tbsSeq.ReadGeneralizedTime(); // producedAt

            // responses SEQUENCE OF SingleResponse
            var responsesSeq = tbsSeq.ReadSequence();
            SingleResponseData? matchedSingle = null;

            while (responsesSeq.HasData)
            {
                var single = ReadSingleResponse(responsesSeq);
                if (string.Equals(single.DigestOid, expectedDigestOid, StringComparison.Ordinal) &&
                    CryptographicOperations.FixedTimeEquals(single.IssuerNameHash, expectedIssuerNameHash) &&
                    CryptographicOperations.FixedTimeEquals(single.IssuerKeyHash, expectedIssuerKeyHash) &&
                    string.Equals(single.SerialHex, expectedSerialHex, StringComparison.Ordinal))
                {
                    matchedSingle = single;
                }
            }

            byte[]? responseNonce = null;
            var extTag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);
            if (tbsSeq.HasData && tbsSeq.PeekTag().HasSameClassAndValue(extTag))
            {
                var extWrapper = tbsSeq.ReadSequence(extTag);
                var extsSeq = extWrapper.ReadSequence();
                while (extsSeq.HasData)
                {
                    var extSeq = extsSeq.ReadSequence();
                    var extOid = extSeq.ReadObjectIdentifier();
                    if (extSeq.HasData && extSeq.PeekTag() == Asn1Tag.Boolean)
                    {
                        _ = extSeq.ReadBoolean();
                    }

                    var extValue = extSeq.ReadOctetString();
                    if (string.Equals(extOid, OidOcspNonce, StringComparison.Ordinal))
                    {
                        responseNonce = ExtractNonceBytes(extValue);
                    }
                }
            }

            if (expectedNonce is not null)
            {
                if (responseNonce is null ||
                    responseNonce.Length != expectedNonce.Length ||
                    !CryptographicOperations.FixedTimeEquals(responseNonce, expectedNonce))
                {
                    return Error.Unauthorized(
                        "Pki.OcspNonceMismatch",
                        "OCSP response nonce was missing or did not match the cryptographic request nonce (possible replay attack).");
                }
            }

            if (matchedSingle is null)
            {
                return Error.Unauthorized(
                    "Pki.OcspCertNotFound",
                    $"OCSP response did not contain a status entry for certificate serial '{expectedSerialHex}'.");
            }

            if (matchedSingle.ThisUpdate > now + options.ClockSkew)
            {
                return Error.Unauthorized(
                    "Pki.OcspResponseNotYetValid",
                    $"OCSP SingleResponse thisUpdate ({matchedSingle.ThisUpdate:O}) is in the future relative to {now:O}.");
            }

            if (matchedSingle.NextUpdate is { } nextUpd && now - options.ClockSkew > nextUpd)
            {
                return Error.Unauthorized(
                    "Pki.OcspResponseStale",
                    $"OCSP SingleResponse expired at {nextUpd:O}.");
            }

            return Result<OcspCheckResult>.Success(new OcspCheckResult(
                matchedSingle.Status,
                responderUri,
                matchedSingle.ThisUpdate,
                matchedSingle.NextUpdate,
                matchedSingle.RevocationTime,
                matchedSingle.RevocationReason,
                FromCache: false));
        }
        finally
        {
            foreach (var cert in embeddedCerts)
            {
                cert.Dispose();
            }
        }
    }

    private static X509Certificate2? ResolveAndValidateResponderCert(
        X509Certificate2 issuerCertificate,
        List<X509Certificate2> embeddedCerts,
        byte[]? responderByName,
        byte[]? responderByKey,
        DateTimeOffset now)
    {
        if (MatchesResponderId(issuerCertificate, responderByName, responderByKey))
        {
            return issuerCertificate;
        }

        foreach (var candidate in embeddedCerts)
        {
            if (!MatchesResponderId(candidate, responderByName, responderByKey))
            {
                continue;
            }

            if (CertificateChainValidator.IsProhibitedWeakSignatureOid(candidate.SignatureAlgorithm.Value))
            {
                continue;
            }

            if (!PkiHttpHelpers.HasExtendedKeyUsage(candidate, OidEkuOcspSigning))
            {
                continue;
            }

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(issuerCertificate);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationTime = now.UtcDateTime;
            chain.ChainPolicy.VerificationTimeIgnored = false;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(OidEkuOcspSigning));

            if (chain.Build(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private static bool MatchesResponderId(
        X509Certificate2 cert,
        byte[]? responderByName,
        byte[]? responderByKey)
    {
        if (responderByName is not null)
        {
            return cert.SubjectName.RawData.AsSpan().SequenceEqual(responderByName);
        }

        if (responderByKey is not null)
        {
            var sha1KeyHash = PkiHttpHelpers.ComputeSpkiSha1KeyHash(cert);
            return sha1KeyHash.Length == responderByKey.Length &&
                   CryptographicOperations.FixedTimeEquals(sha1KeyHash, responderByKey);
        }

        return false;
    }

    private static byte[] ExtractNonceBytes(byte[] extValue)
    {
        try
        {
            var reader = new AsnReader(extValue, AsnEncodingRules.DER);
            if (reader.PeekTag() == Asn1Tag.PrimitiveOctetString)
            {
                var inner = reader.ReadOctetString();
                if (!reader.HasData)
                {
                    return inner;
                }
            }
        }
        catch (AsnContentException)
        {
            // Fallback to raw extValue bytes
        }

        return extValue;
    }

    private static SingleResponseData ReadSingleResponse(AsnReader responsesSeq)
    {
        var singleSeq = responsesSeq.ReadSequence();

        var certIdSeq = singleSeq.ReadSequence();
        var hashAlgSeq = certIdSeq.ReadSequence();
        var digestOid = hashAlgSeq.ReadObjectIdentifier();
        var issuerNameHash = certIdSeq.ReadOctetString();
        var issuerKeyHash = certIdSeq.ReadOctetString();
        var serialBytes = certIdSeq.ReadIntegerBytes();
        var serialHex = PkiHttpHelpers.NormalizeSerialHex(serialBytes.Span);

        var statusTag = singleSeq.PeekTag();
        CertificateRevocationStatus status;
        DateTimeOffset? revocationTime = null;
        int? revocationReason = null;

        if (statusTag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: false)))
        {
            singleSeq.ReadNull(statusTag);
            status = CertificateRevocationStatus.Valid;
        }
        else if (statusTag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
        {
            var revokedSeq = singleSeq.ReadSequence(statusTag);
            revocationTime = revokedSeq.ReadGeneralizedTime();
            var reasonTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (revokedSeq.HasData && revokedSeq.PeekTag().HasSameClassAndValue(reasonTag))
            {
                var reasonWrapper = revokedSeq.ReadSequence(reasonTag);
                var enumBytes = reasonWrapper.ReadEnumeratedBytes();
                if (enumBytes.Length == 1)
                {
                    revocationReason = enumBytes.Span[0];
                }
            }

            status = CertificateRevocationStatus.Revoked;
        }
        else if (statusTag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: false)))
        {
            singleSeq.ReadNull(statusTag);
            status = CertificateRevocationStatus.Unknown;
        }
        else
        {
            throw new AsnContentException($"Unexpected OCSP CertStatus tag {statusTag}.");
        }

        var thisUpdate = singleSeq.ReadGeneralizedTime();
        DateTimeOffset? nextUpdate = null;
        var nextUpdateTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        if (singleSeq.HasData && singleSeq.PeekTag().HasSameClassAndValue(nextUpdateTag))
        {
            var nextWrapper = singleSeq.ReadSequence(nextUpdateTag);
            nextUpdate = nextWrapper.ReadGeneralizedTime();
        }

        return new SingleResponseData(digestOid, issuerNameHash, issuerKeyHash, serialHex, status, thisUpdate, nextUpdate, revocationTime, revocationReason);
    }

    private void CacheResult(string key, OcspCheckResult result, DateTimeOffset now, OcspRequestOptions options)
    {
        var maxAllowedExpiry = now + options.MaxCacheDuration;
        var expiry = result.NextUpdate is { } nu && nu < maxAllowedExpiry ? nu : maxAllowedExpiry;
        if (expiry <= now)
        {
            return;
        }

        if (_cache.Count >= options.MaxCacheEntries)
        {
            EvictEntries(now, options.MaxCacheEntries);
        }

        _cache[key] = new CachedOcspEntry(result, expiry);
    }

    private void EvictEntries(DateTimeOffset now, int maxEntries)
    {
        foreach (var kvp in _cache)
        {
            if (kvp.Value.ExpiresAt <= now)
            {
                _cache.TryRemove(kvp.Key, out _);
            }
        }

        if (_cache.Count >= maxEntries)
        {
            var toRemove = _cache.Count - maxEntries + 1;
            foreach (var kvp in _cache)
            {
                if (toRemove-- <= 0)
                {
                    break;
                }

                _cache.TryRemove(kvp.Key, out _);
            }
        }
    }

    private sealed record CachedOcspEntry(OcspCheckResult Result, DateTimeOffset ExpiresAt);

    private sealed record SingleResponseData(
        string DigestOid,
        byte[] IssuerNameHash,
        byte[] IssuerKeyHash,
        string SerialHex,
        CertificateRevocationStatus Status,
        DateTimeOffset ThisUpdate,
        DateTimeOffset? NextUpdate,
        DateTimeOffset? RevocationTime,
        int? RevocationReason);
}
