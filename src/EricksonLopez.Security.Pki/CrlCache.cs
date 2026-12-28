// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Pki;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Pki.Internal;

/// <summary>
/// Retrieves, cryptographically verifies, caches (with HTTP <c>ETag</c> conditional revalidation),
/// and queries X.509 Certificate Revocation Lists (CRLs).
/// </summary>
public sealed class CrlCache : ICrlCache, IDisposable
{
    private const string OidCrlDistributionPoints = "2.5.29.31";

    private readonly SafeClientHolder _clients;
    private readonly TimeProvider _timeProvider;
    private readonly CrlCheckOptions _defaultOptions;
    private readonly ConcurrentDictionary<string, CachedCrlEntry> _cache = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="CrlCache"/> class.
    /// </summary>
    /// <param name="httpClient">
    /// An optional externally managed <see cref="HttpClient"/>. When <see langword="null"/>, an SSRF-safe client is created internally.
    /// </param>
    /// <param name="timeProvider">
    /// An optional <see cref="TimeProvider"/> for CRL freshness verification; defaults to <see cref="TimeProvider.System"/> when <see langword="null"/>.
    /// </param>
    /// <param name="defaultOptions">Optional default CRL check options used when call-site options are omitted.</param>
    public CrlCache(
        HttpClient? httpClient = null,
        TimeProvider? timeProvider = null,
        CrlCheckOptions? defaultOptions = null)
        : this(httpClient, timeProvider, defaultOptions ?? new CrlCheckOptions(), allowPrivateByDefault: false)
    {
    }

    internal CrlCache(HttpClient? httpClient, TimeProvider? timeProvider, PkiOptions pkiOptions)
        : this(httpClient, timeProvider ?? pkiOptions.TimeProvider, pkiOptions.Crl, pkiOptions.AllowPrivateNetworkResponders)
    {
    }

    private CrlCache(HttpClient? httpClient, TimeProvider? timeProvider, CrlCheckOptions defaultOptions, bool allowPrivateByDefault)
    {
        _defaultOptions = defaultOptions;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _clients = new SafeClientHolder(httpClient, allowPrivateByDefault || defaultOptions.AllowPrivateNetworkResponders);
    }

    /// <summary>
    /// Checks whether <paramref name="certificate"/> is listed as revoked in an issuer-signed CRL.
    /// </summary>
    /// <remarks>
    /// The returned <see cref="ValueTask{TResult}"/> must be awaited at most once and never concurrently.
    /// </remarks>
    /// <param name="certificate">The subject certificate to check.</param>
    /// <param name="issuerCertificate">The issuing CA certificate that signed the CRL.</param>
    /// <param name="options">Optional CRL fetch and freshness options; defaults to the instance configuration when <see langword="null"/>.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or cached synchronous) operation.
    /// The result contains a <see cref="Result{TValue}"/> with the verified <see cref="CrlCheckResult"/> on success,
    /// or a descriptive <see cref="Error"/> on validation, transport, or cryptographic failure.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The <see cref="CrlCache"/> instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="certificate"/> or <paramref name="issuerCertificate"/> is <see langword="null"/>.
    /// </exception>
    public async ValueTask<Result<CrlCheckResult>> CheckRevocationAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuerCertificate,
        CrlCheckOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(issuerCertificate);

        var opt = options ?? _defaultOptions;
        if (opt.ClockSkew < TimeSpan.Zero || opt.RequestTimeout <= TimeSpan.Zero || opt.MaxCrlBytes <= 0 || opt.MaxCacheEntries < 0)
        {
            return Error.Validation("Pki.InvalidCrlOptions", "CRL options contain invalid timeout, skew, or capacity bounds.");
        }

        Uri? crlUri = opt.CrlUri;
        if (crlUri is null)
        {
            var extracted = ExtractCrlDistributionPointUris(certificate);
            if (extracted.Count == 0)
            {
                return Error.NotFound(
                    "Pki.CrlDistributionPointNotFound",
                    $"Certificate '{certificate.Subject}' does not contain an HTTP/HTTPS CRL Distribution Point URI.");
            }

            crlUri = extracted[0];
        }

        var uriError = PkiHttpHelpers.ValidateHttpUri(crlUri, "Pki.InvalidCrlUri");
        if (uriError is not null)
        {
            return uriError;
        }

        var issuerHash = Convert.ToHexString(SHA256.HashData(issuerCertificate.SubjectName.RawData));
        var cacheKey = $"{crlUri.AbsoluteUri}|{issuerHash}";
        var serialHex = PkiHttpHelpers.NormalizeSerialHex(certificate.SerialNumberBytes.Span);
        var now = _timeProvider.GetUtcNow();

        _cache.TryGetValue(cacheKey, out var cached);
        if (cached is not null &&
            opt.MaxCacheEntries > 0 &&
            cached.NextUpdate is { } cachedNext &&
            now + opt.ClockSkew <= cachedNext)
        {
            return BuildLookupResult(cached, crlUri, serialHex, fromCache: true);
        }

        try
        {
            var client = _clients.GetClient(opt.AllowPrivateNetworkResponders);

            using var request = new HttpRequestMessage(HttpMethod.Get, crlUri);
            if (cached is not null)
            {
                if (!string.IsNullOrWhiteSpace(cached.ETag) &&
                    EntityTagHeaderValue.TryParse(cached.ETag, out var etagHeader))
                {
                    request.Headers.IfNoneMatch.Add(etagHeader);
                }

                if (cached.LastModified is { } lastMod)
                {
                    request.Headers.IfModifiedSince = lastMod;
                }
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(opt.RequestTimeout);

            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotModified && cached is not null)
            {
                if (cached.NextUpdate is { } cachedNext304 && now - opt.ClockSkew <= cachedNext304)
                {
                    return BuildLookupResult(cached, crlUri, serialHex, fromCache: true);
                }

                return Error.Unauthorized(
                    "Pki.CrlStale",
                    $"Server returned 304 Not Modified for '{crlUri}', but the cached CRL expired at {cached.NextUpdate:O}.");
            }

            if (!response.IsSuccessStatusCode)
            {
                return Error.Failure(
                    "Pki.CrlFetchFailed",
                    $"CRL endpoint '{crlUri}' returned HTTP status {(int)response.StatusCode}.");
            }

            var readResult = await PkiHttpHelpers.ReadBoundedContentAsync(
                response,
                opt.MaxCrlBytes,
                "Pki.CrlTooLarge",
                timeoutCts.Token).ConfigureAwait(false);

            if (readResult.IsFailure)
            {
                return readResult.Error;
            }

            var etag = response.Headers.ETag?.ToString();
            var lastModified = response.Content.Headers.LastModified;

            var parsed = ParseAndVerifyCrl(
                readResult.Value,
                issuerCertificate,
                etag,
                lastModified,
                opt,
                now);

            if (parsed.IsFailure)
            {
                return parsed.Error;
            }

            if (opt.MaxCacheEntries > 0)
            {
                StoreEntry(cacheKey, parsed.Value, now, opt.MaxCacheEntries);
            }

            return BuildLookupResult(parsed.Value, crlUri, serialHex, fromCache: false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            return Error.Failure("Pki.CrlFetchFailed", $"CRL fetch from '{crlUri}' failed: {ex.Message}");
        }
    }

    internal static List<Uri> ExtractCrlDistributionPointUris(X509Certificate2 certificate)
    {
        var uris = new List<Uri>();
        foreach (var ext in certificate.Extensions)
        {
            if (!string.Equals(ext.Oid?.Value, OidCrlDistributionPoints, StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                var reader = new AsnReader(ext.RawData, AsnEncodingRules.DER);
                var cdpSeq = reader.ReadSequence();
                while (cdpSeq.HasData)
                {
                    var dpSeq = cdpSeq.ReadSequence();
                    var dpNameTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
                    if (!dpSeq.HasData || !dpSeq.PeekTag().HasSameClassAndValue(dpNameTag))
                    {
                        continue;
                    }

                    var dpNameWrapper = dpSeq.ReadSequence(dpNameTag);
                    var fullNameTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
                    if (!dpNameWrapper.HasData || !dpNameWrapper.PeekTag().HasSameClassAndValue(fullNameTag))
                    {
                        continue;
                    }

                    var generalNames = dpNameWrapper.ReadSequence(fullNameTag);
                    var uriTag = new Asn1Tag(TagClass.ContextSpecific, 6, isConstructed: false);
                    while (generalNames.HasData)
                    {
                        if (generalNames.PeekTag().HasSameClassAndValue(uriTag))
                        {
                            var location = generalNames.ReadCharacterString(UniversalTagNumber.IA5String, uriTag);
                            if (Uri.TryCreate(location, UriKind.Absolute, out var uri) &&
                                (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
                            {
                                uris.Add(uri);
                            }
                        }
                        else
                        {
                            _ = generalNames.ReadEncodedValue();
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
    /// Releases internally created HTTP client resources held by this <see cref="CrlCache"/> instance.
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

    private static Result<CachedCrlEntry> ParseAndVerifyCrl(
        byte[] crlDer,
        X509Certificate2 issuerCertificate,
        string? etag,
        DateTimeOffset? lastModified,
        CrlCheckOptions options,
        DateTimeOffset now)
    {
        try
        {
            var outer = new AsnReader(crlDer, AsnEncodingRules.DER);
            var certList = outer.ReadSequence();
            if (outer.HasData)
            {
                return Error.Unauthorized("Pki.CrlInvalid", "CRL contains unexpected trailing ASN.1 data.");
            }

            var tbsCertListRaw = certList.ReadEncodedValue();
            var sigAlgEncoded = certList.PeekEncodedValue();
            var sigAlgSeq = certList.ReadSequence();
            var sigAlgOid = sigAlgSeq.ReadObjectIdentifier();
            var sigBits = certList.ReadBitString(out var unusedBits);

            if (unusedBits != 0)
            {
                return Error.Unauthorized("Pki.CrlSignatureInvalid", "CRL signature BIT STRING contains non-zero unused bits.");
            }

            if (!PkiHttpHelpers.VerifySignedPayload(
                    issuerCertificate,
                    sigAlgOid,
                    sigAlgEncoded,
                    tbsCertListRaw.Span,
                    sigBits))
            {
                return Error.Unauthorized("Pki.CrlSignatureInvalid", "CRL cryptographic signature verification against the issuing CA failed.");
            }

            var tbsReader = new AsnReader(tbsCertListRaw, AsnEncodingRules.DER);
            var tbsSeq = tbsReader.ReadSequence();

            if (tbsSeq.HasData && tbsSeq.PeekTag() == Asn1Tag.Integer)
            {
                if (!tbsSeq.TryReadInt32(out var version) || version is < 0 or > 1)
                {
                    return Error.Unauthorized("Pki.CrlInvalid", "Unsupported X.509 CRL version.");
                }
            }

            _ = tbsSeq.ReadSequence(); // signature AlgorithmIdentifier
            var issuerRaw = tbsSeq.ReadEncodedValue();
            if (!issuerRaw.Span.SequenceEqual(issuerCertificate.SubjectName.RawData))
            {
                return Error.Unauthorized(
                    "Pki.CrlIssuerMismatch",
                    "CRL issuer distinguished name does not match the issuing CA certificate.");
            }

            var thisUpdate = PkiHttpHelpers.ReadAsnTime(tbsSeq);
            DateTimeOffset? nextUpdate = null;
            if (tbsSeq.HasData &&
                (tbsSeq.PeekTag() == Asn1Tag.UtcTime || tbsSeq.PeekTag() == Asn1Tag.GeneralizedTime))
            {
                nextUpdate = PkiHttpHelpers.ReadAsnTime(tbsSeq);
            }

            if (thisUpdate > now + options.ClockSkew)
            {
                return Error.Unauthorized(
                    "Pki.CrlNotYetValid",
                    $"CRL thisUpdate ({thisUpdate:O}) is in the future relative to {now:O}.");
            }

            if (nextUpdate is null)
            {
                if (!options.AllowMissingNextUpdate)
                {
                    return Error.Unauthorized("Pki.CrlMissingNextUpdate", "CRL omits mandatory nextUpdate freshness timestamp.");
                }
            }
            else if (now - options.ClockSkew > nextUpdate.Value)
            {
                return Error.Unauthorized("Pki.CrlStale", $"CRL expired at {nextUpdate.Value:O}.");
            }

            var revoked = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
            if (tbsSeq.HasData && tbsSeq.PeekTag() == Asn1Tag.Sequence)
            {
                var revokedSeq = tbsSeq.ReadSequence();
                while (revokedSeq.HasData)
                {
                    var entrySeq = revokedSeq.ReadSequence();
                    var serialBytes = entrySeq.ReadIntegerBytes();
                    var serialHex = PkiHttpHelpers.NormalizeSerialHex(serialBytes.Span);
                    var revDate = PkiHttpHelpers.ReadAsnTime(entrySeq);
                    revoked.TryAdd(serialHex, revDate);
                }
            }

            return Result<CachedCrlEntry>.Success(new CachedCrlEntry(thisUpdate, nextUpdate, revoked, etag, lastModified));
        }
        catch (AsnContentException ex)
        {
            return Error.Unauthorized("Pki.CrlInvalid", $"Malformed ASN.1 DER X.509 CRL: {ex.Message}");
        }
    }

    private static Result<CrlCheckResult> BuildLookupResult(
        CachedCrlEntry entry,
        Uri crlUri,
        string serialHex,
        bool fromCache)
    {
        if (entry.RevokedSerials.TryGetValue(serialHex, out var revokedAt))
        {
            return Result<CrlCheckResult>.Success(new CrlCheckResult(
                CertificateRevocationStatus.Revoked,
                crlUri,
                entry.ThisUpdate,
                entry.NextUpdate,
                revokedAt,
                entry.ETag,
                fromCache));
        }

        return Result<CrlCheckResult>.Success(new CrlCheckResult(
            CertificateRevocationStatus.Valid,
            crlUri,
            entry.ThisUpdate,
            entry.NextUpdate,
            RevocationDate: null,
            entry.ETag,
            fromCache));
    }

    private void StoreEntry(string cacheKey, CachedCrlEntry entry, DateTimeOffset now, int maxEntries)
    {
        if (_cache.Count >= maxEntries)
        {
            foreach (var kvp in _cache)
            {
                if (kvp.Value.NextUpdate is { } nu && nu <= now)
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

        _cache[cacheKey] = entry;
    }

    private sealed record CachedCrlEntry(
        DateTimeOffset ThisUpdate,
        DateTimeOffset? NextUpdate,
        Dictionary<string, DateTimeOffset> RevokedSerials,
        string? ETag,
        DateTimeOffset? LastModified);
}
