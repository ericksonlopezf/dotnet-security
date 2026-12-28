// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Mds3;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3.Internal;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides an HTTP-backed implementation of <see cref="IMds3MetadataService"/> that downloads, cryptographically verifies,
/// parses, and caches FIDO Alliance MDS3 metadata BLOBs.
/// </summary>
/// <remarks>
/// The FIDO MDS3 BLOB is a compact-serialized JWS containing a JSON payload with <c>no</c>, <c>nextUpdate</c>,
/// and an <c>entries</c> array. By default (<see cref="Mds3Options.ValidateJwtSignature"/> = <see langword="true"/>),
/// the JWS <c>x5c</c> certificate chain and digital signature are verified against the FIDO Alliance root anchors,
/// <c>nextUpdate</c> freshness is enforced, and monotonic <c>no</c> serial rollback protection is applied.
/// </remarks>
public sealed class HttpMds3MetadataService : IMds3MetadataService, IDisposable
{
    private static readonly HashSet<string> AllowedJwsAlgorithms = new(StringComparer.OrdinalIgnoreCase)
    {
        "RS256", "RS384", "RS512",
        "PS256", "PS384", "PS512",
        "ES256", "ES384", "ES512"
    };

    private readonly HttpClient? _httpClient;
    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly IOptions<Mds3Options> _options;
    private readonly ILogger<HttpMds3MetadataService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);

    private Dictionary<Guid, AuthenticatorMetadata> _cache = [];
    private DateTimeOffset _cacheExpiresAt = DateTimeOffset.MinValue;
    private long _lastVerifiedBlobNumber;
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="HttpMds3MetadataService"/> class using a preconfigured <see cref="HttpClient"/>.
    /// </summary>
    /// <param name="httpClient">The HTTP client for fetching MDS3 BLOB payloads.</param>
    /// <param name="options">The configured MDS3 options accessor.</param>
    /// <param name="logger">The logger instance for diagnostic events.</param>
    /// <param name="timeProvider">The optional time provider instance.</param>
    /// <exception cref="ArgumentNullException"><paramref name="httpClient"/>, <paramref name="options"/>, or <paramref name="logger"/> is <see langword="null"/>.</exception>
    public HttpMds3MetadataService(
        HttpClient httpClient,
        IOptions<Mds3Options> options,
        ILogger<HttpMds3MetadataService> logger,
        TimeProvider? timeProvider = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="HttpMds3MetadataService"/> class using <see cref="IHttpClientFactory"/>
    /// to prevent socket exhaustion across long-lived singleton lifetimes.
    /// </summary>
    /// <param name="httpClientFactory">The HTTP client factory creating named MDS3 clients.</param>
    /// <param name="options">The configured MDS3 options accessor.</param>
    /// <param name="logger">The logger instance for diagnostic events.</param>
    /// <param name="timeProvider">The optional time provider instance.</param>
    /// <exception cref="ArgumentNullException"><paramref name="httpClientFactory"/>, <paramref name="options"/>, or <paramref name="logger"/> is <see langword="null"/>.</exception>
    public HttpMds3MetadataService(
        IHttpClientFactory httpClientFactory,
        IOptions<Mds3Options> options,
        ILogger<HttpMds3MetadataService> logger,
        TimeProvider? timeProvider = null)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Retrieves the metadata for an authenticator by its AAGUID from the verified MDS3 cache, loading or refreshing the blob if needed.
    /// </summary>
    /// <param name="aaguid">The AAGUID of the authenticator to look up.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a <see cref="Result{T}"/>
    /// with the matching <see cref="AuthenticatorMetadata"/> on success, or an invalid-token <see cref="Error"/> when absent or when blob verification fails.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The <see cref="HttpMds3MetadataService"/> instance has been disposed.</exception>
    public async Task<Result<AuthenticatorMetadata>> GetMetadataAsync(Guid aaguid, CancellationToken cancellationToken = default)
    {
        var ensureResult = await EnsureCacheLoadedAsync(cancellationToken).ConfigureAwait(false);
        if (!ensureResult.IsSuccess)
        {
            return Result<AuthenticatorMetadata>.Failure(ensureResult.Error!);
        }

        if (_cache.TryGetValue(aaguid, out var metadata))
        {
            return metadata;
        }

        if (_options.Value.AllowUnknownAuthenticators)
        {
            _logger.LogDebug("AAGUID {Aaguid} not found in FIDO MDS3; AllowUnknownAuthenticators=true, proceeding.", aaguid);
            return Result<AuthenticatorMetadata>.Failure(
                SecurityError.InvalidToken($"AAGUID {aaguid} not found in FIDO MDS3 metadata."));
        }

        return Result<AuthenticatorMetadata>.Failure(
            SecurityError.InvalidToken(
                $"AAGUID {aaguid} not found in FIDO MDS3 metadata and AllowUnknownAuthenticators is false."));
    }

    /// <summary>
    /// Determines whether an authenticator with the given AAGUID satisfies the configured MDS3 status and certification policies.
    /// </summary>
    /// <param name="aaguid">The AAGUID to evaluate.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a successful <see cref="Result"/>
    /// when the authenticator is permitted by policy; otherwise, a failed <see cref="Result"/> describing the policy or verification failure.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The <see cref="HttpMds3MetadataService"/> instance has been disposed.</exception>
    public async Task<Result> ValidateAuthenticatorStatusAsync(Guid aaguid, CancellationToken cancellationToken = default)
    {
        var ensureResult = await EnsureCacheLoadedAsync(cancellationToken).ConfigureAwait(false);
        if (!ensureResult.IsSuccess)
        {
            // Never fail open if the MDS3 BLOB itself failed signature, freshness, rollback, or download verification
            return Result.Failure(ensureResult.Error!);
        }

        var opts = _options.Value;
        if (!_cache.TryGetValue(aaguid, out var metadata))
        {
            return opts.AllowUnknownAuthenticators && !opts.RequireFidoCertified
                ? Result.Success()
                : Result.Failure(SecurityError.InvalidToken(
                    $"AAGUID {aaguid} not found in FIDO MDS3 metadata and strict MDS3 policy requires a known authenticator."));
        }

        return EvaluateAuthenticatorStatus(metadata, opts);
    }

    /// <summary>
    /// Forces an immediate refresh of the MDS3 BLOB from the configured FIDO Alliance endpoint, updating the in-memory cache upon verification.
    /// </summary>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous refresh operation.</returns>
    /// <exception cref="ObjectDisposedException">The <see cref="HttpMds3MetadataService"/> instance has been disposed.</exception>
    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await LoadMetadataAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    internal static Result EvaluateAuthenticatorStatus(AuthenticatorMetadata metadata, Mds3Options options)
    {
        var disallowed = options.DisallowedStatuses ?? [];
        var reports = metadata.StatusReports;

        if (reports.Count == 0)
        {
            if (options.RequireFidoCertified)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "MDS3.Status.Uncertified",
                    $"Authenticator AAGUID {metadata.Aaguid} ({metadata.Description}) has no FIDO certification status reports."));
            }

            return Result.Success();
        }

        // Sort reports chronologically by EffectiveDate (preserving array arrival index on ties)
        var ordered = new List<(AuthenticatorStatusReport Report, DateTimeOffset ParsedDate, int Index)>(reports.Count);
        for (int i = 0; i < reports.Count; i++)
        {
            var r = reports[i];
            _ = TryParseIsoDate(r.EffectiveDate, out var dt);
            ordered.Add((r, dt, i));
        }

        ordered.Sort(static (a, b) =>
        {
            int cmp = a.ParsedDate.CompareTo(b.ParsedDate);
            return cmp != 0 ? cmp : a.Index.CompareTo(b.Index);
        });

        bool hasActiveFidoCertification = false;

        foreach (var (report, _, _) in ordered)
        {
            for (int d = 0; d < disallowed.Length; d++)
            {
                if (report.Status == disallowed[d])
                {
                    return Result.Failure(SecurityError.InvalidToken(
                        $"Authenticator AAGUID {metadata.Aaguid} ({metadata.Description}) has a disallowed " +
                        $"status: {report.Status} (effective {report.EffectiveDate})."));
                }
            }

            switch (report.Status)
            {
                case AuthenticatorStatus.FidoCertified:
                case AuthenticatorStatus.FidoCertifiedL1Plus:
                case AuthenticatorStatus.FidoCertifiedL2:
                case AuthenticatorStatus.FidoCertifiedL2Plus:
                case AuthenticatorStatus.FidoCertifiedL3:
                case AuthenticatorStatus.FidoCertifiedL3Plus:
                    hasActiveFidoCertification = true;
                    break;

                case AuthenticatorStatus.UpdateAvailable:
                    // Preserves prior certification state unless UpdateAvailable itself is in DisallowedStatuses
                    break;

                default:
                    // NotFidoCertified, SelfAssertionSubmitted, Revoked, Compromises withdraw active certification
                    hasActiveFidoCertification = false;
                    break;
            }
        }

        if (options.RequireFidoCertified && !hasActiveFidoCertification)
        {
            var latest = ordered[^1].Report;
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "MDS3.Status.Uncertified",
                $"Authenticator AAGUID {metadata.Aaguid} ({metadata.Description}) does not hold an active FIDO certification (effective status: {latest.Status})."));
        }

        return Result.Success();
    }

    private async Task<Result> EnsureCacheLoadedAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_timeProvider.GetUtcNow() < _cacheExpiresAt && _cache.Count > 0)
        {
            return Result.Success();
        }

        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_timeProvider.GetUtcNow() < _cacheExpiresAt && _cache.Count > 0)
            {
                return Result.Success();
            }

            return await LoadMetadataAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async Task<Result> LoadMetadataAsync(CancellationToken cancellationToken)
    {
        var opts = _options.Value;
        int maxBlobBytes = opts.MaxBlobSizeBytes;
        if (maxBlobBytes <= 0)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "MDS3.MaxBlobSizeBytes",
                "Mds3Options.MaxBlobSizeBytes must be a positive byte limit."));
        }

        _logger.LogInformation("Fetching FIDO MDS3 BLOB from {Url}.", opts.MetadataBlobUrl);

        var blobReadResult = await DownloadBoundedBlobAsync(opts.MetadataBlobUrl, maxBlobBytes, cancellationToken).ConfigureAwait(false);
        if (blobReadResult.IsFailure)
        {
            return Result.Failure(blobReadResult.Error);
        }

        var blobJwt = blobReadResult.Value;
        var extractResult = VerifyAndExtractPayload(blobJwt, opts, out var nextUpdateUtc, out var blobNumber);
        if (extractResult.IsFailure)
        {
            return Result.Failure(extractResult.Error);
        }

        var payloadBytes = extractResult.Value;
        var newCache = new Dictionary<Guid, AuthenticatorMetadata>();
        try
        {
            using var doc = JsonDocument.Parse(payloadBytes);
            var root = doc.RootElement;

            if (root.TryGetProperty("entries", out var entries))
            {
                if (entries.ValueKind != JsonValueKind.Array)
                {
                    return Result.Failure(SecurityError.InvalidToken("FIDO MDS3 BLOB 'entries' property must be a JSON array."));
                }

                foreach (var entry in entries.EnumerateArray())
                {
                    var parsed = ParseEntry(entry);
                    if (parsed is not null && parsed.Aaguid.HasValue)
                    {
                        newCache[parsed.Aaguid.Value] = parsed;
                    }
                }
            }
        }
        catch (JsonException ex)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"Failed to parse FIDO MDS3 BLOB JSON payload: {ex.Message}"));
        }

        _lastVerifiedBlobNumber = blobNumber;
        _cache = newCache;
        var defaultExpiry = _timeProvider.GetUtcNow().Add(opts.CacheDuration);
        if (nextUpdateUtc.HasValue && nextUpdateUtc.Value < defaultExpiry)
        {
            _cacheExpiresAt = nextUpdateUtc.Value;
        }
        else
        {
            _cacheExpiresAt = defaultExpiry;
        }

        _logger.LogInformation(
            "FIDO MDS3 BLOB #{BlobNo} loaded: {Count} authenticator entries cached. Next refresh at {Expiry:O}.",
            blobNumber,
            newCache.Count,
            _cacheExpiresAt);

        return Result.Success();
    }

    private async Task<Result<string>> DownloadBoundedBlobAsync(string url, int maxBlobBytes, CancellationToken cancellationToken)
    {
        HttpClient? createdClient = null;
        try
        {
            HttpClient client;
            if (_httpClientFactory is not null)
            {
                createdClient = _httpClientFactory.CreateClient(nameof(HttpMds3MetadataService));
                client = createdClient;
            }
            else
            {
                client = _httpClient!;
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            if (response.Content.Headers.ContentLength.HasValue &&
                response.Content.Headers.ContentLength.Value > maxBlobBytes)
            {
                return Result<string>.Failure(SecurityError.PayloadTooLarge(
                    $"FIDO MDS3 BLOB Content-Length ({response.Content.Headers.ContentLength.Value} bytes) exceeds maximum allowed limit of {maxBlobBytes} bytes."));
            }

            using var responseStream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var bufferStream = new MemoryStream();
            var chunk = new byte[8192];
            int totalRead = 0;

            while (true)
            {
                int read = await responseStream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > maxBlobBytes)
                {
                    return Result<string>.Failure(SecurityError.PayloadTooLarge(
                        $"FIDO MDS3 BLOB stream exceeds maximum allowed limit of {maxBlobBytes} bytes."));
                }

                bufferStream.Write(chunk, 0, read);
            }

            return Result<string>.Success(Encoding.UTF8.GetString(bufferStream.GetBuffer(), 0, totalRead));
        }
        catch (HttpRequestException ex)
        {
            _logger.LogError(ex, "Failed to download FIDO MDS3 BLOB from {Url}.", url);
            return Result<string>.Failure(SecurityError.InvalidToken(
                $"Failed to fetch FIDO MDS3 BLOB from {url}: {ex.Message}"));
        }
        finally
        {
            createdClient?.Dispose();
        }
    }

    private Result<byte[]> VerifyAndExtractPayload(
        string blobJwt,
        Mds3Options opts,
        out DateTimeOffset? nextUpdateUtc,
        out long blobNumber)
    {
        nextUpdateUtc = null;
        blobNumber = 0;

        var parts = blobJwt.Trim().Split('.');
        if (parts.Length != 3)
        {
            return Result<byte[]>.Failure(SecurityError.InvalidToken(
                "FIDO MDS3 BLOB is not a valid JWT (expected 3 parts separated by '.')"));
        }

        var now = _timeProvider.GetUtcNow();

        if (!opts.ValidateJwtSignature)
        {
            byte[] unverifiedPayload;
            try
            {
                unverifiedPayload = Base64UrlDecode(parts[1]);
            }
            catch (Exception ex)
            {
                return Result<byte[]>.Failure(SecurityError.InvalidToken(
                    $"Failed to decode FIDO MDS3 BLOB JWT payload: {ex.Message}"));
            }

            var metaCheck = ValidateBlobMetadataHeaderFields(unverifiedPayload, opts, now, _lastVerifiedBlobNumber, out nextUpdateUtc, out blobNumber);
            if (metaCheck.IsFailure)
            {
                return Result<byte[]>.Failure(metaCheck.Error);
            }

            return Result<byte[]>.Success(unverifiedPayload);
        }

        // 1. Decode Header
        byte[] headerBytes;
        try
        {
            headerBytes = Base64UrlDecode(parts[0]);
        }
        catch (Exception ex)
        {
            return Result<byte[]>.Failure(SecurityError.InvalidToken($"Failed to decode MDS3 JWT header: {ex.Message}"));
        }

        JsonDocument headerDoc;
        try
        {
            headerDoc = JsonDocument.Parse(headerBytes);
        }
        catch (JsonException ex)
        {
            return Result<byte[]>.Failure(SecurityError.InvalidToken($"Failed to parse MDS3 JWT header JSON: {ex.Message}"));
        }

        using (headerDoc)
        {
            var headerRoot = headerDoc.RootElement;

            // 2. Validate 'alg'
            if (!headerRoot.TryGetProperty("alg", out var algElem) || algElem.ValueKind != JsonValueKind.String)
            {
                return Result<byte[]>.Failure(SecurityError.InvalidToken("MDS3 JWT header is missing required 'alg' property."));
            }

            var alg = algElem.GetString();
            if (string.IsNullOrWhiteSpace(alg) || string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase))
            {
                return Result<byte[]>.Failure(SecurityError.SecurityPolicyViolation(
                    "MDS3.Jwt.Algorithm", "MDS3 JWT algorithm 'none' is prohibited."));
            }

            if (alg.StartsWith("HS", StringComparison.OrdinalIgnoreCase))
            {
                return Result<byte[]>.Failure(SecurityError.SecurityPolicyViolation(
                    "MDS3.Jwt.Algorithm", $"Symmetric algorithm '{alg}' is prohibited for FIDO MDS3 JWT signatures."));
            }

            if (!AllowedJwsAlgorithms.Contains(alg))
            {
                return Result<byte[]>.Failure(SecurityError.UnsupportedAlgorithm(
                    alg, $"Unsupported MDS3 JWT algorithm '{alg}'."));
            }

            // 3. Extract x5c certificate chain
            if (!headerRoot.TryGetProperty("x5c", out var x5cElem) || x5cElem.ValueKind != JsonValueKind.Array)
            {
                return Result<byte[]>.Failure(SecurityError.InvalidToken("MDS3 JWT header is missing required 'x5c' certificate chain."));
            }

            var certList = new List<X509Certificate2>();
            try
            {
                foreach (var certItem in x5cElem.EnumerateArray())
                {
                    var b64 = certItem.GetString();
                    if (!string.IsNullOrEmpty(b64))
                    {
                        try
                        {
                            var rawCertBytes = Convert.FromBase64String(b64);
                            certList.Add(X509CertificateLoader.LoadCertificate(rawCertBytes));
                        }
                        catch (Exception ex)
                        {
                            return Result<byte[]>.Failure(SecurityError.InvalidToken($"Failed to parse X.509 certificate in x5c: {ex.Message}"));
                        }
                    }
                }

                if (certList.Count == 0)
                {
                    return Result<byte[]>.Failure(SecurityError.InvalidToken("MDS3 JWT 'x5c' certificate chain is empty."));
                }

                var leaf = certList[0];

                foreach (var ext in leaf.Extensions)
                {
                    if (ext is X509BasicConstraintsExtension bc && bc.CertificateAuthority)
                    {
                        return Result<byte[]>.Failure(SecurityError.SecurityPolicyViolation(
                            "MDS3.Jwt.LeafCertificate",
                            "MDS3 JWS leaf signing certificate must not be a CA certificate."));
                    }
                }

                // 4. Validate Leaf Validity Window
                var notBefore = leaf.NotBefore.ToUniversalTime();
                var notAfter = leaf.NotAfter.ToUniversalTime();
                if (now < notBefore - opts.MaxClockSkew || now > notAfter + opts.MaxClockSkew)
                {
                    return Result<byte[]>.Failure(SecurityError.TokenExpired(
                        $"MDS3 leaf certificate validity window ({notBefore:O} - {notAfter:O}) has expired or is not yet valid (Now: {now:O})."));
                }

                // 5. Build X509Chain anchored to Trusted Roots with outbound AIA/CDP downloads disabled
                using var chain = new X509Chain();
                chain.ChainPolicy.RevocationMode = opts.RevocationMode;
                chain.ChainPolicy.DisableCertificateDownloads = true;
                long clampedTicks = Math.Clamp(
                    now.UtcTicks,
                    notBefore.Ticks,
                    Math.Max(notBefore.Ticks, notAfter.Ticks - TimeSpan.TicksPerSecond));
                chain.ChainPolicy.VerificationTime = new DateTime(clampedTicks, DateTimeKind.Utc);
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;

                var trustedRoots = opts.TrustedRootCertificates;
                if (trustedRoots is { Count: > 0 })
                {
                    foreach (var root in trustedRoots)
                    {
                        chain.ChainPolicy.CustomTrustStore.Add(root);
                    }
                }
                else
                {
                    foreach (var root in FidoMds3Roots.GetDefaultRoots())
                    {
                        chain.ChainPolicy.CustomTrustStore.Add(root);
                    }
                }

                for (int i = 1; i < certList.Count; i++)
                {
                    chain.ChainPolicy.ExtraStore.Add(certList[i]);
                }

                var chainBuilt = chain.Build(leaf);
                if (!chainBuilt)
                {
                    var hasFatalError = false;
                    var errors = new StringBuilder();
                    foreach (var status in chain.ChainStatus)
                    {
                        if (status.Status == X509ChainStatusFlags.Revoked)
                        {
                            return Result<byte[]>.Failure(SecurityError.TokenRevoked(
                                $"MDS3 signing certificate has been revoked: {status.StatusInformation?.Trim()}"));
                        }

                        if (status.Status != X509ChainStatusFlags.RevocationStatusUnknown &&
                            status.Status != X509ChainStatusFlags.OfflineRevocation)
                        {
                            hasFatalError = true;
                            errors.Append(status.StatusInformation?.Trim()).Append("; ");
                        }
                    }

                    if (hasFatalError)
                    {
                        return Result<byte[]>.Failure(SecurityError.SecurityPolicyViolation(
                            "MDS3.Jwt.UntrustedCertificate",
                            $"MDS3 certificate chain validation failed: {errors.ToString().Trim()}"));
                    }
                }

                // 6. Verify cryptographic JWS signature
                byte[] signedData = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
                byte[] signatureBytes;
                try
                {
                    signatureBytes = Base64UrlDecode(parts[2]);
                }
                catch (Exception ex)
                {
                    return Result<byte[]>.Failure(SecurityError.InvalidToken($"Failed to decode MDS3 JWT signature: {ex.Message}"));
                }

                bool signatureValid = false;
                if (alg.StartsWith("RS", StringComparison.OrdinalIgnoreCase))
                {
                    var hashAlg = alg.ToUpperInvariant() switch
                    {
                        "RS384" => HashAlgorithmName.SHA384,
                        "RS512" => HashAlgorithmName.SHA512,
                        _ => HashAlgorithmName.SHA256
                    };
                    using var rsa = leaf.GetRSAPublicKey();
                    if (rsa is null || rsa.KeySize < 2048)
                    {
                        return Result<byte[]>.Failure(SecurityError.InvalidKey("Leaf certificate does not contain a valid >= 2048-bit RSA public key."));
                    }

                    signatureValid = rsa.VerifyData(signedData, signatureBytes, hashAlg, RSASignaturePadding.Pkcs1);
                }
                else if (alg.StartsWith("PS", StringComparison.OrdinalIgnoreCase))
                {
                    var hashAlg = alg.ToUpperInvariant() switch
                    {
                        "PS384" => HashAlgorithmName.SHA384,
                        "PS512" => HashAlgorithmName.SHA512,
                        _ => HashAlgorithmName.SHA256
                    };
                    using var rsa = leaf.GetRSAPublicKey();
                    if (rsa is null || rsa.KeySize < 2048)
                    {
                        return Result<byte[]>.Failure(SecurityError.InvalidKey("Leaf certificate does not contain a valid >= 2048-bit RSA public key."));
                    }

                    signatureValid = rsa.VerifyData(signedData, signatureBytes, hashAlg, RSASignaturePadding.Pss);
                }
                else if (alg.StartsWith("ES", StringComparison.OrdinalIgnoreCase))
                {
                    var upperAlg = alg.ToUpperInvariant();
                    var (hashAlg, expectedSigLen, expectedCurveOid) = upperAlg switch
                    {
                        "ES384" => (HashAlgorithmName.SHA384, 96, "1.3.132.0.34"),
                        "ES512" => (HashAlgorithmName.SHA512, 132, "1.3.132.0.35"),
                        _ => (HashAlgorithmName.SHA256, 64, "1.2.840.10045.3.1.7")
                    };

                    using var ecdsa = leaf.GetECDsaPublicKey();
                    if (ecdsa is null)
                    {
                        return Result<byte[]>.Failure(SecurityError.InvalidKey("Leaf certificate does not contain an ECDSA public key."));
                    }

                    var ecParams = ecdsa.ExportParameters(false);
                    if (signatureBytes.Length == expectedSigLen &&
                        string.Equals(ecParams.Curve.Oid?.Value, expectedCurveOid, StringComparison.Ordinal))
                    {
                        signatureValid = ecdsa.VerifyData(
                            signedData,
                            signatureBytes,
                            hashAlg,
                            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    }
                }

                if (!signatureValid)
                {
                    return Result<byte[]>.Failure(SecurityError.DecryptionFailed(
                        "MDS3 JWT digital signature failed cryptographic verification."));
                }

                // 7. Decode payload
                byte[] payloadBytes;
                try
                {
                    payloadBytes = Base64UrlDecode(parts[1]);
                }
                catch (Exception ex)
                {
                    return Result<byte[]>.Failure(SecurityError.InvalidToken($"Failed to decode MDS3 JWT payload: {ex.Message}"));
                }

                // 8. Enforce mandatory 'nextUpdate' parsing & freshness and strictly monotonic BLOB 'no'
                var metadataResult = ValidateBlobMetadataHeaderFields(
                    payloadBytes,
                    opts,
                    now,
                    _lastVerifiedBlobNumber,
                    out nextUpdateUtc,
                    out blobNumber);
                if (metadataResult.IsFailure)
                {
                    return Result<byte[]>.Failure(metadataResult.Error);
                }

                return Result<byte[]>.Success(payloadBytes);
            }
            finally
            {
                foreach (var cert in certList)
                {
                    cert.Dispose();
                }
            }
        }
    }

    private static Result ValidateBlobMetadataHeaderFields(
        byte[] payloadBytes,
        Mds3Options opts,
        DateTimeOffset now,
        long lastVerifiedBlobNumber,
        out DateTimeOffset? nextUpdateUtc,
        out long blobNumber)
    {
        nextUpdateUtc = null;
        blobNumber = 0;

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(payloadBytes);
        }
        catch (JsonException ex)
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"Failed to parse FIDO MDS3 BLOB JSON payload: {ex.Message}"));
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Result.Failure(SecurityError.InvalidToken("FIDO MDS3 BLOB payload root must be a JSON object."));
            }

            // 1. Mandatory 'no' (monotonic serial number >= 1)
            if (!root.TryGetProperty("no", out var noElem) ||
                noElem.ValueKind != JsonValueKind.Number ||
                !noElem.TryGetInt64(out var parsedNo) ||
                parsedNo < 1)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "FIDO MDS3 BLOB payload is missing required positive integer 'no' serial number."));
            }

            if (parsedNo < lastVerifiedBlobNumber)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "MDS3.BlobRollback",
                    $"FIDO MDS3 BLOB rollback detected: received BLOB no={parsedNo} is older than previously verified no={lastVerifiedBlobNumber}."));
            }

            blobNumber = parsedNo;

            // 2. Mandatory 'nextUpdate' parsing (fail closed if missing or unparseable)
            if (!root.TryGetProperty("nextUpdate", out var nextElem) || nextElem.ValueKind != JsonValueKind.String)
            {
                return Result.Failure(SecurityError.InvalidToken(
                    "FIDO MDS3 BLOB payload is missing required 'nextUpdate' date string."));
            }

            var nextStr = nextElem.GetString();
            if (string.IsNullOrWhiteSpace(nextStr) || !TryParseIsoDate(nextStr, out var parsedNextUpdate))
            {
                return Result.Failure(SecurityError.InvalidToken(
                    $"FIDO MDS3 BLOB payload contains malformed 'nextUpdate' value '{nextStr}'."));
            }

            nextUpdateUtc = parsedNextUpdate;

            if (opts.EnforceFreshness && now > parsedNextUpdate + opts.MaxClockSkew)
            {
                return Result.Failure(SecurityError.TokenExpired(
                    $"MDS3 BLOB payload is stale: nextUpdate ({parsedNextUpdate:O}) has passed (Now: {now:O})."));
            }

            return Result.Success();
        }
    }

    private static bool TryParseIsoDate(string? value, out DateTimeOffset result)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        return DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out result);
    }

    internal static AuthenticatorMetadata? ParseEntry(JsonElement entry)
    {
        if (entry.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        Guid? aaguid = null;
        if (entry.TryGetProperty("aaguid", out var aaguidProp) &&
            Guid.TryParse(aaguidProp.GetString(), out var parsedAaguid))
        {
            aaguid = parsedAaguid;
        }

        if (aaguid is null)
        {
            return null;
        }

        string description = "Unknown authenticator";
        if (entry.TryGetProperty("metadataStatement", out var stmt) &&
            stmt.ValueKind == JsonValueKind.Object &&
            stmt.TryGetProperty("description", out var descProp))
        {
            description = descProp.GetString() ?? description;
        }

        var statusReports = new List<AuthenticatorStatusReport>();
        if (entry.TryGetProperty("statusReports", out var reports))
        {
            if (reports.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            foreach (var report in reports.EnumerateArray())
            {
                if (report.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var status = AuthenticatorStatus.NotFidoCertified;
                if (report.TryGetProperty("status", out var statusProp))
                {
                    var statusStr = statusProp.GetString();
                    status = statusStr switch
                    {
                        "FIDO_CERTIFIED" => AuthenticatorStatus.FidoCertified,
                        "USER_VERIFICATION_BYPASS" => AuthenticatorStatus.UserVerificationBypass,
                        "ATTESTATION_KEY_COMPROMISE" => AuthenticatorStatus.AttestationKeyCompromise,
                        "USER_KEY_REMOTE_COMPROMISE" => AuthenticatorStatus.UserKeyRemoteCompromise,
                        "USER_KEY_PHYSICAL_COMPROMISE" => AuthenticatorStatus.UserKeyPhysicalCompromise,
                        "UPDATE_AVAILABLE" => AuthenticatorStatus.UpdateAvailable,
                        "REVOKED" => AuthenticatorStatus.Revoked,
                        "SELF_ASSERTION_SUBMITTED" => AuthenticatorStatus.SelfAssertionSubmitted,
                        "FIDO_CERTIFIED_L1" => AuthenticatorStatus.FidoCertified,
                        "FIDO_CERTIFIED_L1+" => AuthenticatorStatus.FidoCertifiedL1Plus,
                        "FIDO_CERTIFIED_L2" => AuthenticatorStatus.FidoCertifiedL2,
                        "FIDO_CERTIFIED_L2+" => AuthenticatorStatus.FidoCertifiedL2Plus,
                        "FIDO_CERTIFIED_L3" => AuthenticatorStatus.FidoCertifiedL3,
                        "FIDO_CERTIFIED_L3+" => AuthenticatorStatus.FidoCertifiedL3Plus,
                        _ => AuthenticatorStatus.NotFidoCertified,
                    };
                }

                string effectiveDate = report.TryGetProperty("effectiveDate", out var dateProp)
                    ? dateProp.GetString() ?? string.Empty
                    : string.Empty;

                statusReports.Add(new AuthenticatorStatusReport(
                    status,
                    effectiveDate,
                    report.TryGetProperty("url", out var url) ? url.GetString() : null,
                    report.TryGetProperty("certificate", out var cert) ? cert.GetString() : null,
                    report.TryGetProperty("certificationLevel", out var lvl) ? lvl.GetString() : null));
            }
        }

        var rootCerts = new List<byte[]>();
        if (entry.TryGetProperty("metadataStatement", out var stmt2) &&
            stmt2.ValueKind == JsonValueKind.Object &&
            stmt2.TryGetProperty("attestationRootCertificates", out var certs) &&
            certs.ValueKind == JsonValueKind.Array)
        {
            foreach (var certBase64 in certs.EnumerateArray())
            {
                var certStr = certBase64.GetString();
                if (certStr is not null)
                {
                    try
                    {
                        rootCerts.Add(Convert.FromBase64String(certStr));
                    }
                    catch
                    {
                        // Skip malformed base64 entry
                    }
                }
            }
        }

        string? timeStr = null;
        if (entry.TryGetProperty("timeOfLastStatusChange", out var timeProp))
        {
            timeStr = timeProp.GetString();
        }

        DateTimeOffset timeOfLastChange = timeStr is not null && TryParseIsoDate(timeStr, out var parsedTime)
            ? parsedTime
            : DateTimeOffset.MinValue;

        return new AuthenticatorMetadata(
            description,
            statusReports,
            rootCerts,
            timeOfLastChange,
            aaguid);
    }

    private static byte[] Base64UrlDecode(string base64Url)
    {
        string padded = base64Url
            .Replace('-', '+')
            .Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod > 0)
        {
            padded += new string('=', 4 - mod);
        }

        return Convert.FromBase64String(padded);
    }

    /// <summary>
    /// Releases the internal synchronization lock used for MDS3 BLOB refreshes.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Externally supplied <see cref="HttpClient"/> instances
    /// are not disposed by this method.
    /// </remarks>
    public void Dispose()
    {
        if (!_disposed)
        {
            _refreshLock.Dispose();
            _disposed = true;
        }
    }
}
