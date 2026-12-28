// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides ASP.NET Core middleware enforcing RFC 9449 Demonstrating Proof-of-Possession (DPoP) key-binding,
/// <c>Bearer</c> downgrade rejection, <c>ath</c> access-token digest verification, full <c>htu</c> target URI validation,
/// and atomic <c>jti</c> anti-replay on authenticated requests carrying DPoP-bound tokens.
/// </summary>
public sealed class DPoPProofValidationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IDPoPProofValidator _validator;
    private readonly DPoPValidationOptions _options;
    private readonly ILogger<DPoPProofValidationMiddleware> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="DPoPProofValidationMiddleware"/> class.
    /// </summary>
    /// <param name="next">The next middleware delegate in the pipeline.</param>
    /// <param name="validator">The DPoP proof validator.</param>
    /// <param name="options">Optional DPoP validation options.</param>
    /// <param name="logger">Optional structured logger.</param>
    /// <exception cref="ArgumentNullException"><paramref name="next"/> or <paramref name="validator"/> is <see langword="null"/>.</exception>
    public DPoPProofValidationMiddleware(
        RequestDelegate next,
        IDPoPProofValidator validator,
        IOptions<DPoPValidationOptions>? options = null,
        ILogger<DPoPProofValidationMiddleware>? logger = null)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
        _options = options?.Value ?? new DPoPValidationOptions();
        _logger = logger ?? NullLogger<DPoPProofValidationMiddleware>.Instance;
    }

    /// <summary>
    /// Evaluates incoming HTTP requests and enforces RFC 9449 DPoP proof validation when applicable.
    /// </summary>
    /// <param name="context">The current <see cref="HttpContext"/>.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous middleware execution.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> is <see langword="null"/>.</exception>
    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.User.Identity?.IsAuthenticated != true)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (!TryExtractExpectedJktFromPrincipal(context.User, out var expectedJkt, out bool malformedCnf))
        {
            if (malformedCnf)
            {
                await WriteUnauthorizedAsync(
                    context,
                    "invalid_token",
                    "Access token contains a malformed or contradictory 'cnf' / 'jkt' confirmation claim.",
                    "DPOP_CNF_MALFORMED").ConfigureAwait(false);
                return;
            }
        }

        var headerName = string.IsNullOrWhiteSpace(_options.ProofHeaderName) ? "DPoP" : _options.ProofHeaderName.Trim();
        bool hasProofHeader = context.Request.Headers.TryGetValue(headerName, out var dpopHeaders) && dpopHeaders.Count > 0;
        bool usesDPoPAuthScheme = UsesDPoPAuthorizationScheme(context.Request);
        bool isDPoPBound = !string.IsNullOrWhiteSpace(expectedJkt) ||
                           usesDPoPAuthScheme ||
                           hasProofHeader ||
                           _options.RequireDPoPForAllAuthenticatedRequests;

        if (!isDPoPBound)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (string.IsNullOrWhiteSpace(expectedJkt))
        {
            _logger.LogWarning("DPoP enforcement rejected authenticated request lacking 'cnf.jkt' key-binding claim.");
            await WriteUnauthorizedAsync(
                context,
                "invalid_token",
                "Authenticated token lacks mandatory DPoP 'cnf.jkt' key binding.",
                "DPOP_TOKEN_BINDING_MISSING").ConfigureAwait(false);
            return;
        }

        // / RFC 9449 §7.1: Strictly reject Authorization: Bearer <token> downgrade attacks on DPoP-bound tokens!
        if (HasDisallowedAuthorizationSchemeForDPoPBoundToken(context.Request))
        {
            _logger.LogWarning("DPoP-bound request rejected due to Bearer or non-DPoP Authorization header scheme downgrade attempt.");
            await WriteUnauthorizedAsync(
                context,
                "invalid_request",
                "DPoP-bound access tokens must be presented using the 'DPoP' Authorization scheme, never 'Bearer'.",
                "DPOP_BEARER_DOWNGRADE_FORBIDDEN").ConfigureAwait(false);
            return;
        }

        if (!hasProofHeader ||
            dpopHeaders.Count != 1 ||
            string.IsNullOrWhiteSpace(dpopHeaders[0]))
        {
            _logger.LogWarning("DPoP-bound request rejected due to missing or duplicate '{HeaderName}' header.", headerName);
            await WriteUnauthorizedAsync(
                context,
                "invalid_dpop_proof",
                "Exactly one non-empty DPoP proof header is required.",
                "DPOP_PROOF_MISSING").ConfigureAwait(false);
            return;
        }

        if (!TryResolveCanonicalRequestUri(context.Request, out var canonicalUri))
        {
            _logger.LogWarning("DPoP-bound request rejected due to untrusted or missing HTTP Host header.");
            await WriteUnauthorizedAsync(
                context,
                "invalid_dpop_proof",
                "HTTP request Host authority is missing or not permitted.",
                "DPOP_HOST_UNTRUSTED").ConfigureAwait(false);
            return;
        }

        if (!TryExtractRawAccessToken(context.Request, out var rawAccessToken))
        {
            _logger.LogWarning("DPoP-bound request rejected because no raw access token could be extracted for 'ath' validation.");
            await WriteUnauthorizedAsync(
                context,
                "invalid_dpop_proof",
                "DPoP-bound request requires an extractable access token for 'ath' verification.",
                "DPOP_ACCESS_TOKEN_MISSING").ConfigureAwait(false);
            return;
        }

        var validationRequest = new DPoPProofValidationRequest(
            ProofJwt: dpopHeaders[0]!,
            HttpMethod: context.Request.Method,
            HttpUri: canonicalUri,
            ExpectedKeyThumbprint: expectedJkt,
            RawAccessToken: rawAccessToken,
            RequireKeyBinding: true,
            RequireAccessTokenHash: true);

        var result = await _validator.ValidateAsync(validationRequest, context.RequestAborted).ConfigureAwait(false);
        if (!result.IsValid)
        {
            _logger.LogWarning(
                "DPoP proof validation failed with reason {FailureReason} on {HttpMethod} {TargetUri}.",
                result.FailureReason,
                context.Request.Method,
                canonicalUri);

            await WriteUnauthorizedAsync(
                context,
                result.WwwAuthenticateError,
                result.ErrorDescription ?? "Invalid DPoP proof.",
                result.ErrorCode ?? "DPOP_INVALID").ConfigureAwait(false);
            return;
        }

        await _next(context).ConfigureAwait(false);
    }

    private static bool TryExtractExpectedJktFromPrincipal(
        ClaimsPrincipal principal,
        out string? expectedJkt,
        out bool malformedCnf)
    {
        expectedJkt = null;
        malformedCnf = false;

        foreach (var jktClaim in principal.FindAll("jkt"))
        {
            if (string.IsNullOrWhiteSpace(jktClaim.Value))
            {
                malformedCnf = true;
                expectedJkt = null;
                return false;
            }

            var candidate = jktClaim.Value.Trim();
            if (expectedJkt is not null && !string.Equals(expectedJkt, candidate, StringComparison.Ordinal))
            {
                malformedCnf = true;
                expectedJkt = null;
                return false;
            }

            expectedJkt = candidate;
        }

        foreach (var cnfClaim in principal.FindAll("cnf"))
        {
            if (string.IsNullOrWhiteSpace(cnfClaim.Value))
            {
                malformedCnf = true;
                expectedJkt = null;
                return false;
            }

            try
            {
                using var doc = JsonDocument.Parse(cnfClaim.Value, new JsonDocumentOptions { MaxDepth = 4 });
                if (doc.RootElement.ValueKind != JsonValueKind.Object || HasDuplicateJsonProperties(doc.RootElement))
                {
                    malformedCnf = true;
                    expectedJkt = null;
                    return false;
                }

                if (doc.RootElement.TryGetProperty("jkt", out var jktElement))
                {
                    if (jktElement.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(jktElement.GetString()))
                    {
                        malformedCnf = true;
                        expectedJkt = null;
                        return false;
                    }

                    var cnfJkt = jktElement.GetString()!.Trim();
                    if (expectedJkt is not null && !string.Equals(expectedJkt, cnfJkt, StringComparison.Ordinal))
                    {
                        malformedCnf = true;
                        expectedJkt = null;
                        return false;
                    }

                    expectedJkt = cnfJkt;
                }
            }
            catch (JsonException)
            {
                malformedCnf = true;
                expectedJkt = null;
                return false;
            }
        }

        return !string.IsNullOrWhiteSpace(expectedJkt);
    }

    private static bool HasDuplicateJsonProperties(JsonElement jsonObject)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in jsonObject.EnumerateObject())
        {
            if (!seen.Add(prop.Name))
            {
                return true;
            }
        }

        return false;
    }

    private static bool UsesDPoPAuthorizationScheme(HttpRequest request)
    {
        if (!request.Headers.TryGetValue("Authorization", out var authHeaders))
        {
            return false;
        }

        for (int i = 0; i < authHeaders.Count; i++)
        {
            var value = authHeaders[i];
            if (value is not null &&
                (value.StartsWith("DPoP ", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(value.Trim(), "DPoP", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasDisallowedAuthorizationSchemeForDPoPBoundToken(HttpRequest request)
    {
        if (!request.Headers.TryGetValue("Authorization", out var authHeaders) || authHeaders.Count == 0)
        {
            return false;
        }

        if (authHeaders.Count > 1)
        {
            return true;
        }

        var raw = authHeaders[0];
        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var trimmed = raw.AsSpan().Trim();
        return !trimmed.StartsWith("DPoP ".AsSpan(), StringComparison.OrdinalIgnoreCase);
    }

    private bool TryExtractRawAccessToken(HttpRequest request, out string? rawAccessToken)
    {
        rawAccessToken = null;

        if (request.Headers.TryGetValue("Authorization", out var authHeaders) && authHeaders.Count > 0)
        {
            if (authHeaders.Count > 1)
            {
                return false;
            }

            var headerText = authHeaders[0];
            if (string.IsNullOrWhiteSpace(headerText))
            {
                return false;
            }

            var trimmed = headerText.AsSpan().Trim();
            if (trimmed.StartsWith("DPoP ".AsSpan(), StringComparison.OrdinalIgnoreCase))
            {
                var candidate = trimmed[5..].Trim();
                if (candidate.IsEmpty)
                {
                    return false;
                }

                rawAccessToken = candidate.ToString();
                return true;
            }

            return false;
        }

        if (!_options.AllowQueryStringAccessToken)
        {
            return false;
        }

        if (_options.QueryStringTokenAllowedPathPrefixes.Count > 0 && !IsPathAllowedForQueryToken(request.Path))
        {
            return false;
        }

        var paramName = string.IsNullOrWhiteSpace(_options.QueryStringTokenParameterName)
            ? "access_token"
            : _options.QueryStringTokenParameterName.Trim();

        if (!request.Query.TryGetValue(paramName, out var queryValues) || queryValues.Count != 1)
        {
            return false;
        }

        var queryCandidate = queryValues[0];
        if (string.IsNullOrWhiteSpace(queryCandidate))
        {
            return false;
        }

        rawAccessToken = queryCandidate.Trim();
        return true;
    }

    private bool IsPathAllowedForQueryToken(PathString requestPath)
    {
        var pathVal = requestPath.Value ?? string.Empty;
        foreach (var prefix in _options.QueryStringTokenAllowedPathPrefixes)
        {
            if (!string.IsNullOrWhiteSpace(prefix) &&
                pathVal.StartsWith(prefix.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private bool TryResolveCanonicalRequestUri(HttpRequest request, out string canonicalUri)
    {
        canonicalUri = string.Empty;

        // ANTI-18: Never inspect raw X-Forwarded-* headers directly; rely solely on canonicalized HttpRequest properties
        // (after upstream ForwardedHeadersMiddleware validation, if configured) or explicit server-configured CanonicalScheme/CanonicalHost.
        string scheme = !string.IsNullOrWhiteSpace(_options.CanonicalScheme)
            ? _options.CanonicalScheme.Trim()
            : request.Scheme;

        if (!string.Equals(scheme, "https", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(scheme, "http", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var normalizedScheme = scheme.ToLowerInvariant();

        if (_options.AllowedHosts.Count > 0)
        {
            if (!request.Host.HasValue || string.IsNullOrWhiteSpace(request.Host.Value))
            {
                return false;
            }

            bool isDefaultPort = !request.Host.Port.HasValue ||
                                 (normalizedScheme == "https" && request.Host.Port.Value == 443) ||
                                 (normalizedScheme == "http" && request.Host.Port.Value == 80);

            bool hostAllowed = _options.AllowedHosts.Contains(request.Host.Value) ||
                               (isDefaultPort && _options.AllowedHosts.Contains(request.Host.Host));

            if (!hostAllowed)
            {
                return false;
            }
        }

        string authority;
        if (!string.IsNullOrWhiteSpace(_options.CanonicalHost))
        {
            authority = _options.CanonicalHost.Trim();
        }
        else
        {
            if (!request.Host.HasValue || string.IsNullOrWhiteSpace(request.Host.Value))
            {
                return false;
            }

            bool isExplicitDefaultPort = request.Host.Port.HasValue &&
                                         ((normalizedScheme == "https" && request.Host.Port.Value == 443) ||
                                          (normalizedScheme == "http" && request.Host.Port.Value == 80));

            authority = isExplicitDefaultPort ? request.Host.Host : request.Host.Value;
        }

        var combinedPath = string.Concat(request.PathBase.Value, request.Path.Value);
        if (string.IsNullOrEmpty(combinedPath))
        {
            combinedPath = "/";
        }

        // Note: QueryString and Fragment are deliberately excluded per RFC 9449 §4.3
        canonicalUri = $"{normalizedScheme}://{authority}{combinedPath}";
        return true;
    }

    private static async Task WriteUnauthorizedAsync(
        HttpContext context,
        string wwwAuthError,
        string errorDescription,
        string errorIdentifier)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.Headers.Append(
            "WWW-Authenticate",
            $"DPoP error=\"{SanitizeHeaderToken(wwwAuthError)}\", error_description=\"{SanitizeHeaderToken(errorDescription)}\"");
        context.Response.ContentType = "application/json";

        var buffer = new ArrayBufferWriter<byte>(192);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("error", errorDescription);
            writer.WriteString("code", errorIdentifier);
            writer.WriteEndObject();
        }

        await context.Response.Body.WriteAsync(buffer.WrittenMemory, context.RequestAborted).ConfigureAwait(false);
    }

    private static string SanitizeHeaderToken(string input) =>
        input.Replace("\"", "'", StringComparison.Ordinal)
             .Replace("\r", string.Empty, StringComparison.Ordinal)
             .Replace("\n", string.Empty, StringComparison.Ordinal)
             .Replace("\0", string.Empty, StringComparison.Ordinal);
}
