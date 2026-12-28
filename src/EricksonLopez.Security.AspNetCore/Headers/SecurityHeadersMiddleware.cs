// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Headers;

using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides middleware that enforces enterprise security response headers on all outgoing HTTP responses (including error responses)
/// to mitigate clickjacking, MIME-sniffing, XSS, CRLF response-splitting, and transport downgrade attacks.
/// </summary>
public sealed class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;
    private readonly SecurityHeadersOptions _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityHeadersMiddleware"/> class.
    /// </summary>
    /// <param name="next">The next middleware in the pipeline.</param>
    /// <param name="options">Security headers configuration options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="next"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Any configured header name or value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public SecurityHeadersMiddleware(RequestDelegate next, IOptions<SecurityHeadersOptions> options)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _options = options?.Value ?? new SecurityHeadersOptions();
        ValidateOptions(_options);
    }

    /// <summary>
    /// Injects the configured security headers into the response headers collection via <see cref="HttpResponse.OnStarting(Func{object,Task},object)"/>
    /// and pre/post-pipeline hooks so both normal and error responses receive hardened headers.
    /// </summary>
    /// <param name="context">The HTTP context.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous pipeline operation.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> is <see langword="null"/>.</exception>
    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        context.Response.OnStarting(static state =>
        {
            var (ctx, self) = ((HttpContext, SecurityHeadersMiddleware))state;
            self.ApplyHeaders(ctx);
            return Task.CompletedTask;
        }, (context, this));

        ApplyHeaders(context);

        try
        {
            await _next(context).ConfigureAwait(false);
        }
        finally
        {
            if (!context.Response.HasStarted)
            {
                ApplyHeaders(context);
            }
        }
    }

    private void ApplyHeaders(HttpContext context)
    {
        ValidateOptions(_options);
        var headers = context.Response.Headers;

        AppendIfMissing(headers, "Content-Security-Policy", _options.ContentSecurityPolicy);

        if (IsSecureRequest(context))
        {
            AppendIfMissing(headers, "Strict-Transport-Security", _options.StrictTransportSecurity);
        }

        AppendIfMissing(headers, "X-Content-Type-Options", _options.XContentTypeOptions);
        AppendIfMissing(headers, "X-Frame-Options", _options.XFrameOptions);
        AppendIfMissing(headers, "Referrer-Policy", _options.ReferrerPolicy);
        AppendIfMissing(headers, "Permissions-Policy", _options.PermissionsPolicy);
        AppendIfMissing(headers, "X-Permitted-Cross-Domain-Policies", _options.XPermittedCrossDomainPolicies);

        foreach (var kvp in _options.CustomHeaders)
        {
            AppendIfMissing(headers, kvp.Key, kvp.Value);
        }

        if (_options.NoStorePathPrefixes.Count > 0 && MatchesNoStorePath(context.Request.Path.Value))
        {
            AppendIfMissing(headers, "Cache-Control", "no-store, no-cache, max-age=0");
            AppendIfMissing(headers, "Pragma", "no-cache");
        }

        if (_options.RemoveServerFingerprintingHeaders)
        {
            headers.Remove("Server");
            headers.Remove("X-Powered-By");
        }
    }

    private static void AppendIfMissing(IHeaderDictionary headers, string headerName, string? headerValue)
    {
        if (!string.IsNullOrEmpty(headerValue) && !headers.ContainsKey(headerName))
        {
            headers.Append(headerName, headerValue);
        }
    }

    private static void ValidateOptions(SecurityHeadersOptions options)
    {
        SecurityHeadersOptions.ValidateHeaderValue(options.ContentSecurityPolicy, nameof(options.ContentSecurityPolicy));
        SecurityHeadersOptions.ValidateHeaderValue(options.StrictTransportSecurity, nameof(options.StrictTransportSecurity));
        SecurityHeadersOptions.ValidateHeaderValue(options.XContentTypeOptions, nameof(options.XContentTypeOptions));
        SecurityHeadersOptions.ValidateHeaderValue(options.XFrameOptions, nameof(options.XFrameOptions));
        SecurityHeadersOptions.ValidateHeaderValue(options.ReferrerPolicy, nameof(options.ReferrerPolicy));
        SecurityHeadersOptions.ValidateHeaderValue(options.PermissionsPolicy, nameof(options.PermissionsPolicy));
        SecurityHeadersOptions.ValidateHeaderValue(options.XPermittedCrossDomainPolicies, nameof(options.XPermittedCrossDomainPolicies));

        foreach (var kvp in options.CustomHeaders)
        {
            SecurityHeadersOptions.ValidateHeaderName(kvp.Key, nameof(options.CustomHeaders));
            SecurityHeadersOptions.ValidateHeaderValue(kvp.Value, nameof(options.CustomHeaders));
        }
    }

    private bool IsSecureRequest(HttpContext context)
    {
        if (context.Request.IsHttps)
        {
            return true;
        }

        if (_options.TrustXForwardedProtoForHsts &&
            context.Request.Headers.TryGetValue("X-Forwarded-Proto", out var proto) &&
            proto.Count == 1 &&
            string.Equals(proto[0]?.Trim(), "https", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private bool MatchesNoStorePath(string? requestPath)
    {
        if (string.IsNullOrEmpty(requestPath))
        {
            return false;
        }

        for (int i = 0; i < _options.NoStorePathPrefixes.Count; i++)
        {
            var prefix = _options.NoStorePathPrefixes[i];
            if (!string.IsNullOrWhiteSpace(prefix) &&
                requestPath.StartsWith(prefix.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
