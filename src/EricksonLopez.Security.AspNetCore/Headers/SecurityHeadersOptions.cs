// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Headers;

using System;
using System.Collections.Generic;

/// <summary>
/// Specifies configuration options for injecting enterprise security response headers,
/// enforcing strict CR/LF/NUL control-character rejection against HTTP response-splitting injection.
/// </summary>
public sealed class SecurityHeadersOptions
{
    private string _contentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self';";
    private string _strictTransportSecurity = "max-age=31536000; includeSubDomains; preload";
    private string _xContentTypeOptions = "nosniff";
    private string _xFrameOptions = "DENY";
    private string _referrerPolicy = "strict-origin-when-cross-origin";
    private string _permissionsPolicy = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";
    private string _xPermittedCrossDomainPolicies = "none";

    /// <summary>
    /// Gets or sets the Content-Security-Policy (CSP) header value.
    /// </summary>
    /// <value>The CSP header value. The default value is <c>"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self';"</c>.</value>
    /// <exception cref="ArgumentException">The value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public string ContentSecurityPolicy
    {
        get => _contentSecurityPolicy;
        set
        {
            ValidateHeaderValue(value, nameof(ContentSecurityPolicy));
            _contentSecurityPolicy = value;
        }
    }

    /// <summary>
    /// Gets or sets the HTTP Strict Transport Security (HSTS) header value.
    /// </summary>
    /// <value>The HSTS header value. The default value is <c>"max-age=31536000; includeSubDomains; preload"</c>.</value>
    /// <exception cref="ArgumentException">The value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public string StrictTransportSecurity
    {
        get => _strictTransportSecurity;
        set
        {
            ValidateHeaderValue(value, nameof(StrictTransportSecurity));
            _strictTransportSecurity = value;
        }
    }

    /// <summary>
    /// Gets or sets the X-Content-Type-Options header value.
    /// </summary>
    /// <value>The X-Content-Type-Options header value. The default value is <c>"nosniff"</c>.</value>
    /// <exception cref="ArgumentException">The value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public string XContentTypeOptions
    {
        get => _xContentTypeOptions;
        set
        {
            ValidateHeaderValue(value, nameof(XContentTypeOptions));
            _xContentTypeOptions = value;
        }
    }

    /// <summary>
    /// Gets or sets the X-Frame-Options header value.
    /// </summary>
    /// <value>The X-Frame-Options header value. The default value is <c>"DENY"</c>.</value>
    /// <exception cref="ArgumentException">The value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public string XFrameOptions
    {
        get => _xFrameOptions;
        set
        {
            ValidateHeaderValue(value, nameof(XFrameOptions));
            _xFrameOptions = value;
        }
    }

    /// <summary>
    /// Gets or sets the Referrer-Policy header value.
    /// </summary>
    /// <value>The Referrer-Policy header value. The default value is <c>"strict-origin-when-cross-origin"</c>.</value>
    /// <exception cref="ArgumentException">The value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public string ReferrerPolicy
    {
        get => _referrerPolicy;
        set
        {
            ValidateHeaderValue(value, nameof(ReferrerPolicy));
            _referrerPolicy = value;
        }
    }

    /// <summary>
    /// Gets or sets the Permissions-Policy header value.
    /// </summary>
    /// <value>
    /// The Permissions-Policy header value. The default value is
    /// <c>"accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"</c>.
    /// </value>
    /// <exception cref="ArgumentException">The value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public string PermissionsPolicy
    {
        get => _permissionsPolicy;
        set
        {
            ValidateHeaderValue(value, nameof(PermissionsPolicy));
            _permissionsPolicy = value;
        }
    }

    /// <summary>
    /// Gets or sets the X-Permitted-Cross-Domain-Policies header value.
    /// </summary>
    /// <value>The X-Permitted-Cross-Domain-Policies header value. The default value is <c>"none"</c>.</value>
    /// <exception cref="ArgumentException">The value contains CR (<c>\r</c>), LF (<c>\n</c>), or NUL (<c>\0</c>).</exception>
    public string XPermittedCrossDomainPolicies
    {
        get => _xPermittedCrossDomainPolicies;
        set
        {
            ValidateHeaderValue(value, nameof(XPermittedCrossDomainPolicies));
            _xPermittedCrossDomainPolicies = value;
        }
    }

    /// <summary>
    /// Gets optional additional custom response security headers (<c>HeaderName -&gt; HeaderValue</c>) validated against CR/LF/NUL injection.
    /// </summary>
    /// <value>A case-insensitive dictionary of custom response headers. The default value is an empty dictionary.</value>
    public IDictionary<string, string> CustomHeaders { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Gets or sets a value indicating whether server technology fingerprinting headers (<c>Server</c> and <c>X-Powered-By</c>) are stripped from outgoing responses.
    /// </summary>
    /// <value><see langword="true"/> to remove server fingerprinting headers; otherwise, <see langword="false"/>. The default value is <see langword="true"/>.</value>
    public bool RemoveServerFingerprintingHeaders { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether <c>X-Forwarded-Proto: https</c> is trusted when evaluating HSTS header injection behind a TLS-terminating reverse proxy.
    /// </summary>
    /// <value><see langword="true"/> to trust <c>X-Forwarded-Proto: https</c>; otherwise, <see langword="false"/>. The default value is <see langword="false"/>.</value>
    public bool TrustXForwardedProtoForHsts { get; set; }

    /// <summary>
    /// Gets request path prefixes (such as <c>"/api/v1/auth"</c>) that automatically receive <c>Cache-Control: no-store, no-cache, max-age=0</c> and <c>Pragma: no-cache</c>.
    /// </summary>
    /// <value>A list of path prefixes enforcing <c>no-store</c> cache headers. The default value is an empty list.</value>
    public IList<string> NoStorePathPrefixes { get; } = new List<string>();

    internal static void ValidateHeaderName(string headerName, string paramName)
    {
        if (string.IsNullOrWhiteSpace(headerName))
        {
            throw new ArgumentException("HTTP security header name cannot be null, empty, or whitespace.", paramName);
        }

        for (int i = 0; i < headerName.Length; i++)
        {
            char c = headerName[i];
            if (c <= 0x20 || c >= 0x7F || c == ':')
            {
                throw new ArgumentException($"HTTP security header name '{headerName}' contains prohibited control, whitespace, or delimiter characters.", paramName);
            }
        }
    }

    internal static void ValidateHeaderValue(string? value, string paramName)
    {
        if (value is not null && value.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0)
        {
            throw new ArgumentException("Security header value cannot contain CR (\\r), LF (\\n), or NUL (\\0) control characters.", paramName);
        }
    }
}
