// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authentication;

using System.Collections.Generic;
using Microsoft.AspNetCore.Authentication;

/// <summary>
/// Specifies configuration options for HTTP API key authentication middleware and extraction.
/// </summary>
public class ApiKeyAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>
    /// Gets or sets the HTTP request header name for passing API keys.
    /// </summary>
    /// <value>A non-empty HTTP header name. The default value is <c>"X-Api-Key"</c>.</value>
    public string HeaderName { get; set; } = "X-Api-Key";

    /// <summary>
    /// Gets or sets a value indicating whether requests missing an API key should return 401 Unauthorized immediately.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to reject requests lacking an API key; otherwise, <see langword="false"/>.
    /// The default value is <see langword="true"/>.
    /// </value>
    public bool RequireApiKey { get; set; } = true;

    /// <summary>
    /// Gets or sets the authentication scheme name assigned to authenticated identities.
    /// </summary>
    /// <value>The authentication scheme name. The default value is <c>"ApiKey"</c>.</value>
    public string AuthenticationScheme { get; set; } = "ApiKey";

    /// <summary>
    /// Gets optional path prefixes (for example, <c>"/api/v1/integrations"</c> or <c>"/scim/v2"</c>) where custom <see cref="HeaderName"/>
    /// extraction is permitted.
    /// </summary>
    /// <value>
    /// A list of request path prefixes. When empty, <see cref="HeaderName"/> is accepted on all paths;
    /// <c>Authorization: ApiKey &lt;token&gt;</c> is always accepted. The default value is an empty list.
    /// </value>
    public IList<string> AllowedHeaderPathPrefixes { get; } = new List<string>();

    /// <summary>
    /// Gets or sets a value indicating whether challenges emit RFC 7807 <c>application/problem+json</c> responses (<c>401</c> and fail-closed <c>503</c>).
    /// </summary>
    /// <value>
    /// <see langword="true"/> to emit RFC 7807 problem details responses; otherwise, <see langword="false"/>.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool UseProblemDetailsResponses { get; set; }

    /// <summary>
    /// Gets or sets the <c>Retry-After</c> header value (in seconds) returned when revocation infrastructure is unavailable (<c>503</c>).
    /// </summary>
    /// <value>A positive duration in seconds (values less than or equal to zero fall back to <c>5</c>). The default value is <c>5</c> seconds.</value>
    public int RetryAfterSeconds { get; set; } = 5;
}
