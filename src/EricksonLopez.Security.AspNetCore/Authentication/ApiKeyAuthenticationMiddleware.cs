// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authentication;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Claims;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides middleware that intercepts HTTP requests, extracts API keys from configured HTTP headers,
/// enforces duplicate-header rejection and client IP CIDR allowlists via <see cref="IApiKeyValidator"/>,
/// and assigns a validated <see cref="ClaimsPrincipal"/> to <see cref="HttpContext.User"/>.
/// </summary>
public sealed class ApiKeyAuthenticationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ApiKeyAuthenticationOptions _options;

    /// <summary>
    /// Specifies the key for storing the authenticated <see cref="ApiKey"/> instance in <see cref="HttpContext.Items"/>.
    /// </summary>
    public const string HttpContextApiKeyItemKey = "EricksonLopez.Security.ApiKey";

    /// <summary>
    /// Initializes a new instance of the <see cref="ApiKeyAuthenticationMiddleware"/> class.
    /// </summary>
    /// <param name="next">The next middleware delegate in the HTTP request pipeline.</param>
    /// <param name="options">The configured API key authentication options accessor.</param>
    /// <exception cref="ArgumentNullException"><paramref name="next"/> is <see langword="null"/>.</exception>
    public ApiKeyAuthenticationMiddleware(RequestDelegate next, IOptions<ApiKeyAuthenticationOptions> options)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _options = options?.Value ?? new ApiKeyAuthenticationOptions();
    }

    /// <summary>
    /// Processes an HTTP request to authenticate the caller via API key.
    /// </summary>
    /// <param name="context">The current HTTP context for the request.</param>
    /// <param name="validator">The API key validation service.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> or <paramref name="validator"/> is <see langword="null"/>.</exception>
    public async Task InvokeAsync(HttpContext context, IApiKeyValidator validator)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(validator);

        string? presentedKey = null;

        // 1. Try configured custom header (rejecting duplicate headers fail-closed)
        if (!string.IsNullOrEmpty(_options.HeaderName) &&
            IsCustomHeaderAllowedForPath(context.Request.Path.Value) &&
            context.Request.Headers.TryGetValue(_options.HeaderName, out var headerValues) &&
            headerValues.Count > 0)
        {
            if (headerValues.Count != 1)
            {
                await WriteUnauthorizedAsync(context, "Multiple API key headers are not permitted.").ConfigureAwait(false);
                return;
            }

            presentedKey = headerValues[0];
        }

        // 2. Try Authorization: ApiKey <token> header fallback
        if (string.IsNullOrEmpty(presentedKey) &&
            context.Request.Headers.TryGetValue("Authorization", out var authHeaderValues) &&
            authHeaderValues.Count > 0)
        {
            if (authHeaderValues.Count != 1)
            {
                for (int i = 0; i < authHeaderValues.Count; i++)
                {
                    var candidate = authHeaderValues[i];
                    if (candidate is not null && candidate.TrimStart().StartsWith("ApiKey ", StringComparison.OrdinalIgnoreCase))
                    {
                        await WriteUnauthorizedAsync(context, "Multiple Authorization headers are not permitted.").ConfigureAwait(false);
                        return;
                    }
                }
            }
            else
            {
                var authHeader = authHeaderValues[0];
                if (!string.IsNullOrEmpty(authHeader) && authHeader.StartsWith("ApiKey ", StringComparison.OrdinalIgnoreCase))
                {
                    presentedKey = authHeader[7..].Trim();
                }
            }
        }

        if (string.IsNullOrWhiteSpace(presentedKey))
        {
            if (_options.RequireApiKey)
            {
                await WriteUnauthorizedAsync(context, "API key is required.").ConfigureAwait(false);
                return;
            }

            await _next(context).ConfigureAwait(false);
            return;
        }

        EricksonLopez.Result.Result<ApiKey> validationResult;
        try
        {
            validationResult = await validator.ValidateApiKeyAsync(
                presentedKey,
                context.Connection.RemoteIpAddress,
                context.RequestAborted).ConfigureAwait(false);
        }
        catch (TokenRevocationStoreUnavailableException)
        {
            int retryAfter = _options.RetryAfterSeconds > 0 ? _options.RetryAfterSeconds : 5;
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.Headers["Retry-After"] = retryAfter.ToString(CultureInfo.InvariantCulture);
            context.Response.ContentType = "application/problem+json";

            var body503 = Authorization.SafeMultiSchemeAuthorizationResultHandler.BuildProblemDetailsJson(
                type: "urn:problem-type:security.denylist-unavailable",
                title: "Service Unavailable",
                status: StatusCodes.Status503ServiceUnavailable,
                detail: "Authentication infrastructure is temporarily unavailable.",
                instance: context.Request.Path.HasValue ? context.Request.Path.Value! : "/",
                code: Authorization.AuthorizationFailureConstants.ServiceUnavailable,
                traceId: context.TraceIdentifier);

            await context.Response.Body.WriteAsync(body503, context.RequestAborted).ConfigureAwait(false);
            return;
        }

        if (validationResult.IsFailure)
        {
            await WriteUnauthorizedAsync(context, "Invalid API Key").ConfigureAwait(false);
            return;
        }

        var apiKey = validationResult.Value;
        context.Items[HttpContextApiKeyItemKey] = apiKey;

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, apiKey.OwnerId),
            new(ClaimTypes.Name, apiKey.Name),
            new("api_key_id", apiKey.Id.Value)
        };

        if (apiKey.Scopes is not null)
        {
            foreach (var scope in apiKey.Scopes)
            {
                claims.Add(new("scope", scope));
            }
        }

        var identity = new ClaimsIdentity(claims, _options.AuthenticationScheme);
        context.User = new ClaimsPrincipal(identity);

        await _next(context).ConfigureAwait(false);
    }

    private async Task WriteUnauthorizedAsync(HttpContext context, string plainTextMessage)
    {
        context.Response.Headers["WWW-Authenticate"] = $"ApiKey realm=\"API\", header=\"{ApiKeyAuthenticationHandler.SanitizeHeaderToken(_options.HeaderName)}\"";
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;

        if (_options.UseProblemDetailsResponses)
        {
            context.Response.ContentType = "application/problem+json";
            var body401 = Authorization.SafeMultiSchemeAuthorizationResultHandler.BuildProblemDetailsJson(
                type: "urn:problem-type:security.invalid-api-key",
                title: "Unauthorized",
                status: StatusCodes.Status401Unauthorized,
                detail: "A valid active M2M API credential is required.",
                instance: context.Request.Path.HasValue ? context.Request.Path.Value! : "/",
                code: Authorization.AuthorizationFailureConstants.InvalidApiKey,
                traceId: context.TraceIdentifier);

            await context.Response.Body.WriteAsync(body401, context.RequestAborted).ConfigureAwait(false);
            return;
        }

        await context.Response.WriteAsync(plainTextMessage, context.RequestAborted).ConfigureAwait(false);
    }

    private bool IsCustomHeaderAllowedForPath(string? requestPath)
    {
        if (_options.AllowedHeaderPathPrefixes.Count == 0)
        {
            return true;
        }

        if (string.IsNullOrEmpty(requestPath))
        {
            return false;
        }

        for (int i = 0; i < _options.AllowedHeaderPathPrefixes.Count; i++)
        {
            var prefix = _options.AllowedHeaderPathPrefixes[i];
            if (!string.IsNullOrWhiteSpace(prefix) &&
                requestPath.StartsWith(prefix.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
