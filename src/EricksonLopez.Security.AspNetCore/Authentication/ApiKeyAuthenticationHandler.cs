// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authentication;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Tokens;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides a native ASP.NET Core <see cref="AuthenticationHandler{TOptions}"/> for API Keys,
/// enforcing duplicate-header rejection and client IP CIDR allowlists.
/// </summary>
public sealed class ApiKeyAuthenticationHandler : AuthenticationHandler<ApiKeyAuthenticationOptions>
{
    private readonly IApiKeyValidator _validator;

    /// <summary>
    /// Specifies the <see cref="Microsoft.AspNetCore.Http.HttpContext.Items"/> key that stores the authenticated API key entity.
    /// </summary>
    public const string HttpContextApiKeyItemKey = "EricksonLopez.Security.ApiKey";

    /// <summary>
    /// Initializes a new instance of the <see cref="ApiKeyAuthenticationHandler"/> class.
    /// </summary>
    /// <param name="options">The monitor for the options instance.</param>
    /// <param name="logger">The factory used to create loggers.</param>
    /// <param name="encoder">The URL encoder.</param>
    /// <param name="validator">The API key validator service.</param>
    /// <exception cref="ArgumentNullException"><paramref name="validator"/> is <see langword="null"/>.</exception>
    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<ApiKeyAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IApiKeyValidator validator)
        : base(options, logger, encoder)
    {
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
    }

    /// <inheritdoc />
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? presentedKey = null;

        if (!string.IsNullOrEmpty(Options.HeaderName) &&
            IsCustomHeaderAllowedForPath(Request.Path.Value) &&
            Request.Headers.TryGetValue(Options.HeaderName, out var headerValues) &&
            headerValues.Count > 0)
        {
            if (headerValues.Count != 1)
            {
                return AuthenticateResult.Fail("Multiple API key headers are not permitted.");
            }

            presentedKey = headerValues[0];
        }

        if (string.IsNullOrEmpty(presentedKey) &&
            Request.Headers.TryGetValue("Authorization", out var authHeaderValues) &&
            authHeaderValues.Count > 0)
        {
            if (authHeaderValues.Count != 1)
            {
                for (int i = 0; i < authHeaderValues.Count; i++)
                {
                    var candidate = authHeaderValues[i];
                    if (candidate is not null && candidate.TrimStart().StartsWith("ApiKey ", StringComparison.OrdinalIgnoreCase))
                    {
                        return AuthenticateResult.Fail("Multiple Authorization headers are not permitted.");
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
            if (Options.RequireApiKey)
            {
                return AuthenticateResult.Fail("API key is required.");
            }

            return AuthenticateResult.NoResult();
        }

        EricksonLopez.Result.Result<EricksonLopez.Security.Abstractions.Primitives.ApiKey> validationResult;
        try
        {
            validationResult = await _validator.ValidateApiKeyAsync(
                presentedKey,
                Context.Connection.RemoteIpAddress,
                Context.RequestAborted).ConfigureAwait(false);
        }
        catch (TokenRevocationStoreUnavailableException ex)
        {
            Context.Items[Authorization.AuthorizationFailureConstants.InfrastructureUnavailableItemKey] = true;
            return AuthenticateResult.Fail(ex);
        }

        if (validationResult.IsFailure)
        {
            return AuthenticateResult.Fail("Invalid API Key");
        }

        var apiKey = validationResult.Value;
        Context.Items[HttpContextApiKeyItemKey] = apiKey;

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
                claims.Add(new Claim("scope", scope));
            }
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        return AuthenticateResult.Success(ticket);
    }

    /// <inheritdoc />
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (Response.HasStarted)
        {
            return;
        }

        if (Context.Items.ContainsKey(Authorization.AuthorizationFailureConstants.InfrastructureUnavailableItemKey))
        {
            int retryAfter = Options.RetryAfterSeconds > 0 ? Options.RetryAfterSeconds : 5;
            Response.StatusCode = Microsoft.AspNetCore.Http.StatusCodes.Status503ServiceUnavailable;
            Response.Headers["Retry-After"] = retryAfter.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Response.ContentType = "application/problem+json";

            var body503 = Authorization.SafeMultiSchemeAuthorizationResultHandler.BuildProblemDetailsJson(
                type: "urn:problem-type:security.denylist-unavailable",
                title: "Service Unavailable",
                status: Microsoft.AspNetCore.Http.StatusCodes.Status503ServiceUnavailable,
                detail: "Authentication infrastructure is temporarily unavailable.",
                instance: Request.Path.HasValue ? Request.Path.Value! : "/",
                code: Authorization.AuthorizationFailureConstants.ServiceUnavailable,
                traceId: Context.TraceIdentifier);

            await Response.Body.WriteAsync(body503, Context.RequestAborted).ConfigureAwait(false);
            return;
        }

        Response.Headers["WWW-Authenticate"] = $"ApiKey realm=\"API\", header=\"{SanitizeHeaderToken(Options.HeaderName)}\"";

        if (Options.UseProblemDetailsResponses)
        {
            Response.StatusCode = Microsoft.AspNetCore.Http.StatusCodes.Status401Unauthorized;
            Response.ContentType = "application/problem+json";

            var body401 = Authorization.SafeMultiSchemeAuthorizationResultHandler.BuildProblemDetailsJson(
                type: "urn:problem-type:security.invalid-api-key",
                title: "Unauthorized",
                status: Microsoft.AspNetCore.Http.StatusCodes.Status401Unauthorized,
                detail: "A valid active M2M API credential is required.",
                instance: Request.Path.HasValue ? Request.Path.Value! : "/",
                code: Authorization.AuthorizationFailureConstants.InvalidApiKey,
                traceId: Context.TraceIdentifier);

            await Response.Body.WriteAsync(body401, Context.RequestAborted).ConfigureAwait(false);
            return;
        }

        await base.HandleChallengeAsync(properties).ConfigureAwait(false);
    }

    internal static string SanitizeHeaderToken(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        return raw.Replace("\"", string.Empty, StringComparison.Ordinal)
                  .Replace("\r", string.Empty, StringComparison.Ordinal)
                  .Replace("\n", string.Empty, StringComparison.Ordinal)
                  .Replace("\0", string.Empty, StringComparison.Ordinal);
    }

    private bool IsCustomHeaderAllowedForPath(string? requestPath)
    {
        if (Options.AllowedHeaderPathPrefixes.Count == 0)
        {
            return true;
        }

        if (string.IsNullOrEmpty(requestPath))
        {
            return false;
        }

        for (int i = 0; i < Options.AllowedHeaderPathPrefixes.Count; i++)
        {
            var prefix = Options.AllowedHeaderPathPrefixes[i];
            if (!string.IsNullOrWhiteSpace(prefix) &&
                requestPath.StartsWith(prefix.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
