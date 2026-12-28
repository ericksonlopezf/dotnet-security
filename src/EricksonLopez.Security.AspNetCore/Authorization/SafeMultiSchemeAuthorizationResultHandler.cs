// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;
using System.Buffers;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides a hardened, Native AOT-compatible <see cref="IAuthorizationMiddlewareResultHandler"/> that:
/// <list type="number">
///   <item><description>Enforces fail-closed HTTP <c>503 Service Unavailable</c> with <c>Retry-After</c> when revocation or authorization stores are unreachable.</description></item>
///   <item><description>Emits structured RFC 7807 <c>application/problem+json</c> <c>403 Forbidden</c> payloads with deterministic machine-readable failure codes.</description></item>
///   <item><description>Guards multi-scheme <c>ChallengeAsync</c> loops with <c>!context.Response.HasStarted</c> so secondary schemes never crash after a primary scheme writes a challenge body.</description></item>
/// </list>
/// </summary>
public sealed class SafeMultiSchemeAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _defaultHandler = new();
    private readonly SafeAuthorizationResultHandlerOptions _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="SafeMultiSchemeAuthorizationResultHandler"/> class.
    /// </summary>
    /// <param name="options">Optional configuration options.</param>
    public SafeMultiSchemeAuthorizationResultHandler(IOptions<SafeAuthorizationResultHandlerOptions>? options = null)
    {
        _options = options?.Value ?? new SafeAuthorizationResultHandlerOptions();
    }

    /// <inheritdoc />
    public async Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(authorizeResult);

        if (context.Items.ContainsKey(AuthorizationFailureConstants.InfrastructureUnavailableItemKey))
        {
            if (!context.Response.HasStarted)
            {
                int retrySeconds = _options.RetryAfterSeconds > 0 ? _options.RetryAfterSeconds : 5;
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                context.Response.Headers["Retry-After"] = retrySeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
                context.Response.ContentType = "application/problem+json";

                var payload503 = BuildProblemDetailsJson(
                    type: string.Concat(_options.ProblemTypePrefix, "denylist-unavailable"),
                    title: "Service Unavailable",
                    status: StatusCodes.Status503ServiceUnavailable,
                    detail: "Authentication verification infrastructure is temporarily unavailable.",
                    instance: context.Request.Path.HasValue ? context.Request.Path.Value! : "/",
                    code: AuthorizationFailureConstants.ServiceUnavailable,
                    traceId: context.TraceIdentifier);

                await context.Response.Body.WriteAsync(payload503, context.RequestAborted).ConfigureAwait(false);
            }

            return;
        }

        if (authorizeResult.Succeeded)
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (authorizeResult.Forbidden)
        {
            if (context.Response.HasStarted)
            {
                return;
            }

            var code = ResolveForbiddenCode(context, authorizeResult);
            var detail = _options.CustomDetailResolver?.Invoke(code) ?? ResolveDefaultDetail(code);
            var kebabCode = code.ToLowerInvariant().Replace('_', '-');

            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/problem+json";

            var payload403 = BuildProblemDetailsJson(
                type: string.Concat(_options.ProblemTypePrefix, kebabCode),
                title: "Forbidden",
                status: StatusCodes.Status403Forbidden,
                detail: detail,
                instance: context.Request.Path.HasValue ? context.Request.Path.Value! : "/",
                code: code,
                traceId: context.TraceIdentifier);

            await context.Response.Body.WriteAsync(payload403, context.RequestAborted).ConfigureAwait(false);
            return;
        }

        if (context.Response.HasStarted)
        {
            return;
        }

        if (authorizeResult.Challenged && policy.AuthenticationSchemes.Count > 1)
        {
            foreach (var scheme in policy.AuthenticationSchemes)
            {
                if (context.Response.HasStarted)
                {
                    break;
                }

                await context.ChallengeAsync(scheme).ConfigureAwait(false);
            }

            return;
        }

        await _defaultHandler.HandleAsync(next, context, policy, authorizeResult).ConfigureAwait(false);
    }

    private static string ResolveForbiddenCode(HttpContext context, PolicyAuthorizationResult authorizeResult)
    {
        if (context.Items.TryGetValue(AuthorizationFailureConstants.FailureCodeItemKey, out var raw) &&
            raw is string itemCode &&
            !string.IsNullOrWhiteSpace(itemCode))
        {
            return itemCode;
        }

        var failedRequirements = authorizeResult.AuthorizationFailure?.FailedRequirements;
        if (failedRequirements is not null)
        {
            if (failedRequirements.OfType<AssuranceLevelRequirement>().Any())
            {
                return AuthorizationFailureConstants.StepUpMfaRequired;
            }

            if (failedRequirements.OfType<TokenUseRequirement>().Any())
            {
                return AuthorizationFailureConstants.InvalidTokenScope;
            }

            if (failedRequirements.OfType<SecurityPlaneRequirement>().Any())
            {
                return AuthorizationFailureConstants.SecurityPlaneForbidden;
            }
        }

        return AuthorizationFailureConstants.PermissionRevoked;
    }

    private static string ResolveDefaultDetail(string code) => code switch
    {
        AuthorizationFailureConstants.StepUpMfaRequired => "Elevated multi-factor assurance (AAL2) is required to perform this operation.",
        AuthorizationFailureConstants.InvalidTokenScope => "The presented security token scope is not authorized for this endpoint.",
        AuthorizationFailureConstants.ImpersonationForbidden => "This operation is prohibited during a delegated support impersonation session.",
        AuthorizationFailureConstants.SecurityPlaneForbidden => "The authenticated principal security plane is prohibited from accessing this resource.",
        AuthorizationFailureConstants.TenantContextMissing => "Mandatory tenant or organization context claims are missing from the security token.",
        AuthorizationFailureConstants.ControlPlaneContaminated => "Control-plane security tokens cannot carry tenant or organization scope claims.",
        AuthorizationFailureConstants.MembershipSuspended => "Your user account or tenant membership is suspended or revoked.",
        AuthorizationFailureConstants.TenantSuspended => "The active tenant or organization context is suspended or inactive.",
        _ => "You do not hold the required permissions for this operation."
    };

    internal static byte[] BuildProblemDetailsJson(
        string type,
        string title,
        int status,
        string detail,
        string instance,
        string code,
        string traceId)
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("type", type);
            writer.WriteString("title", title);
            writer.WriteNumber("status", status);
            writer.WriteString("detail", detail);
            writer.WriteString("instance", instance);
            writer.WriteString("code", code);
            writer.WriteString("traceId", traceId);
            writer.WriteStartObject("extensions");
            writer.WriteString("code", code);
            writer.WriteString("traceId", traceId);
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }
}
