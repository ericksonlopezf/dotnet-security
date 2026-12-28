// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Authorization;

using System;

/// <summary>
/// Configures RFC 7807 ProblemDetails formatting and fail-closed <c>503 Service Unavailable</c> headers
/// for <see cref="SafeMultiSchemeAuthorizationResultHandler"/>.
/// </summary>
public sealed class SafeAuthorizationResultHandlerOptions
{
    /// <summary>
    /// Gets or sets the <c>Retry-After</c> header value (in seconds) returned on fail-closed <c>503 Service Unavailable</c> responses.
    /// </summary>
    /// <value>A positive duration in seconds (values less than or equal to zero fall back to <c>5</c>). The default value is <c>5</c> seconds.</value>
    public int RetryAfterSeconds { get; set; } = 5;

    /// <summary>
    /// Gets or sets the RFC 7807 <c>type</c> URI prefix prepended to kebab-cased authorization failure codes.
    /// </summary>
    /// <value>The problem-type URI prefix. The default value is <c>"urn:problem-type:security."</c>.</value>
    public string ProblemTypePrefix { get; set; } = "urn:problem-type:security.";

    /// <summary>
    /// Gets or sets an optional custom resolver mapping a machine-readable failure code to a human-readable detail message.
    /// </summary>
    /// <value>A mapping function receiving the failure code and returning an optional detail string, or <see langword="null"/> to use built-in messages. The default value is <see langword="null"/>.</value>
    public Func<string, string?>? CustomDetailResolver { get; set; }
}
