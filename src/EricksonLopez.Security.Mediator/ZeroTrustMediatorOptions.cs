// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

/// <summary>
/// Configures fail-closed authorization behavior for <see cref="ZeroTrustAuthorizationBehavior{TRequest,TResponse}"/>.
/// </summary>
public sealed class ZeroTrustMediatorOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether unauthenticated internal background execution scopes
    /// (<see cref="IZeroTrustSecurityContext.IsBackgroundExecution"/> = <see langword="true"/>) are permitted to bypass
    /// interactive principal authentication when free of pre-authentication scope contamination.
    /// </summary>
    /// <value>
    /// <see langword="true"/> to permit confined unauthenticated background execution bypass; <see langword="false"/> to enforce fail-closed authentication.
    /// The default value is <see langword="false"/>.
    /// </value>
    public bool AllowBackgroundExecutionBypass { get; set; }
}
