// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mediator;

using EricksonLopez.Result;

/// <summary>
/// Constructs typed failure responses (<typeparamref name="TResponse"/>) from a structured <see cref="Error"/> without runtime reflection.
/// </summary>
/// <typeparam name="TResponse">The Mediator response type.</typeparam>
public interface ISecurityFailureResultFactory<out TResponse>
{
    /// <summary>
    /// Creates a failed <typeparamref name="TResponse"/> wrapping <paramref name="failureError"/>.
    /// </summary>
    /// <param name="failureError">The authorization error.</param>
    /// <returns>The failed <typeparamref name="TResponse"/> instance.</returns>
    TResponse CreateFailure(Error failureError);
}
