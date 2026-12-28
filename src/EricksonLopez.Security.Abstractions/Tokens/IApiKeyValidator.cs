// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System.Net;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Defines contracts for validating presented API keys against persistent storage using constant-time comparison and active status checks.
/// </summary>
public interface IApiKeyValidator
{
    /// <summary>
    /// Validates an incoming plaintext API key against the registered API key store.
    /// </summary>
    /// <param name="plaintextApiKey">The presented plaintext API key string to validate.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{T}"/> with the validated <see cref="ApiKey"/> on success, or a failure error.
    /// </returns>
    ValueTask<Result<ApiKey>> ValidateApiKeyAsync(
        string plaintextApiKey,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Validates an incoming plaintext API key and client network IP address against the registered API key store and optional CIDR allowlists.
    /// </summary>
    /// <param name="plaintextApiKey">The presented plaintext API key string to validate.</param>
    /// <param name="clientIpAddress">The resolved client IP address, or <see langword="null"/> when unavailable.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{T}"/> with the validated <see cref="ApiKey"/> on success, or a failure error.
    /// </returns>
    async ValueTask<Result<ApiKey>> ValidateApiKeyAsync(
        string plaintextApiKey,
        IPAddress? clientIpAddress,
        CancellationToken cancellationToken = default)
    {
        var result = await ValidateApiKeyAsync(plaintextApiKey, cancellationToken).ConfigureAwait(false);
        if (result.IsFailure)
        {
            return result;
        }

        var apiKey = result.Value;
        if (apiKey.AllowedCidrs is { Count: > 0 })
        {
            if (clientIpAddress is null)
            {
                return SecurityError.ClientIpRejected();
            }

            if (!apiKey.IsClientIpAllowed(clientIpAddress))
            {
                return SecurityError.ClientIpNotAllowed();
            }
        }

        return result;
    }
}
