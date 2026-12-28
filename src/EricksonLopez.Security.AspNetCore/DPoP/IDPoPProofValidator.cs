// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.DPoP;

using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines a Native AOT-safe, zero-reflection validator for RFC 9449 Demonstrating Proof-of-Possession (DPoP) proofs.
/// </summary>
public interface IDPoPProofValidator
{
    /// <summary>
    /// Validates an RFC 9449 DPoP proof JWT, enforcing header constraints, private-key JWK rejection,
    /// pre-verification RFC 7638 <c>jkt</c> constant-time binding, asymmetric signature verification,
    /// <c>htm</c> and full <c>htu</c> URI matching, <c>iat</c> freshness, <c>ath</c> access-token binding, and atomic <c>jti</c> anti-replay.
    /// </summary>
    /// <param name="request">The DPoP proof validation request parameters.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the <see cref="DPoPProofValidationResult"/> describing the validation outcome.
    /// </returns>
    ValueTask<DPoPProofValidationResult> ValidateAsync(
        DPoPProofValidationRequest request,
        CancellationToken cancellationToken = default);
}
