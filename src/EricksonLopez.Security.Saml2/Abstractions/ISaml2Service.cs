// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Abstractions;

using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Saml2.Models;

/// <summary>
/// Defines the contract for orchestrating SAML 2.0 Web Browser Single Sign-On and Single Logout operations.
/// </summary>
public interface ISaml2Service
{

    /// <summary>
    /// Generates a signed or unsigned <see cref="Saml2AuthnRequest"/> XML message to initiate SP-initiated SSO.
    /// </summary>
    /// <param name="relayState">The optional opaque RelayState string.</param>
    /// <returns>A new <see cref="Saml2AuthnRequest"/> model.</returns>
    Saml2AuthnRequest CreateAuthnRequest(string? relayState = null);

    /// <summary>
    /// Processes an SP-initiated SAML 2.0 Response with strongly typed expected request ID correlation.
    /// </summary>
    /// <param name="samlResponseXml">The raw XML or Base64-encoded SAML Response string.</param>
    /// <param name="expectedInResponseTo">The strongly typed expected request ID.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a
    /// <see cref="Result{TValue}"/> with the authenticated <see cref="Saml2AuthenticationResult"/> on success,
    /// or a security <see cref="Error"/> on failure.
    /// </returns>
    Task<Result<Saml2AuthenticationResult>> ProcessSpInitiatedResponseAsync(
        string samlResponseXml,
        Saml2RequestId expectedInResponseTo,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Processes an IdP-initiated SAML 2.0 Response (unsolicited response without <c>InResponseTo</c>).
    /// </summary>
    /// <remarks>
    /// IdP-initiated SSO is inherently less secure than SP-initiated SSO because there is no request correlation.
    /// Implementations must enforce assertion ID replay protection to prevent assertion reuse attacks.
    /// <see cref="Saml2Options.AllowIdpInitiatedSso"/> must be set to <see langword="true"/> to enable this flow.
    /// </remarks>
    /// <param name="samlResponseXml">The raw XML or Base64-encoded SAML Response string from the IdP.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a
    /// <see cref="Result{TValue}"/> with the authenticated <see cref="Saml2AuthenticationResult"/> on success,
    /// or a security <see cref="Error"/> on failure.
    /// </returns>
    Task<Result<Saml2AuthenticationResult>> ProcessIdpInitiatedResponseAsync(
        string samlResponseXml,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates a <c>&lt;samlp:LogoutRequest&gt;</c> XML message to initiate SP-initiated Single Logout.
    /// </summary>
    /// <param name="nameId">The NameID of the principal whose session should be terminated.</param>
    /// <param name="sessionIndex">The optional SessionIndex from the original assertion's AuthnStatement.</param>
    /// <param name="relayState">The optional opaque RelayState string.</param>
    /// <returns>A new <see cref="Saml2LogoutRequest"/> model.</returns>
    Saml2LogoutRequest CreateLogoutRequest(
        Saml2NameId nameId,
        string? sessionIndex = null,
        string? relayState = null);

    /// <summary>
    /// Validates an incoming IdP-initiated <c>&lt;samlp:LogoutRequest&gt;</c> message.
    /// Verifies XMLDSig signature, XSW invariants, issuer, destination, timestamps, and replay protection.
    /// </summary>
    /// <param name="samlLogoutRequestXml">The raw XML or Base64-encoded LogoutRequest string from the IdP.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a
    /// <see cref="Result{TValue}"/> with the validated <see cref="Saml2LogoutRequest"/> on success,
    /// or a security <see cref="Error"/> on failure.
    /// </returns>
    Task<Result<Saml2LogoutRequest>> ProcessLogoutRequestAsync(
        string samlLogoutRequestXml,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(Result<Saml2LogoutRequest>.Failure(
            SecurityError.SecurityPolicyViolation(
                "SAML.SLO",
                "IdP-initiated Single Logout request processing is not supported by this implementation.")));

    /// <summary>
    /// Validates an incoming <c>&lt;samlp:LogoutResponse&gt;</c> from the Identity Provider.
    /// Verifies signature, status code, destination, and <c>InResponseTo</c> correlation.
    /// </summary>
    /// <param name="samlLogoutResponseXml">The raw XML or Base64-encoded LogoutResponse string.</param>
    /// <param name="expectedInResponseTo">The ID of the <see cref="Saml2LogoutRequest"/> this is a response to.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a
    /// <see cref="Result{TValue}"/> with the parsed <see cref="Saml2LogoutResponse"/> on success,
    /// or a security <see cref="Error"/> on failure.
    /// </returns>
    Task<Result<Saml2LogoutResponse>> ProcessLogoutResponseAsync(
        string samlLogoutResponseXml,
        string expectedInResponseTo,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates a <c>&lt;samlp:LogoutResponse&gt;</c> XML message in response to an IdP-initiated
    /// <c>&lt;samlp:LogoutRequest&gt;</c> (for SP-side SLO response).
    /// </summary>
    /// <param name="inResponseTo">The ID of the incoming IdP LogoutRequest.</param>
    /// <param name="destination">The IdP's SLO response URL.</param>
    /// <param name="success">A value indicating whether the SP successfully terminated the local session.</param>
    /// <returns>A <see cref="Saml2LogoutResponse"/> model containing the SP's SLO response XML.</returns>
    Saml2LogoutResponse CreateLogoutResponse(
        string inResponseTo,
        string destination,
        bool success = true);

    /// <summary>
    /// Generates an SP Metadata XML document that describes the Service Provider endpoints,
    /// capabilities, and certificates to federate with Identity Providers.
    /// </summary>
    /// <returns>
    /// A well-formed <c>&lt;md:EntityDescriptor&gt;</c> XML string compliant with the
    /// SAML 2.0 Metadata Specification (saml-metadata-2.0-os).
    /// </returns>
    string GenerateSpMetadata();
}
