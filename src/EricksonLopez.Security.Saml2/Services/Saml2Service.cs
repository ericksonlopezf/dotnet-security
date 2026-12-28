// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.Enums;
using EricksonLopez.Security.Saml2.Models;
using EricksonLopez.Security.Saml2.Xsw;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Result = global::EricksonLopez.Result.Result;

/// <summary>
/// Provides SAML 2.0 Web Browser Single Sign-On and Single Logout operations, message generation, and cryptographic verification.
/// </summary>
public sealed class Saml2Service : ISaml2Service
{
    private const string Saml2AssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string Saml2ProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string XmlDSigNamespace = "http://www.w3.org/2000/09/xmldsig#";
    private const string Saml2SuccessStatusUri = "urn:oasis:names:tc:SAML:2.0:status:Success";
    private const string Saml2BearerConfirmationUri = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    private readonly Saml2Options _options;
    private readonly ISaml2XswValidator _xswValidator;
    private readonly ISaml2SignatureValidator _signatureValidator;
    private readonly ISaml2AssertionDecryptor _assertionDecryptor;
    private readonly ISaml2ClaimsMapper _claimsMapper;
    private readonly ILogger<Saml2Service> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly ISaml2ReplayCache _replayCache;
    private int _maxReplayCacheCapacity = 50_000;

    /// <summary>
    /// Initializes a new instance of the <see cref="Saml2Service"/> class with required security validators and configuration.
    /// </summary>
    /// <param name="options">The configured SAML 2.0 options.</param>
    /// <param name="xswValidator">The XML Signature Wrapping (XSW) validator.</param>
    /// <param name="signatureValidator">The SAML signature validator.</param>
    /// <param name="assertionDecryptor">The encrypted assertion decryptor.</param>
    /// <param name="claimsMapper">The SAML attribute to claims mapper.</param>
    /// <param name="logger">The optional logger instance.</param>
    /// <param name="timeProvider">The optional time provider instance.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="options"/> (or its <see cref="IOptions{TOptions}.Value"/>), <paramref name="xswValidator"/>,
    /// <paramref name="signatureValidator"/>, <paramref name="assertionDecryptor"/>, or <paramref name="claimsMapper"/> is <see langword="null"/>.
    /// </exception>
    public Saml2Service(
        IOptions<Saml2Options> options,
        ISaml2XswValidator xswValidator,
        ISaml2SignatureValidator signatureValidator,
        ISaml2AssertionDecryptor assertionDecryptor,
        ISaml2ClaimsMapper claimsMapper,
        ILogger<Saml2Service>? logger = null,
        TimeProvider? timeProvider = null)
        : this(options, xswValidator, signatureValidator, assertionDecryptor, claimsMapper, replayCache: null, logger, timeProvider)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Saml2Service"/> class with an explicit replay cache.
    /// </summary>
    /// <param name="options">The configured SAML 2.0 options.</param>
    /// <param name="xswValidator">The XML Signature Wrapping (XSW) validator.</param>
    /// <param name="signatureValidator">The SAML signature validator.</param>
    /// <param name="assertionDecryptor">The encrypted assertion decryptor.</param>
    /// <param name="claimsMapper">The SAML attribute to claims mapper.</param>
    /// <param name="replayCache">The optional SAML assertion and request replay cache.</param>
    /// <param name="logger">The optional logger instance.</param>
    /// <param name="timeProvider">The optional time provider instance.</param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="options"/> (or its <see cref="IOptions{TOptions}.Value"/>), <paramref name="xswValidator"/>,
    /// <paramref name="signatureValidator"/>, <paramref name="assertionDecryptor"/>, or <paramref name="claimsMapper"/> is <see langword="null"/>.
    /// </exception>
    public Saml2Service(
        IOptions<Saml2Options> options,
        ISaml2XswValidator xswValidator,
        ISaml2SignatureValidator signatureValidator,
        ISaml2AssertionDecryptor assertionDecryptor,
        ISaml2ClaimsMapper claimsMapper,
        ISaml2ReplayCache? replayCache,
        ILogger<Saml2Service>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _xswValidator = xswValidator ?? throw new ArgumentNullException(nameof(xswValidator));
        _signatureValidator = signatureValidator ?? throw new ArgumentNullException(nameof(signatureValidator));
        _assertionDecryptor = assertionDecryptor ?? throw new ArgumentNullException(nameof(assertionDecryptor));
        _claimsMapper = claimsMapper ?? throw new ArgumentNullException(nameof(claimsMapper));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayCache = replayCache ?? new InMemorySaml2ReplayCache(_timeProvider);
        _logger = logger ?? NullLogger<Saml2Service>.Instance;
    }

    internal int MaxReplayCacheCapacity
    {
        get => _replayCache is InMemorySaml2ReplayCache inMem ? inMem.MaxCapacity : _maxReplayCacheCapacity;
        set
        {
            _maxReplayCacheCapacity = value;
            if (_replayCache is InMemorySaml2ReplayCache inMem)
            {
                inMem.MaxCapacity = value;
            }
        }
    }

    /// <inheritdoc />
    public Saml2AuthnRequest CreateAuthnRequest(string? relayState = null)
    {
        var id = Saml2RequestId.Create().Value;
        var issueInstant = _timeProvider.GetUtcNow();
        var destination = _options.IdpSingleSignOnUrl;
        var acsUrl = _options.AssertionConsumerServiceUrl;
        var issuer = _options.SpEntityId;

        var nameIdFormatUri = ToAuthnRequestNameIdFormatUrn(_options.DefaultNameIdFormat);

        var doc = new XmlDocument { XmlResolver = null };
        var authnRequestElem = doc.CreateElement("samlp", "AuthnRequest", Saml2ProtocolNamespace);
        authnRequestElem.SetAttribute("ID", id);
        authnRequestElem.SetAttribute("Version", "2.0");
        authnRequestElem.SetAttribute("IssueInstant", issueInstant.ToString("o"));
        authnRequestElem.SetAttribute("Destination", destination);
        authnRequestElem.SetAttribute("AssertionConsumerServiceURL", acsUrl);
        authnRequestElem.SetAttribute("ProtocolBinding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");

        var issuerElem = doc.CreateElement("saml", "Issuer", Saml2AssertionNamespace);
        issuerElem.InnerText = issuer;
        authnRequestElem.AppendChild(issuerElem);

        var nameIdPolicyElem = doc.CreateElement("samlp", "NameIDPolicy", Saml2ProtocolNamespace);
        nameIdPolicyElem.SetAttribute("Format", nameIdFormatUri);
        nameIdPolicyElem.SetAttribute("AllowCreate", "true");
        authnRequestElem.AppendChild(nameIdPolicyElem);

        doc.AppendChild(authnRequestElem);

        if (_options.SignAuthnRequests && _options.SpSigningCertificate is not null)
        {
            _signatureValidator.SignElement(authnRequestElem, _options.SpSigningCertificate);
        }

        return new Saml2AuthnRequest(
            id: id,
            issuer: issuer,
            issueInstant: issueInstant,
            destination: destination,
            assertionConsumerServiceUrl: acsUrl,
            rawXml: doc.OuterXml,
            protocolBinding: _options.AuthnRequestBinding,
            nameIdFormat: _options.DefaultNameIdFormat,
            relayState: relayState);
    }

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
    /// <exception cref="ArgumentException">
    /// <paramref name="samlResponseXml"/> or <see cref="Saml2RequestId.Value"/> of <paramref name="expectedInResponseTo"/> is <see langword="null"/>, empty, or whitespace.
    /// </exception>
    public async Task<Result<Saml2AuthenticationResult>> ProcessSpInitiatedResponseAsync(
        string samlResponseXml,
        Saml2RequestId expectedInResponseTo,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedInResponseTo.Value);

        return await ProcessResponseCoreAsync(
            samlResponseXml,
            expectedInResponseTo.Value,
            isIdpInitiated: false,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Processes an IdP-initiated SAML 2.0 Response (unsolicited response without <c>InResponseTo</c>).
    /// </summary>
    /// <param name="samlResponseXml">The raw XML or Base64-encoded SAML Response string from the IdP.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a
    /// <see cref="Result{TValue}"/> with the authenticated <see cref="Saml2AuthenticationResult"/> on success,
    /// or a security <see cref="Error"/> on failure.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// <see cref="Saml2Options.AllowIdpInitiatedSso"/> is <see langword="true"/> and <paramref name="samlResponseXml"/> is <see langword="null"/>, empty, or whitespace.
    /// </exception>
    public async Task<Result<Saml2AuthenticationResult>> ProcessIdpInitiatedResponseAsync(
        string samlResponseXml,
        CancellationToken cancellationToken = default)
    {
        if (!_options.AllowIdpInitiatedSso)
        {
            return Result<Saml2AuthenticationResult>.Failure(
                SecurityError.SecurityPolicyViolation(
                    "SAML.IdpInitiated",
                    "IdP-initiated SSO is disabled by configuration policy."));
        }

        return await ProcessResponseCoreAsync(
            samlResponseXml,
            expectedInResponseTo: null,
            isIdpInitiated: true,
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<Result<Saml2AuthenticationResult>> ProcessResponseCoreAsync(
        string samlResponseXml,
        string? expectedInResponseTo,
        bool isIdpInitiated,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(samlResponseXml);
        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            // 1. Decode Base64 if needed and load XML securely
            var rawXml = DecodeXmlPayload(samlResponseXml);
            var doc = CreateSecureXmlDocument(rawXml);
            var root = doc.DocumentElement!;

            if (!string.Equals(root.LocalName, "Response", StringComparison.Ordinal) ||
                !string.Equals(root.NamespaceURI, Saml2ProtocolNamespace, StringComparison.Ordinal))
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.InvalidToken("SAML SSO payload root element must be <samlp:Response>."));
            }

            var nsMgr = new XmlNamespaceManager(doc.NameTable);
            nsMgr.AddNamespace("samlp", Saml2ProtocolNamespace);
            nsMgr.AddNamespace("saml", Saml2AssertionNamespace);

            // 2. Check direct Top-Level Response Status (./samlp:Status/samlp:StatusCode/@Value)
            var statusElem = FindDirectChildElement(root, "Status", Saml2ProtocolNamespace);
            var statusCodeElem = statusElem is null ? null : FindDirectChildElement(statusElem, "StatusCode", Saml2ProtocolNamespace);
            var statusCodeUri = statusCodeElem?.GetAttribute("Value") ?? string.Empty;

            if (!string.Equals(statusCodeUri, Saml2SuccessStatusUri, StringComparison.Ordinal))
            {
                var statusMessage = statusElem is null
                    ? null
                    : FindDirectChildElement(statusElem, "StatusMessage", Saml2ProtocolNamespace)?.InnerText;
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.SecurityPolicyViolation("SAML.Status", $"SAML IdP returned error status: '{statusCodeUri}'. Message: {statusMessage}"));
            }

            // 3. InResponseTo correlation on Response
            var inResponseTo = root.GetAttribute("InResponseTo");
            if (isIdpInitiated)
            {
                if (!string.IsNullOrEmpty(inResponseTo))
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.IdpInitiated",
                            "Unexpected InResponseTo attribute in IdP-initiated response. Use ProcessSpInitiatedResponseAsync for SP-initiated flows."));
                }
            }
            else if (!string.Equals(inResponseTo, expectedInResponseTo, StringComparison.Ordinal))
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.InResponseTo",
                        $"InResponseTo mismatch: expected '{expectedInResponseTo}', got '{inResponseTo}'."));
            }

            // 4. Validate Response Destination (mandatory when present, on HTTP-POST binding, or when signed messages are required)
            bool destinationRequired = root.HasAttribute("Destination") ||
                                       _options.AuthnRequestBinding == Saml2Binding.HttpPost ||
                                       _options.RequireSignedMessages;
            if (destinationRequired && !string.IsNullOrEmpty(_options.AssertionConsumerServiceUrl))
            {
                var destination = root.GetAttribute("Destination");
                if (string.IsNullOrEmpty(destination) ||
                    !string.Equals(destination, _options.AssertionConsumerServiceUrl, StringComparison.Ordinal))
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.Destination",
                            $"Destination mismatch: expected '{_options.AssertionConsumerServiceUrl}', got '{destination}'."));
                }
            }

            // 5. Validate Response Issuer (direct child, comment-free, exact Ordinal comparison)
            var responseIssuerElem = FindDirectChildElement(root, "Issuer", Saml2AssertionNamespace);
            if (responseIssuerElem is not null)
            {
                if (!TryExtractCommentFreeText(responseIssuerElem, out var responseIssuerText))
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.CommentInjection",
                            "XML comment or mixed element content detected inside Response <saml:Issuer>."));
                }

                var responseIssuer = responseIssuerText.Trim();
                if (!string.IsNullOrEmpty(_options.IdpEntityId) &&
                    !string.IsNullOrEmpty(responseIssuer) &&
                    !string.Equals(responseIssuer, _options.IdpEntityId, StringComparison.Ordinal))
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.Issuer",
                            $"Response issuer mismatch: expected '{_options.IdpEntityId}', got '{responseIssuer}'."));
                }
            }

            // 6. Pre-decryption XSW validation (single assertion/encrypted-assertion, global case-insensitive ID uniqueness)
            var outerIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var strictOuterXsw = Saml2XswValidator.ValidateAndExtractAssertionCore(doc, disallowedOuterIds: null, collectedIds: outerIds);
            if (strictOuterXsw.IsFailure)
            {
                return Result<Saml2AuthenticationResult>.Failure(strictOuterXsw.Error);
            }

            var assertionExtractResult = _xswValidator.ValidateAndExtractAssertion(doc);
            if (assertionExtractResult.IsFailure)
            {
                return Result<Saml2AuthenticationResult>.Failure(assertionExtractResult.Error);
            }

            var assertionElement = assertionExtractResult.Value;

            // 7. SEC-082: Verify outer <samlp:Response> signature BEFORE decrypting any <EncryptedAssertion>
            bool outerResponseSigned = false;
            if (HasDirectSignature(root))
            {
                if (_options.IdpSigningCertificate is null)
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.InvalidKey("Signature verification required but IdpSigningCertificate is not configured."));
                }

                var responseSigResult = _signatureValidator.VerifySignature(root, _options.IdpSigningCertificate);
                if (responseSigResult.IsFailure)
                {
                    return Result<Saml2AuthenticationResult>.Failure(responseSigResult.Error);
                }

                outerResponseSigned = true;
            }

            // 8. Decrypt <EncryptedAssertion> (with outerResponseSigned context) and re-run XSW validation post-decryption
            if (string.Equals(assertionElement.LocalName, "EncryptedAssertion", StringComparison.Ordinal))
            {
                if (_options.SpDecryptionCertificate is null)
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.InvalidKey("Received EncryptedAssertion but no SpDecryptionCertificate configured."));
                }

                if (_options.RequireSignedMessages && _options.IdpSigningCertificate is null)
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.InvalidKey("Signature verification required but IdpSigningCertificate is not configured."));
                }

                var decryptResult = _assertionDecryptor.DecryptAssertion(
                    assertionElement,
                    _options.SpDecryptionCertificate,
                    outerResponseSigned);
                if (decryptResult.IsFailure)
                {
                    return Result<Saml2AuthenticationResult>.Failure(decryptResult.Error);
                }

                var decryptedDoc = decryptResult.Value.OwnerDocument!;
                var postDecryptStrictXsw = Saml2XswValidator.ValidateAndExtractAssertionCore(decryptedDoc, disallowedOuterIds: outerIds);
                if (postDecryptStrictXsw.IsFailure)
                {
                    return Result<Saml2AuthenticationResult>.Failure(postDecryptStrictXsw.Error);
                }

                var postDecryptXsw = _xswValidator.ValidateAndExtractAssertion(decryptedDoc);
                if (postDecryptXsw.IsFailure)
                {
                    return Result<Saml2AuthenticationResult>.Failure(postDecryptXsw.Error);
                }

                if (!string.Equals(postDecryptXsw.Value.LocalName, "Assertion", StringComparison.Ordinal) ||
                    !string.Equals(postDecryptXsw.Value.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.SecurityPolicyViolation("SAML.XSW", "Decrypted SAML payload must be a single <saml:Assertion> element."));
                }

                assertionElement = postDecryptXsw.Value;
            }

            // 9. Verify inner <saml:Assertion> signature (if present) and enforce RequireSignedMessages
            bool innerAssertionSigned = false;
            if (HasDirectSignature(assertionElement))
            {
                if (_options.IdpSigningCertificate is null)
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.InvalidKey("Signature verification required but IdpSigningCertificate is not configured."));
                }

                var assertionSigResult = _signatureValidator.VerifySignature(assertionElement, _options.IdpSigningCertificate);
                if (assertionSigResult.IsFailure)
                {
                    return Result<Saml2AuthenticationResult>.Failure(assertionSigResult.Error);
                }

                innerAssertionSigned = true;
            }

            if (_options.RequireSignedMessages)
            {
                if (_options.IdpSigningCertificate is null)
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.InvalidKey("Signature verification required but IdpSigningCertificate is not configured."));
                }

                if (!outerResponseSigned && !innerAssertionSigned)
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.DecryptionFailed("Neither Assertion nor Response contains a valid XMLDSig signature from trusted IdP."));
                }
            }

            // 10. Validate Assertion Issuer (direct child, comment-free, exact Ordinal comparison)
            var assertionIssuerElem = FindDirectChildElement(assertionElement, "Issuer", Saml2AssertionNamespace);
            string issuer = string.Empty;
            if (assertionIssuerElem is not null)
            {
                if (!TryExtractCommentFreeText(assertionIssuerElem, out var rawAssertionIssuer))
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.CommentInjection",
                            "XML comment or mixed element content detected inside Assertion <saml:Issuer>."));
                }

                issuer = rawAssertionIssuer.Trim();
            }

            if (!string.IsNullOrEmpty(_options.IdpEntityId) &&
                !string.Equals(issuer, _options.IdpEntityId, StringComparison.Ordinal))
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.Issuer",
                        $"Assertion Issuer mismatch: expected '{_options.IdpEntityId}', got '{issuer}'."));
            }

            // 11. Extract Subject and comment-free NameID
            var subjectElem = FindDirectChildElement(assertionElement, "Subject", Saml2AssertionNamespace);
            var nameIdElem = subjectElem is null ? null : FindDirectChildElement(subjectElem, "NameID", Saml2AssertionNamespace);
            if (nameIdElem is null)
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.InvalidToken("Assertion missing required <saml:NameID> in Subject."));
            }

            if (!TryExtractCommentFreeText(nameIdElem, out var rawNameId))
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.CommentInjection",
                        "XML comment or mixed element content detected in <saml:NameID> (comment-truncation attack mitigated)."));
            }

            if (string.IsNullOrWhiteSpace(rawNameId))
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.InvalidToken("Assertion missing required <saml:NameID> in Subject."));
            }

            var nameId = new Saml2NameId(rawNameId.Trim());
            var subject = new Saml2Subject(nameId);

            // 12. Validate mandatory <saml:Conditions> (NotBefore, NotOnOrAfter, AudienceRestriction)
            var now = _timeProvider.GetUtcNow();
            var skew = _options.AllowedClockSkew;

            int conditionsCount = CountDirectChildElements(assertionElement, "Conditions", Saml2AssertionNamespace);
            if (conditionsCount == 0)
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.Conditions",
                        "Assertion is missing mandatory <saml:Conditions> lifetime and audience constraints."));
            }

            if (conditionsCount > 1)
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.Conditions",
                        "Assertion contains multiple <saml:Conditions> elements."));
            }

            var conditionsElem = FindDirectChildElement(assertionElement, "Conditions", Saml2AssertionNamespace)!;
            var timeResult = ValidateAssertionTimestamps(assertionElement, nsMgr, now, skew, _options.RequireAssertionExpiration);
            if (timeResult.IsFailure)
            {
                return Result<Saml2AuthenticationResult>.Failure(timeResult.Error);
            }

            if (!string.IsNullOrEmpty(_options.SpEntityId))
            {
                int restrictionCount = 0;
                foreach (XmlNode condChild in conditionsElem.ChildNodes)
                {
                    if (condChild is XmlElement restrictionElem &&
                        string.Equals(restrictionElem.LocalName, "AudienceRestriction", StringComparison.Ordinal) &&
                        string.Equals(restrictionElem.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
                    {
                        restrictionCount++;
                        bool restrictionMatched = false;
                        foreach (XmlNode audChild in restrictionElem.ChildNodes)
                        {
                            if (audChild is XmlElement audElem &&
                                string.Equals(audElem.LocalName, "Audience", StringComparison.Ordinal) &&
                                string.Equals(audElem.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
                            {
                                if (!TryExtractCommentFreeText(audElem, out var audText))
                                {
                                    return Result<Saml2AuthenticationResult>.Failure(
                                        SecurityError.SecurityPolicyViolation(
                                            "SAML.CommentInjection",
                                            "XML comment or mixed content detected inside <saml:Audience>."));
                                }

                                if (string.Equals(audText.Trim(), _options.SpEntityId, StringComparison.Ordinal))
                                {
                                    restrictionMatched = true;
                                }
                            }
                        }

                        if (!restrictionMatched)
                        {
                            return Result<Saml2AuthenticationResult>.Failure(
                                SecurityError.SecurityPolicyViolation(
                                    "SAML.Audience",
                                    $"Assertion audience does not match SP Entity ID '{_options.SpEntityId}'."));
                        }
                    }
                }

                if (restrictionCount == 0)
                {
                    return Result<Saml2AuthenticationResult>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.Audience",
                            $"Assertion is missing mandatory <saml:AudienceRestriction> matching SP Entity ID '{_options.SpEntityId}'."));
                }
            }

            // 13. Validate mandatory Bearer <saml:SubjectConfirmation> & <saml:SubjectConfirmationData>
            var subjectConfirmationResult = ValidateBearerSubjectConfirmation(subjectElem!, expectedInResponseTo, isIdpInitiated, now, skew);
            if (subjectConfirmationResult.IsFailure)
            {
                return Result<Saml2AuthenticationResult>.Failure(subjectConfirmationResult.Error);
            }

            // 14. Require valid Assertion ID and record atomically in replay cache
            if (!Saml2XswValidator.TryGetSingleElementId(assertionElement, out var assertionId, out var assertionIdError))
            {
                return Result<Saml2AuthenticationResult>.Failure(assertionIdError!);
            }

            if (string.IsNullOrEmpty(assertionId) || !Saml2RequestId.IsValidXmlNcName(assertionId))
            {
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.InvalidToken("Assertion is missing a required valid XML NCName 'ID' attribute."));
            }

            DateTimeOffset assertionExpiry;
            DateTimeOffset parsedConditionsExpiry = default;
            var conditionsNotOnOrAfterStr = conditionsElem.GetAttribute("NotOnOrAfter");
            bool hasParsedConditionsExpiry = !string.IsNullOrEmpty(conditionsNotOnOrAfterStr) &&
                DateTimeOffset.TryParse(
                    conditionsNotOnOrAfterStr,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind,
                    out parsedConditionsExpiry);

            if (isIdpInitiated && !_options.RequireAssertionExpiration)
            {
                assertionExpiry = now.Add(_options.IdpInitiatedSsoMaxAssertionAge);
            }
            else if (hasParsedConditionsExpiry)
            {
                var minWindow = now.Add(_options.IdpInitiatedSsoMaxAssertionAge);
                var condWindow = parsedConditionsExpiry.Add(skew);
                assertionExpiry = condWindow > minWindow ? condWindow : minWindow;
            }
            else
            {
                assertionExpiry = now.Add(_options.IdpInitiatedSsoMaxAssertionAge);
            }

            var added = await _replayCache.TryAddAsync(assertionId, assertionExpiry, cancellationToken).ConfigureAwait(false);
            if (!added)
            {
                _logger.LogWarning(
                    "SAML assertion replay attack detected. AssertionId={AssertionId} was already processed.",
                    assertionId);
                return Result<Saml2AuthenticationResult>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.ReplayAttack",
                        $"Assertion '{assertionId}' has already been processed. Replay attack mitigated."));
            }

            // 15. Extract Attributes & AuthnStatement from the verified assertionElement
            var attributes = ExtractAttributes(assertionElement);
            var authnStatement = ExtractAuthnStatement(assertionElement, now);

            DateTimeOffset assertionIssueInstant = now;
            var assertionIssueInstantStr = assertionElement.GetAttribute("IssueInstant");
            if (!string.IsNullOrEmpty(assertionIssueInstantStr) &&
                DateTimeOffset.TryParse(assertionIssueInstantStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedIssueInstant))
            {
                assertionIssueInstant = parsedIssueInstant;
            }

            var assertion = new Saml2Assertion(
                id: assertionId,
                issueInstant: assertionIssueInstant,
                issuer: issuer,
                subject: subject,
                rawXml: assertionElement.OuterXml,
                authnStatement: authnStatement,
                attributes: attributes);

            var principal = _claimsMapper.MapToPrincipal(assertion, _options);
            return Result<Saml2AuthenticationResult>.Success(new Saml2AuthenticationResult(principal, assertion));
        }
        catch (Exception ex)
        {
            return Result<Saml2AuthenticationResult>.Failure(
                SecurityError.InvalidToken($"Failed to process SAML response: {ex.Message}"));
        }
    }

    private Result ValidateBearerSubjectConfirmation(
        XmlElement subjectElement,
        string? expectedInResponseTo,
        bool isIdpInitiated,
        DateTimeOffset now,
        TimeSpan skew)
    {
        XmlElement? bearerConfirmation = null;
        string? firstUnsupportedMethod = null;

        foreach (XmlNode child in subjectElement.ChildNodes)
        {
            if (child is XmlElement scElem &&
                string.Equals(scElem.LocalName, "SubjectConfirmation", StringComparison.Ordinal) &&
                string.Equals(scElem.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
            {
                var method = scElem.GetAttribute("Method");
                if (string.Equals(method, Saml2BearerConfirmationUri, StringComparison.Ordinal))
                {
                    bearerConfirmation = scElem;
                    break;
                }

                firstUnsupportedMethod ??= method;
            }
        }

        if (bearerConfirmation is null)
        {
            if (firstUnsupportedMethod is not null)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.SubjectConfirmation",
                    $"Unsupported SubjectConfirmation method '{firstUnsupportedMethod}'. Expected '{Saml2BearerConfirmationUri}'."));
            }

            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "SAML.SubjectConfirmation",
                $"Assertion Subject is missing mandatory bearer <saml:SubjectConfirmation Method=\"{Saml2BearerConfirmationUri}\">."));
        }

        var scData = FindDirectChildElement(bearerConfirmation, "SubjectConfirmationData", Saml2AssertionNamespace);
        if (scData is null)
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "SAML.SubjectConfirmation",
                "Bearer <saml:SubjectConfirmation> is missing mandatory <saml:SubjectConfirmationData>."));
        }

        if (scData.HasAttribute("NotBefore"))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "SAML.SubjectConfirmation",
                "Bearer <saml:SubjectConfirmationData> must not contain a NotBefore attribute per SAML 2.0 Profiles Section 4.1.4.2."));
        }

        if (!string.IsNullOrEmpty(_options.AssertionConsumerServiceUrl))
        {
            var recipient = scData.GetAttribute("Recipient");
            if (string.IsNullOrEmpty(recipient) ||
                !string.Equals(recipient, _options.AssertionConsumerServiceUrl, StringComparison.Ordinal))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Recipient",
                    $"Recipient mismatch: expected '{_options.AssertionConsumerServiceUrl}', got '{recipient}'."));
            }
        }

        var notOnOrAfterStr = scData.GetAttribute("NotOnOrAfter");
        if (string.IsNullOrEmpty(notOnOrAfterStr))
        {
            if (_options.RequireAssertionExpiration)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Timestamp",
                    "Bearer <saml:SubjectConfirmationData> is missing required NotOnOrAfter expiration attribute."));
            }
        }
        else if (DateTimeOffset.TryParse(notOnOrAfterStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var scNotOnOrAfter))
        {
            if (now - skew >= scNotOnOrAfter)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.Timestamp",
                    $"SubjectConfirmationData has expired (NotOnOrAfter: {scNotOnOrAfter}, Now: {now})."));
            }
        }
        else
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "SAML.Timestamp",
                "Bearer <saml:SubjectConfirmationData> contains malformed NotOnOrAfter attribute."));
        }

        var scInResponseTo = scData.GetAttribute("InResponseTo");
        if (isIdpInitiated)
        {
            if (!string.IsNullOrEmpty(scInResponseTo))
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.InResponseTo",
                    "Unexpected InResponseTo attribute on SubjectConfirmationData in IdP-initiated response."));
            }
        }
        else if (!string.Equals(scInResponseTo, expectedInResponseTo, StringComparison.Ordinal))
        {
            return Result.Failure(SecurityError.SecurityPolicyViolation(
                "SAML.InResponseTo",
                $"SubjectConfirmationData InResponseTo mismatch: expected '{expectedInResponseTo}', got '{scInResponseTo}'."));
        }

        return Result.Success();
    }

    internal static Result ValidateAssertionTimestamps(
        XmlElement assertionElement,
        XmlNamespaceManager nsMgr,
        DateTimeOffset now,
        TimeSpan skew,
        bool requireExpiration = true)
    {
        var conditionsElem = FindDirectChildElement(assertionElement, "Conditions", Saml2AssertionNamespace);
        if (conditionsElem is null)
        {
            return Result.Failure(
                SecurityError.SecurityPolicyViolation("SAML.Conditions", "Assertion missing required <saml:Conditions> element."));
        }

        var notBeforeStr = conditionsElem.GetAttribute("NotBefore");
        if (!string.IsNullOrEmpty(notBeforeStr))
        {
            if (DateTimeOffset.TryParse(notBeforeStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var notBefore))
            {
                if (now + skew < notBefore)
                {
                    return Result.Failure(
                        SecurityError.SecurityPolicyViolation("SAML.Timestamp", $"Assertion is not yet valid (NotBefore: {notBefore}, Now: {now})."));
                }
            }
            else
            {
                return Result.Failure(
                    SecurityError.SecurityPolicyViolation("SAML.Timestamp", "Assertion contains malformed Conditions/@NotBefore attribute."));
            }
        }

        var notOnOrAfterStr = conditionsElem.GetAttribute("NotOnOrAfter");
        if (string.IsNullOrEmpty(notOnOrAfterStr))
        {
            if (requireExpiration)
            {
                return Result.Failure(
                    SecurityError.SecurityPolicyViolation("SAML.Timestamp", "Assertion missing required Conditions/@NotOnOrAfter expiration attribute."));
            }
        }
        else if (DateTimeOffset.TryParse(notOnOrAfterStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var notOnOrAfter))
        {
            if (now - skew >= notOnOrAfter)
            {
                return Result.Failure(
                    SecurityError.TokenExpired($"Assertion has expired (NotOnOrAfter: {notOnOrAfter}, Now: {now})."));
            }
        }
        else
        {
            return Result.Failure(
                SecurityError.SecurityPolicyViolation("SAML.Timestamp", "Assertion contains malformed Conditions/@NotOnOrAfter attribute."));
        }

        return Result.Success();
    }

    internal void PruneExpiredAssertionIds()
    {
        if (_replayCache is InMemorySaml2ReplayCache inMem)
        {
            inMem.Prune();
        }
    }

    /// <summary>
    /// Creates a <c>&lt;samlp:LogoutRequest&gt;</c> XML message to initiate SP-initiated Single Logout.
    /// </summary>
    /// <param name="nameId">The NameID of the principal whose session should be terminated.</param>
    /// <param name="sessionIndex">The optional SessionIndex from the original assertion's AuthnStatement.</param>
    /// <param name="relayState">The optional opaque RelayState string.</param>
    /// <returns>A new <see cref="Saml2LogoutRequest"/> model.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="nameId"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException"><see cref="Saml2Options.IdpSingleLogoutUrl"/> is not configured.</exception>
    public Saml2LogoutRequest CreateLogoutRequest(
        Saml2NameId nameId,
        string? sessionIndex = null,
        string? relayState = null)
    {
        ArgumentNullException.ThrowIfNull(nameId);

        if (string.IsNullOrEmpty(_options.IdpSingleLogoutUrl))
        {
            throw new InvalidOperationException(
                "Saml2Options.IdpSingleLogoutUrl must be configured to create logout requests.");
        }

        var id = Saml2RequestId.Create().Value;
        var issueInstant = _timeProvider.GetUtcNow();
        var destination = _options.IdpSingleLogoutUrl;
        var issuer = _options.SpEntityId;

        var doc = new XmlDocument { XmlResolver = null };
        var logoutRequestElem = doc.CreateElement("samlp", "LogoutRequest", Saml2ProtocolNamespace);
        logoutRequestElem.SetAttribute("ID", id);
        logoutRequestElem.SetAttribute("Version", "2.0");
        logoutRequestElem.SetAttribute("IssueInstant", issueInstant.ToString("o"));
        logoutRequestElem.SetAttribute("Destination", destination);

        if (!string.IsNullOrEmpty(relayState))
        {
            logoutRequestElem.SetAttribute("RelayState", relayState);
        }

        var issuerElem = doc.CreateElement("saml", "Issuer", Saml2AssertionNamespace);
        issuerElem.InnerText = issuer;
        logoutRequestElem.AppendChild(issuerElem);

        var nameIdElem = doc.CreateElement("saml", "NameID", Saml2AssertionNamespace);
        nameIdElem.InnerText = nameId.Value;
        logoutRequestElem.AppendChild(nameIdElem);

        if (!string.IsNullOrEmpty(sessionIndex))
        {
            var sessionIndexElem = doc.CreateElement("samlp", "SessionIndex", Saml2ProtocolNamespace);
            sessionIndexElem.InnerText = sessionIndex;
            logoutRequestElem.AppendChild(sessionIndexElem);
        }

        doc.AppendChild(logoutRequestElem);

        if (_options.SignLogoutRequests && _options.SpSigningCertificate is not null)
        {
            _signatureValidator.SignElement(logoutRequestElem, _options.SpSigningCertificate);
        }

        if (_logger.IsEnabled(LogLevel.Information))
        {
            _logger.LogInformation(
                "SAML LogoutRequest created. ID={RequestId}, Destination={Destination}, NameId={NameId}",
                id,
                destination,
                nameId.Value);
        }

        return new Saml2LogoutRequest(
            id: id,
            issuer: issuer,
            issueInstant: issueInstant,
            destination: destination,
            nameId: nameId,
            rawXml: doc.OuterXml,
            sessionIndex: sessionIndex);
    }

    /// <summary>
    /// Validates an incoming IdP-initiated <c>&lt;samlp:LogoutRequest&gt;</c> message.
    /// </summary>
    /// <param name="samlLogoutRequestXml">The raw XML or Base64-encoded LogoutRequest string from the IdP.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a
    /// <see cref="Result{TValue}"/> with the validated <see cref="Saml2LogoutRequest"/> on success,
    /// or a security <see cref="Error"/> on failure.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="samlLogoutRequestXml"/> is <see langword="null"/>, empty, or whitespace.</exception>
    public async Task<Result<Saml2LogoutRequest>> ProcessLogoutRequestAsync(
        string samlLogoutRequestXml,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(samlLogoutRequestXml);
        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            var rawXml = DecodeXmlPayload(samlLogoutRequestXml);
            var doc = CreateSecureXmlDocument(rawXml);
            var root = doc.DocumentElement!;

            var structureResult = Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(doc, "LogoutRequest");
            if (structureResult.IsFailure)
            {
                return Result<Saml2LogoutRequest>.Failure(structureResult.Error);
            }

            if (!Saml2XswValidator.TryGetSingleElementId(root, out var requestId, out var idError))
            {
                return Result<Saml2LogoutRequest>.Failure(idError!);
            }

            if (string.IsNullOrEmpty(requestId) || !Saml2RequestId.IsValidXmlNcName(requestId))
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.InvalidToken("LogoutRequest is missing a required valid XML NCName 'ID' attribute."));
            }

            // Fail closed when signature verification is required or a signature is present
            bool hasSignature = HasDirectSignature(root);
            if (_options.RequireSignedMessages || hasSignature)
            {
                if (_options.IdpSigningCertificate is null)
                {
                    return Result<Saml2LogoutRequest>.Failure(
                        SecurityError.InvalidKey("SAML LogoutRequest signature verification required, but IdpSigningCertificate is not configured."));
                }

                var sigResult = _signatureValidator.VerifySignature(root, _options.IdpSigningCertificate);
                if (sigResult.IsFailure)
                {
                    return Result<Saml2LogoutRequest>.Failure(
                        SecurityError.DecryptionFailed("SAML LogoutRequest signature verification failed."));
                }
            }

            // Validate Issuer
            var issuerElem = FindDirectChildElement(root, "Issuer", Saml2AssertionNamespace);
            if (issuerElem is null || !TryExtractCommentFreeText(issuerElem, out var rawIssuer) || string.IsNullOrWhiteSpace(rawIssuer))
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.InvalidToken("SAML LogoutRequest is missing a valid comment-free <saml:Issuer> element."));
            }

            var issuer = rawIssuer.Trim();
            if (!string.IsNullOrEmpty(_options.IdpEntityId) &&
                !string.Equals(issuer, _options.IdpEntityId, StringComparison.Ordinal))
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.SLO.Issuer",
                        $"LogoutRequest issuer mismatch: expected '{_options.IdpEntityId}', got '{issuer}'."));
            }

            // Validate Destination
            var destination = root.GetAttribute("Destination");
            if (!string.IsNullOrEmpty(_options.SpSingleLogoutUrl))
            {
                if (string.IsNullOrEmpty(destination) ||
                    !string.Equals(destination, _options.SpSingleLogoutUrl, StringComparison.Ordinal))
                {
                    return Result<Saml2LogoutRequest>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.SLO.Destination",
                            $"LogoutRequest Destination mismatch: expected '{_options.SpSingleLogoutUrl}', got '{destination}'."));
                }
            }
            else if (string.IsNullOrWhiteSpace(destination))
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.InvalidToken("SAML LogoutRequest is missing a required 'Destination' attribute."));
            }

            // Validate IssueInstant and optional NotOnOrAfter
            var now = _timeProvider.GetUtcNow();
            var skew = _options.AllowedClockSkew;
            var issueInstantStr = root.GetAttribute("IssueInstant");
            if (string.IsNullOrEmpty(issueInstantStr) ||
                !DateTimeOffset.TryParse(issueInstantStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var issueInstant))
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.SecurityPolicyViolation("SAML.SLO.Timestamp", "LogoutRequest is missing a valid ISO-8601 IssueInstant attribute."));
            }

            var maxAge = _options.IdpInitiatedSsoMaxAssertionAge > TimeSpan.Zero
                ? _options.IdpInitiatedSsoMaxAssertionAge
                : TimeSpan.FromMinutes(5);
            if (issueInstant > now + skew)
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.SecurityPolicyViolation("SAML.SLO.Timestamp", $"LogoutRequest IssueInstant is in the future ({issueInstant:O})."));
            }

            if (now - skew - maxAge > issueInstant)
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.TokenExpired($"LogoutRequest IssueInstant ({issueInstant:O}) has expired."));
            }

            DateTimeOffset replayExpiry = now.Add(maxAge).Add(skew);
            if (root.HasAttribute("NotOnOrAfter"))
            {
                var notOnOrAfterStr = root.GetAttribute("NotOnOrAfter");
                if (!DateTimeOffset.TryParse(notOnOrAfterStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var notOnOrAfter))
                {
                    return Result<Saml2LogoutRequest>.Failure(
                        SecurityError.SecurityPolicyViolation("SAML.SLO.Timestamp", "LogoutRequest contains a malformed NotOnOrAfter attribute."));
                }

                if (now - skew >= notOnOrAfter)
                {
                    return Result<Saml2LogoutRequest>.Failure(
                        SecurityError.TokenExpired($"LogoutRequest has expired (NotOnOrAfter: {notOnOrAfter:O}, Now: {now:O})."));
                }

                var candidateExpiry = notOnOrAfter.Add(skew);
                if (candidateExpiry > replayExpiry)
                {
                    replayExpiry = candidateExpiry;
                }
            }

            // Validate NameID & optional SessionIndex
            var nameIdElem = FindDirectChildElement(root, "NameID", Saml2AssertionNamespace);
            if (nameIdElem is null)
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.InvalidToken("SAML LogoutRequest is missing a required <saml:NameID> element."));
            }

            if (!TryExtractCommentFreeText(nameIdElem, out var rawNameId))
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.CommentInjection",
                        "XML comment or mixed content detected inside LogoutRequest <saml:NameID>."));
            }

            if (string.IsNullOrWhiteSpace(rawNameId))
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.InvalidToken("SAML LogoutRequest <saml:NameID> cannot be empty."));
            }

            string? sessionIndex = null;
            var sessionIndexElem = FindDirectChildElement(root, "SessionIndex", Saml2ProtocolNamespace);
            if (sessionIndexElem is not null)
            {
                if (!TryExtractCommentFreeText(sessionIndexElem, out var rawSessionIndex))
                {
                    return Result<Saml2LogoutRequest>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.CommentInjection",
                            "XML comment or mixed content detected inside LogoutRequest <samlp:SessionIndex>."));
                }

                if (!string.IsNullOrWhiteSpace(rawSessionIndex))
                {
                    sessionIndex = rawSessionIndex.Trim();
                }
            }

            // Atomic Replay Protection
            var recorded = await _replayCache.TryAddAsync(requestId, replayExpiry, cancellationToken).ConfigureAwait(false);
            if (!recorded)
            {
                return Result<Saml2LogoutRequest>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.SLO.ReplayAttack",
                        $"LogoutRequest '{requestId}' has already been processed. Replay attack mitigated."));
            }

            return Result<Saml2LogoutRequest>.Success(new Saml2LogoutRequest(
                id: requestId,
                issuer: issuer,
                issueInstant: issueInstant,
                destination: destination,
                nameId: new Saml2NameId(rawNameId.Trim()),
                rawXml: root.OuterXml,
                sessionIndex: sessionIndex));
        }
        catch (Exception ex)
        {
            return Result<Saml2LogoutRequest>.Failure(
                SecurityError.InvalidToken($"Failed to process SAML LogoutRequest: {ex.Message}"));
        }
    }

    /// <summary>
    /// Validates an incoming <c>&lt;samlp:LogoutResponse&gt;</c> from the Identity Provider.
    /// </summary>
    /// <param name="samlLogoutResponseXml">The raw XML or Base64-encoded LogoutResponse string.</param>
    /// <param name="expectedInResponseTo">The ID of the <see cref="Saml2LogoutRequest"/> this is a response to.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests during the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains a
    /// <see cref="Result{TValue}"/> with the parsed <see cref="Saml2LogoutResponse"/> on success,
    /// or a security <see cref="Error"/> on failure.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="samlLogoutResponseXml"/> or <paramref name="expectedInResponseTo"/> is <see langword="null"/>, empty, or whitespace.
    /// </exception>
    public async Task<Result<Saml2LogoutResponse>> ProcessLogoutResponseAsync(
        string samlLogoutResponseXml,
        string expectedInResponseTo,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(samlLogoutResponseXml);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedInResponseTo);
        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            var rawXml = DecodeXmlPayload(samlLogoutResponseXml);
            var doc = CreateSecureXmlDocument(rawXml);
            var root = doc.DocumentElement!;

            var structureResult = Saml2XswValidator.ValidateProtocolDocumentIdsAndStructure(doc, "LogoutResponse");
            if (structureResult.IsFailure)
            {
                return Result<Saml2LogoutResponse>.Failure(structureResult.Error);
            }

            // Verify InResponseTo correlation
            var inResponseTo = root.GetAttribute("InResponseTo");
            if (!string.Equals(inResponseTo, expectedInResponseTo, StringComparison.Ordinal))
            {
                return Result<Saml2LogoutResponse>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.SLO.InResponseTo",
                        $"LogoutResponse InResponseTo mismatch: expected '{expectedInResponseTo}', got '{inResponseTo}'."));
            }

            // Validate Destination when present or when RequireSignedMessages + SpSingleLogoutUrl is configured
            bool destinationRequired = root.HasAttribute("Destination") ||
                                       (_options.RequireSignedMessages && !string.IsNullOrEmpty(_options.SpSingleLogoutUrl));
            if (destinationRequired && !string.IsNullOrEmpty(_options.SpSingleLogoutUrl))
            {
                var destination = root.GetAttribute("Destination");
                if (string.IsNullOrEmpty(destination) ||
                    !string.Equals(destination, _options.SpSingleLogoutUrl, StringComparison.Ordinal))
                {
                    return Result<Saml2LogoutResponse>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.SLO.Destination",
                            $"LogoutResponse Destination mismatch: expected '{_options.SpSingleLogoutUrl}', got '{destination}'."));
                }
            }

            // Fail closed when RequireSignedMessages is true (even if IdpSigningCertificate is null!) or when a signature is present
            bool hasSignature = HasDirectSignature(root);
            if (_options.RequireSignedMessages || hasSignature)
            {
                if (_options.IdpSigningCertificate is null)
                {
                    return Result<Saml2LogoutResponse>.Failure(
                        SecurityError.InvalidKey("SAML LogoutResponse signature verification required, but IdpSigningCertificate is not configured."));
                }

                var sigResult = _signatureValidator.VerifySignature(root, _options.IdpSigningCertificate);
                if (sigResult.IsFailure)
                {
                    return Result<Saml2LogoutResponse>.Failure(
                        SecurityError.DecryptionFailed("SAML LogoutResponse signature verification failed."));
                }
            }

            if (!Saml2XswValidator.TryGetSingleElementId(root, out var id, out var idError))
            {
                return Result<Saml2LogoutResponse>.Failure(idError!);
            }

            var issuerElem = FindDirectChildElement(root, "Issuer", Saml2AssertionNamespace);
            string issuer = string.Empty;
            if (issuerElem is not null)
            {
                if (!TryExtractCommentFreeText(issuerElem, out var rawIssuer))
                {
                    return Result<Saml2LogoutResponse>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.CommentInjection",
                            "XML comment or mixed content detected inside LogoutResponse <saml:Issuer>."));
                }

                issuer = rawIssuer.Trim();
            }

            if (!string.IsNullOrEmpty(_options.IdpEntityId) &&
                !string.IsNullOrEmpty(issuer) &&
                !string.Equals(issuer, _options.IdpEntityId, StringComparison.Ordinal))
            {
                return Result<Saml2LogoutResponse>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.SLO.Issuer",
                        $"LogoutResponse issuer mismatch: expected '{_options.IdpEntityId}', got '{issuer}'."));
            }

            var statusElem = FindDirectChildElement(root, "Status", Saml2ProtocolNamespace);
            var statusCodeElem = statusElem is null ? null : FindDirectChildElement(statusElem, "StatusCode", Saml2ProtocolNamespace);
            var statusCode = statusCodeElem?.GetAttribute("Value") ?? string.Empty;
            var statusMessage = statusElem is null
                ? null
                : FindDirectChildElement(statusElem, "StatusMessage", Saml2ProtocolNamespace)?.InnerText;

            var now = _timeProvider.GetUtcNow();
            var issueInstantStr = root.GetAttribute("IssueInstant");
            var issueInstant = !string.IsNullOrEmpty(issueInstantStr) &&
                               DateTimeOffset.TryParse(issueInstantStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dt)
                ? dt
                : now;

            if (!string.IsNullOrEmpty(id))
            {
                var maxAge = _options.IdpInitiatedSsoMaxAssertionAge > TimeSpan.Zero
                    ? _options.IdpInitiatedSsoMaxAssertionAge
                    : TimeSpan.FromMinutes(5);
                var added = await _replayCache.TryAddAsync(id, now.Add(maxAge).Add(_options.AllowedClockSkew), cancellationToken).ConfigureAwait(false);
                if (!added)
                {
                    return Result<Saml2LogoutResponse>.Failure(
                        SecurityError.SecurityPolicyViolation(
                            "SAML.SLO.ReplayAttack",
                            $"LogoutResponse '{id}' has already been processed. Replay attack mitigated."));
                }
            }

            var response = new Saml2LogoutResponse(
                id: string.IsNullOrEmpty(id) ? Saml2RequestId.Create().Value : id,
                issuer: issuer,
                issueInstant: issueInstant,
                inResponseTo: inResponseTo,
                statusCode: statusCode,
                rawXml: root.OuterXml,
                statusMessage: statusMessage);

            if (!response.IsSuccess)
            {
                _logger.LogWarning(
                    "SAML SLO: IdP returned non-success status. StatusCode={StatusCode}, Message={Message}",
                    statusCode,
                    statusMessage);
                return Result<Saml2LogoutResponse>.Failure(
                    SecurityError.SecurityPolicyViolation(
                        "SAML.SLO.Status",
                        $"IdP returned SLO error: '{statusCode}'. {statusMessage}"));
            }

            if (_logger.IsEnabled(LogLevel.Information))
            {
                _logger.LogInformation(
                    "SAML SLO completed successfully. InResponseTo={InResponseTo}",
                    inResponseTo);
            }

            return Result<Saml2LogoutResponse>.Success(response);
        }
        catch (Exception ex)
        {
            return Result<Saml2LogoutResponse>.Failure(
                SecurityError.InvalidToken($"Failed to process SAML LogoutResponse: {ex.Message}"));
        }
    }

    /// <summary>
    /// Creates a <c>&lt;samlp:LogoutResponse&gt;</c> XML message in response to an IdP-initiated
    /// <c>&lt;samlp:LogoutRequest&gt;</c>.
    /// </summary>
    /// <param name="inResponseTo">The ID of the incoming IdP LogoutRequest.</param>
    /// <param name="destination">The IdP's SLO response URL.</param>
    /// <param name="success">A value indicating whether the SP successfully terminated the local session.</param>
    /// <returns>A <see cref="Saml2LogoutResponse"/> model containing the SP's SLO response XML.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="inResponseTo"/> or <paramref name="destination"/> is <see langword="null"/>, empty, or whitespace.
    /// </exception>
    public Saml2LogoutResponse CreateLogoutResponse(
        string inResponseTo,
        string destination,
        bool success = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inResponseTo);
        ArgumentException.ThrowIfNullOrWhiteSpace(destination);

        var id = Saml2RequestId.Create().Value;
        var issueInstant = _timeProvider.GetUtcNow();
        var issuer = _options.SpEntityId;
        var statusCode = success
            ? Saml2SuccessStatusUri
            : "urn:oasis:names:tc:SAML:2.0:status:Responder";

        var doc = new XmlDocument { XmlResolver = null };
        var logoutResponseElem = doc.CreateElement("samlp", "LogoutResponse", Saml2ProtocolNamespace);
        logoutResponseElem.SetAttribute("ID", id);
        logoutResponseElem.SetAttribute("Version", "2.0");
        logoutResponseElem.SetAttribute("IssueInstant", issueInstant.ToString("o"));
        logoutResponseElem.SetAttribute("InResponseTo", inResponseTo);
        logoutResponseElem.SetAttribute("Destination", destination);

        var issuerElem = doc.CreateElement("saml", "Issuer", Saml2AssertionNamespace);
        issuerElem.InnerText = issuer;
        logoutResponseElem.AppendChild(issuerElem);

        var statusElem = doc.CreateElement("samlp", "Status", Saml2ProtocolNamespace);
        var statusCodeElem = doc.CreateElement("samlp", "StatusCode", Saml2ProtocolNamespace);
        statusCodeElem.SetAttribute("Value", statusCode);
        statusElem.AppendChild(statusCodeElem);
        logoutResponseElem.AppendChild(statusElem);

        doc.AppendChild(logoutResponseElem);

        if (_options.SignLogoutRequests && _options.SpSigningCertificate is not null)
        {
            _signatureValidator.SignElement(logoutResponseElem, _options.SpSigningCertificate);
        }

        return new Saml2LogoutResponse(
            id: id,
            issuer: issuer,
            issueInstant: issueInstant,
            inResponseTo: inResponseTo,
            statusCode: statusCode,
            rawXml: doc.OuterXml);
    }

    /// <inheritdoc />
    public string GenerateSpMetadata()
    {
        const string mdNs = "urn:oasis:names:tc:SAML:2.0:metadata";
        const string dsNs = "http://www.w3.org/2000/09/xmldsig#";

        var doc = new XmlDocument { XmlResolver = null };

        var entityDescriptor = doc.CreateElement("md", "EntityDescriptor", mdNs);
        entityDescriptor.SetAttribute("entityID", _options.SpEntityId);
        doc.AppendChild(entityDescriptor);

        var spSsoDescriptor = doc.CreateElement("md", "SPSSODescriptor", mdNs);
        spSsoDescriptor.SetAttribute("AuthnRequestsSigned", _options.SignAuthnRequests ? "true" : "false");
        spSsoDescriptor.SetAttribute("WantAssertionsSigned", _options.RequireSignedMessages ? "true" : "false");
        spSsoDescriptor.SetAttribute("protocolSupportEnumeration", "urn:oasis:names:tc:SAML:2.0:protocol");
        entityDescriptor.AppendChild(spSsoDescriptor);

        if (_options.SpSigningCertificate is not null)
        {
            spSsoDescriptor.AppendChild(
                CreateKeyDescriptor(doc, mdNs, dsNs, _options.SpSigningCertificate, "signing"));
        }

        if (_options.SpDecryptionCertificate is not null)
        {
            spSsoDescriptor.AppendChild(
                CreateKeyDescriptor(doc, mdNs, dsNs, _options.SpDecryptionCertificate, "encryption"));
        }

        if (!string.IsNullOrEmpty(_options.SpSingleLogoutUrl))
        {
            var sloService = doc.CreateElement("md", "SingleLogoutService", mdNs);
            sloService.SetAttribute("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
            sloService.SetAttribute("Location", _options.SpSingleLogoutUrl);
            spSsoDescriptor.AppendChild(sloService);

            var sloRedirectService = doc.CreateElement("md", "SingleLogoutService", mdNs);
            sloRedirectService.SetAttribute("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect");
            sloRedirectService.SetAttribute("Location", _options.SpSingleLogoutUrl);
            spSsoDescriptor.AppendChild(sloRedirectService);
        }

        var nameIdFormat = doc.CreateElement("md", "NameIDFormat", mdNs);
        nameIdFormat.InnerText = ToNameIdFormatUrn(_options.DefaultNameIdFormat);
        spSsoDescriptor.AppendChild(nameIdFormat);

        var acsPost = doc.CreateElement("md", "AssertionConsumerService", mdNs);
        acsPost.SetAttribute("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
        acsPost.SetAttribute("Location", _options.AssertionConsumerServiceUrl);
        acsPost.SetAttribute("index", "1");
        acsPost.SetAttribute("isDefault", "true");
        spSsoDescriptor.AppendChild(acsPost);

        using var sw = new StringWriter();
        using var xw = XmlWriter.Create(sw, new XmlWriterSettings
        {
            Indent = true,
            IndentChars = "  ",
            Encoding = Encoding.UTF8,
            OmitXmlDeclaration = false,
        });
        doc.Save(xw);
        return sw.ToString();
    }

    private static List<Saml2Attribute> ExtractAttributes(XmlElement assertionElement)
    {
        var attributes = new List<Saml2Attribute>();
        foreach (XmlNode stmtNode in assertionElement.ChildNodes)
        {
            if (stmtNode is not XmlElement stmtElem ||
                !string.Equals(stmtElem.LocalName, "AttributeStatement", StringComparison.Ordinal) ||
                !string.Equals(stmtElem.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
            {
                continue;
            }

            foreach (XmlNode attrNode in stmtElem.ChildNodes)
            {
                if (attrNode is not XmlElement attrElem ||
                    !string.Equals(attrElem.LocalName, "Attribute", StringComparison.Ordinal) ||
                    !string.Equals(attrElem.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
                {
                    continue;
                }

                var name = attrElem.GetAttribute("Name");
                if (string.IsNullOrEmpty(name))
                {
                    continue;
                }

                var friendlyName = attrElem.GetAttribute("FriendlyName");
                var values = new List<string>();
                foreach (XmlNode valNode in attrElem.ChildNodes)
                {
                    if (valNode is XmlElement valElem &&
                        string.Equals(valElem.LocalName, "AttributeValue", StringComparison.Ordinal) &&
                        string.Equals(valElem.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal) &&
                        !string.IsNullOrEmpty(valElem.InnerText))
                    {
                        values.Add(valElem.InnerText);
                    }
                }

                attributes.Add(new Saml2Attribute(name, values, friendlyName));
            }
        }

        return attributes;
    }

    private static Saml2AuthnStatement? ExtractAuthnStatement(XmlElement assertionElement, DateTimeOffset defaultNow)
    {
        var authnElem = FindDirectChildElement(assertionElement, "AuthnStatement", Saml2AssertionNamespace);
        if (authnElem is null)
        {
            return null;
        }

        var authnInstantStr = authnElem.GetAttribute("AuthnInstant");
        var authnInstant = DateTimeOffset.TryParse(authnInstantStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var ai)
            ? ai
            : defaultNow;
        var sessionIndex = authnElem.GetAttribute("SessionIndex");
        return new Saml2AuthnStatement(authnInstant, sessionIndex);
    }

    private static string DecodeXmlPayload(string payload)
    {
        var trimmed = payload.Trim();
        if (!trimmed.StartsWith('<'))
        {
            var bytes = Convert.FromBase64String(trimmed);
            return Encoding.UTF8.GetString(bytes);
        }

        return trimmed;
    }

    private static bool HasDirectSignature(XmlElement element) =>
        FindDirectChildElement(element, "Signature", XmlDSigNamespace) is not null;

    private static XmlElement? FindDirectChildElement(XmlElement parent, string localName, string namespaceUri)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement childElem &&
                string.Equals(childElem.LocalName, localName, StringComparison.Ordinal) &&
                string.Equals(childElem.NamespaceURI, namespaceUri, StringComparison.Ordinal))
            {
                return childElem;
            }
        }

        return null;
    }

    private static int CountDirectChildElements(XmlElement parent, string localName, string namespaceUri)
    {
        int count = 0;
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement childElem &&
                string.Equals(childElem.LocalName, localName, StringComparison.Ordinal) &&
                string.Equals(childElem.NamespaceURI, namespaceUri, StringComparison.Ordinal))
            {
                count++;
            }
        }

        return count;
    }

    private static bool TryExtractCommentFreeText(XmlElement element, out string text)
    {
        var sb = new StringBuilder();
        foreach (XmlNode child in element.ChildNodes)
        {
            switch (child.NodeType)
            {
                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    sb.Append(child.Value);
                    break;
                default:
                    text = string.Empty;
                    return false;
            }
        }

        text = sb.ToString();
        return true;
    }

    private static XmlElement CreateKeyDescriptor(
        XmlDocument doc,
        string mdNs,
        string dsNs,
        System.Security.Cryptography.X509Certificates.X509Certificate2 certificate,
        string use)
    {
        var keyDescriptor = doc.CreateElement("md", "KeyDescriptor", mdNs);
        keyDescriptor.SetAttribute("use", use);

        var keyInfo = doc.CreateElement("ds", "KeyInfo", dsNs);
        keyDescriptor.AppendChild(keyInfo);

        var x509Data = doc.CreateElement("ds", "X509Data", dsNs);
        keyInfo.AppendChild(x509Data);

        var x509Certificate = doc.CreateElement("ds", "X509Certificate", dsNs);
        x509Certificate.InnerText = Convert.ToBase64String(certificate.RawData);
        x509Data.AppendChild(x509Certificate);

        return keyDescriptor;
    }

    private static string ToAuthnRequestNameIdFormatUrn(Saml2NameIdFormat format) => format switch
    {
        Saml2NameIdFormat.EmailAddress => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        Saml2NameIdFormat.Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        Saml2NameIdFormat.Transient => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
        Saml2NameIdFormat.X509SubjectName => "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName",
        _ => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    };

    private static string ToNameIdFormatUrn(Saml2NameIdFormat format) => format switch
    {
        Saml2NameIdFormat.EmailAddress => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        Saml2NameIdFormat.Transient => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
        Saml2NameIdFormat.Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        Saml2NameIdFormat.Unspecified => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        _ => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    };

    private static XmlDocument CreateSecureXmlDocument(string rawXml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 2_000_000,
        };

        using var stringReader = new StringReader(rawXml);
        using var xmlReader = XmlReader.Create(stringReader, settings);
        var doc = new XmlDocument
        {
            XmlResolver = null,
            PreserveWhitespace = true,
        };
        doc.Load(xmlReader);
        return doc;
    }
}
