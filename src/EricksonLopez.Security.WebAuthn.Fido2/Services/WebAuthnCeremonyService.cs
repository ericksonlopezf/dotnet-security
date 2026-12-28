// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.WebAuthn.Fido2.Services;

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Coordinates WebAuthn Level 2/3 and FIDO2 Relying Party registration and authentication ceremonies.
/// </summary>
public sealed class WebAuthnCeremonyService : IWebAuthnCeremonyService
{
    private const int MinChallengeBytes = 16;
    private const int MaxClientDataJsonBytes = 16 * 1024;
    private const int MaxAttestationObjectBytes = 64 * 1024;
    private const int MaxAuthenticatorDataBytes = 8 * 1024;
    private const int MaxSignatureBytes = 2 * 1024;

    private readonly WebAuthnOptions _options;
    private readonly IAuthenticatorDataParser _authDataParser;
    private readonly IEnumerable<IAttestationVerifier> _attestationVerifiers;
    private readonly ILogger<WebAuthnCeremonyService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebAuthnCeremonyService"/> class with required parsers and verifiers.
    /// </summary>
    /// <param name="options">The configured WebAuthn options.</param>
    /// <param name="authDataParser">The authenticator data parser.</param>
    /// <param name="attestationVerifiers">The collection of registered attestation statement verifiers.</param>
    /// <param name="logger">The optional logger instance.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> (or its <see cref="IOptions{TOptions}.Value"/>), <paramref name="authDataParser"/>, or <paramref name="attestationVerifiers"/> is <see langword="null"/>.</exception>
    public WebAuthnCeremonyService(
        IOptions<WebAuthnOptions> options,
        IAuthenticatorDataParser authDataParser,
        IEnumerable<IAttestationVerifier> attestationVerifiers,
        ILogger<WebAuthnCeremonyService>? logger = null)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _authDataParser = authDataParser ?? throw new ArgumentNullException(nameof(authDataParser));
        _attestationVerifiers = attestationVerifiers ?? throw new ArgumentNullException(nameof(attestationVerifiers));
        _logger = logger ?? NullLogger<WebAuthnCeremonyService>.Instance;
    }

    /// <summary>
    /// Generates the options payload required to initiate a credential creation ceremony.
    /// </summary>
    /// <param name="user">The user entity creating the credential.</param>
    /// <param name="customOptions">Optional overrides for default options (only <c>Challenge</c> is replaced with a newly generated challenge).</param>
    /// <returns>A new <see cref="CredentialCreateOptions"/> instance containing a fresh cryptographic challenge.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="user"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException"><see cref="WebAuthnOptions.ChallengeLengthBytes"/> is less than 16 bytes.</exception>
    public CredentialCreateOptions CreateRegistrationOptions(
        PublicKeyCredentialUserEntity user,
        CredentialCreateOptions? customOptions = null)
    {
        ArgumentNullException.ThrowIfNull(user);

        if (_options.ChallengeLengthBytes < MinChallengeBytes)
        {
            throw new InvalidOperationException($"WebAuthn ChallengeLengthBytes must be at least {MinChallengeBytes} bytes.");
        }

        var challenge = new byte[_options.ChallengeLengthBytes];
        RandomNumberGenerator.Fill(challenge);

        var pubKeyCredParams = _options.SupportedAlgorithms
            .Select(alg => new PublicKeyCredentialParameters(alg))
            .ToList();

        var rp = new RelyingPartyIdentity(_options.RpId, _options.RpName);

        if (customOptions is not null)
        {
            return customOptions with { Challenge = challenge };
        }

        return new CredentialCreateOptions(rp, user, challenge, pubKeyCredParams)
        {
            TimeoutMilliseconds = _options.CeremonyTimeoutMilliseconds,
            ResidentKey = _options.DefaultResidentKey,
            UserVerification = _options.DefaultUserVerification,
            Attestation = AttestationConveyancePreference.None
        };
    }

    /// <summary>
    /// Validates an authenticator attestation response during registration.
    /// </summary>
    /// <param name="response">The raw attestation response received from the browser.</param>
    /// <param name="expectedChallenge">The expected challenge issued to the client (at least 16 bytes).</param>
    /// <param name="userHandle">The expected user handle.</param>
    /// <param name="cancellationToken">A cancellation token checked before the synchronous in-memory verification executes.</param>
    /// <returns>
    /// A completed <see cref="Task{TResult}"/> containing a <see cref="Result{TValue}"/> with the verified
    /// <see cref="VerifiedCredentialRegistration"/> on success, or a security <see cref="Error"/> on failure.
    /// </returns>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="response"/>, <paramref name="expectedChallenge"/>, or <paramref name="userHandle"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> has been canceled.</exception>
    public Task<Result<VerifiedCredentialRegistration>> VerifyRegistrationAsync(
        AuthenticatorAttestationRawResponse response,
        byte[] expectedChallenge,
        byte[] userHandle,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(expectedChallenge);
        ArgumentNullException.ThrowIfNull(userHandle);

        cancellationToken.ThrowIfCancellationRequested();

        if (expectedChallenge.Length < MinChallengeBytes)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.InvalidNonce($"WebAuthn expected challenge must be at least {MinChallengeBytes} bytes.")));
        }

        if (response.ClientDataJson.Length == 0 || response.ClientDataJson.Length > MaxClientDataJsonBytes)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.PayloadTooLarge($"WebAuthn clientDataJSON must be between 1 and {MaxClientDataJsonBytes} bytes.")));
        }

        if (response.AttestationObject.Length == 0 || response.AttestationObject.Length > MaxAttestationObjectBytes)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.PayloadTooLarge($"WebAuthn attestationObject must be between 1 and {MaxAttestationObjectBytes} bytes.")));
        }

        // 1. Parse and validate clientDataJSON
        var clientDataResult = ParseAndValidateClientData(response.ClientDataJson, "webauthn.create", expectedChallenge);
        if (clientDataResult.IsFailure)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(clientDataResult.Error));
        }

        var clientData = clientDataResult.Value;
        var clientDataHash = SHA256.HashData(clientData.RawClientDataJson);

        // 2. Parse attestationObject (CBOR map: fmt, authData, attStmt)
        var attestationResult = ParseAttestationObject(response.AttestationObject);
        if (attestationResult.IsFailure)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(attestationResult.Error));
        }

        var attestationObject = attestationResult.Value;
        var authData = attestationObject.AuthenticatorData;

        // 3. Verify RP ID Hash: SHA256(rpId) == authData.rpIdHash
        var expectedRpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(_options.RpId));
        if (!CryptographicOperations.FixedTimeEquals(authData.RpIdHash, expectedRpIdHash))
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.InvalidToken("RP ID hash in authenticatorData does not match expected RP ID.")));
        }

        // 4. Verify User Present (UP) flag
        if (!authData.UserPresent)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.DecryptionFailed("User Present (UP) bit was not set in registration authenticatorData.")));
        }

        // 5. Verify Attested Credential Data is present
        if (authData.AttestedCredentialData is null)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.InvalidToken("Attested Credential Data missing from registration authenticatorData.")));
        }

        var attestedCred = authData.AttestedCredentialData;
        var credAlgorithm = attestedCred.PublicKey.Algorithm;
        if (!_options.SupportedAlgorithms.Contains(credAlgorithm))
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.UnsupportedAlgorithm(credAlgorithm.ToString(), $"Credential algorithm '{credAlgorithm}' is not in the Relying Party's SupportedAlgorithms list.")));
        }

        if (_options.DefaultUserVerification == UserVerificationRequirement.Required && !authData.UserVerified)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.DecryptionFailed("User Verification (UV) was required but not performed by authenticator during registration.")));
        }

        if (!authData.BackupEligibility && authData.BackupState)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.InvalidToken("AuthenticatorData contains invalid backup flags: BackupState is set but BackupEligibility is not set (W3C WebAuthn L3 §6.3.3 violation).")));
        }

        // 6. Verify Attestation Statement with matching verifier
        var verifier = _attestationVerifiers.FirstOrDefault(v => string.Equals(v.Format, attestationObject.Format, StringComparison.OrdinalIgnoreCase));
        if (verifier is null)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(
                SecurityError.UnsupportedAlgorithm(attestationObject.Format, $"Unsupported attestation statement format '{attestationObject.Format}'.")));
        }

        var verificationResult = verifier.Verify(attestationObject.Statement, authData, clientDataHash);
        if (verificationResult.IsFailure)
        {
            return Task.FromResult(Result<VerifiedCredentialRegistration>.Failure(verificationResult.Error));
        }

        var verified = new VerifiedCredentialRegistration(
            credentialId: attestedCred.CredentialId,
            userHandle: userHandle,
            publicKey: attestedCred.PublicKey,
            signCount: authData.SignCount,
            aaguid: attestedCred.Aaguid,
            isBackupEligible: authData.BackupEligibility,
            isBackedUp: authData.BackupState,
            attestationFormat: attestationObject.Format);

        return Task.FromResult(Result<VerifiedCredentialRegistration>.Success(verified));
    }

    /// <summary>
    /// Generates the options payload required to initiate a credential assertion (authentication) ceremony.
    /// </summary>
    /// <param name="customOptions">Optional overrides for default options (only <c>Challenge</c> is replaced with a newly generated challenge).</param>
    /// <returns>A new <see cref="CredentialRequestOptions"/> instance containing a fresh cryptographic challenge.</returns>
    /// <exception cref="InvalidOperationException"><see cref="WebAuthnOptions.ChallengeLengthBytes"/> is less than 16 bytes.</exception>
    public CredentialRequestOptions CreateAuthenticationOptions(CredentialRequestOptions? customOptions = null)
    {
        if (_options.ChallengeLengthBytes < MinChallengeBytes)
        {
            throw new InvalidOperationException($"WebAuthn ChallengeLengthBytes must be at least {MinChallengeBytes} bytes.");
        }

        var challenge = new byte[_options.ChallengeLengthBytes];
        RandomNumberGenerator.Fill(challenge);

        if (customOptions is not null)
        {
            return customOptions with { Challenge = challenge };
        }

        return new CredentialRequestOptions(challenge, _options.RpId)
        {
            TimeoutMilliseconds = _options.CeremonyTimeoutMilliseconds,
            UserVerification = _options.DefaultUserVerification
        };
    }

    /// <summary>
    /// Validates an authenticator assertion response during authentication.
    /// </summary>
    /// <param name="response">The raw assertion response received from the browser.</param>
    /// <param name="expectedChallenge">The expected challenge issued to the client (at least 16 bytes).</param>
    /// <param name="storedPublicKey">The credential's stored COSE public key.</param>
    /// <param name="storedSignCount">The last recorded signature counter for the credential.</param>
    /// <param name="userVerificationRequired">A value indicating whether user verification is strictly required.</param>
    /// <param name="cancellationToken">A cancellation token checked before the synchronous in-memory verification executes.</param>
    /// <returns>
    /// A completed <see cref="Task{TResult}"/> containing a <see cref="Result{TValue}"/> with the verified
    /// <see cref="VerifiedCredentialAssertion"/> on success, or a security <see cref="Error"/> on failure.
    /// </returns>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="response"/>, <paramref name="expectedChallenge"/>, or <paramref name="storedPublicKey"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> has been canceled.</exception>
    public Task<Result<VerifiedCredentialAssertion>> VerifyAuthenticationAsync(
        AuthenticatorAssertionRawResponse response,
        byte[] expectedChallenge,
        CosePublicKey storedPublicKey,
        uint storedSignCount,
        bool userVerificationRequired = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(expectedChallenge);
        ArgumentNullException.ThrowIfNull(storedPublicKey);

        cancellationToken.ThrowIfCancellationRequested();

        if (expectedChallenge.Length < MinChallengeBytes)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.InvalidNonce($"WebAuthn expected challenge must be at least {MinChallengeBytes} bytes.")));
        }

        if (response.ClientDataJson.Length == 0 || response.ClientDataJson.Length > MaxClientDataJsonBytes)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.PayloadTooLarge($"WebAuthn clientDataJSON must be between 1 and {MaxClientDataJsonBytes} bytes.")));
        }

        if (response.AuthenticatorData.Length > MaxAuthenticatorDataBytes)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.PayloadTooLarge($"WebAuthn authenticatorData exceeds maximum permitted size of {MaxAuthenticatorDataBytes} bytes.")));
        }

        if (response.Signature.Length == 0 || response.Signature.Length > MaxSignatureBytes)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.PayloadTooLarge($"WebAuthn assertion signature must be between 1 and {MaxSignatureBytes} bytes.")));
        }

        // 1. Parse and validate clientDataJSON
        var clientDataResult = ParseAndValidateClientData(response.ClientDataJson, "webauthn.get", expectedChallenge);
        if (clientDataResult.IsFailure)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(clientDataResult.Error));
        }

        var clientData = clientDataResult.Value;
        var clientDataHash = SHA256.HashData(clientData.RawClientDataJson);

        // 2. Parse authenticatorData
        var authDataResult = _authDataParser.Parse(response.AuthenticatorData);
        if (authDataResult.IsFailure)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(authDataResult.Error));
        }

        var authData = authDataResult.Value;
        if (authData.AttestedCredentialData is not null)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.InvalidToken("Authentication assertion authenticatorData must not have the AttestedCredentialData (AT) flag set.")));
        }

        // 3. Verify RP ID Hash: SHA256(rpId) == authData.rpIdHash
        var expectedRpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(_options.RpId));
        if (!CryptographicOperations.FixedTimeEquals(authData.RpIdHash, expectedRpIdHash))
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.InvalidToken("RP ID hash in authenticatorData does not match expected RP ID.")));
        }

        // 4. Verify User Present (UP) flag
        if (!authData.UserPresent)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.DecryptionFailed("User Present (UP) bit was not set during authentication.")));
        }

        // 5. Verify User Verified (UV) flag if required
        var uvRequired = userVerificationRequired || _options.DefaultUserVerification == UserVerificationRequirement.Required;
        if (uvRequired && !authData.UserVerified)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.DecryptionFailed("User Verification (UV) was required but not performed by authenticator.")));
        }

        // 5a. Verify Backup flags consistency (W3C WebAuthn L3 §6.3.3)
        if (!authData.BackupEligibility && authData.BackupState)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.InvalidToken("AuthenticatorData contains invalid backup flags: BackupState is set but BackupEligibility is not set (W3C WebAuthn L3 §6.3.3 violation).")));
        }

        // 6. Verify Signature Counter (Replay / Cloned Authenticator Protection)
        if (storedSignCount > 0 && authData.SignCount <= storedSignCount)
        {
            _logger.LogWarning(
                "AUTHENTICATOR_CLONE_DETECTED: Received SignCount {Current} is not greater than stored {Stored}.",
                authData.SignCount,
                storedSignCount);

            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(
                SecurityError.DecryptionFailed("Authenticator clone detected: signCount has not advanced.")));
        }

        // 7. Verify Signature: sign(authData.RawBytes || clientDataHash)
        var signedData = new byte[authData.RawBytes.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData.RawBytes, 0, signedData, 0, authData.RawBytes.Length);
        Buffer.BlockCopy(clientDataHash, 0, signedData, authData.RawBytes.Length, clientDataHash.Length);

        var signatureValid = VerifyAssertionSignature(storedPublicKey, signedData, response.Signature);
        if (signatureValid.IsFailure)
        {
            return Task.FromResult(Result<VerifiedCredentialAssertion>.Failure(signatureValid.Error));
        }

        var verified = new VerifiedCredentialAssertion(
            credentialId: response.RawId,
            updatedSignCount: authData.SignCount,
            userVerified: authData.UserVerified,
            userPresent: authData.UserPresent,
            isBackedUp: authData.BackupState,
            userHandle: response.UserHandle);

        return Task.FromResult(Result<VerifiedCredentialAssertion>.Success(verified));
    }

    internal Result<CollectedClientData> ParseAndValidateClientData(
        byte[] rawJsonBytes,
        string expectedType,
        byte[] expectedChallenge)
    {
        if (rawJsonBytes is null || rawJsonBytes.Length == 0 || rawJsonBytes.Length > MaxClientDataJsonBytes)
        {
            return Result<CollectedClientData>.Failure(
                SecurityError.PayloadTooLarge($"WebAuthn clientDataJSON must be between 1 and {MaxClientDataJsonBytes} bytes."));
        }

        try
        {
            var reader = new Utf8JsonReader(rawJsonBytes, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16
            });

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return Result<CollectedClientData>.Failure(
                    SecurityError.InvalidToken("Invalid clientDataJSON: root value must be a JSON object."));
            }

            var seenProperties = new HashSet<string>(StringComparer.Ordinal);
            bool hasType = false;
            string? typeVal = null;
            bool hasChallenge = false;
            string? challengeStr = null;
            bool hasOrigin = false;
            string? originStr = null;
            bool? crossOrigin = null;

            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    break;
                }

                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    return Result<CollectedClientData>.Failure(
                        SecurityError.InvalidToken("Invalid clientDataJSON structure."));
                }

                var propName = reader.GetString()!;
                if (!seenProperties.Add(propName))
                {
                    return Result<CollectedClientData>.Failure(
                        SecurityError.InvalidToken($"Invalid clientDataJSON: duplicate JSON property '{propName}' is prohibited."));
                }

                if (!reader.Read())
                {
                    return Result<CollectedClientData>.Failure(
                        SecurityError.InvalidToken("Invalid clientDataJSON: unexpected end of JSON payload."));
                }

                switch (propName)
                {
                    case "type":
                        if (reader.TokenType != JsonTokenType.String)
                        {
                            return Result<CollectedClientData>.Failure(
                                SecurityError.InvalidToken("Invalid clientData type: expected string value."));
                        }

                        hasType = true;
                        typeVal = reader.GetString();
                        break;

                    case "challenge":
                        if (reader.TokenType != JsonTokenType.String)
                        {
                            return Result<CollectedClientData>.Failure(
                                SecurityError.InvalidToken("Invalid challenge in clientData: expected string value."));
                        }

                        hasChallenge = true;
                        challengeStr = reader.GetString();
                        break;

                    case "origin":
                        if (reader.TokenType != JsonTokenType.String)
                        {
                            return Result<CollectedClientData>.Failure(
                                SecurityError.InvalidToken("Invalid origin in clientData: expected string value."));
                        }

                        hasOrigin = true;
                        originStr = reader.GetString();
                        break;

                    case "crossOrigin":
                        if (reader.TokenType is JsonTokenType.True or JsonTokenType.False)
                        {
                            crossOrigin = reader.GetBoolean();
                        }
                        else if (reader.TokenType != JsonTokenType.Null)
                        {
                            return Result<CollectedClientData>.Failure(
                                SecurityError.InvalidToken("Invalid crossOrigin in clientData: expected boolean value."));
                        }

                        break;

                    default:
                        if (!SkipAndCheckNoDuplicateJsonKeys(ref reader, maxDepth: 12))
                        {
                            return Result<CollectedClientData>.Failure(
                                SecurityError.InvalidToken("Invalid clientDataJSON: duplicate nested JSON property detected."));
                        }

                        break;
                }
            }

            if (reader.Read())
            {
                return Result<CollectedClientData>.Failure(
                    SecurityError.InvalidToken("Invalid clientDataJSON: unexpected trailing tokens."));
            }

            if (!hasType || !string.Equals(typeVal, expectedType, StringComparison.Ordinal))
            {
                return Result<CollectedClientData>.Failure(
                    SecurityError.InvalidToken($"Invalid clientData type: expected '{expectedType}'."));
            }

            if (!hasChallenge)
            {
                return Result<CollectedClientData>.Failure(SecurityError.InvalidToken("Missing challenge in clientData."));
            }

            if (string.IsNullOrEmpty(challengeStr))
            {
                return Result<CollectedClientData>.Failure(SecurityError.InvalidToken("Empty challenge in clientData."));
            }

            var receivedChallenge = Base64UrlDecode(challengeStr);
            if (!CryptographicOperations.FixedTimeEquals(receivedChallenge, expectedChallenge))
            {
                return Result<CollectedClientData>.Failure(SecurityError.DecryptionFailed("Client challenge mismatch."));
            }

            if (!hasOrigin)
            {
                return Result<CollectedClientData>.Failure(SecurityError.InvalidToken("Missing origin in clientData."));
            }

            if (string.IsNullOrEmpty(originStr) || !_options.AllowedOrigins.Contains(originStr))
            {
                return Result<CollectedClientData>.Failure(
                    SecurityError.SecurityPolicyViolation("WebAuthn.Origin", $"Origin '{originStr}' is not authorized."));
            }

            if (crossOrigin == true && !_options.AllowCrossOrigin)
            {
                return Result<CollectedClientData>.Failure(
                    Error.Failure("WebAuthn.CrossOrigin", "Cross-origin WebAuthn requests are not allowed by policy."));
            }

            var clientData = new CollectedClientData(expectedType, challengeStr, originStr, rawJsonBytes, crossOrigin);
            return Result<CollectedClientData>.Success(clientData);
        }
        catch (Exception ex)
        {
            return Result<CollectedClientData>.Failure(SecurityError.InvalidToken($"Invalid clientDataJSON: {ex.Message}"));
        }
    }

    private static bool SkipAndCheckNoDuplicateJsonKeys(ref Utf8JsonReader reader, int maxDepth)
    {
        if (maxDepth < 0)
        {
            return false;
        }

        if (reader.TokenType == JsonTokenType.StartObject)
        {
            var keys = new HashSet<string>(StringComparer.Ordinal);
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    return true;
                }

                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    return false;
                }

                var key = reader.GetString()!;
                if (!keys.Add(key) || !reader.Read() || !SkipAndCheckNoDuplicateJsonKeys(ref reader, maxDepth - 1))
                {
                    return false;
                }
            }

            return false;
        }

        if (reader.TokenType == JsonTokenType.StartArray)
        {
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndArray)
                {
                    return true;
                }

                if (!SkipAndCheckNoDuplicateJsonKeys(ref reader, maxDepth - 1))
                {
                    return false;
                }
            }

            return false;
        }

        return true;
    }

    internal Result<AttestationObject> ParseAttestationObject(byte[] attestationCbor)
    {
        if (attestationCbor is null || attestationCbor.Length == 0 || attestationCbor.Length > MaxAttestationObjectBytes)
        {
            return Result<AttestationObject>.Failure(
                SecurityError.PayloadTooLarge($"WebAuthn attestationObject must be between 1 and {MaxAttestationObjectBytes} bytes."));
        }

        try
        {
            var reader = new CborReader(attestationCbor, CborConformanceMode.Strict);
            var topMapLen = reader.ReadStartMap();
            if (!topMapLen.HasValue || topMapLen.Value > 16)
            {
                return Result<AttestationObject>.Failure(
                    SecurityError.InvalidToken("Indefinite-length or oversized CBOR map in attestationObject is prohibited."));
            }

            var seenTopKeys = new HashSet<string>(StringComparer.Ordinal);
            string? fmt = null;
            byte[]? authDataBytes = null;
            byte[]? attStmtBytes = null;
            byte[]? sig = null;
            long? alg = null;
            List<byte[]>? x5c = null;
            string? ver = null;
            byte[]? pubArea = null;
            int stmtFieldCount = 0;

            for (int i = 0; i < topMapLen.Value; i++)
            {
                if (reader.PeekState() != CborReaderState.TextString)
                {
                    return Result<AttestationObject>.Failure(
                        SecurityError.InvalidToken("attestationObject CBOR map keys must be definite-length text strings."));
                }

                var key = reader.ReadTextString();
                if (!seenTopKeys.Add(key))
                {
                    return Result<AttestationObject>.Failure(
                        SecurityError.InvalidToken($"Duplicate CBOR key '{key}' in attestationObject is prohibited."));
                }

                switch (key)
                {
                    case "fmt":
                        if (reader.PeekState() != CborReaderState.TextString)
                        {
                            return Result<AttestationObject>.Failure(
                                SecurityError.InvalidToken("attestationObject 'fmt' must be a definite-length text string."));
                        }

                        fmt = reader.ReadTextString();
                        break;

                    case "authData":
                        if (reader.PeekState() != CborReaderState.ByteString)
                        {
                            return Result<AttestationObject>.Failure(
                                SecurityError.InvalidToken("attestationObject 'authData' must be a definite-length byte string."));
                        }

                        authDataBytes = reader.ReadByteString();
                        break;

                    case "attStmt":
                        if (reader.PeekState() != CborReaderState.StartMap)
                        {
                            return Result<AttestationObject>.Failure(
                                SecurityError.InvalidToken("attestationObject 'attStmt' must be a CBOR map."));
                        }

                        var stmtMapLen = reader.ReadStartMap();
                        if (!stmtMapLen.HasValue || stmtMapLen.Value > 32)
                        {
                            return Result<AttestationObject>.Failure(
                                SecurityError.InvalidToken("Indefinite-length or oversized 'attStmt' CBOR map is prohibited."));
                        }

                        stmtFieldCount = stmtMapLen.Value;
                        var seenStmtKeys = new HashSet<string>(StringComparer.Ordinal);
                        byte[]? rawStatementPayload = null;

                        for (int j = 0; j < stmtMapLen.Value; j++)
                        {
                            if (reader.PeekState() != CborReaderState.TextString)
                            {
                                return Result<AttestationObject>.Failure(
                                    SecurityError.InvalidToken("attStmt CBOR map keys must be definite-length text strings."));
                            }

                            var stmtKey = reader.ReadTextString();
                            if (!seenStmtKeys.Add(stmtKey))
                            {
                                return Result<AttestationObject>.Failure(
                                    SecurityError.InvalidToken($"Duplicate CBOR key '{stmtKey}' in attStmt is prohibited."));
                            }

                            switch (stmtKey)
                            {
                                case "sig":
                                    if (reader.PeekState() != CborReaderState.ByteString)
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'sig' must be a definite-length byte string."));
                                    }

                                    sig = reader.ReadByteString();
                                    break;

                                case "alg":
                                    if (reader.PeekState() is not (CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger))
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'alg' must be an integer."));
                                    }

                                    alg = reader.ReadInt64();
                                    break;

                                case "x5c":
                                    if (reader.PeekState() != CborReaderState.StartArray)
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'x5c' must be a CBOR array."));
                                    }

                                    var certsLen = reader.ReadStartArray();
                                    if (!certsLen.HasValue || certsLen.Value > 16)
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'x5c' array must have a definite length <= 16."));
                                    }

                                    x5c = new List<byte[]>(certsLen.Value);
                                    for (int c = 0; c < certsLen.Value; c++)
                                    {
                                        if (reader.PeekState() != CborReaderState.ByteString)
                                        {
                                            return Result<AttestationObject>.Failure(
                                                SecurityError.InvalidToken("attStmt 'x5c' entries must be definite-length byte strings."));
                                        }

                                        x5c.Add(reader.ReadByteString());
                                    }

                                    reader.ReadEndArray();
                                    break;

                                case "response":
                                    if (reader.PeekState() == CborReaderState.ByteString)
                                    {
                                        rawStatementPayload = reader.ReadByteString();
                                    }
                                    else if (reader.PeekState() == CborReaderState.TextString)
                                    {
                                        rawStatementPayload = Encoding.UTF8.GetBytes(reader.ReadTextString());
                                    }
                                    else
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'response' must be a definite-length byte or text string."));
                                    }

                                    break;

                                case "certInfo":
                                    if (reader.PeekState() != CborReaderState.ByteString)
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'certInfo' must be a definite-length byte string."));
                                    }

                                    rawStatementPayload = reader.ReadByteString();
                                    break;

                                case "pubArea":
                                    if (reader.PeekState() != CborReaderState.ByteString)
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'pubArea' must be a definite-length byte string."));
                                    }

                                    pubArea = reader.ReadByteString();
                                    break;

                                case "ver":
                                    if (reader.PeekState() != CborReaderState.TextString)
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt 'ver' must be a definite-length text string."));
                                    }

                                    ver = reader.ReadTextString();
                                    break;

                                default:
                                    if (!CoseKeyParser.TrySkipDefiniteCborValue(reader, maxDepth: 8))
                                    {
                                        return Result<AttestationObject>.Failure(
                                            SecurityError.InvalidToken("attStmt contains indefinite-length or excessively nested CBOR value."));
                                    }

                                    break;
                            }
                        }

                        reader.ReadEndMap();
                        if (rawStatementPayload is not null)
                        {
                            attStmtBytes = rawStatementPayload;
                        }

                        break;

                    default:
                        if (!CoseKeyParser.TrySkipDefiniteCborValue(reader, maxDepth: 8))
                        {
                            return Result<AttestationObject>.Failure(
                                SecurityError.InvalidToken("attestationObject contains indefinite-length or excessively nested CBOR value."));
                        }

                        break;
                }
            }

            reader.ReadEndMap();
            if (reader.BytesRemaining > 0)
            {
                return Result<AttestationObject>.Failure(SecurityError.InvalidToken("Unexpected trailing data in attestationObject CBOR."));
            }

            if (string.IsNullOrEmpty(fmt))
            {
                return Result<AttestationObject>.Failure(SecurityError.InvalidToken("Missing 'fmt' in attestationObject."));
            }

            if (authDataBytes is null || authDataBytes.Length == 0)
            {
                return Result<AttestationObject>.Failure(SecurityError.InvalidToken("Missing or empty 'authData' in attestationObject."));
            }

            var authDataResult = _authDataParser.Parse(authDataBytes);
            if (authDataResult.IsFailure)
            {
                return Result<AttestationObject>.Failure(authDataResult.Error);
            }

            var statement = new AttestationStatement(fmt, attStmtBytes ?? Array.Empty<byte>(), sig, alg, x5c)
            {
                Version = ver,
                PubArea = pubArea,
                FieldCount = stmtFieldCount
            };
            var attestationObj = new AttestationObject(authDataResult.Value, statement, attestationCbor);

            return Result<AttestationObject>.Success(attestationObj);
        }
        catch (Exception ex)
        {
            return Result<AttestationObject>.Failure(SecurityError.InvalidToken($"Failed to parse attestationObject CBOR: {ex.Message}"));
        }
    }

    internal static Result VerifyAssertionSignature(CosePublicKey pubKey, byte[] signedData, byte[] signature)
    {
        try
        {
            if (pubKey.KeyType == CoseKeyType.Ec2 && pubKey.X is not null && pubKey.Y is not null &&
                pubKey.Modulus is null && pubKey.Exponent is null)
            {
                var curve = pubKey.Curve == CoseEllipticCurve.P384 ? ECCurve.NamedCurves.nistP384
                    : pubKey.Curve == CoseEllipticCurve.P521 ? ECCurve.NamedCurves.nistP521
                    : ECCurve.NamedCurves.nistP256;

                var ecParams = new ECParameters
                {
                    Curve = curve,
                    Q = new ECPoint { X = pubKey.X, Y = pubKey.Y }
                };

                ecParams.Validate();
                using var ecdsa = ECDsa.Create(ecParams);
                var hashAlg = pubKey.Algorithm == CoseAlgorithmIdentifier.ES384 ? HashAlgorithmName.SHA384
                    : pubKey.Algorithm == CoseAlgorithmIdentifier.ES512 ? HashAlgorithmName.SHA512
                    : HashAlgorithmName.SHA256;

                var valid = ecdsa.VerifyData(signedData, signature, hashAlg, DSASignatureFormat.Rfc3279DerSequence) ||
                            ecdsa.VerifyData(signedData, signature, hashAlg);

                return valid
                    ? Result.Success()
                    : Result.Failure(SecurityError.DecryptionFailed("WebAuthn assertion ECDSA signature verification failed."));
            }

            if (pubKey.KeyType == CoseKeyType.Rsa && pubKey.Modulus is not null && pubKey.Exponent is not null &&
                pubKey.X is null && pubKey.Y is null)
            {
                var rsaParams = new RSAParameters
                {
                    Modulus = pubKey.Modulus,
                    Exponent = pubKey.Exponent
                };

                using var rsa = RSA.Create(rsaParams);
                var hashAlg = pubKey.Algorithm is CoseAlgorithmIdentifier.RS384 or CoseAlgorithmIdentifier.PS384 ? HashAlgorithmName.SHA384
                    : pubKey.Algorithm is CoseAlgorithmIdentifier.RS512 or CoseAlgorithmIdentifier.PS512 ? HashAlgorithmName.SHA512
                    : HashAlgorithmName.SHA256;
                var padding = pubKey.Algorithm is CoseAlgorithmIdentifier.PS256 or CoseAlgorithmIdentifier.PS384 or CoseAlgorithmIdentifier.PS512
                    ? RSASignaturePadding.Pss
                    : RSASignaturePadding.Pkcs1;
                var valid = rsa.VerifyData(signedData, signature, hashAlg, padding);

                return valid
                    ? Result.Success()
                    : Result.Failure(SecurityError.DecryptionFailed("WebAuthn assertion RSA signature verification failed."));
            }

            if (pubKey.KeyType == CoseKeyType.Okp)
            {
                if (pubKey.Curve == CoseEllipticCurve.Ed25519 && pubKey.X is { Length: 32 } &&
                    pubKey.Y is null && pubKey.Modulus is null && pubKey.Exponent is null)
                {
                    var valid = Cryptography.Ed25519Verifier.Verify(pubKey.X, signedData, signature);
                    return valid
                        ? Result.Success()
                        : Result.Failure(Error.Failure("WebAuthn.InvalidSignature", "WebAuthn assertion EdDSA signature verification failed."));
                }

                return Result.Failure(SecurityError.InvalidKey($"Unsupported key type: {pubKey.KeyType}"));
            }

            return Result.Failure(SecurityError.InvalidKey($"Unsupported key type: {pubKey.KeyType}"));
        }
        catch (Exception ex)
        {
            return Result.Failure(SecurityError.DecryptionFailed($"Signature verification failed: {ex.Message}"));
        }
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var output = input.Replace('-', '+').Replace('_', '/');
        switch (output.Length % 4)
        {
            case 2:
                output += "==";
                break;
            case 3:
                output += "=";
                break;
        }

        return Convert.FromBase64String(output);
    }
}
