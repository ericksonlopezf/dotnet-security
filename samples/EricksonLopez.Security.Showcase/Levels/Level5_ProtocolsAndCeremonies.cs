// Copyright © Erickson Lopez. MIT License.

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using System.Xml;
using EricksonLopez.Security.Cryptography.XmlDSig;
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.Claims;
using EricksonLopez.Security.Saml2.Cryptography;
using EricksonLopez.Security.Saml2.Enums;
using EricksonLopez.Security.Saml2.Models;
using EricksonLopez.Security.Saml2.Services;
using EricksonLopez.Security.Saml2.Xsw;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using EricksonLopez.Security.WebAuthn.Fido2.Parsers;
using EricksonLopez.Security.WebAuthn.Fido2.Services;
using EricksonLopez.Security.WebAuthn.Fido2.Verifiers;
using Microsoft.Extensions.Options;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level5_ProtocolsAndCeremonies : ILevel
{
    public int LevelNumber => 5;

    public string Title => "Protocols & Ceremonies (Passkeys FIDO2, SAML 2.0, XmlDSig & C14N)";

    Task ILevel.RunAsync() => RunAsync();

    public static void Run() => RunAsync().GetAwaiter().GetResult();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 5: SECURITY PROTOCOLS & AUTHENTICATION CEREMONIES");
        Console.WriteLine("================================================================================");

        Console.WriteLine("\n[1] WebAuthn / FIDO2 Level 3 Passkeys Ceremony & Options:");

        var webAuthnOptsObj = new WebAuthnOptions
        {
            RpId = "identity.ericksonlopez.dev",
            RpName = "EricksonLopez Enterprise Identity",
            AllowedOrigins = { "https://identity.ericksonlopez.dev" },
            CeremonyTimeoutMilliseconds = 60_000,
            ChallengeLengthBytes = 32,
            DefaultUserVerification = UserVerificationRequirement.Required,
            DefaultResidentKey = ResidentKeyRequirement.Required,
            AllowCrossOrigin = false,
            AllowUntrustedAttestation = false,
            AllowNoneAttestation = true,
            SafetyNetMaxAge = TimeSpan.FromMinutes(1),
        };
        webAuthnOptsObj.SupportedAlgorithms.Add(CoseAlgorithmIdentifier.ES256);

        var webAuthnOptions = Options.Create(webAuthnOptsObj);
        var authDataParser = new AuthenticatorDataParser(new CoseKeyParser());
        var attestationVerifiers = new IAttestationVerifier[]
        {
            new NoneAttestationVerifier(),
            new PackedAttestationVerifier(),
        };

        var webAuthnService = new WebAuthnCeremonyService(webAuthnOptions, authDataParser, attestationVerifiers);
        var userEntity = new PublicKeyCredentialUserEntity(
            id: Encoding.UTF8.GetBytes("usr_fintech_cfo_001"),
            name: "cfo@enterprise.com",
            displayName: "Chief Financial Officer");

        var regOptions = webAuthnService.CreateRegistrationOptions(userEntity);
        var authOptions = webAuthnService.CreateAuthenticationOptions();
        Console.WriteLine($"  -> WebAuthn Registration: RP={regOptions.Rp.Id}, Timeout={regOptions.TimeoutMilliseconds}ms, Attestation={AttestationConveyancePreference.None}, Attachment={AuthenticatorAttachment.Platform}, CredType={PublicKeyCredentialType.PublicKey}");
        Console.WriteLine($"  -> WebAuthn Assertion: ChallengeBytes={authOptions.Challenge.Length}, UV={authOptions.UserVerification}");

        Console.WriteLine("\n[2] SAML 2.0 Web Browser SSO, SLO & Anti-XSW Service Provider:");

        using var rsaKey = RSA.Create(2048);
        var certRequest = new CertificateRequest("CN=EricksonLopez Signer, O=EricksonLopez, C=US", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var signingCert = certRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));

        var samlOptsObj = new Saml2Options
        {
            SpEntityId = "https://sp.ericksonlopez.dev/saml2/metadata",
            AssertionConsumerServiceUrl = "https://sp.ericksonlopez.dev/saml2/acs",
            IdpEntityId = "https://idp.example.com/app/saml2/exk12345",
            IdpSingleSignOnUrl = "https://idp.example.com/app/saml2/sso",
            IdpSingleLogoutUrl = "https://idp.example.com/app/saml2/slo",
            SpSingleLogoutUrl = "https://sp.example.com/saml2/slo",
            AuthnRequestBinding = Saml2Binding.HttpRedirect,
            DefaultNameIdFormat = Saml2NameIdFormat.EmailAddress,
            IdpSigningCertificate = signingCert,
            SpSigningCertificate = signingCert,
            SpDecryptionCertificate = signingCert,
            SignAuthnRequests = false,
            SignLogoutRequests = false,
            RequireSignedMessages = true,
            AllowedClockSkew = TimeSpan.FromMinutes(2),
            RequireAssertionExpiration = true,
            NameIdClaimType = System.Security.Claims.ClaimTypes.NameIdentifier,
            AllowIdpInitiatedSso = false,
            IdpInitiatedSsoMaxAssertionAge = TimeSpan.FromMinutes(5),
        };

        var saml2Service = new Saml2Service(
            Options.Create(samlOptsObj),
            new Saml2XswValidator(),
            new Saml2SignatureValidator(),
            new Saml2AssertionDecryptor(),
            new Saml2ClaimsMapper());

        var authnRequest = saml2Service.CreateAuthnRequest(relayState: "tenant_org_42");
        var spMetadata = saml2Service.GenerateSpMetadata();
        var sloParseRes = await saml2Service.ProcessLogoutRequestAsync("<samlp:LogoutRequest xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' ID='_slo_1' Version='2.0' IssueInstant='2026-09-08T00:00:00Z'/>");
        Console.WriteLine($"  -> SAML 2.0: ReqId={authnRequest.Id}, MetadataChars={spMetadata.Length}, SloProcessed={!sloParseRes.IsSuccess}, SigLoc={Saml2SignatureLocation.Assertion}, Status={Saml2StatusCode.Success}");

        Console.WriteLine("\n[3] W3C XML Digital Signatures (XmlDSig) & CanonicalXmlSerializer:");

        const string sampleXmlInvoice = "<Invoice Id=\"inv_2026_001\"><Amount Currency=\"USD\">50000.00</Amount><Customer>Acme Global</Customer></Invoice>";
        var xmlSigner = XmlDigitalSignatureService.Instance;
        IXmlDigitalSignatureVerifier verifier = xmlSigner;

        var signingOptions = new XmlSigningOptions
        {
            IncludeKeyInfo = true,
            CanonicalizationMethod = XmlDSigConstants.ExcC14nTransformUrl,
            SignatureMethod = XmlDSigConstants.RsaSha256Url,
            DigestMethod = XmlDSigConstants.Sha256DigestUrl,
            MaxCharactersInDocument = 1_048_576,
        };
        var signResult = xmlSigner.SignXml(sampleXmlInvoice, signingCert, signingOptions);
        var signedXmlString = signResult.Value;

        var verificationOptions = new XmlVerificationOptions
        {
            RequireTrustedCertificate = true,
            RequireRootElementCoverage = true,
            AllowMultipleSignatures = false,
            AllowDuplicateIds = false,
            MaxCharactersInDocument = 1_048_576,
            CustomTrustAnchors = { signingCert },
        };

        var verifyResult = verifier.VerifyXml(signedXmlString, signingCert, verificationOptions);
        var xmlDoc = new XmlDocument { PreserveWhitespace = true };
        xmlDoc.LoadXml(signedXmlString);
        var extractResult = verifier.VerifyAndExtractSignedElement(xmlDoc, signingCert, verificationOptions);

        // CanonicalXmlSerializer direct C14N APIs
        var inclusivePrefixes = CanonicalXmlSerializer.ParsePrefixList("ds #default");
        var c14nString = CanonicalXmlSerializer.CanonicalizeToString(xmlDoc, XmlDSigConstants.ExcC14nTransformUrl, inclusivePrefixes);
        var c14nBytes = CanonicalXmlSerializer.Canonicalize(xmlDoc, XmlDSigConstants.ExcC14nTransformUrl, inclusivePrefixes);

        Console.WriteLine($"  -> XmlDSig: Sign={signResult.IsSuccess}, Verify={verifyResult.IsSuccess}, Extracted={extractResult.IsSuccess}");
        Console.WriteLine($"  -> CanonicalXmlSerializer: Prefixes={inclusivePrefixes.Count}, StringLen={c14nString.Length}, Utf8Bytes={c14nBytes.Length}");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }
}
