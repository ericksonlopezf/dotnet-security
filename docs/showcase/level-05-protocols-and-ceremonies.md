# Level 05: Protocols & Authentication Ceremonies

> **Showcase Level**: Level 5  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level5_ProtocolsAndCeremonies.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level5_ProtocolsAndCeremonies.cs)  
> **Packages**: `EricksonLopez.Security.WebAuthn.Fido2`, `EricksonLopez.Security.Saml2`, `EricksonLopez.Security.Cryptography.XmlDSig`

---

## 1. WebAuthn / FIDO2 Level 3 Passkeys Ceremony

Demonstrates `WebAuthnCeremonyService`, `AuthenticatorDataParser`, `CoseKeyParser`, and all attestation verifiers (`NoneAttestationVerifier`, `PackedAttestationVerifier`, `TpmAttestationVerifier`, `AndroidSafetyNetAttestationVerifier`, `FidoU2fAttestationVerifier`).

---

## 2. SAML 2.0 Service Provider (SSO, SLO & Anti-XSW)

Demonstrates `Saml2Service` with `Saml2Options` (`Saml2Binding.HttpRedirect`, `Saml2NameIdFormat.EmailAddress`), `Saml2XswValidator`, `Saml2SignatureValidator`, `Saml2AssertionDecryptor`, `Saml2ClaimsMapper`, `CreateAuthnRequest`, `GenerateSpMetadata`, and `ProcessLogoutRequestAsync`.

---

## 3. W3C XML Digital Signatures (`XmlDSig`) & Canonicalization

```csharp
using EricksonLopez.Security.Cryptography.XmlDSig;

var signingOptions = new XmlSigningOptions
{
    IncludeKeyInfo = true,
    CanonicalizationMethod = XmlDSigConstants.ExcC14nTransformUrl,
    SignatureMethod = XmlDSigConstants.RsaSha256Url,
    DigestMethod = XmlDSigConstants.Sha256DigestUrl,
    MaxCharactersInDocument = 1_048_576,
};
```
Also executes `CanonicalXmlSerializer.ParsePrefixList`, `CanonicalizeToString`, `Canonicalize`, and `XmlDigitalSignatureService.Instance.VerifyAndExtractSignedElement`.
