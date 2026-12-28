# Level 11: Comprehensive Public API Coverage Verification

> **Showcase Level**: Level 11  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level11_ComprehensiveApiCoverage.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level11_ComprehensiveApiCoverage.cs)  
> **Packages**: All 23 Ecosystem Packages (`net10.0` + `netstandard2.0` Roslyn Analyzers)

---

## 1. Overview & Purpose

Level 11 serves as the exhaustive verification gate complementing Levels 00–10 to certify **396 / 396 public runtime methods (`100.00%`)** in `ShowcaseCoverageScanner` alongside complete semantic overload, DI extension, and Roslyn analyzer coverage:

1. **All DI Extension Graphs (`VerifyDependencyInjectionExtensionsAsync`)**: Registers `AddSecurityCore`, `AddKeyManagement`, `AddDistributedKeyRevocationNotifier`, `AddSecretProtection`, `AddVersionedSecretProtection`, `AddVersionedCredentialHmac`, `AddRsaKeyRing`, `AddLocalKmsKeyWrapping`, `AddRsaKeyEnvelopeProtector`, `AddSecurityPki`, `AddSaml2Security`, `AddWebAuthnFido2`, `AddFidoMds3`, `AddEricksonLopezCryptographyCore`, `AddBoundedArgon2PasswordHasher`, `AddEricksonLopezIdentityPasswordHasher`, `AddEricksonLopezPkcs11`, `AddSecurityMfa`, `AddZeroTrustMediatorAuthorization`, `AddDistributedTotpReplayStore`, `AddApiKeySupport`, `AddZeroTrustMultiPlaneAuthorization`, `AddFailClosedTokenDenyList`, `AddGenerationalPermissionCache`, `AddDPoPValidation`, `AddDistributedDPoPReplayStore`, `AddZeroTrustAuthorization`, `AddGoogleCloudKmsKeyWrapping`, and `AddZeroTrustPostgreSqlRevocationStore`.
2. **ASP.NET Core Auth Handlers & Middlewares**: Executes `SecurityPlaneAuthorizationHandler`, `AssuranceLevelAuthorizationHandler`, `TokenUseAuthorizationHandler`, `ZeroTrustAuthorizationHandler`, `ApiKeyAuthenticationHandler`, `SecurityHeadersMiddleware`, `ApiKeyAuthenticationMiddleware`, and `NullByteSanitizingStringJsonConverter` property-name round-trips.
3. **Key Revocation & Distributed Replay**: Tests `KeyRing` eviction (`InvalidateKey`, `InvalidateActiveKey`, `InvalidateAll`), `InProcessKeyRevocationNotifier`, `DelegateKeyRevocationNotifier`, and `DelegateTotpReplayStore`.
4. **Mediator Zero-Trust Pipeline, DPoP & Tenant CIDR**: Verifies `ZeroTrustAuthorizationBehavior<TRequest,TResponse>` + `ZeroTrustMediatorOptions` separation of `[AllowAnonymousRequest]`, `[AllowAnyAuthenticatedUser]`, and `[RequirePlane]`/`[RequireAal]`/`[RequirePermission]` (`SEC-109`), `DPoPProofValidator.TryComputeJwkThumbprint`, all 5 `IpAccessDecisionReason` variants (`AllowedByDefaultNoAllowRules`, `AllowedByMatchingRule`, `DeniedByMatchingRule`, `DeniedNoMatchingAllowRule`, `DeniedInvalidClientIp`), and all 4 `SecurityEventSeverity` levels (`Informational`, `Warning`, `High`, `Critical`).
5. **Protocols, PKI, FIDO2, SAML2, XmlDSig & Testing Doubles**: Executes remaining builders (`Fido2AttestationTestBuilder`, `SamlTestMessageBuilder`), `SecurityAssert`, `XmlDigitalSignatureService`, and offline protocol facades.

---

## 2. Execution & Verification

```powershell
dotnet run --project "samples/EricksonLopez.Security.Showcase/EricksonLopez.Security.Showcase.csproj" -c Release -- --all
```
