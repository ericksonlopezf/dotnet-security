# API Design & Architectural Rationale — EricksonLopez.Security

> **Version**: v2.0.0  
> **Target Frameworks**: .NET 10.0 LTS (`net10.0`) | `netstandard2.0` (`EricksonLopez.Security.Analyzers`)  
> **Core Paradigms**: Clean Architecture, Result Pattern, Native AOT, Span Ergonomics, Misuse Resistance.

---

## 1. Design Philosophy & Core Tenets

The public API of `EricksonLopez.Security` adheres to the guiding principle:
> *"Make secure software easy to write and insecure software hard or impossible to write."*

### Architectural Invariants
1. **Explicit Strongly-Typed Contracts**: Primitive types (`string`, `byte[]`) are wrapped in domain primitives (`KeyIdentifier`, `KeyVersion`, `ApiKeyId`, `Nonce`, `Salt`, `Fingerprint`) to eliminate parameter transposition errors.
2. **Zero Ambient State / No Global Singletons**: All components are registered via `Microsoft.Extensions.DependencyInjection` and configured via standard options patterns (`IOptions<TOptions>`).
3. **Functional Error Handling via Result Pattern**: Anticipated failures (invalid password, expired key, wrong token, tampered envelope) return `Result` or `Result<T>` from `EricksonLopez.Result` with typed `SecurityError` codes. Exceptions are reserved exclusively for developer-induced precondition bugs (`ArgumentNullException`).
4. **Immutability by Default**: Security value objects and envelope structures are immutable records (`record`, `readonly struct`).
5. **Memory Hygiene**: Ephemeral keys, nonces, and plaintext buffers implement `IDisposable` and immediately wipe their memory contents via `CryptographicOperations.ZeroMemory`.
6. **Side-Channel Timing Resistance**: All credential, token, and hash verifications strictly enforce `CryptographicOperations.FixedTimeEquals`.

---

## 2. API Surface Catalog Across All 23 Packages

### Tier 0: Abstractions & Domain Contracts
- **`EricksonLopez.Security.Abstractions`**:
  - `Primitives/`: `KeyIdentifier`, `KeyVersion`, `KeyPurpose`, `KeyStatus`, `KeyMetadata`, `CryptographicKey`, `Redacted<T>`, `ISecret`, `ISecret<T>`, `ISecretBuffer`, `SecurityStamp`, `ApiKeyId`, `ApiKey`, `OpaqueToken`, `Nonce`, `Salt`, `Fingerprint`.
  - `Cryptography/`: `AeadAlgorithm`, `EncryptedData`, `SecurityEnvelope`, `IAuthenticatedEncryptionEngine`, `IEncryptionKeyProvider`, `ISecurityEnvelopeSerializer`.
  - `KeyManagement/`: `IKeyRing`, `IKeyStore`, `IKeyLifecycleManager`.
  - `Passwords/`: `PasswordHashAlgorithm`, `PasswordVerificationResult`, `IPasswordHasher`, `PasswordHash`.
  - `Tokens/`: `ITokenGenerator`, `ITokenHasher`, `IApiKeyGenerator`, `IApiKeyValidator`, `IApiKeyStore`, `ApiKeyIssuanceResult`.
  - `Secrets/`: `ISecretProtector`, `ISecretStore`, `ISecretResolver`.
  - `Randomness/`: `ICryptographicRandomNumberGenerator`, `IConstantTimeComparer`.
  - `Policies/`: `ISecurityPolicy<T>`, `PasswordPolicy`, `KeyRotationPolicy`, `ApiKeyPolicy`, `TokenPolicy`.
  - `Events/`: `ISecurityEvent`, `SecurityEventSeverity`, `KeyRotatedEvent`, `KeyRevokedEvent`, `SecretRotatedEvent`, `ApiKeyCreatedEvent`, `ApiKeyRevokedEvent`.
  - `Errors/`: `SecurityError` (Standardized factory for all failure codes).

### Tier 1: Core Cryptographic & Security Engines
- **`EricksonLopez.Security`**:
  - `AesGcmEncryptionEngine`, `ChaCha20Poly1305EncryptionEngine`, `HkdfAesGcmEncryptionEngine` (classical HKDF-SHA256/512 per-message key isolation + AES-256-GCM; ML-KEM-768 roadmap documented in ADR-025).
  - `BinarySecurityEnvelopeSerializer` (Compact binary stream encoding).
  - `KeyLifecycleManager`, `KeyRing` (Multi-version key state transitions).
  - `Pbkdf2PasswordHasher` (210k SHA-512 default), `Argon2idPasswordHasher` (RFC 9106 memory-hard via `Konscious`), `LegacyPbkdf2PasswordHasher`, `CompositePasswordHasher`.
  - `OpaqueTokenGenerator`, `HmacSha256TokenHasher` (mandatory ≥ 256-bit key), `ApiKeyGenerator`, `ApiKeyValidator`.
  - `AesGcmSecretProtector`, `CompositeSecretResolver`.
- **`EricksonLopez.Security.Cryptography`**:
  - `ConstantTimeComparer`, `TimingSafeString`.
  - `CryptographicRandom` (CSPRNG wrapper with span overloads).
  - Direct PBKDF2 and Argon2id primitive implementations.
- **`EricksonLopez.Security.Mfa`**:
  - `TotpService` (RFC 6238 TOTP with configurable time-step and drift window).
  - `HotpService` (RFC 4226 counter-based OTP).
  - `RecoveryCodeGenerator` (Single-use high-entropy emergency codes).
  - `Base32Encoding`, `OtpUriBuilder` (Authenticator app QR URI generator).
- **`EricksonLopez.Security.ZeroTrust`**:
  - `AbacPolicyEngine`, `AbacContext`, `AbacPolicy`, `AbacRule`, `ITokenRevocationStore`.
  - NIST SP 800-162 & XACML Deny-Overrides evaluation logic.
- **`EricksonLopez.Security.ZeroTrust.PostgreSql`**:
  - `PostgreSqlTokenRevocationStore`, `ZeroTrustPostgreSqlOptions`, `AddZeroTrustPostgreSqlRevocationStore(...)`.
  - Durable Native AOT `NpgsqlDataSource` token revocation persistence.
- **`EricksonLopez.Security.WebAuthn.Fido2`**:
  - `WebAuthnCeremonyService` (Registration & assertion ceremonies).
  - `AuthenticatorDataParser`, `CoseKeyParser`.
  - Attestation verifiers: `PackedAttestationVerifier`, `TpmAttestationVerifier`, `AndroidSafetyNetAttestationVerifier`, `FidoU2FAttestationVerifier`, `NoneAttestationVerifier`.
- **`EricksonLopez.Security.WebAuthn.Fido2.Mds3`**:
  - `HttpMds3MetadataService`, `IMds3MetadataService`, `Mds3Options`.
  - FIDO Alliance MDS3 JWT BLOB parser and authenticator status cache.
- **`EricksonLopez.Security.Saml2`**:
  - `Saml2Service` (SP-initiated & IdP-initiated SSO, SLO, SP Metadata generation).
  - `Saml2XswValidator` (Anti-XML Signature Wrapping validation).
  - `Saml2SignatureValidator`, `Saml2AssertionDecryptor`, `Saml2ClaimsMapper`.

### Tier 2: Web, Mediator & Network Perimeter Integration
- **`EricksonLopez.Security.AspNetCore`**:
  - `SecurityHeadersMiddleware`, `SecurityHeadersOptions` (CSP, HSTS, X-Frame-Options, XCTO).
  - `DPoPProofValidator` (RFC 9449 proof-of-possession JWT binding).
  - `ApiKeyAuthenticationMiddleware`, `ApiKeyAuthenticationOptions`, `IdentityPasswordHasherBridge<TUser>`.
  - `IRequestSecurityContext`, `RequestSecurityContext`.
- **`EricksonLopez.Security.Mediator`**:
  - `ZeroTrustAuthorizationBehavior<TRequest, TResponse>`, `ZeroTrustMediatorOptions`, `AddZeroTrustMediatorAuthorization()` (fail-closed plane, tenant, and permission enforcement over `Result` / `Result<T>`).
- **`EricksonLopez.Security.Network`**:
  - `SafeSocketsHttpHandler` (Socket-level SSRF defense with DNS rebinding mitigation).
  - `SafeDnsResolver`, `IpAddressRange`, `TenantIpAccessEvaluator` (IANA special-purpose CIDR filtering).

### Tier 3: Enterprise Infrastructure, Cloud KMS & HSM Adapters
- **`EricksonLopez.Security.Pki`**:
  - `CertificateChainValidator`, `PkiOptions`, `CertificateValidationOptions`, `OcspRequestOptions`, `CrlCheckOptions`, `TimeStampRequestOptions` (Custom trust anchors, CRL/OCSP/TSA validation).
- **`EricksonLopez.Security.Privacy.Hibp`**:
  - `HaveIBeenPwnedClient`, `PasswordPwnedValidator` (k-Anonymity SHA-1 breach verification).
- **`EricksonLopez.Security.Cryptography.XmlDSig`**:
  - `XmlDigitalSignatureService`, `XmlDSigOptions` (W3C XML-DSig RFC 3275 enveloped, enveloping, detached).
- **`EricksonLopez.Security.Cryptography.Pkcs11`**:
  - `Pkcs11DigitalSignatureEngine`, `Pkcs11SessionManager`, `Pkcs11Options` (Hardware Security Module Cryptoki interop).
- **`EricksonLopez.Security.Azure`**:
  - `AzureKeyVaultKeyStore`, `AzureKeyVaultSecretStore` (`Azure.Security.KeyVault.*` KMS envelope wrapping & secrets integration).
- **`EricksonLopez.Security.Aws`**:
  - `AwsKmsKeyStore`, `AwsSecretsManagerSecretStore` (`AWSSDK.*` KMS envelope wrapping & secrets integration).
- **`EricksonLopez.Security.GoogleCloud`**:
  - `GoogleCloudKmsKeyStore`, `GoogleCloudSecretManagerStore` (`Google.Cloud.Kms.V1` and `Google.Cloud.SecretManager.V1` integration).
- **`EricksonLopez.Security.HashiCorpVault`**:
  - `HashiCorpVaultKeyStore`, `HashiCorpVaultSecretStore`, `HashiCorpVaultClient` (Vault Transit & KV v2 REST API integration).
- **`EricksonLopez.Security.OpenTelemetry`**:
  - `SecurityOpenTelemetryExtensions.AddEricksonLopezSecurityInstrumentation()` / `AddSecurityInstrumentation()` (OTel Tracer & Meter integration).

### Tier 4: Tooling, Testing & Static Analysis
- **`EricksonLopez.Security.Testing`**:
  - `FakeKeyStore`, `FakeSecretStore`, `FakeSecretProtector`, `FakePasswordHasher`, `DeterministicRandomNumberGenerator`, `SecurityAssert`.
- **`EricksonLopez.Security.Analyzers`**:
  - Semantic `IOperation` Roslyn Diagnostic Analyzers: `ELS0001` (`Warning`, constant-time comparison), `ELS0002` (`Warning`, `SecretBuffer` disposal), `ELS0003` (`Warning`, hardcoded credentials), `ELS0004` (`Error`, weak ciphers/hashes/PRNG), `ELS0005` (`Error`, unredacted logging/telemetry).

---

## 3. Backwards Compatibility & SemVer Governance

1. **Semantic Versioning 2.0.0**:
   - `MAJOR`: Breaking API contract alterations or removal of insecure legacy fallbacks (documented with migration examples in `CHANGELOG.md`).
   - `MINOR`: Backward-compatible feature additions, new cryptographic engines, or satellite adapters.
   - `PATCH`: Backward-compatible bug fixes and internal performance optimizations.
2. **Clean-Surface Policy**:
   - Active major releases enforce zero `[Obsolete]` symbols in the shipping solution (`scripts/verify-compliance.ps1`), providing clean breaking-change migration guides in `CHANGELOG.md` across major version boundaries.
