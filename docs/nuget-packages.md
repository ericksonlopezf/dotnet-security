# NuGet Packages & Ecosystem Guide — EricksonLopez.Security

> **Version**: v2.0.0  
> **Total Published Packages**: 23  
> **Central Package Management**: Enabled via `Directory.Packages.props`

---

## 1. Package Inventory & Target Frameworks

| # | Package Name | Target Frameworks | Native AOT | Primary Classification |
|---|---|---|:---:|---|
| **01** | [`EricksonLopez.Security.Abstractions`](../src/EricksonLopez.Security.Abstractions) | `net10.0` | ✅ Yes | Core Contracts & Value Objects |
| **02** | [`EricksonLopez.Security`](../src/EricksonLopez.Security) | `net10.0` | ✅ Yes | Central Cryptographic Engine |
| **03** | [`EricksonLopez.Security.Cryptography`](../src/EricksonLopez.Security.Cryptography) | `net10.0` | ✅ Yes | Direct Primitives, Blind Index & Constant-Time |
| **04** | [`EricksonLopez.Security.AspNetCore`](../src/EricksonLopez.Security.AspNetCore) | `net10.0` | ✅ Yes | Web Security Headers, DPoP & API Key Auth |
| **05** | [`EricksonLopez.Security.Mediator`](../src/EricksonLopez.Security.Mediator) | `net10.0` | ✅ Yes | Zero Trust Mediator Authorization Pipeline |
| **06** | [`EricksonLopez.Security.Network`](../src/EricksonLopez.Security.Network) | `net10.0` | ✅ Yes | SSRF Defense & Socket Filter |
| **07** | [`EricksonLopez.Security.Mfa`](../src/EricksonLopez.Security.Mfa) | `net10.0` | ✅ Yes | RFC 6238 TOTP, HOTP & Recovery |
| **08** | [`EricksonLopez.Security.ZeroTrust`](../src/EricksonLopez.Security.ZeroTrust) | `net10.0` | ✅ Yes | NIST SP 800-162 Dynamic ABAC |
| **09** | [`EricksonLopez.Security.ZeroTrust.PostgreSql`](../src/EricksonLopez.Security.ZeroTrust.PostgreSql) | `net10.0` | ✅ Yes | Durable PostgreSQL Token Revocation Store |
| **10** | [`EricksonLopez.Security.WebAuthn.Fido2`](../src/EricksonLopez.Security.WebAuthn.Fido2) | `net10.0` | ✅ Yes | WebAuthn Level 3 Passkeys Ceremonies |
| **11** | [`EricksonLopez.Security.WebAuthn.Fido2.Mds3`](../src/EricksonLopez.Security.WebAuthn.Fido2.Mds3) | `net10.0` | ✅ Yes | FIDO Alliance MDS3 Metadata Cache |
| **12** | [`EricksonLopez.Security.Saml2`](../src/EricksonLopez.Security.Saml2) | `net10.0` | ❌ No | SAML 2.0 SP & Anti-XSW Engine |
| **13** | [`EricksonLopez.Security.Pki`](../src/EricksonLopez.Security.Pki) | `net10.0` | ✅ Yes | X.509 Certificate Chain Validator |
| **14** | [`EricksonLopez.Security.Privacy.Hibp`](../src/EricksonLopez.Security.Privacy.Hibp) | `net10.0` | ✅ Yes | Have I Been Pwned Breach Client |
| **15** | [`EricksonLopez.Security.Cryptography.XmlDSig`](../src/EricksonLopez.Security.Cryptography.XmlDSig) | `net10.0` | ✅ Yes | W3C XML Digital Signatures (Native AOT) |
| **16** | [`EricksonLopez.Security.Cryptography.Pkcs11`](../src/EricksonLopez.Security.Cryptography.Pkcs11) | `net10.0` | ✅ Yes | Hardware Security Module (HSM) |
| **17** | [`EricksonLopez.Security.Azure`](../src/EricksonLopez.Security.Azure) | `net10.0` | ✅ Yes | Azure Key Vault SDK & Envelope Wrapping Adapter |
| **18** | [`EricksonLopez.Security.Aws`](../src/EricksonLopez.Security.Aws) | `net10.0` | ✅ Yes | AWS KMS & Secrets Manager SDK Adapter |
| **19** | [`EricksonLopez.Security.HashiCorpVault`](../src/EricksonLopez.Security.HashiCorpVault) | `net10.0` | ✅ Yes | HashiCorp Vault Transit / KV v2 REST Adapter |
| **20** | [`EricksonLopez.Security.GoogleCloud`](../src/EricksonLopez.Security.GoogleCloud) | `net10.0` | ❌ No | Google Cloud KMS & Secret Manager SDK Adapter |
| **21** | [`EricksonLopez.Security.OpenTelemetry`](../src/EricksonLopez.Security.OpenTelemetry) | `net10.0` | ❌ No | Tracing & Metrics Satellite |
| **22** | [`EricksonLopez.Security.Testing`](../src/EricksonLopez.Security.Testing) | `net10.0` | ✅ Yes | Test Doubles & Assertions |
| **23** | [`EricksonLopez.Security.Analyzers`](../src/EricksonLopez.Security.Analyzers) | `netstandard2.0` | N/A (Build tool) | Roslyn Security Analyzers |

---

## 2. Inter-Package Dependency Graph

The dependency hierarchy strictly enforces Clean Architecture and prevents circular or unneeded dependencies:

```mermaid
graph TD
    %% Base Abstractions
    Abstractions["EricksonLopez.Security.Abstractions\n(Zero internal dependencies)"]

    %% Core Layer
    Core["EricksonLopez.Security"] --> Abstractions
    Crypto["EricksonLopez.Security.Cryptography"] --> Abstractions
    Saml2["EricksonLopez.Security.Saml2"] --> Abstractions
    WebAuthn["EricksonLopez.Security.WebAuthn.Fido2"] --> Abstractions
    Mds3["EricksonLopez.Security.WebAuthn.Fido2.Mds3"] --> WebAuthn
    Hibp["EricksonLopez.Security.Privacy.Hibp"] --> Abstractions
    Pkcs11["EricksonLopez.Security.Cryptography.Pkcs11"] --> Abstractions

    %% Cloud & Web Integrations
    AspNetCore["EricksonLopez.Security.AspNetCore"] --> Core
    AspNetCore --> ZeroTrust
    Mediator["EricksonLopez.Security.Mediator"] --> Abstractions
    Azure["EricksonLopez.Security.Azure"] --> Core
    Azure --> Abstractions
    Aws["EricksonLopez.Security.Aws"] --> Core
    Aws --> Abstractions
    Vault["EricksonLopez.Security.HashiCorpVault"] --> Core
    Vault --> Abstractions
    Gcp["EricksonLopez.Security.GoogleCloud"] --> Core
    Gcp --> Abstractions
    OTel["EricksonLopez.Security.OpenTelemetry"] --> Core
    Testing["EricksonLopez.Security.Testing"] --> Core
    Testing --> Abstractions
    Testing --> WebAuthn

    %% Standalone / Zero Internal Dependency Libraries
    ZeroTrust["EricksonLopez.Security.ZeroTrust\n(Self-Contained ABAC)"]
    ZeroTrustPg["EricksonLopez.Security.ZeroTrust.PostgreSql"] --> ZeroTrust
    ZeroTrustPg --> Abstractions
    Network["EricksonLopez.Security.Network\n(Self-Contained SSRF Handler)"]
    Pki["EricksonLopez.Security.Pki"] --> Network
    Mfa["EricksonLopez.Security.Mfa\n(Depends on EricksonLopez.Result)"]
    XmlDSig["EricksonLopez.Security.Cryptography.XmlDSig\n(Self-Contained W3C XMLDSig)"]
    Analyzers["EricksonLopez.Security.Analyzers\n(Roslyn Diagnostic Analyzer)"]
```

> **Standalone Packages**: Exactly 6 packages have zero internal references to other `EricksonLopez.Security.*` packages: `Abstractions`, `ZeroTrust`, `Network`, `Mfa`, `Cryptography.XmlDSig`, and `Analyzers` (`Pki` references `Network`).

---

## 3. Central Package Management (CPM) Versions

All third-party and ecosystem dependency versions are centralized in [`Directory.Packages.props`](../Directory.Packages.props):

### Internal Ecosystem Packages
| Dependency | Pinned Version | Consumed By |
|---|---|---|
| `EricksonLopez.Result` | `4.0.0` | `Abstractions`, `Core`, `Testing`, etc. (Functional error handling) |
| `EricksonLopez.Mediator` | `3.0.0` | `Mediator` (Zero Trust mediator pipeline) |

> [!NOTE]
> `EricksonLopez.Security.Abstractions` depends only on `EricksonLopez.Result` (ecosystem sibling package for functional error handling). It has **no** dependencies on web frameworks, ORMs, cloud SDKs, or other third-party libraries per ADR-001. All domain primitives (`KeyIdentifier`, `KeyVersion`, `Nonce`, `Salt`) and auditable events (`ISecurityEvent`) are implemented natively within the package.

### Microsoft Extensions & Runtime
| Dependency | Pinned Version | Purpose |
|---|---|---|
| `Microsoft.Extensions.DependencyInjection.Abstractions` | `11.0.1` | Inversion of Control & DI contracts |
| `Microsoft.Extensions.DependencyInjection` | `11.0.1` | DI container runtime |
| `Microsoft.Extensions.Logging.Abstractions` | `11.0.1` | Logging abstraction |
| `Microsoft.Extensions.Options` | `11.0.1` | Options pattern configuration |
| `Microsoft.Extensions.Http` | `11.0.1` | HTTP client factory and resilient handlers |
| `Microsoft.Extensions.TimeProvider.Testing` | `11.1.0` | Deterministic time testing |
| `Microsoft.SourceLink.GitHub` | `11.0.101` | SourceLink debugging metadata |
| `Microsoft.Bcl.Cryptography` | `10.0.16` | Cross-version cryptographic helpers |
| `System.Text.Json` | `10.0.16` | Source-generated JSON serialization (`WebAuthnJsonContext`, `Mds3JsonContext`) |
| `System.Formats.Cbor` | `11.0.1` | WebAuthn CBOR attestation parsing |
| `System.Security.Cryptography.Xml` | `11.0.1` | SAML 2.0 XML verification (`XmlDSig` is Native AOT per ecosystem ADR-054) |
| `System.Security.Cryptography.Pkcs` | `11.0.1` | PKCS#7 / CMS signature verification |
| `Npgsql` | `11.0.0` | Durable PostgreSQL token revocation store (`ZeroTrust.PostgreSql`) |

### Observability & Tooling
| Dependency | Pinned Version | Purpose |
|---|---|---|
| `OpenTelemetry.Api` | `1.22.0` | OTel ActivitySource & Meter bridge |
| `OpenTelemetry` | `1.22.0` | Telemetry SDK |
| `Microsoft.CodeAnalysis.CSharp` | `5.9.0` | Roslyn analyzer syntax trees |
| `Microsoft.CodeAnalysis.Analyzers` | `5.9.0` | Roslyn analyzer verification |

### Testing & Quality Frameworks
| Dependency | Pinned Version | Purpose |
|---|---|---|
| `Microsoft.NET.Test.Sdk` | `18.13.0` | Test host runner SDK |
| `xunit` | `2.9.3` | Test framework core engine |
| `xunit.runner.visualstudio` | `4.0.2` | Visual Studio and `dotnet test` adapter |
| `AwesomeAssertions` | `9.6.0` | Fluent assertion library |
| `NSubstitute` | `6.2.0` | Test double mocking engine |
| `FsCheck.Xunit` | `3.6.1` | Property-based and fuzzing test harness |
| `coverlet.collector` | `10.1.1` | Cross-platform coverage data collector |
| `BenchmarkDotNet` | `0.15.8` | Microbenchmarking and zero-allocation validation |
| `Testcontainers.PostgreSql` | `4.17.0` | Ephemeral PostgreSQL integration test containers |

---

## 4. Package Capabilities & Primary Public Types

### 1. `EricksonLopez.Security.Abstractions`
- **Purpose**: Foundational contracts, value objects, error catalog, policies, and domain events.
- **Exported Types**: `KeyIdentifier`, `KeyVersion`, `KeyPurpose`, `KeyStatus`, `CryptographicKey`, `Redacted<T>`, `Secret<T>`, `ProtectedSecret`, `ISecretBuffer`, `SecurityStamp`, `ApiKeyId`, `ApiKey`, `OpaqueToken`, `Nonce`, `Salt`, `Fingerprint`, `SecurityEnvelope`, `SecurityError`, `ISimplePasswordHasher`, `IKeyRevocationNotifier`.

### 2. `EricksonLopez.Security` (Core Engine)
- **Purpose**: Authenticated encryption envelopes, multi-version key lifecycle manager, password hashing, and API key generation.
- **Exported Types**: `AesGcmEncryptionEngine`, `ChaCha20Poly1305EncryptionEngine`, `HkdfAesGcmEncryptionEngine`, `AesGcmSecretProtector`, `BinarySecurityEnvelopeSerializer`, `KeyLifecycleManager`, `KeyRing`, `InMemoryKeyStore`, `InProcessKeyRevocationNotifier`, `DelegateKeyRevocationNotifier`, `Pbkdf2PasswordHasher` (modular crypt `$pbkdf2-sha512$`, 210k iterations), `Argon2idPasswordHasher` (RFC 9106, 64 MB), `LegacyPbkdf2PasswordHasher` (modular crypt `$legacy-pbkdf2$`), `CompositePasswordHasher`, `ConstantTimeComparer`, `TimingSafeString`, `CryptographicRandom`, `ApiKeyGenerator`, `ApiKeyValidator`.

### 3. `EricksonLopez.Security.Cryptography`
- **Purpose**: Low-level cryptographic algorithms, standalone PBKDF2 hashing (ADR-023), and side-channel timing attack defense.
- **Exported Types**: `AesGcmAuthenticatedEncryptionEngine`, `ConstantTimeComparer`, `CryptographicRandomNumberGenerator`, `Pbkdf2PasswordHasher` (`PBKDF2.V1`, 600k iterations), `CryptographyServiceCollectionExtensions`.

### 4. `EricksonLopez.Security.AspNetCore`
- **Purpose**: ASP.NET Core integration, response security headers, RFC 9449 DPoP proof validation, and API key middleware.
- **Exported Types**: `SecurityHeadersMiddleware`, `ApiKeyAuthenticationMiddleware`, `DPoPProofValidator`, `RequestSecurityContext`, `IdentityPasswordHasherBridge<TUser>`, `NullByteSanitizingStringJsonConverter`, `AspNetCoreSecurityExtensions`.

### 4b. `EricksonLopez.Security.Mediator`
- **Purpose**: Fail-closed Zero Trust authorization pipeline behavior for `EricksonLopez.Mediator` enforcing plane isolation, tenant matching, and permission attributes over `Result` and `Result<T>` commands/queries.
- **Exported Types**: `ZeroTrustAuthorizationBehavior<TRequest, TResponse>`, `ZeroTrustMediatorOptions`, `SecurityMediatorServiceCollectionExtensions`.

### 5. `EricksonLopez.Security.Network`
- **Purpose**: SSRF mitigation and socket-level IP connection authorization.
- **Exported Types**: `SafeSocketsHttpHandler`, `SafeDnsResolver`, `IpAddressRange`, `SsrfProtectionOptions`.

### 6. `EricksonLopez.Security.Mfa`
- **Purpose**: Two-factor and multi-factor authentication.
- **Exported Types**: `TotpService`, `IRecoveryCodeGenerator`, `RecoveryCodeGenerator`, `DelegateTotpReplayStore`, `InMemoryTotpReplayStore`, `Base32Encoding`, `TotpOptions`.

### 7. `EricksonLopez.Security.ZeroTrust`
- **Purpose**: Attribute-Based Access Control dynamic policy evaluation and revocation contracts.
- **Exported Types**: `AbacPolicyEngine`, `AbacPolicy`, `AbacRule`, `AbacContext`, `AbacDecision`, `ITokenRevocationStore`.

### 7b. `EricksonLopez.Security.ZeroTrust.PostgreSql`
- **Purpose**: Durable Native AOT PostgreSQL token revocation store (`NpgsqlDataSource`).
- **Exported Types**: `PostgreSqlTokenRevocationStore`, `ZeroTrustPostgreSqlOptions`, `ZeroTrustPostgreSqlServiceCollectionExtensions`.

### 8. `EricksonLopez.Security.WebAuthn.Fido2`
- **Purpose**: Passkeys FIDO2 ceremonies and attestation verification.
- **Exported Types**: `WebAuthnCeremonyService`, `PackedAttestationVerifier`, `TpmAttestationVerifier`, `AndroidSafetyNetAttestationVerifier`, `FidoU2FAttestationVerifier`.

### 9. `EricksonLopez.Security.WebAuthn.Fido2.Mds3`
- **Purpose**: FIDO Alliance Metadata Service v3 integration.
- **Exported Types**: `IMds3MetadataService`, `HttpMds3MetadataService`, `Mds3Options`, `AuthenticatorMetadata`.

### 10. `EricksonLopez.Security.Saml2`
- **Purpose**: SAML 2.0 Service Provider and anti-XSW signature validation.
- **Exported Types**: `Saml2Service`, `Saml2XswValidator`, `Saml2AssertionDecryptor`, `Saml2Options`.

### 11. `EricksonLopez.Security.Pki`
- **Purpose**: X.509 certificate chain validation and trust anchor enforcement.
- **Exported Types**: `CertificateChainValidator`, `PkiOptions`, `CertificateValidationOptions`, `OcspRequestOptions`, `CrlCheckOptions`, `TimeStampRequestOptions`.

### 12. `EricksonLopez.Security.Privacy.Hibp`
- **Purpose**: Have I Been Pwned password breach checking.
- **Exported Types**: `HaveIBeenPwnedClient`, `PasswordPwnedValidator`, `HibpOptions`.

### 13. `EricksonLopez.Security.Cryptography.XmlDSig`
- **Purpose**: W3C XML Digital Signatures (RFC 3275).
- **Exported Types**: `XmlDigitalSignatureService`, `IXmlDigitalSignatureVerifier`, `IXmlDigitalSigner`, `XmlSigningOptions`, `XmlVerificationOptions`, `XmlVerificationResult`.

### 14. `EricksonLopez.Security.Cryptography.Pkcs11`
- **Purpose**: Hardware Security Modules (HSM) via standard PKCS#11 C-API.
- **Exported Types**: `Pkcs11DigitalSignatureEngine`, `Pkcs11SessionManager`, `Pkcs11NativeLibrary`, `Pkcs11Options`, `Pkcs11ServiceCollectionExtensions`.

### 15. `EricksonLopez.Security.Azure`
- **Purpose**: Azure Key Vault Keys (envelope key wrapping) and Secrets Store SDK adapter.
- **Exported Types**: `AzureKeyVaultKeyStore`, `AzureKeyVaultSecretStore`, `AzureKeyVaultOptions`, `AzureKeyVaultSecurityExtensions`.

### 16. `EricksonLopez.Security.Aws`
- **Purpose**: AWS KMS (envelope key wrapping) and AWS Secrets Manager SDK adapter.
- **Exported Types**: `AwsKmsKeyStore`, `AwsSecretsManagerSecretStore`, `AwsSecurityOptions`, `AwsSecurityExtensions`.

### 17. `EricksonLopez.Security.HashiCorpVault`
- **Purpose**: HashiCorp Vault Transit Engine and KV v2 Secret Store REST API adapter.
- **Exported Types**: `HashiCorpVaultKeyStore`, `HashiCorpVaultSecretStore`, `HashiCorpVaultOptions`, `HashiCorpVaultSecurityExtensions`.

### 18. `EricksonLopez.Security.GoogleCloud`
- **Purpose**: Google Cloud KMS (envelope key wrapping) and Secret Manager SDK adapter.
- **Exported Types**: `GoogleCloudKmsKeyStore`, `GoogleCloudSecretManagerStore`, `GoogleCloudSecurityOptions`, `GoogleCloudSecurityExtensions`.

### 19. `EricksonLopez.Security.OpenTelemetry`
- **Purpose**: Distributed tracing and metrics telemetry integration.
- **Exported Types**: `SecurityOpenTelemetryExtensions`.

### 20. `EricksonLopez.Security.Testing`
- **Purpose**: Testing fakes and cryptographic assertion helpers.
- **Exported Types**: `FakeKeyStore`, `FakePasswordHasher`, `FakeSecretProtector`, `DeterministicRandomNumberGenerator`, `SecurityAssert`.

### 21. `EricksonLopez.Security.Analyzers`
- **Purpose**: Compile-time Roslyn diagnostic security analyzers.
- **Diagnostics**: `ELS0001` (timing side-channel), `ELS0002` (undisposed SecretBuffer), `ELS0003` (hardcoded secret literal), `ELS0004` (insecure password hash), `ELS0005` (unredacted secret in ILogger).

---

## 5. Reference Showcase

The repository provides the official 12-level executable reference showcase in [`samples/EricksonLopez.Security.Showcase`](../samples/EricksonLopez.Security.Showcase):

| Project / Module | Target | Description |
|---|---|---|
| [`EricksonLopez.Security.Showcase`](../samples/EricksonLopez.Security.Showcase) | Console (`net10.0`) | **Official Executable Reference Showcase (Levels 00 through 11 across all 23 packages).** |
| [`Level3_RealWorldUseCases.cs`](../samples/EricksonLopez.Security.Showcase/Levels/Level3_RealWorldUseCases.cs) | Level 03 | API key lifecycle, RFC 6238 TOTP enrollment/replay defense, and emergency recovery codes. |
| [`Level2_FullConfiguration.cs`](../samples/EricksonLopez.Security.Showcase/Levels/Level2_FullConfiguration.cs) | Level 02 | AES-256-GCM / ChaCha20-Poly1305 / HKDF envelope protection, hot key rotation, and multi-tenant AAD isolation. |
| [`Level9_ExtensionsAndCloudKms.cs`](../samples/EricksonLopez.Security.Showcase/Levels/Level9_ExtensionsAndCloudKms.cs) | Level 09 | Azure Key Vault, AWS KMS, Google Cloud KMS, HashiCorp Vault, PKCS#11 HSM, MDS3, and HIBP integrations. |

---

## 6. Performance Benchmarks

Performance and zero-allocation tests are maintained in [`benchmarks/EricksonLopez.Security.Benchmarks`](../benchmarks/EricksonLopez.Security.Benchmarks):

```bash
dotnet run -c Release --project benchmarks/EricksonLopez.Security.Benchmarks
```

All core encryption, envelope serialization, and constant-time comparisons achieve **0 B heap allocations** on .NET 10.0 LTS.
