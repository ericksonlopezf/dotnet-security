# Architecture Guide — EricksonLopez.Security

> **Version**: v2.0.0  
> **Target Frameworks**: `.NET 10.0` (`net10.0` across 22 runtime/testing packages) and `netstandard2.0` (`EricksonLopez.Security.Analyzers`)  
> **Core Architectural Patterns**: Clean Architecture, Ports and Adapters, Zero Trust (NIST SP 800-162 ABAC), Fail-Closed Security, Memory Scrubbing, Native AOT (`JsonSerializerContext`), Compile-Time Roslyn Analyzers  
> **Source of Truth**: [api-inventory.md](./showcase/api-inventory.md) and [functional-map.md](./showcase/functional-map.md)

---

## 1. System Overview

`EricksonLopez.Security` is an invariant-driven enterprise security and cryptography ecosystem spanning **23 modular packages** (all strong-name signed, `<ImplicitUsings>disable</ImplicitUsings>`, zero `[Obsolete]` technical debt). Rather than delegating safety to caller discipline, every boundary enforces secure defaults: unauthenticated cipher modes (ECB, CBC without MAC) are excluded from the API surface, logs wrap credentials in `Redacted<T>` (enforced at compile time by `ELS0005`), secret buffers scrub managed memory on `Dispose()` (`ELS0002`), and distributed stores fail closed upon partial outages.

---

## 2. Diagram 1: Package & Layer Topology (All 23 `src/` Packages)

```mermaid
flowchart TD
    subgraph AbstractionsLayer ["Domain Contracts & Zero-Dependency Core"]
        Res["EricksonLopez.Result"]
        Abst["EricksonLopez.Security.Abstractions"]
    end

    subgraph CoreEngines ["Core Security & Cryptography Engines"]
        Core["EricksonLopez.Security"]
        Crypto["EricksonLopez.Security.Cryptography"]
        ZeroTrust["EricksonLopez.Security.ZeroTrust"]
        Mfa["EricksonLopez.Security.Mfa"]
        Net["EricksonLopez.Security.Network"]
    end

    subgraph Protocols ["Identity & Cryptographic Protocol Engines"]
        Fido2["EricksonLopez.Security.WebAuthn.Fido2"]
        Saml2["EricksonLopez.Security.Saml2"]
        XmlDSig["EricksonLopez.Security.Cryptography.XmlDSig"]
        Pki["EricksonLopez.Security.Pki"]
    end

    subgraph WebAndCqrs ["ASP.NET Core, CQRS & Observability"]
        Asp["EricksonLopez.Security.AspNetCore"]
        Med["EricksonLopez.Security.Mediator"]
        Otel["EricksonLopez.Security.OpenTelemetry"]
    end

    subgraph Adapters ["Cloud KMS, HSM, Data & External Satellites"]
        Azure["EricksonLopez.Security.Azure"]
        Aws["EricksonLopez.Security.Aws"]
        Gcp["EricksonLopez.Security.GoogleCloud"]
        Vault["EricksonLopez.Security.HashiCorpVault"]
        Pkcs11["EricksonLopez.Security.Cryptography.Pkcs11"]
        Mds3["EricksonLopez.Security.WebAuthn.Fido2.Mds3"]
        Pg["EricksonLopez.Security.ZeroTrust.PostgreSql"]
        Hibp["EricksonLopez.Security.Privacy.Hibp"]
    end

    subgraph Tooling ["Roslyn Compile-Time Analyzers & Testing Doubles"]
        Anl["EricksonLopez.Security.Analyzers (ELS0001..ELS0005)"]
        Tst["EricksonLopez.Security.Testing"]
    end

    Core --> Abst
    Crypto --> Abst
    ZeroTrust --> Abst
    Mfa --> Abst
    Net --> Abst
    Fido2 --> Abst
    Saml2 --> Abst
    Saml2 --> Crypto
    XmlDSig --> Abst
    Pki --> Abst
    Asp --> Core
    Asp --> ZeroTrust
    Med --> Abst
    Otel --> Core
    Azure --> Core
    Aws --> Core
    Gcp --> Core
    Vault --> Core
    Pkcs11 --> Abst
    Mds3 --> Fido2
    Pg --> ZeroTrust
    Hibp --> Abst
    Tst --> Core
    Abst --> Res
    Anl -.-> Core
    Anl -.-> Asp
```

---

## 3. Diagram 2: Archetype II End-to-End Pipeline Flow

```mermaid
flowchart LR
    Ingress["1. Application Ingress (HttpContext / Mediator Command)"] --> Policy["2. ABAC & Pipeline Guard (AbacPolicyEngine / ZeroTrustAuthorizationBehavior)"]
    Policy --> Acquire["3. Resource Acquisition (KeyRing / DPoP jti / Maker-Checker Grant)"]
    Acquire --> CryptoExec["4. Core Execution & Storage (AEAD / KMS / HSM / PostgreSQL)"]
    CryptoExec --> Telemetry["5. Observability & Result Wrapping (SecurityActivitySource / SecurityMeter / Redacted&lt;T&gt;)"]
    Telemetry --> Release["6. Deterministic Release (SecretBuffer.Dispose / KeyRing Invalidation)"]
```

---

## 4. Diagram 3: Runtime Interaction Sequence (Protection, Envelope Sealing & Revocation)

```mermaid
sequenceDiagram
    autonumber
    actor App as Application Service
    participant Guard as ZeroTrustAuthorizationHandler
    participant PgStore as PostgreSqlTokenRevocationStore
    participant Prot as "AesGcmSecretProtector / VersionedAesGcmSecretProtector"
    participant Keys as "KeyRing (IKeyStore + IKmsKeyWrappingProvider)"
    participant Eng as "AesGcmEncryptionEngine / HkdfAesGcmEncryptionEngine"
    participant Ser as BinarySecurityEnvelopeSerializer

    App->>Guard: "HandleRequirementAsync(authContext, ZeroTrustRequirement)"
    Guard->>PgStore: "IsTokenRevokedAsync(jti, cancellationToken)"
    PgStore-->>Guard: "Result<bool>.Success(false)"
    Guard-->>App: "Authorized (SecurityPlane + AAL Verified)"
    App->>Prot: "ProtectAsync(plaintextBytes, KeyPurpose.SecretProtection, aad)"
    Prot->>Keys: "GetActiveEncryptionKeyAsync(KeyPurpose.SecretProtection)"
    Keys-->>Prot: "Result<CryptographicKey> (Active Version)"
    Prot->>Eng: "Encrypt(plaintextSpan, keyMaterialSpan, aadSpan)"
    Eng-->>Prot: "Result<EncryptedData> (Ciphertext, Nonce, Tag)"
    Prot->>Ser: "Serialize(SecurityEnvelope)"
    Ser-->>Prot: "byte[] (Versioned Binary Envelope)"
    Prot-->>App: "Result<byte[]>.Success(sealedEnvelope)"
```

---

## 5. Diagram 4: Key Lifecycle, Envelope Verification & Anti-Rollback State Machine

```mermaid
stateDiagram-v2
    [*] --> Active: "KeyLifecycleManager.GenerateAndActivateKeyAsync()"
    Active --> Retired: "RotateKeyAsync() -> Historical Decrypt Only"
    Active --> Revoked: "RevokeKeyAsync() + IKeyRevocationNotifier.NotifyRevokedAsync()"
    Retired --> Revoked: "RevokeKeyAsync() -> Emergency Kill Switch"
    Retired --> Destroyed: "Dispose() -> CryptographicOperations.ZeroMemory()"
    Revoked --> Destroyed: "Dispose() -> CryptographicOperations.ZeroMemory()"

    state VersionedSecretCheck {
        [*] --> EnvelopeParsed: "VersionedAesGcmSecretProtector.Unprotect()"
        EnvelopeParsed --> VersionRejected: "Envelope.KeyVersion < MinimumDecryptionKeyVersion"
        EnvelopeParsed --> TagCheck: "Envelope.KeyVersion >= MinimumDecryptionKeyVersion"
        TagCheck --> Decrypted: "GCM Tag Verified & AAD Matched"
        TagCheck --> TagMismatch: "SecurityError.AuthenticationTagMismatch"
    }
```

---

## 6. Diagram 5: Structural Contract & Ports Model

```mermaid
classDiagram
    class ISecretProtector {
        <<interface>>
        +ProtectAsync(ReadOnlyMemory~byte~ secret, KeyPurpose purpose, AuthenticatedContext expectedAssociatedData, CancellationToken cancellationToken) ValueTask~Result~byte[]~~
        +UnprotectAsync(ReadOnlyMemory~byte~ protectedData, AuthenticatedContext expectedAssociatedData, CancellationToken cancellationToken) ValueTask~Result~byte[]~~
    }

    class AesGcmSecretProtector {
        <<sealed class>>
        +Protect(ReadOnlySpan~byte~ secret, KeyPurpose purpose, AuthenticatedContext expectedAssociatedData) Result~byte[]~
        +ProtectToBase64Url(ReadOnlySpan~byte~ secret, KeyPurpose purpose, AuthenticatedContext expectedAssociatedData) Result~string~
        +UnprotectFromBase64Url(string protectedBase64Url, AuthenticatedContext expectedAssociatedData) Result~byte[]~
    }

    class IKeyRing {
        <<interface>>
        +GetActiveKey(KeyPurpose purpose) Result~CryptographicKey~
        +GetActiveKeyAsync(KeyPurpose purpose, CancellationToken cancellationToken) ValueTask~Result~CryptographicKey~~
        +GetKey(KeyIdentifier keyId, KeyVersion version) Result~CryptographicKey~
        +InvalidateKey(KeyIdentifier keyId, KeyVersion version) void
    }

    class ITokenRevocationStore {
        <<interface>>
        +RevokeTokenAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken) ValueTask~Result~
        +IsTokenRevokedAsync(string jti, CancellationToken cancellationToken) ValueTask~Result~bool~~
        +RevokePrincipalAsync(string principalId, DateTimeOffset expiresAt, CancellationToken cancellationToken) ValueTask~Result~
        +IsPrincipalRevokedAsync(string principalId, CancellationToken cancellationToken) ValueTask~Result~bool~~
    }

    class PostgreSqlTokenRevocationStore {
        <<sealed class>>
        +EnsureSchemaAsync(CancellationToken cancellationToken) ValueTask~Result~
        +PurgeExpiredAsync(CancellationToken cancellationToken) ValueTask~Result~int~~
    }

    class IAbacPolicyEngine {
        <<interface>>
        +Evaluate(AbacContext context, IEnumerable~AbacPolicy~ policies) AbacDecision
    }

    ISecretProtector <|.. AesGcmSecretProtector
    AesGcmSecretProtector --> IEncryptionKeyProvider
    IKeyRing <|.. KeyRing
    IEncryptionKeyProvider <|.. KeyRing
    ITokenRevocationStore <|.. PostgreSqlTokenRevocationStore
    IAbacPolicyEngine <|.. AbacPolicyEngine
```

---

## 7. Diagram 6: Deterministic Decision & Error Handling Tree

```mermaid
flowchart TD
    OpEntry["Security Operation Entry"] --> InputCheck{"Preconditions & Policy Valid?"}
    InputCheck -- "Null / Out-of-Range Constructor" --> GuardThrow["Guard Exception (ArgumentNullException / ArgumentOutOfRangeException)"]
    InputCheck -- "Conflicting Mediator / ABAC Attributes" --> FailForbidden["Result.Failure (Authorization.ConflictingPolicy / AbacDecision.Deny)"]
    InputCheck -- "SSRF Target / Blocked CIDR" --> FailNetwork["HttpRequestException / IpAccessDecision.DeniedByMatchingRule"]
    InputCheck -- "Valid Input" --> StoreCheck{"Key Active & Non-Revoked & Non-Replayed?"}

    StoreCheck -- "Key Revoked / Expired / Below Min Version" --> FailKey["Result.Failure (SecurityError.KeyRevoked / KeyVersionMismatch)"]
    StoreCheck -- "PostgreSQL Store / DenyList Unavailable" --> FailClosed["Result.Failure / PermissionSnapshot.Deny (Fail-Closed)"]
    StoreCheck -- "DPoP jti or Maker-Checker Grant Replayed" --> FailReplay["Result.Failure (Replay Rejected)"]
    StoreCheck -- "Active & Unconsumed" --> TagVerify{"AEAD Authentication Tag & AAD Valid?"}

    TagVerify -- "Mismatch / Tampered" --> FailTag["Result.Failure (SecurityError.AuthenticationTagMismatch)"]
    TagVerify -- "Valid" --> WrapSuccess["Result&lt;T&gt;.Success + SecretBuffer Scrubbed on Dispose()"]
```

---

## 8. Package Decomposition Reference (23 Packages)

| Package | Classification | Target Framework | Core Responsibility |
|---|---|---|---|
| `EricksonLopez.Security.Abstractions` | `CoreLibrary` | `net10.0` | Immutable primitives (`KeyIdentifier`, `Redacted<T>`, `Nonce`, `Salt`, `OpaqueToken`), `SecurityError`, policy models, and port interfaces |
| `EricksonLopez.Security` | `CoreLibrary` | `net10.0` | `KeyLifecycleManager`, `KeyRing`, `RsaKeyRing`, `RsaKeyEnvelopeProtector`, `AesGcmSecretProtector`, `VersionedAesGcmSecretProtector`, `MakerCheckerGrantValidator`, `CompositePasswordHasher`, `ApiKeyValidator` |
| `EricksonLopez.Security.Cryptography` | `CoreLibrary` | `net10.0` | `AesGcmAuthenticatedEncryptionEngine`, `BoundedPasswordHasher`, `HmacBlindIndexService`, `ConstantTimeComparer` |
| `EricksonLopez.Security.ZeroTrust` | `CoreLibrary` | `net10.0` | NIST SP 800-162 `AbacPolicyEngine`, `AbacPolicy`, `AbacRule`, `AbacContext` |
| `EricksonLopez.Security.ZeroTrust.PostgreSql` | `Infrastructure` | `net10.0` | `PostgreSqlTokenRevocationStore` (`NpgsqlDataSource`, AOT-safe parameterized fail-closed revocation store) |
| `EricksonLopez.Security.Mfa` | `CoreLibrary` | `net10.0` | `TotpService`, `DelegateTotpReplayStore`, `Base32Encoding`, `RecoveryCodeGenerator` |
| `EricksonLopez.Security.Network` | `CoreLibrary` | `net10.0` | `SafeHttpClientFactory`, `SafeSocketsHttpHandler`, `SafeDnsResolver`, `TenantIpAccessEvaluator`, `IpAddressRange` |
| `EricksonLopez.Security.AspNetCore` | `Infrastructure` | `net10.0` | `SecurityHeadersMiddleware`, `ApiKeyAuthenticationMiddleware`, `DPoPProofValidator`, `GenerationalPermissionCache`, `KestrelDualPortExtensions`, `TmpfsSecretConfigurationProvider`, `NullByteSanitizingStringJsonConverter` |
| `EricksonLopez.Security.Mediator` | `Infrastructure` | `net10.0` | Fail-closed `ZeroTrustAuthorizationBehavior<TRequest,TResponse>` and request policy attributes |
| `EricksonLopez.Security.WebAuthn.Fido2` | `Infrastructure` | `net10.0` | WebAuthn / FIDO2 Level 3 attestation and assertion ceremony verification |
| `EricksonLopez.Security.WebAuthn.Fido2.Mds3` | `Infrastructure` | `net10.0` | FIDO Alliance MDS3 BLOB verification and authenticator status policy validation |
| `EricksonLopez.Security.Saml2` | `Infrastructure` | `net10.0` | SAML 2.0 Service Provider SSO/SLO, metadata export, XML signature & anti-XSW defense |
| `EricksonLopez.Security.Cryptography.XmlDSig` | `Infrastructure` | `net10.0` | W3C XMLDSig signing/verification and `CanonicalXmlSerializer` |
| `EricksonLopez.Security.Cryptography.Pkcs11` | `Infrastructure` | `net10.0` | Native Cryptoki C-ABI session management, RSA hardware signing, and mechanism/return constants |
| `EricksonLopez.Security.Pki` | `Infrastructure` | `net10.0` | X.509 `CertificateChainValidator`, `OcspClient`, `CrlCache`, `TimeStampClient` |
| `EricksonLopez.Security.Privacy.Hibp` | `Infrastructure` | `net10.0` | Have I Been Pwned k-anonymity range check client and `PasswordPwnedValidator` |
| `EricksonLopez.Security.Azure` | `Infrastructure` | `net10.0` | Azure Key Vault key store, KMS key wrapping, and secret store adapter |
| `EricksonLopez.Security.Aws` | `Infrastructure` | `net10.0` | AWS KMS and AWS Secrets Manager adapter |
| `EricksonLopez.Security.GoogleCloud` | `Infrastructure` | `net10.0` | Google Cloud KMS key wrapping and Secret Manager adapter |
| `EricksonLopez.Security.HashiCorpVault` | `Infrastructure` | `net10.0` | HashiCorp Vault Transit & KV v2 REST adapter |
| `EricksonLopez.Security.OpenTelemetry` | `Infrastructure` | `net10.0` | `SecurityActivitySource` and `SecurityMeter` instrumentation registration |
| `EricksonLopez.Security.Testing` | `Infrastructure` | `net10.0` | `FakeKeyStore`, `FakePasswordHasher`, `FakeSecretProtector`, `DeterministicRandomNumberGenerator`, `FakeLogger<T>`, `SecurityAssert` |
| `EricksonLopez.Security.Analyzers` | `Internal (Roslyn)` | `netstandard2.0` | Compile-time security diagnostics (`ELS0001`..`ELS0005`) |
