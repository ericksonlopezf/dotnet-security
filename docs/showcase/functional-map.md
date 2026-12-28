# Functional Map — EricksonLopez.Security (Archetype II)

> **Architectural Archetype**: **Archetype II — Mediation, Cross-Cutting State, Security, Resilience & Data**  
> **Scope**: All **23 `src/` packages** (`net10.0` runtime + `netstandard2.0` Roslyn Analyzers)  
> **Source of Truth**: [api-inventory.md](./api-inventory.md)

---

## 1. Archetype II Six-Stage End-to-End Pipeline

Every enterprise request and security control across `EricksonLopez.Security` follows the deterministic Archetype II six-stage lifecycle:

```mermaid
flowchart LR
    S1["Stage 1: Entry & Context Resolution (ASP.NET Core / Mediator / CLI)"] --> S2["Stage 2: Pipeline Interception & ABAC / Zero-Trust Guard"]
    S2 --> S3["Stage 3: Resource Acquisition & Lease / Replay Guard (KeyRing / DPoP jti / Maker-Checker)"]
    S3 --> S4["Stage 4: Core Cryptographic Execution & High-Throughput Storage (AEAD / KMS / HSM / PostgreSQL)"]
    S4 --> S5["Stage 5: Structured Telemetry, Redacted Audit & Result&lt;T&gt; Wrapping"]
    S5 --> S6["Stage 6: Deterministic Release, ZeroMemory Scrubbing & Cache Eviction"]
```

---

## 2. The 5 Formal Invariant Axes

### Axis (a): Caller Preconditions

| Subsystem | Mandatory Caller Preconditions | Reject Behavior on Violation |
|---|---|---|
| **AEAD Encryption (`ISecretProtector`, `AesGcmEncryptionEngine`, `ChaCha20Poly1305EncryptionEngine`, `HkdfAesGcmEncryptionEngine`)** | 256-bit key material (`32` bytes), unique 96-bit `Nonce` (`12` bytes), explicit `KeyPurpose`, non-empty `AuthenticatedContext` when strict AAD is enabled | `Result.Failure(SecurityError.InvalidKey / InvalidNonce)` or `Result<byte[]>.Failure(...)` |
| **Versioned Secrets (`VersionedAesGcmSecretProtector`)** | Registered master keys indexed `1..65535`, monotonic `MinimumDecryptionKeyVersion`, matching `purpose` and `AuthenticatedContext` | `Result.Failure(SecurityError.KeyVersionMismatch)` on rollback attempts |
| **Passwords (`Pbkdf2PasswordHasher`, `Argon2idPasswordHasher`, `BoundedPasswordHasher`)** | Minimum bounded iteration/memory parameters (`>= 210,000` PBKDF2-SHA512 or RFC 9106 Argon2id), non-null UTF-8 password buffer | Throws `ArgumentOutOfRangeException` on invalid construction; returns `PasswordVerificationResult.Failed` at verification time |
| **Zero-Trust Authorization (`AbacPolicyEngine`, `ZeroTrustAuthorizationBehavior<TRequest,TResponse>`, `ZeroTrustAuthorizationHandler`)** | Explicit non-conflicting attributes (never `[AllowAnonymousRequest]` combined with `[RequirePermission]`/`[RequirePlane]`), non-empty `SecurityPlane != None`, authenticated principal when non-anonymous | Fail-closed `Error.Forbidden("Authorization.ConflictingPolicy")` or `Error.Unauthorized` |
| **Network SSRF (`SafeSocketsHttpHandler`, `SafeDnsResolver`, `TenantIpAccessEvaluator`)** | HTTPS URI scheme by default, non-loopback/non-RFC1918/non-link-local resolved DNS address (`169.254.169.254` blocked) | `HttpRequestException` / `IpAccessDecision.DeniedByMatchingRule` |
| **Maker-Checker & Service Credentials (`MakerCheckerGrantValidator`, `ServiceCredentialEvaluator`)** | `ApproverId != ActorId` (`MakerId != CheckerId`), matched `CompanyId`, `TargetResourceId`, SHA-256 payload digest, active CIDR match | `Result<VerifiedApprovalGrant>.Failure(...)` |
| **Compile-Time Guardrails (`EricksonLopez.Security.Analyzers`)** | `Redacted<T>` around logged secrets, `using` scope on `SecretBuffer`/`CryptographicKey`, constant-time comparers, approved password algorithms, externalized key configuration | Compiler Diagnostics `ELS0001`..`ELS0005` (`TreatWarningsAsErrors`) |

### Axis (b): Atomicity and Consistency Boundary

- **Cryptographic Sealing Boundary**: Encryption (`Protect` / `ProtectAsync`) atomically couples ciphertext, 12-byte CSPRNG nonce, 16-byte GCM/Poly1305 authentication tag, `KeyIdentifier`, `KeyVersion`, and canonical AAD inside `BinarySecurityEnvelopeSerializer`. Partial envelopes fail checksum/header validation (`SecurityError.InvalidCiphertext`).
- **Key Rotation Boundary**: `IKeyLifecycleManager.RotateKeyAsync(KeyPurpose)` generates the new `Active` key version before retiring the prior version (`KeyStatus.Retired`), preserving uninterrupted decryption of historical ciphertexts while immediately switching all new writes to the new version.
- **Anti-Replay Single-Use Atomicity**: `IDPoPReplayStore.TryAcquireJtiAsync`, `ITotpReplayStore.TryAddAsync`, `IMakerCheckerReplayStore.TryConsumeGrantAsync`, and `IDistributedDPoPReplayBackend.TryStoreIfNotExistsAsync` enforce single-use consumption before returning valid authorization verdicts.
- **Revocation Persistence Boundary (`PostgreSqlTokenRevocationStore`)**: Token/principal revocations commit directly via `NpgsqlDataSource` parameterized SQL (`ZeroTrustPostgreSqlOptions`), ensuring immediate cross-node visibility and fail-closed rejection (`Result.Failure`) if PostgreSQL is unreachable.

### Axis (c): Failure Model (`Result`/`Error` vs Contract Exceptions)

| Failure Class | Mechanism | Representative Contracts |
|---|---|---|
| **Expected Security & Domain Failures** | Functional `EricksonLopez.Result` (`Result` / `Result<T>`) with strongly-typed `SecurityError` | `SecurityError.AuthenticationTagMismatch`, `KeyNotFound`, `KeyRevoked`, `KeyExpired`, `KeyVersionMismatch`, `KeyPurposeMismatch`, `InvalidCiphertext`, `InvalidToken`, `TokenExpired`, `TokenRevoked`, `SecretNotFound`, `UnsupportedAlgorithm`, `ClientIpRejected`, `ClientIpNotAllowed` |
| **Invalid Configuration & Structural Guards** | Synchronous `ArgumentNullException`, `ArgumentOutOfRangeException`, `InvalidOperationException`, `NotSupportedException` (HSM non-importable hardware keys) | `Options` constructors, `Pkcs11SessionRsa.ImportParameters`, `SecretBuffer.FromSpan` empty bounds |
| **Compile-Time Invariant Violations** | Roslyn `DiagnosticAnalyzer` compile errors (`Release -warnaserror`) | `ELS0001` (Non-Constant-Time), `ELS0002` (Undisposed `SecretBuffer`), `ELS0003` (Hardcoded Secret), `ELS0004` (Weak Password/PRNG), `ELS0005` (Logging Raw Secret) |

### Axis (d): Temporal Semantics

- **Key Lifecycle Grace Windows**: `KeyRotationPolicy.GracePeriod` permits `KeyStatus.Retired` keys to decrypt archival envelopes while `EmergencyRevokeAsync` sets `KeyStatus.Revoked` and broadcasts `IKeyRevocationNotifier.NotifyRevokedAsync` immediately.
- **Anti-Rollback Versioning**: `VersionedAesGcmSecretProtector.SetMinimumDecryptionKeyVersion(minVersion)` permanently blocks older envelope key versions after migration cutover.
- **DPoP & Replay Windows**: `DPoPValidationOptions.MaxProofAge` and `ClockSkew` bound `iat` proof freshness; `ReplayCacheTtl` retains consumed `jti` entries across the validity window; `MakerCheckerGrantValidator` enforces short-lived TTL expiration on dual-control grants.
- **Permission Cache Coherence**: `GenerationalPermissionCache` uses tiered expiration (`L1Ttl`, `L2Ttl`, `EpochTtl`) plus instantaneous generation epoch invalidation (`InvalidatePrincipalAsync`, `InvalidateTenantAsync`, `InvalidateLocalGeneration`, `CryptographicKey.BumpInvalidationEpoch`).
- **MFA & Federation Skew**: `TotpOptions.AllowedDriftSteps` bounds RFC 6238 step tolerance; `Saml2Options.AllowedClockSkew` & `IdpInitiatedSsoMaxAssertionAge`, plus `OcspRequestOptions` / `CrlCheckOptions` freshness bounds prevent stale assertion or CRL acceptance.

### Axis (e): Safety and Liveness Guarantees under Concurrency & Partitions

- **Fail-Closed Partition Behavior**: Outages in L2 cache (`DistributedCacheFailClosedTokenDenyList`), backing snapshot stores (`GenerationalPermissionCache`), PostgreSQL revocation stores (`PostgreSqlTokenRevocationStore`), or offline PKI OCSP/CRL responders deterministically fail closed (`PermissionSnapshot.Deny` or `Result.Failure`), never fail open.
- **Stampede & CPU Starvation Protection**: `BoundedPasswordHasher` limits concurrent Argon2id/PBKDF2 hashes with a bounded `SemaphoreSlim` (`MaxConcurrency`, `AcquisitionTimeout`) to prevent thread-pool starvation; `ConcurrentTokenRefreshHttpHandler` coalesces concurrent 401 refresh storms via single-flight coordination (`MaxConcurrentWaiters`).
- **Zero-Allocation Hot Paths & Memory Hygiene**: `AesGcmEncryptionEngine` and `ChaCha20Poly1305EncryptionEngine` avoid heap allocations via span overloads and thread-local cleanup (`PurgeCurrentThreadCache`); `SecretBuffer`, `CryptographicKey`, and `ProtectedSecret` scrub sensitive RAM via `CryptographicOperations.ZeroMemory` inside deterministic `Dispose()`.

---

## 3. Exact Per-Transition Contracts

| Transition | Input Type | Responsible Component | Observable Effect / State Mutation | Output Type |
|---|---|---|---|---|
| **Stage 1 -> Stage 2** | `HttpContext` / Mediator `TRequest` | `ApiKeyAuthenticationHandler`, `RequestSecurityContext`, `ZeroTrustAuthorizationBehavior<TRequest,TResponse>` | Parses credentials, verifies `ApiKey` hash, validates DPoP `jkt`/`ath`, extracts `SecurityPlane` & `AAL` | `ClaimsPrincipal` / `IZeroTrustSecurityContext` |
| **Stage 2 -> Stage 3** | `AbacContext` / `PermissionScopeKey` / `zero-trust token` | `AbacPolicyEngine`, `GenerationalPermissionCache`, `PostgreSqlTokenRevocationStore`, `MakerCheckerGrantValidator` | Evaluates Deny-Overrides ABAC rules, checks revocation DB/deny list, claims single-use grant or DPoP `jti` | `AbacDecision` / `PermissionSnapshot` / `Result<VerifiedApprovalGrant>` |
| **Stage 3 -> Stage 4** | `KeyPurpose` + `ReadOnlySpan<byte>` + `AuthenticatedContext` | `KeyRing`, `IEncryptionKeyProvider`, `RsaKeyEnvelopeProtector`, `IKmsKeyWrappingProvider`, `Pkcs11SessionManager` | Fetches active key from L1 cache or Cloud KMS/HSM (`Azure`, `Aws`, `GoogleCloud`, `HashiCorpVault`, `Pkcs11`), checks revocation status | `Result<CryptographicKey>` / `Result<byte[]>` |
| **Stage 4 -> Stage 5** | Plaintext / Signed Payload / Digest | `AesGcmSecretProtector`, `VersionedAesGcmSecretProtector`, `XmlDigitalSignatureService`, `Saml2Service`, `WebAuthnCeremonyService` | Seals AEAD envelope or validates XML/SAML/FIDO2 cryptographic ceremony, wraps secrets in `Redacted<T>`, emits `Activity` + `Meter` | `Result<byte[]>` / `Result<VersionedSecretEnvelope>` / `Result<Saml2AuthenticationResult>` |
| **Stage 5 -> Stage 6** | Disposable Secret & Key Handles | `SecretBuffer`, `ProtectedSecret`, `CryptographicKey`, `IKeyRevocationNotifier` | Calls `CryptographicOperations.ZeroMemory`, broadcasts cluster invalidation, flushes thread-local cipher caches | Scrubbed RAM + invalidated L1 entries |

---

## 4. Runtime Sequence & Fail-Closed Lifecycle Diagrams

### 4.1 Zero-Trust Request & Cryptographic Protection Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Client as Caller / HTTP Client
    participant Med as "ZeroTrustAuthorizationBehavior<TRequest,TResponse>"
    participant Pg as PostgreSqlTokenRevocationStore
    participant Cache as GenerationalPermissionCache
    participant Sec as "AesGcmSecretProtector / KeyRing"

    Client->>Med: "Handle(request, next, cancellationToken)"
    Med->>Pg: "IsTokenRevokedAsync(jti, cancellationToken)"
    alt Token Revoked or PostgreSQL Unavailable
        Pg-->>Med: "Result<bool>.Success(true) or Result.Failure(...)"
        Med-->>Client: "TResponse Failure (Fail-Closed)"
    else Active & Valid
        Med->>Cache: "GetEffectiveSnapshotAsync(scopeKey)"
        Cache-->>Med: "PermissionSnapshot (L1/L2 Epoch-Checked)"
        Med->>Sec: "ProtectAsync(plaintext, KeyPurpose.SecretProtection, aad)"
        Sec-->>Med: "Result<byte[]>.Success(sealedEnvelope)"
        Med-->>Client: "Result<TResponse>.Success"
    end
```

### 4.2 Dual-Control Maker-Checker & Key Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Active: "GenerateAndActivateKeyAsync()"
    Active --> Retired: "RotateKeyAsync()"
    Active --> Revoked: "RevokeKeyAsync(reason)"
    Retired --> Revoked: "RevokeKeyAsync(reason)"
    Retired --> Destroyed: "Dispose() + ZeroMemory"
    Revoked --> Destroyed: "Dispose() + ZeroMemory"

    state DualControlGrant {
        [*] --> Issued: "IssueGrant(approver != actor)"
        Issued --> Consumed: "ValidateAsync() + TryConsumeGrantAsync()"
        Issued --> Rejected: "Replay / Expired / Payload Mismatch"
    }
```
