# Public API Reference — EricksonLopez.Security

> **Root Namespace**: `EricksonLopez.Security.*`  
> **Target Frameworks**: `.NET 10.0 LTS` (`net10.0` across 22 runtime/testing packages) and `netstandard2.0` (`EricksonLopez.Security.Analyzers`)  
> **Documentation Standard**: 12-Section Microsoft Learn Reference Schema  
> **Full 2,788-Symbol AST Catalog**: See [docs/showcase/api-inventory.md](./showcase/api-inventory.md)

---

## Module Index

1. [`ISecretProtector.ProtectAsync`](#ericksonlopezsecurityabstractionssecretsisecretprotectorprotectasync) (`Abstractions`)
2. [`VersionedAesGcmSecretProtector.ProtectString`](#ericksonlopezsecuritysecretsversionedaesgcmsecretprotectorprotectstring) (`Security`)
3. [`MakerCheckerGrantValidator.IssueGrant`](#ericksonlopezsecurityapprovalsmakercheckergrantvalidatorissuegrant) (`Security`)
4. [`ServiceCredentialEvaluator.Evaluate`](#ericksonlopezsecuritytokensservicecredentialevaluatorevaluate) (`Security`)
5. [`IKeyLifecycleManager.RotateKeyAsync`](#ericksonlopezsecurityabstractionskeymanagementikeylifecyclemanagerrotatekeyasync) (`Security` / `Abstractions`)
6. [`RsaKeyEnvelopeProtector.GenerateAndWrapKeyAsync`](#ericksonlopezsecuritykeymanagementrsakeyenvelopeprotectorgenerateandwrapkeyasync) (`Security`)
7. [`CompositePasswordHasher.VerifyPassword`](#ericksonlopezsecuritypasswordscompositepasswordhasherverifypassword) (`Security`)
8. [`BoundedPasswordHasher.HashPasswordAsync`](#ericksonlopezsecuritycryptographyboundedpasswordhasherhashpasswordasync) (`Cryptography`)
9. [`ApiKeyValidator.ValidateApiKeyAsync`](#ericksonlopezsecuritytokensapikeyvalidatorvalidateapikeyasync) (`Security`)
10. [`AbacPolicyEngine.Evaluate`](#ericksonlopezsecurityzerotrustabacpolicyengineevaluate) (`ZeroTrust`)
11. [`PostgreSqlTokenRevocationStore.IsTokenRevokedAsync`](#ericksonlopezsecurityzerotrustpostgresqlpostgresqltokenrevocationstoreistokenrevokedasync) (`ZeroTrust.PostgreSql`)
12. [`TotpService.VerifyCodeAsync`](#ericksonlopezsecuritymfatotpserviceverifycodeasync) (`Mfa`)
13. [`SafeHttpClientFactory.CreateClient`](#ericksonlopezsecuritynetworksafehttpclientfactorycreateclient) (`Network`)
14. [`DPoPProofValidator.ValidateAsync`](#ericksonlopezsecurityaspnetcoredpopdpopproofvalidatorvalidateasync) (`AspNetCore`)
15. [`GenerationalPermissionCache.GetEffectiveSnapshotAsync`](#ericksonlopezsecurityaspnetcoreauthorizationgenerationalpermissioncachegeteffectivesnapshotasync) (`AspNetCore`)
16. [`ZeroTrustAuthorizationBehavior<TRequest,TResponse>.Handle`](#ericksonlopezsecuritymediatorzerotrustauthorizationbehaviorhandle) (`Mediator`)
17. [`WebAuthnCeremonyService.VerifyRegistrationAsync`](#ericksonlopezsecuritywebauthnfido2serviceswebauthnceremonyserviceverifyregistrationasync) (`WebAuthn.Fido2`)
18. [`HttpMds3MetadataService.ValidateAuthenticatorStatusAsync`](#ericksonlopezsecuritywebauthnfido2mds3httpmds3metadataservicevalidateauthenticatorstatusasync) (`WebAuthn.Fido2.Mds3`)
19. [`Saml2Service.ProcessSpInitiatedResponseAsync`](#ericksonlopezsecuritysaml2servicessaml2serviceprocessspinitiatedresponseasync) (`Saml2`)
20. [`XmlDigitalSignatureService.VerifyAndExtractSignedElement`](#ericksonlopezsecuritycryptographyxmldsigxmldigitalsignatureserviceverifyandextractsignedelement) (`Cryptography.XmlDSig`)
21. [`Pkcs11DigitalSignatureEngine.Sign`](#ericksonlopezsecuritycryptographypkcs11signingpkcs11digitalsignatureenginesign) (`Cryptography.Pkcs11`)
22. [`CertificateChainValidator.ValidateCertificate`](#ericksonlopezsecuritypkicertificatechainvalidatorvalidatecertificate) (`Pki`)
23. [`PasswordPwnedValidator.ValidateNotPwnedAsync`](#ericksonlopezsecurityprivacyhibpvalidatorspasswordpwnedvalidatorvalidatenotpwnedasync) (`Privacy.Hibp`)
24. [`GoogleCloudKmsKeyWrappingProvider.WrapKeyAsync`](#ericksonlopezsecuritygooglecloudgooglecloudkmskeywrappingproviderwrapkeyasync) (`GoogleCloud`, `Azure`, `Aws`, `HashiCorpVault`)
25. [`SecurityOpenTelemetryExtensions.AddEricksonLopezSecurityInstrumentation`](#ericksonlopezsecurityopentelemetrysecurityopentelemetryextensionsadderricksonlopezsecurityinstrumentation) (`OpenTelemetry`)
26. [`DiagnosticIds` (`ELS0001`..`ELS0005`)](#ericksonlopezsecurityanalyzersdiagnosticids) (`Analyzers` & `Testing`)

---

## `EricksonLopez.Security.Abstractions.Secrets.ISecretProtector.ProtectAsync`

### 1. Signature
```csharp
public ValueTask<Result<byte[]>> ProtectAsync(
    ReadOnlyMemory<byte> secret,
    KeyPurpose purpose,
    AuthenticatedContext expectedAssociatedData = default,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `secret` | `ReadOnlyMemory<byte>` | Raw plaintext bytes to seal under authenticated encryption. | Validated by AEAD engine; empty spans seal as 0-byte payload. | Required |
| `purpose` | `KeyPurpose` | Cryptographic purpose used to resolve the active key (typically `KeyPurpose.SecretProtection`). | An active key for `purpose` must exist in the key ring. | Required |
| `expectedAssociatedData` | `AuthenticatedContext` | Optional canonical length-prefixed AAD context binding tenant/user/domain scope. | Exact same AAD must be supplied to `UnprotectAsync`. | `default` |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token checked before key store lookup. | Throws `OperationCanceledException` when canceled prior to lookup. | `default` |

### 3. Returns
`ValueTask<Result<byte[]>>` wrapping a serialized versioned binary `SecurityEnvelope` (`BinarySecurityEnvelopeSerializer`). Fails functionally if no active key exists for `purpose`.

### 4. Exceptions & Failure Contracts
- Throws `OperationCanceledException` when `cancellationToken` is canceled before key retrieval.
- Returns `Result<byte[]>.Failure(SecurityError.KeyNotFound / KeyRevoked / EncryptionFailed)` for expected operational failures.

### 5. Remarks
Thread-safe, Native AOT compatible, reflection-free. Registered via `AddSecretProtection()` / `AddEricksonLopezSecurity()` as singleton or scoped over an `IEncryptionKeyProvider` (`KeyRing`). Generates a fresh 12-byte CSPRNG nonce per invocation.

### 6. Basic Example
```csharp
using System.Text;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Secrets;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var sp = services.BuildServiceProvider();

var lifecycle = sp.GetRequiredService<IKeyLifecycleManager>();
var protector = sp.GetRequiredService<ISecretProtector>();
using var activeKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;

var sealedRes = await protector.ProtectAsync(Encoding.UTF8.GetBytes("TaxId-Demo"), KeyPurpose.SecretProtection);
var openRes = await protector.UnprotectAsync(sealedRes.Value);
```

### 7. Advanced Example
```csharp
using System.Text;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Secrets;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var sp = services.BuildServiceProvider();

var lifecycle = sp.GetRequiredService<IKeyLifecycleManager>();
var protector = sp.GetRequiredService<ISecretProtector>();
using var activeKey = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;

var tenantAad = AuthenticatedContext.ForTenantSecret("vault", "pii", "tenant-42", "cust-7");
var sealedRes = await protector.ProtectAsync(Encoding.UTF8.GetBytes("SensitiveField"), KeyPurpose.SecretProtection, tenantAad);
var tamperedContextRes = await protector.UnprotectAsync(sealedRes.Value, AuthenticatedContext.ForTenant("tenant-99"));
```

### 8. Best Practices
- Always pass an `AuthenticatedContext` built via `ForTenant` or `ForTenantSecret` on multi-tenant records.
- Rotate keys through `IKeyLifecycleManager.RotateKeyAsync` rather than re-creating stores.

### 9. Performance Profile
Zero reflection, span-backed AES-256-GCM encryption (`16 B` auth tag + `12 B` nonce + compact binary header). Synchronous `Protect(ReadOnlySpan<byte>, ...)` eliminates `Task` state-machine allocations.

### 10. Common Errors
- `SecurityError.KeyNotFound`: Forgot to activate an initial `KeyPurpose.SecretProtection` key.
- `SecurityError.AuthenticationTagMismatch`: Passing mismatched `AuthenticatedContext` during `UnprotectAsync`.

### 11. When to Use
Canonical default for database column encryption, token sealing, and multi-version envelope persistence.

### 12. When NOT to Use
Do not use `ISecretProtector` for one-way password hashing (use `IPasswordHasher`) or high-frequency stateless master-key rotation without an `IKeyStore` (use `VersionedAesGcmSecretProtector`).

---

## `EricksonLopez.Security.Secrets.VersionedAesGcmSecretProtector.ProtectString`

### 1. Signature
```csharp
public Result<VersionedSecretEnvelope> ProtectString(
    string plaintext,
    string purpose,
    AuthenticatedContext associatedData);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `plaintext` | `string` | UTF-8 plaintext secret string to seal. | Must be non-null (`ArgumentNullException`). | Required |
| `purpose` | `string` | Explicit domain binding string (`"pii"`, `"token"`, etc.). | Must not be null or whitespace (`ArgumentException`). | Required |
| `associatedData` | `AuthenticatedContext` | Contextual AAD bound to ciphertext verification. | Must match verbatim during unprotection. | Required |

### 3. Returns
`Result<VersionedSecretEnvelope>` containing the `Ciphertext` payload and active `KeyVersion`.

### 4. Exceptions & Failure Contracts
- Throws `ArgumentNullException` if `plaintext` or `purpose` is null.
- Returns `Result<VersionedSecretEnvelope>.Failure(SecurityError.EncryptionFailed / KeyVersionMismatch)` on operational failure.

### 5. Remarks
Supports explicit master key rotation (`RotateMasterKey`), permanent rollback cutoff (`SetMinimumDecryptionKeyVersion`), and thread-safe reader/writer lock protection across keys indexed `1..65535`. Native AOT safe.

### 6. Basic Example
```csharp
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Secrets;

var opts = new VersionedSecretProtectorOptions();
opts.AddMasterKeyFromBytes(1, RandomNumberGenerator.GetBytes(32));
using var protector = new VersionedAesGcmSecretProtector(opts);

var aad = AuthenticatedContext.ForTenant("tenant-42");
var sealedEnv = protector.ProtectString("demo-secret-value", "pii", aad).Value;
var plain = protector.UnprotectString(sealedEnv.Ciphertext, "pii", aad).Value;
```

### 7. Advanced Example
```csharp
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Secrets;

var opts = new VersionedSecretProtectorOptions();
opts.AddMasterKeyFromBytes(1, RandomNumberGenerator.GetBytes(32));
using var protector = new VersionedAesGcmSecretProtector(opts);
var aad = AuthenticatedContext.ForTenant("tenant-42");

var envV1 = protector.ProtectString("Legacy-Payload", "pii", aad).Value;
protector.RotateMasterKey(2, RandomNumberGenerator.GetBytes(32), purgeRetiredKeys: false);
protector.SetMinimumDecryptionKeyVersion(2);

var rollbackRejected = protector.UnprotectString(envV1.Ciphertext, "pii", aad).IsFailure;
```

### 8. Best Practices
- Re-encrypt all persisted `v1` records before raising `SetMinimumDecryptionKeyVersion`.
- Dispose `VersionedAesGcmSecretProtector` to scrub all cached master keys.

### 9. Performance Profile
Allocation-minimal span crypto over thread-cached `AesGcm` cipher instances; supports `ProtectToBytes` / `UnprotectToSecretBuffer` without intermediate string encodings.

### 10. Common Errors
- `SecurityError.KeyVersionMismatch`: Calling `UnprotectString` on a version below `MinimumDecryptionKeyVersion`.
- Calling `AddMasterKeyFromBytes` with non-32-byte key material throws `ArgumentException`.

### 11. When to Use
Ideal for stateless services managing versioned environment/configuration master keys without an external database `IKeyStore`.

### 12. When NOT to Use
Avoid when automated HSM key storage or distributed `IKeyRevocationNotifier` eviction is required; use `ISecretProtector` + `KeyRing` instead.

---

## `EricksonLopez.Security.Approvals.MakerCheckerGrantValidator.IssueGrant`

### 1. Signature
```csharp
public Result<string> IssueGrant(
    Guid approverId,
    Guid actorId,
    Guid companyId,
    string scope,
    string targetResourceId,
    string payloadSha256Hex,
    TimeSpan? ttl = null);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `approverId` | `Guid` | Approving supervisor principal ID. | Must not be empty and must not equal `actorId` (Four-Eyes invariant). | Required |
| `actorId` | `Guid` | Requesting operator principal ID executing the privileged operation. | Must not be empty (`Guid.Empty` rejected). | Required |
| `companyId` | `Guid` | Tenant/company isolation boundary GUID. | Must not be empty (`Guid.Empty` rejected). | Required |
| `scope` | `string` | Non-empty operation scope identifier (e.g., `"wire:execute"`). | Must be non-null and non-whitespace. | Required |
| `targetResourceId` | `string` | Target entity identifier bound to the grant. | Must be non-null and non-whitespace. | Required |
| `payloadSha256Hex` | `string` | Lowercase hex SHA-256 digest of the canonical approved operation payload. | Must be a valid 64-char hex digest. | Required |
| `ttl` | `TimeSpan?` | Optional short validity window for the signed grant. | Must be positive when specified; defaults cleanly to policy TTL when `null`. | `null` |

### 3. Returns
`Result<string>` holding a compact HMAC-authenticated approval grant token.

### 4. Exceptions & Failure Contracts
- Throws `ArgumentException` if `signingKey` passed to the constructor is under 32 bytes.
- Returns `Result<string>.Failure(SecurityError.SecurityPolicyViolation)` if `approverId == actorId` or inputs violate dual-control bounds.

### 5. Remarks
Enforces separation of duties (`ApproverId != ActorId`), company isolation, resource & payload digest binding, replay protection via `IMakerCheckerReplayStore`, and short-lived expiry.

### 6. Basic Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Approvals;

var replay = new InMemoryMakerCheckerReplayStore();
using var validator = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32), TimeProvider.System, replay);

var token = validator.IssueGrant(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "ledger:export", TimeSpan.FromMinutes(5));
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using System.Threading;
using EricksonLopez.Security.Approvals;

var replay = new InMemoryMakerCheckerReplayStore();
using var validator = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32), TimeProvider.System, replay);
Guid approver = Guid.NewGuid(), actor = Guid.NewGuid(), company = Guid.NewGuid();
string digest = Convert.ToHexStringLower(SHA256.HashData("transfer:25000"u8));

string token = validator.IssueGrant(approver, actor, company, "wire:execute", "wire-101", digest, TimeSpan.FromMinutes(3)).Value;
var grantResult = await validator.ValidateAsync(token, actor, company, "wire:execute", "wire-101", digest, CancellationToken.None);
```

### 8. Best Practices
- Always bind `targetResourceId` and `payloadSha256Hex` in production workflows so a supervisor grant cannot be re-targeted.
- Provide a distributed `IMakerCheckerReplayStore` implementation across multi-instance API clusters.

### 9. Performance Profile
Zero-reflection HMAC-SHA256 signing and constant-time validation (`Validate(ReadOnlySpan<char>, ...)` avoids string splitting allocations).

### 10. Common Errors
- Issuing with identical `approverId` and `actorId` returns failure.
- Reusing a validated grant token returns replay-rejected failure.

### 11. When to Use
Use for four-eyes / dual-control financial approvals, irreversible administrative overrides, or compliance sign-offs.

### 12. When NOT to Use
Do not use for general session authentication or long-lived RBAC tokens (use API keys or OIDC + ABAC).

---

## `EricksonLopez.Security.Tokens.ServiceCredentialEvaluator.Evaluate`

### 1. Signature
```csharp
public Result<ServiceCredentialRecord> Evaluate(
    ReadOnlySpan<char> rawApiKey,
    ServiceCredentialRecord? candidate,
    string? clientIpAddress = null);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `rawApiKey` | `ReadOnlySpan<char>` | Incoming plaintext service credential presented by the caller. | Evaluated in constant time after prefix extraction; must match credential format. | Required |
| `candidate` | `ServiceCredentialRecord?` | Persisted credential record retrieved by prefix lookup. | Evaluates constant-time dummy compare when `null` to prevent prefix-timing oracle leaks. | Required |
| `clientIpAddress` | `string?` | Optional caller IP address validated against `candidate.AllowedCidrs`. | Fail-closed when CIDR restriction is configured and IP is missing or disallowed. | `null` |

### 3. Returns
`Result<ServiceCredentialRecord>` containing the validated record when HMAC digest, expiration/grace window, revocation state, and CIDR policy succeed.

### 4. Exceptions & Failure Contracts
- Never throws on invalid credentials; returns `Result<ServiceCredentialRecord>.Failure(SecurityError.InvalidToken / TokenExpired / TokenRevoked / ClientIpNotAllowed)`.

### 5. Remarks
Pairs with `VersionedCredentialHmacService` for pepper key versioning (`PepperVersion`) and grace overlaps during secret rotation. Native AOT compatible.

### 6. Basic Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;

var opts = new VersionedCredentialHmacOptions { HkdfDomainPrefix = "svc.hmac.v1", ActivePepperVersion = 1 };
opts.AddPepperKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
using var hmac = new VersionedCredentialHmacService(opts);

var issued = hmac.IssueServiceCredential("sk_live");
var rec = new ServiceCredentialRecord("c1", "svc-1", issued.KeyPrefix, issued.SecretHmacHex, issued.PepperVersion, DateTimeOffset.UtcNow.AddDays(30), null, false, null, "t-1", null, ["read"]);
var ok = new ServiceCredentialEvaluator(hmac).Evaluate(issued.PlaintextCredential.AsSpan(), rec);
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;

var opts = new VersionedCredentialHmacOptions { HkdfDomainPrefix = "svc.hmac.v1", ActivePepperVersion = 1 };
opts.AddPepperKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
using var hmac = new VersionedCredentialHmacService(opts);
var issued = hmac.IssueServiceCredential("sk_live");

var evaluator = new ServiceCredentialEvaluator(hmac);
bool hasPrefix = evaluator.TryExtractKeyPrefix(issued.PlaintextCredential.AsSpan(), out string prefix);
var rec = new ServiceCredentialRecord("c1", "svc-1", issued.KeyPrefix, issued.SecretHmacHex, issued.PepperVersion, DateTimeOffset.UtcNow.AddDays(30), null, false, ["203.0.113.0/24"], "t-1", null, ["write"]);
var deniedOutsideIp = evaluator.Evaluate(issued.PlaintextCredential.AsSpan(), rec, "198.51.100.10").IsFailure;
```

### 8. Best Practices
- Rotate `VersionedCredentialHmacOptions` peppers without downtime by retaining legacy versions in `PepperKeys` until old credentials expire.

### 9. Performance Profile
Span-based prefix extraction (`TryExtractKeyPrefix`) + constant-time HKDF-HMAC verification without allocating intermediate credential copies.

### 10. Common Errors
- Passing malformed IP strings to `clientIpAddress` when `AllowedCidrs` is populated returns `SecurityError.ClientIpRejected`.

### 11. When to Use
Canonical verifier for M2M service credentials requiring pepper versioning and CIDR source-IP enforcement.

### 12. When NOT to Use
Do not use for interactive end-user logins (use `IPasswordHasher` or WebAuthn/SAML2).

---

## `EricksonLopez.Security.Abstractions.KeyManagement.IKeyLifecycleManager.RotateKeyAsync`

### 1. Signature
```csharp
public ValueTask<Result<CryptographicKey>> RotateKeyAsync(
    KeyPurpose purpose,
    TimeSpan? validityPeriod = null,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `purpose` | `KeyPurpose` | Cryptographic key purpose whose active version is being rotated. | Must be a defined `KeyPurpose` value. | Required |
| `validityPeriod` | `TimeSpan?` | Optional expiration duration for the newly minted key version. | Must be positive when specified; inherits default rotation window when `null`. | `null` |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to `IKeyStore` and revocation notifier operations. | `default` |

### 3. Returns
`ValueTask<Result<CryptographicKey>>` returning the newly promoted `Active` key. Caller owns disposal.

### 4. Exceptions & Failure Contracts
- Returns `Result<CryptographicKey>.Failure(...)` if persisting the new key or notifying caches fails.

### 5. Remarks
Demotes the prior `Active` version to `KeyStatus.Retired` (keeping historical decryption available), broadcasts cache invalidation via `IKeyRevocationNotifier`, and increments telemetry counters.

### 6. Basic Example
```csharp
using EricksonLopez.Security.Abstractions.KeyManagement;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var sp = services.BuildServiceProvider();
var mgr = sp.GetRequiredService<IKeyLifecycleManager>();

using var v1 = (await mgr.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
using var v2 = (await mgr.RotateKeyAsync(KeyPurpose.SecretProtection)).Value;
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.KeyManagement;

var store = new InMemoryKeyStore();
var notifier = new InProcessKeyRevocationNotifier();
using var ring = new KeyRing(store, null, notifier);
using var mgr = new KeyLifecycleManager(store, null, false, notifier);

using var v1 = (await mgr.GenerateAndActivateKeyAsync(KeyPurpose.Signing, "ECDSA-P256", TimeSpan.FromDays(90))).Value;
using var v2 = (await mgr.RotateKeyAsync(KeyPurpose.Signing, TimeSpan.FromDays(90))).Value;
```

### 8. Best Practices
- Wrap returned `CryptographicKey` instances in `using` so `SecretBuffer` bytes scrub deterministically (`ELS0002`).

### 9. Performance Profile
Single CSPRNG generation + store write + lock-free epoch cache invalidation.

### 10. Common Errors
- Rotating when a key compromise occurred: use `EmergencyRevokeAsync` before rotating so the compromised version is `Revoked`, not `Retired`.

### 11. When to Use
Scheduled or policy-driven cryptographic key rollover without downtime.

### 12. When NOT to Use
Do not use `RotateKeyAsync` to kill a compromised key (`RevokeKeyAsync` / `EmergencyRevokeAsync`).

---

## `EricksonLopez.Security.KeyManagement.RsaKeyEnvelopeProtector.GenerateAndWrapKeyAsync`

### 1. Signature
```csharp
public ValueTask<Result<KmsWrappedRsaKeyMaterial>> GenerateAndWrapKeyAsync(
    string keyId,
    int keySizeInBits = 2048,
    ReadOnlyMemory<byte> additionalAssociatedData = default,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `keyId` | `string` | Logical signing key identifier bound into KMS AAD. | Must be non-null and non-whitespace. | Required |
| `keySizeInBits` | `int` | RSA modulus size in bits. | Must be `>= 2048` (typically `2048` or `4096`). | `2048` |
| `additionalAssociatedData` | `ReadOnlyMemory<byte>` | Optional extra domain context merged with `keyId` into AAD. | Bound into KMS wrap/unwrap authenticated context. | `default` |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Checked prior to KMS wrap RPC. | `default` |

### 3. Returns
`ValueTask<Result<KmsWrappedRsaKeyMaterial>>` carrying the KMS-wrapped PKCS#8 private key, public key PEM, and descriptor.

### 4. Exceptions & Failure Contracts
- Returns `Result<KmsWrappedRsaKeyMaterial>.Failure(...)` when `IKmsKeyWrappingProvider` fails or `keySizeInBits < 2048`.

### 5. Remarks
Neutralizes plaintext private key storage in application databases: PKCS#8 private parameters are encrypted immediately under Cloud/Local KMS KEKs bound to `keyId`.

### 6. Basic Example
```csharp
using EricksonLopez.Security.KeyManagement;

using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
var envProtector = new RsaKeyEnvelopeProtector(kms);
var wrapped = (await envProtector.GenerateAndWrapKeyAsync("rsa-jwt-1", 2048, "issuer-a"u8.ToArray())).Value;
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.KeyManagement;

using var kms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
var envProtector = new RsaKeyEnvelopeProtector(kms);
byte[] issuerAad = "issuer-prod"u8.ToArray();

var wrapped = (await envProtector.GenerateAndWrapKeyAsync("rsa-1", 2048, issuerAad)).Value;
using var ring = (await envProtector.CreateKeyRingFromWrappedAsync("rsa-1", wrapped.WrappedPrivateKeyPkcs8, issuerAad)).Value;
byte[] sig = ring.SignDataSha256("token-claims"u8);
```

### 8. Best Practices
- Always scrub unwrapped `RSAParameters` immediately using `RsaKeyEnvelopeProtector.ScrubPrivateParameters(ref parameters)` after low-level interop.

### 9. Performance Profile
One-time RSA keygen cost at issuance; subsequent signing inside `RsaKeyRing` operates against pinned in-memory handles without repeated KMS round-trips.

### 10. Common Errors
- Omitting `additionalAssociatedData` when `LocalAesGcmKmsKeyWrappingProvider(requireAssociatedData: true)` is active fails unwrap/wrap calls.

### 11. When to Use
Storing tenant/service RSA signing keys at rest inside SQL/object storage wrapped by AWS KMS, Azure Key Vault, Google Cloud KMS, or `LocalAesGcmKmsKeyWrappingProvider`.

### 12. When NOT to Use
Avoid when regulatory policy mandates non-exportable FIPS 140-3 Level 3 HSM keys (use `Pkcs11SessionRsa`).

---

## `EricksonLopez.Security.Passwords.CompositePasswordHasher.VerifyPassword`

### 1. Signature
```csharp
public PasswordVerificationResult VerifyPassword(
    ReadOnlySpan<char> password,
    string hashedPassword);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `password` | `ReadOnlySpan<char>` | Candidate plaintext password span. | Verified in constant time against extracted salt and iteration/cost parameters. | Required |
| `hashedPassword` | `string` | Stored PHC modular format password digest (`$argon2id$`, `$pbkdf2-sha512$`, `$legacy-pbkdf2$`). | Must be non-null/non-whitespace for a match; malformed strings fail closed. | Required |

### 3. Returns
`PasswordVerificationResult`: `Failed`, `Success`, or `SuccessRehashNeeded`.

### 4. Exceptions & Failure Contracts
- Never throws on corrupted hash strings; returns `PasswordVerificationResult.Failed`.

### 5. Remarks
Routes verification deterministically based on modular crypt prefixes across multiple registered `IPasswordHasher` strategies without throwing exceptions or migrating all hashes offline.

### 6. Basic Example
```csharp
using System;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;

var composite = new CompositePasswordHasher();
var pwd = "Demo!" + CryptographicRandom.Shared.GetUrlSafeString(12);
string digest = composite.HashPassword(pwd.AsSpan());
bool ok = composite.VerifyPassword(pwd.AsSpan(), digest) == PasswordVerificationResult.Success;
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;

using var migrator = new CompositePasswordHasher(
    primaryHasher: Argon2idPasswordHasher.Default,
    additionalHashers: [Pbkdf2PasswordHasher.Default, LegacyPbkdf2PasswordHasher.Default]);

var pwd = "Legacy!" + CryptographicRandom.Shared.GetUrlSafeString(12);
string legacyHash = LegacyPbkdf2PasswordHasher.Default.HashPassword(pwd.AsSpan());
if (migrator.VerifyPassword(pwd.AsSpan(), legacyHash) == PasswordVerificationResult.SuccessRehashNeeded)
{
    string upgraded = migrator.HashPassword(pwd.AsSpan());
}
```

### 8. Best Practices
- Rehash immediately when `SuccessRehashNeeded` is returned to phase out weak legacy hashes incrementally on login.

### 9. Performance Profile
Constant-time verification; prefix inspection parses in O(1) without regex allocation.

### 10. Common Errors
- Treating `SuccessRehashNeeded` as a login denial fails valid legacy users.

### 11. When to Use
Default `IPasswordHasher` in multi-version production databases or during PBKDF2-to-Argon2id migrations.

### 12. When NOT to Use
For bounded concurrency enforcement under heavy login spikes, wrap via `BoundedPasswordHasher`.

---

## `EricksonLopez.Security.Cryptography.BoundedPasswordHasher.HashPasswordAsync`

### 1. Signature
```csharp
public ValueTask<string> HashPasswordAsync(
    string password,
    CancellationToken ct = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `password` | `string` | Candidate password to hash asynchronously. | Must be non-null (`ArgumentNullException`). | Required |
| `ct` | `CancellationToken` | Cancellation token respected while waiting on semaphore slot (`AcquisitionTimeout`). | Throws `OperationCanceledException` when canceled while awaiting concurrency slot. | `default` |

### 3. Returns
`ValueTask<string>` returning the hashed modular string once a concurrency slot is acquired and hashing completes.

### 4. Exceptions & Failure Contracts
- Throws `TimeoutException` / `OperationCanceledException` when semaphore saturation exceeds `AcquisitionTimeout` or `ct` cancels—protecting the host from OOM.

### 5. Remarks
Caps simultaneous memory-hard Argon2id (64 MiB/op) or high-iteration PBKDF2 computations (`MaxConcurrency`, `AvailableSlots`) so bursts do not starve the .NET thread pool or trigger Kubernetes OOM kills.

### 6. Basic Example
```csharp
using System;
using System.Threading.Tasks;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;

using var bounded = new BoundedPasswordHasher(Pbkdf2PasswordHasher.Default, new BoundedPasswordHasherOptions { MaxConcurrency = 2 });
var pwd = "Bnd!" + CryptographicRandom.Shared.GetUrlSafeString(12);
string hashed = await bounded.HashPasswordAsync(pwd);
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Passwords;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddBoundedArgon2PasswordHasher(opts =>
{
    opts.MaxConcurrency = 4;
    opts.AcquisitionTimeout = TimeSpan.FromSeconds(5);
    opts.MemorySizeKb = 65_536;
});
```

### 8. Best Practices
- Size `MaxConcurrency <= TotalContainerRamMiB / (2 * MemorySizeMiB)` so concurrent Argon2id arenas stay safely under pod memory limits.

### 9. Performance Profile
Offloads CPU/memory-heavy hashing safely via bounded `SemaphoreSlim` without locking non-auth endpoints.

### 10. Common Errors
- Setting `MaxConcurrency = 64` with 64 MiB Argon2id on a 1 GiB container causes OOM crashes.

### 11. When to Use
Internet-facing login and registration endpoints using Argon2id or >= 210k PBKDF2.

### 12. When NOT to Use
Background CLI batch utilities where manual `using var hasher = new Argon2idPasswordHasher(...)` suffices.

---

## `EricksonLopez.Security.Tokens.ApiKeyValidator.ValidateApiKeyAsync`

### 1. Signature
```csharp
public ValueTask<Result<ApiKey>> ValidateApiKeyAsync(
    string plaintextApiKey,
    IPAddress? clientIpAddress,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `plaintextApiKey` | `string` | Raw API key header presented by caller. | Must be non-empty; empty/malformed values fail functionally with invalid credential result. | Required |
| `clientIpAddress` | `IPAddress?` | Optional remote client IP validated against `ApiKey.AllowedCidrs`. | Enforced fail-closed whenever the stored key defines an IP allowlist. | Required (nullable) |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to `IApiKeyStore` lookup. | `default` |

### 3. Returns
`ValueTask<Result<ApiKey>>` returning the hydrated `ApiKey` record if active, non-expired, unrevoked, digest-matched, and IP-allowed.

### 4. Exceptions & Failure Contracts
- Never throws on invalid keys; returns `Result<ApiKey>.Failure(SecurityError.InvalidToken / TokenExpired / TokenRevoked / ClientIpNotAllowed)`.

### 5. Remarks
Looks up keys by non-secret `DisplayPrefix`, verifies expected prefix if configured, runs constant-time HMAC validation via `ITokenHasher`, and evaluates expiration + CIDR allowlists.

### 6. Basic Example
```csharp
using System;
using System.Collections.Generic;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

var sp = new ServiceCollection().AddEricksonLopezSecurity().BuildServiceProvider();
var gen = sp.GetRequiredService<IApiKeyGenerator>();
var store = sp.GetRequiredService<IApiKeyStore>();
var validator = new ApiKeyValidator(store, sp.GetRequiredService<ITokenHasher>());

var created = gen.GenerateApiKey("tenant-1", "Sync Job", "ek_live", TimeSpan.FromDays(30), new HashSet<string> { "sync:run" });
await store.SaveAsync(created.Key);
var result = await validator.ValidateApiKeyAsync(created.PlaintextApiKey);
```

### 7. Advanced Example
```csharp
using System;
using System.Net;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

var sp = new ServiceCollection().AddEricksonLopezSecurity().BuildServiceProvider();
var gen = sp.GetRequiredService<IApiKeyGenerator>();
var store = sp.GetRequiredService<IApiKeyStore>();
var validator = new ApiKeyValidator(store, sp.GetRequiredService<ITokenHasher>(), expectedPrefix: "ek_live");

var created = gen.GenerateApiKey("tenant-1", "Partner Hook");
await store.SaveAsync(created.Key with { AllowedCidrs = ["203.0.113.0/24"] });
var denied = await validator.ValidateApiKeyAsync(created.PlaintextApiKey, IPAddress.Parse("192.0.2.5"));
```

### 8. Best Practices
- Wire `ApiKeyAuthenticationMiddleware` in ASP.NET Core pipelines for automatic `ClaimsPrincipal` population.

### 9. Performance Profile
Prefix-indexed store fetch + single constant-time HMAC-SHA256 digest comparison.

### 10. Common Errors
- Omitting `DisplayPrefix` indexing in custom `IApiKeyStore` implementations slows high-cardinality lookups.

### 11. When to Use
All partner, webhook, and server-to-server static API key authentication flows.

### 12. When NOT to Use
Avoid for short-lived delegated OAuth user tokens (use JWT + `DPoPProofValidator`).

---

## `EricksonLopez.Security.ZeroTrust.AbacPolicyEngine.Evaluate`

### 1. Signature
```csharp
public AbacDecision Evaluate(
    AbacContext context,
    IReadOnlyList<AbacPolicy> policies);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `context` | `AbacContext` | Typed Subject, Resource, Action, and Environment attribute bag. | Must be non-null (`ArgumentNullException`). | Required |
| `policies` | `IReadOnlyList<AbacPolicy>` | Ordered collection of ABAC policies and rules to evaluate. | Must be non-null; Deny-Overrides fails closed if any matching rule denies or no rule allows. | Required |

### 3. Returns
`AbacDecision` with `Status` (`Permit`, `Deny`, `NotApplicable`, `Indeterminate`), boolean `IsPermitted`, and `MatchedRuleId`.

### 4. Exceptions & Failure Contracts
- Throws `ArgumentNullException` if `context` or `policies` is null. Also exposes `EvaluateFailClosed` returning `Deny` on exceptions/indeterminate states.

### 5. Remarks
Implements NIST SP 800-162 and XACML Deny-Overrides / Permit-Overrides / First-Applicable combining semantics with zero reflection. Native AOT safe.

### 6. Basic Example
```csharp
using EricksonLopez.Security.ZeroTrust;

var rule = AbacRule.PermitIf("r1", ctx => ctx.Get<string>(AbacAttributeCategory.Subject, "Role") == "Auditor");
var policy = new AbacPolicy("p1", [rule], AbacCombiningAlgorithm.DenyOverrides);
var decision = new AbacPolicyEngine().Evaluate(new AbacContext().WithSubject("Role", "Auditor"), [policy]);
```

### 7. Advanced Example
```csharp
using EricksonLopez.Security.ZeroTrust;

var denyNoMfa = AbacRule.DenyIf("NO_MFA", ctx => !ctx.Get<bool>(AbacAttributeCategory.Subject, "MfaVerified"));
var allowAdmin = AbacRule.PermitIf("ADMIN", ctx => ctx.Get<string>(AbacAttributeCategory.Subject, "Role") == "Admin");
var decision = new AbacPolicyEngine().EvaluateFailClosed(
    new AbacContext().WithSubject("Role", "Admin").WithSubject("MfaVerified", false),
    [new AbacPolicy("admin-zt", [denyNoMfa, allowAdmin], AbacCombiningAlgorithm.DenyOverrides)]);
```

### 8. Best Practices
- Prefer `EvaluateFailClosed` on authorization boundaries so `NotApplicable` or `Indeterminate` verdicts never slip through.

### 9. Performance Profile
Evaluates compiled `Func<AbacContext, bool>` predicates over stack-friendly typed dictionaries; zero reflection.

### 10. Common Errors
- Assuming `NotApplicable` grants access instead of calling `EvaluateFailClosed` or checking `decision.IsPermitted`.

### 11. When to Use
Fine-grained tenant, clearance, geolocation, and risk-context authorization decisions.

### 12. When NOT to Use
Simple static role checks without context attributes (`[Authorize]` suffices).

---

## `EricksonLopez.Security.ZeroTrust.PostgreSql.PostgreSqlTokenRevocationStore.IsTokenRevokedAsync`

### 1. Signature
```csharp
public ValueTask<Result<bool>> IsTokenRevokedAsync(
    string jti,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `jti` | `string` | Token identifier (`jti` claim) checked against persistent revocation records. | Must not be null or whitespace; fails closed on invalid input or SQL error. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to `NpgsqlCommand` query execution. | `default` |

### 3. Returns
`ValueTask<Result<bool>>`: `Success(true)` if revoked, `Success(false)` if active, or `Failure` on validation error or database outage.

### 4. Exceptions & Failure Contracts
- Validates identifiers strictly and fails closed (`Result<bool>.Failure(...)`) if PostgreSQL is unreachable or timed out.

### 5. Remarks
Built on Native AOT `NpgsqlDataSource` parameterized SQL (`AddZeroTrustPostgreSqlRevocationStore`). Implements both `ITokenRevocationStore` and `ITokenDenyList`. Includes `EnsureSchemaAsync` and `PurgeExpiredAsync`.

### 6. Basic Example
```csharp
using System;
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

IConfiguration cfg = new ConfigurationBuilder().Build();
var services = new ServiceCollection();
services.AddZeroTrustPostgreSqlRevocationStore(o =>
{
    o.ConnectionString = cfg["Pg:Conn"] ?? "Host=127.0.0.1;Port=5432;Database=security_zt;Timeout=2";
});
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

IConfiguration cfg = new ConfigurationBuilder().Build();
var services = new ServiceCollection();
services.AddZeroTrustPostgreSqlRevocationStore(o =>
{
    o.ConnectionString = cfg["Pg:Conn"] ?? "Host=127.0.0.1;Port=59999;Database=sc;Timeout=1";
    o.SchemaName = "security";
    o.TableName = "token_revocations";
    o.CommandTimeoutSeconds = 1;
});
await using var sp = services.BuildServiceProvider();
var store = sp.GetRequiredService<PostgreSqlTokenRevocationStore>();
var blankRejected = (await store.IsTokenRevokedAsync(" ")).IsFailure;
```

### 8. Best Practices
- Schedule periodic `PurgeExpiredAsync` background jobs to bound table growth.
- Enforce fail-closed behavior in callers whenever `IsTokenRevokedAsync` returns `IsFailure`.

### 9. Performance Profile
Pooled `NpgsqlDataSource` connections with indexed primary-key lookups and bounded `CommandTimeoutSeconds`.

### 10. Common Errors
- Embedding PostgreSQL connection string literals directly in source triggers `ELS0003`; bind from `IConfiguration`.

### 11. When to Use
Multi-node distributed environments needing durable, ACID-backed token and principal revocation state.

### 12. When NOT to Use
Single-process transient tests (use `DistributedCacheFailClosedTokenDenyList` or in-memory test stores).

---

## `EricksonLopez.Security.Mfa.TotpService.VerifyCodeAsync`

### 1. Signature
```csharp
public ValueTask<bool> VerifyCodeAsync(
    string secretKey,
    string code,
    DateTimeOffset? timestamp = null,
    TotpOptions? options = null,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `secretKey` | `string` | Base32-encoded shared MFA secret. | Must be valid non-empty Base32 encoding. | Required |
| `code` | `string` | User-submitted 6- or 8-digit TOTP code. | Verified in constant time; returns `false` on malformed length or non-digits. | Required |
| `timestamp` | `DateTimeOffset?` | Optional evaluation time for step calculation. | Defaults to injected `TimeProvider.GetUtcNow()` when `null`. | `null` |
| `options` | `TotpOptions?` | Step period, digest algorithm, allowed drift steps, and `PreventReplay` flag. | Uses RFC 6238 defaults (`30s`, `6` digits, `SHA1`) when `null`. | `null` |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Checked prior to distributed replay store evaluation. | `default` |

### 3. Returns
`ValueTask<bool>`: `true` if the code verifies in constant time within drift bounds and has not been replayed when `PreventReplay = true`.

### 4. Exceptions & Failure Contracts
- Returns `false` cleanly on malformed codes or replay attempts rather than throwing.

### 5. Remarks
Supports SHA-1 (RFC 6238 compatibility), SHA-256, and SHA-512, configurable drift tolerance (`AllowedDriftSteps`), and async `ITotpReplayStore` (`DelegateTotpReplayStore`).

### 6. Basic Example
```csharp
using System;
using EricksonLopez.Security.Mfa;

var svc = new TotpService();
var setup = svc.GenerateSetupInfo("EricksonLopez", "alice@example.com");
string otp = svc.ComputeCode(setup.SecretKey, DateTimeOffset.UtcNow);
bool valid = await svc.VerifyCodeAsync(setup.SecretKey, otp);
```

### 7. Advanced Example
```csharp
using System;
using System.Collections.Concurrent;
using EricksonLopez.Security.Mfa;

var cache = new ConcurrentDictionary<string, DateTimeOffset>();
var replay = new DelegateTotpReplayStore((id, exp, _) => ValueTask.FromResult(cache.TryAdd(id, exp)));
var svc = new TotpService(TimeProvider.System, replay);
var opts = new TotpOptions { Digits = 8, PeriodSeconds = 60, Algorithm = TotpHashAlgorithm.Sha256, AllowedDriftSteps = 1, PreventReplay = true };

var setup = svc.GenerateSetupInfo("EricksonLopez", "cfo@example.com", options: opts);
string otp = svc.ComputeCode(setup.SecretKey, DateTimeOffset.UtcNow, opts);
bool firstOk = await svc.VerifyCodeAsync(setup.SecretKey, otp, options: opts);
bool replayBlocked = !await svc.VerifyCodeAsync(setup.SecretKey, otp, options: opts);
```

### 8. Best Practices
- Keep `PreventReplay = true` enabled and back `ITotpReplayStore` with a distributed atomic store.

### 9. Performance Profile
Zero-heap RFC 4226 / 6238 HMAC computation; Base32 secrets decoded onto stack/pooled spans via `Base32Encoding`.

### 10. Common Errors
- Using synchronous `VerifyCode` when a distributed async-only `DelegateTotpReplayStore` is wired.

### 11. When to Use
2FA enrollment, step-up authentication, and privileged administrative approvals.

### 12. When NOT to Use
Phishing-resistant hardware passkey authentication (use `WebAuthn.Fido2` instead).

---

## `EricksonLopez.Security.Network.SafeHttpClientFactory.CreateClient`

### 1. Signature
```csharp
public static HttpClient CreateClient(Action<SsrfProtectionOptions>? configure = null);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `configure` | `Action<SsrfProtectionOptions>?` | Optional delegate configuring HTTPS policy, `AllowedHostnames`, `AllowedPorts`, `AllowedRanges`, and `BlockedRanges`. | Secure SSRF defaults (HTTPS required, cloud metadata & private IP blocks, `MaxRedirects = 0`) apply when `null`. | `null` |

### 3. Returns
A hardened `HttpClient` wrapping `SafeSocketsHttpHandler` and `SafeDnsResolver`.

### 4. Exceptions & Failure Contracts
- Outbound `SendAsync` throws `HttpRequestException` if the target resolves to loopback, cloud metadata (`169.254.169.254`), or private subnets unless explicitly permitted.

### 5. Remarks
Neutralizes DNS rebinding by connecting strictly to validated resolved IPs (`ConnectCallback`) rather than delegating resolution back to unpinned socket heuristics.

### 6. Basic Example
```csharp
using EricksonLopez.Security.Network;

using var client = SafeHttpClientFactory.CreateClient();
```

### 7. Advanced Example
```csharp
using EricksonLopez.Security.Network;

using var client = SafeHttpClientFactory.CreateClient(opts =>
{
    opts.RequireHttps = true;
    opts.BlockCloudMetadata = true;
    opts.MaxRedirects = 0;
    opts.AllowedHostnames.Add("hooks.partner.example");
    opts.RestrictToAllowedHostnames = true;
    opts.AllowedRanges.Add(IpAddressRange.Parse("198.51.100.0/24"));
});
```

### 8. Best Practices
- Disable HTTP redirects (`MaxRedirects = 0`) when dispatching tenant webhook callbacks.

### 9. Performance Profile
Shares `SocketsHttpHandler` connection pooling with negligible DNS CIDR bitmask checks.

### 10. Common Errors
- Assuming an `AllowedIp*` suffix instead of configuring `SsrfProtectionOptions.AllowedRanges`.

### 11. When to Use
Every outbound HTTP client targeting dynamic, tenant-supplied, or third-party URLs.

### 12. When NOT to Use
Trusted fixed internal service-mesh URLs where mutual TLS to RFC 1918 addresses is intentional (unless explicitly listed in `AllowedRanges`).

---

## `EricksonLopez.Security.AspNetCore.DPoP.DPoPProofValidator.ValidateAsync`

### 1. Signature
```csharp
public ValueTask<DPoPProofValidationResult> ValidateAsync(
    DPoPProofValidationRequest request,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `request` | `DPoPProofValidationRequest` | Request carrying `ProofJwt`, `HttpMethod`, `RequestUri`, `AccessToken`, and `ExpectedJwkThumbprint`. | Must be non-null with required RFC 9449 `htm`, `htu`, `jti`, `iat`, and `ath` proof elements. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Checked before JTI replay cache check. | `default` |

### 3. Returns
`ValueTask<DPoPProofValidationResult>` reporting validity, computed RFC 7638 `JwkThumbprint`, proof `Jti`, and failure diagnostics.

### 4. Exceptions & Failure Contracts
- Returns `DPoPProofValidationResult` failure statuses for clock skew, method/URI mismatch (`htm`/`htu`), `ath` binding mismatch, weak RSA keys (<2048 bits), or `jti` replay.

### 5. Remarks
Implements RFC 9449 Demonstrating Proof of Possession (`ES256`/`RS256`), stripping query/fragment discrepancies under canonical host rules and recording `jti` anti-replay proofs.

### 6. Basic Example
```csharp
using EricksonLopez.Security.AspNetCore.DPoP;

var replayStore = new InMemoryDPoPReplayStore(maxEntries: 128);
var validator = new DPoPProofValidator(replayStore);
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.AspNetCore.DPoP;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddDistributedMemoryCache();
services.AddDPoPValidation(opts =>
{
    opts.MaxProofAge = TimeSpan.FromMinutes(2);
    opts.CanonicalScheme = "https";
    opts.CanonicalHost = "api.ericksonlopez.dev";
});
```

### 8. Best Practices
- Wire `AddDistributedDPoPReplayStore<T>()` in multi-instance deployments so proofs cannot replay across nodes.

### 9. Performance Profile
Zero-reflection JWT header/payload parsing and bounded L1 replay deduplication.

### 10. Common Errors
- Enabling `AllowQueryStringAccessToken` across unencrypted routes weakens sender-constraint guarantees.

### 11. When to Use
Sender-constrained OAuth 2.0 access tokens (`DPoP` scheme) protecting high-value APIs against token exfiltration.

### 12. When NOT to Use
Public unauthenticated endpoints or static M2M API keys without asymmetric client keys.

---

## `EricksonLopez.Security.AspNetCore.Authorization.GenerationalPermissionCache.GetEffectiveSnapshotAsync`

### 1. Signature
```csharp
public ValueTask<PermissionSnapshot> GetEffectiveSnapshotAsync(
    PermissionScopeKey scopeKey,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `scopeKey` | `PermissionScopeKey` | Composite plane, actor ID, tenant ID, and optional company ID scope key. | Must have valid non-empty principal/tenant identifiers per plane scope rules. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to single-flight snapshot loader. | `default` |

### 3. Returns
`ValueTask<PermissionSnapshot>` containing active status, roles, permissions, and step-up capabilities; falls back strictly to `PermissionSnapshot.Deny` on backing source faults.

### 4. Exceptions & Failure Contracts
- Catches downstream storage/cache transient exceptions and deterministically fails closed (`PermissionSnapshot.Deny`).

### 5. Remarks
Two-tier cache (L1 `IMemoryCache` + L2 `IDistributedCache` keyed by monotonic epoch numbers) with stampede protection and instantaneous invalidation (`InvalidatePrincipalAsync`, `InvalidateTenantAsync`, `InvalidateLocalGeneration`).

### 6. Basic Example
```csharp
using System;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.AspNetCore.Authorization;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

// Register via services.AddGenerationalPermissionCache<YourSnapshotSource>()
var key = new PermissionScopeKey(SecurityPlane.Tenant, "usr-1", "t-1");
string hash = PermissionSnapshot.ComputePermissionsHash(["ledger:read"]);
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.Abstractions.Authorization;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;

// Registration & invalidation:
var services = new ServiceCollection();
services.AddDistributedMemoryCache();
```

### 8. Best Practices
- Call `InvalidatePrincipalAsync` or `InvalidateTenantAsync` whenever role assignments or suspension flags mutate.

### 9. Performance Profile
Sub-microsecond L1 cache hits on `PermissionScopeKey`; stampede-free single-flight refresh on cache miss.

### 10. Common Errors
- Returning `true` from `IsPrincipalActive` on missing user rows in custom `IPermissionSnapshotSource` implementations weakens fail-closed safety.

### 11. When to Use
High-throughput APIs enforcing real-time permission revocation across many microservice pods.

### 12. When NOT to Use
Stateless services carrying all short-lived claims directly in verified DPoP JWTs without mutable DB permissions.

---

## `EricksonLopez.Security.Mediator.ZeroTrustAuthorizationBehavior<TRequest,TResponse>.Handle`

### 1. Signature
```csharp
public ValueTask<TResponse> Handle<TNext>(
    TRequest request,
    TNext next,
    CancellationToken cancellationToken)
    where TNext : struct, INext<TResponse>;
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `request` | `TRequest` | Mediator command/query inspected for security attributes (`[RequirePlane]`, `[RequireAal]`, `[RequirePermission]`, `[AllowAnonymousRequest]`). | Must be non-null; fails closed if principal/plane/permission contract is unmet. | Required |
| `next` | `TNext` | Value-type continuation struct invoking downstream pipeline/handler. | Only invoked when all Zero Trust policy checks pass. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Checked and forwarded to downstream handler and authorization checks. | Required |

### 3. Returns
`ValueTask<TResponse>` where `TResponse : IResultFactory<TResponse>`, returning handler output or fail-closed `Error.Forbidden` / `Error.Unauthorized`.

### 4. Exceptions & Failure Contracts
- Never relies on exceptions for auth denials; constructs typed failures via `ISecurityFailureResultFactory<TResponse>` or `TResponse.CreateFailure`.

### 5. Remarks
Validates policy metadata once per closed generic request type (`PolicyMetadataCache`), enforces `SEC-109` (blocking conflicting `[AllowAnonymousRequest]` + restrictive attributes), isolates tenant contexts (`ITenantScopedRequest`), and optionally allows confined background worker execution (`ZeroTrustMediatorOptions`).

### 6. Basic Example
```csharp
using EricksonLopez.Security.Mediator;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddZeroTrustMediatorAuthorization(o => o.AllowBackgroundExecutionBypass = false);
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Mediator;

[RequirePlane(SecurityPlane.Tenant)]
[RequireAal(AuthenticationAssuranceLevel.Aal2)]
[RequirePermission("ledger:post")]
public sealed record PostEntryCommand(Guid TargetTenantId) : ITenantScopedRequest;
```

### 8. Best Practices
- Keep anonymous endpoints in separate DTO types annotated solely with `[AllowAnonymousRequest]`.

### 9. Performance Profile
Static generic `PolicyMetadataCache` caches attribute reflection at type load time; zero per-request reflection and zero-allocation `struct` continuation (`TNext`).

### 10. Common Errors
- Placing `[AllowAnonymousRequest]` and `[RequirePermission]` on the same request causes `Authorization.ConflictingPolicy`.

### 11. When to Use
Every CQRS command and query dispatched through `EricksonLopez.Mediator`.

### 12. When NOT to Use
Avoid in raw HTTP endpoints already completely terminated without Mediator (use ASP.NET Core `ZeroTrustAuthorizationHandler` there).

---

## `EricksonLopez.Security.WebAuthn.Fido2.Services.WebAuthnCeremonyService.VerifyRegistrationAsync`

### 1. Signature
```csharp
public Task<Result<VerifiedCredentialRegistration>> VerifyRegistrationAsync(
    AuthenticatorAttestationRawResponse response,
    byte[] expectedChallenge,
    byte[] userHandle,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `response` | `AuthenticatorAttestationRawResponse` | Client WebAuthn registration payload (`RawId`, `ClientDataJson`, `AttestationObject`). | Must be non-null with valid Base64Url/CBOR attestation format. | Required |
| `expectedChallenge` | `byte[]` | Server-issued CSPRNG challenge bound to the registration ceremony. | Must match `clientDataJSON.challenge` in constant time (`>= 16` bytes recommended). | Required |
| `userHandle` | `byte[]` | Opaque binary user handle registered on the credential. | Must be non-null and within WebAuthn 1–64 byte bound. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to optional MDS3 metadata checks. | `default` |

### 3. Returns
`Task<Result<VerifiedCredentialRegistration>>` yielding verified `CosePublicKey`, `SignCount`, `Aaguid`, and flags.

### 4. Exceptions & Failure Contracts
- Returns `Result.Failure` on origin/RP-ID hash mismatches, unverified user flags, unsupported COSE algorithms, or invalid attestation signatures.

### 5. Remarks
Supports WebAuthn Level 3 Packed, TPM 2.0, Android Keystore, Apple Anonymous, and FIDO-U2F attestation verification with Native AOT CBOR decoding (`CborAttestationParser`).

### 6. Basic Example
```csharp
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;

var sp = new ServiceCollection().AddWebAuthnFido2().BuildServiceProvider();
var svc = sp.GetRequiredService<IWebAuthnCeremonyService>();
```

### 7. Advanced Example
```csharp
using EricksonLopez.Security.WebAuthn.Fido2.Abstractions;
using EricksonLopez.Security.WebAuthn.Fido2.DependencyInjection;
using EricksonLopez.Security.WebAuthn.Fido2.Models;
using Microsoft.Extensions.DependencyInjection;

var sp = new ServiceCollection().AddWebAuthnFido2().BuildServiceProvider();
var svc = sp.GetRequiredService<IWebAuthnCeremonyService>();
var regOpts = svc.CreateRegistrationOptions(new PublicKeyCredentialUserEntity("u1"u8.ToArray(), "alice", "Alice"));
```

### 8. Best Practices
- Persist `SignCount` and validate strict monotonicity on subsequent `VerifyAuthenticationAsync` calls to detect cloned hardware tokens.

### 9. Performance Profile
Span/CBOR zero-reflection parsing (`System.Formats.Cbor`) safe under Native AOT trimming.

### 10. Common Errors
- Reusing `expectedChallenge` across ceremonies disables replay protection.

### 11. When to Use
Passwordless passkeys and phishing-resistant hardware FIDO2 authentication.

### 12. When NOT to Use
Legacy SAML federation partners (use `EricksonLopez.Security.Saml2`).

---

## `EricksonLopez.Security.WebAuthn.Fido2.Mds3.HttpMds3MetadataService.ValidateAuthenticatorStatusAsync`

### 1. Signature
```csharp
public Task<Result> ValidateAuthenticatorStatusAsync(
    Guid aaguid,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `aaguid` | `Guid` | Authenticator Attestation GUID extracted during FIDO2 registration. | Verified against cached/signed FIDO MDS3 BLOB and `Mds3Options.DisallowedStatuses`. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to SSRF-hardened MDS3 HTTP retrieval. | `default` |

### 3. Returns
`Task<Result>`: `Success` when authenticator passes JWS-verified FIDO MDS3 status rules, or `Failure` on revoked/compromised/disallowed status.

### 4. Exceptions & Failure Contracts
- Fails closed on disallowed authenticator statuses (`Revoked`, `AttestationKeyCompromise`) or stale/untrusted MDS3 metadata when `AllowUnknownAuthenticators = false`.

### 5. Remarks
Validates JWS x5c chains against configured `TrustedRootCertificates` (defaulting to FIDO Alliance GlobalSign roots) and caches the parsed BLOB.

### 6. Basic Example
```csharp
using EricksonLopez.Security.WebAuthn.Fido2.Mds3;
using Microsoft.Extensions.DependencyInjection;

var sp = new ServiceCollection().AddFidoMds3().BuildServiceProvider();
var mds3 = sp.GetRequiredService<IMds3MetadataService>();
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.WebAuthn.Fido2.Enums;
using EricksonLopez.Security.WebAuthn.Fido2.Mds3;

var opts = new Mds3Options
{
    RequireFidoCertified = true,
    AllowUnknownAuthenticators = false,
    DisallowedStatuses = [AuthenticatorStatus.Revoked, AuthenticatorStatus.AttestationKeyCompromise],
    CacheDuration = TimeSpan.FromHours(12),
};
```

### 8. Best Practices
- Pin `DisallowedStatuses` and `RequireFidoCertified` for regulated enterprise deployments.

### 9. Performance Profile
Caches the decoded MDS3 BLOB in memory for `CacheDuration` (default 24h) avoiding per-registration HTTP calls.

### 10. Common Errors
- Setting `AllowUnknownAuthenticators = false` without offline BLOB caching blocks local tests with zero internet access unless mocked via `IMds3MetadataService`.

### 11. When to Use
Enterprise WebAuthn onboarding requiring hardware certification and compromise-list verification.

### 12. When NOT to Use
Consumer passkey flows accepting arbitrary platform authenticators without AAGUID gating.

---

## `EricksonLopez.Security.Saml2.Services.Saml2Service.ProcessSpInitiatedResponseAsync`

### 1. Signature
```csharp
public Task<Result<Saml2AuthenticationResult>> ProcessSpInitiatedResponseAsync(
    string samlResponseXml,
    Saml2RequestId expectedInResponseTo,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `samlResponseXml` | `string` | Raw XML SAML 2.0 `<Response>` decoded from HTTP-POST binding. | Must be non-empty valid XML; DTD/external entities strictly prohibited against XXE. | Required |
| `expectedInResponseTo` | `Saml2RequestId` | Request ID issued during `CreateAuthnRequest`, bound to browser session. | Must match `<Response InResponseTo="...">` and assertion `SubjectConfirmationData`. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to assertion replay cache check. | `default` |

### 3. Returns
`Task<Result<Saml2AuthenticationResult>>` carrying the verified `ClaimsPrincipal` and parsed `Saml2Assertion`.

### 4. Exceptions & Failure Contracts
- Fails closed (`Result.Failure`) on XML Signature Wrapping (XSW) anomalies, expired assertions, audience mismatches, invalid `InResponseTo`, or replayed `AssertionId`s.

### 5. Remarks
Composes `ISaml2XswValidator`, `ISaml2SignatureValidator`, `ISaml2AssertionDecryptor`, `ISaml2ReplayCache`, and `ISaml2ClaimsMapper`.

### 6. Basic Example
```csharp
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;

var sp = new ServiceCollection().AddSaml2Security().BuildServiceProvider();
var saml2 = sp.GetRequiredService<ISaml2Service>();
string metadataXml = saml2.GenerateSpMetadata();
```

### 7. Advanced Example
```csharp
using EricksonLopez.Security.Saml2.Claims;
using EricksonLopez.Security.Saml2.Cryptography;
using EricksonLopez.Security.Saml2.Models;
using EricksonLopez.Security.Saml2.Services;
using EricksonLopez.Security.Saml2.Xsw;
using Microsoft.Extensions.Options;

var svc = new Saml2Service(
    Options.Create(new Saml2Options { SpEntityId = "https://sp.example.com", IdpEntityId = "https://idp.example.com" }),
    new Saml2XswValidator(),
    new Saml2SignatureValidator(),
    new Saml2AssertionDecryptor(),
    new Saml2ClaimsMapper());
var req = svc.CreateAuthnRequest("relay-42");
```

### 8. Best Practices
- Wire a distributed `ISaml2ReplayCache` so SAML assertions cannot be replayed across pods before `NotOnOrAfter`.

### 9. Performance Profile
Strict non-DTD `XmlReaderSettings` parsing and single-pass XSW validation.

### 10. Common Errors
- Leaving `AllowIdpInitiatedSso = true` weakens `InResponseTo` CSRF binding unless explicitly required by a legacy IdP.

### 11. When to Use
Enterprise B2B SAML 2.0 Service Provider SSO and Single Logout (SLO).

### 12. When NOT to Use
Modern SPA/mobile OAuth 2.1 + DPoP flows.

---

## `EricksonLopez.Security.Cryptography.XmlDSig.XmlDigitalSignatureService.VerifyAndExtractSignedElement`

### 1. Signature
```csharp
public Result<XmlVerificationResult> VerifyAndExtractSignedElement(
    XmlDocument document,
    X509Certificate2? expectedCertificate = null,
    XmlVerificationOptions? options = null);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `document` | `XmlDocument` | Parsed XML document (`PreserveWhitespace = true`). | Must be non-null; `PreserveWhitespace = true` is mandatory to avoid breaking XMLDSig canonicalization. | Required |
| `expectedCertificate` | `X509Certificate2?` | Optional expected leaf signing certificate. | When non-null, signature key must match this certificate before trusting claims. | `null` |
| `options` | `XmlVerificationOptions?` | Anti-XSW flags (`RequireRootElementCoverage`, `AllowMultipleSignatures`, `AllowDuplicateIds`, `CustomTrustAnchors`). | Secure anti-XSW defaults (`RequireRootElementCoverage = true`, `AllowMultipleSignatures = false`) apply when `null`. | `null` |

### 3. Returns
`Result<XmlVerificationResult>` containing the extracted, cryptographically verified `XmlElement` alongside signer certificate metadata.

### 4. Exceptions & Failure Contracts
- Rejects multiple signatures, duplicate ID attributes, non-root partial wrapping, and untrusted signers via typed `SecurityError`.

### 5. Remarks
Shared singleton `XmlDigitalSignatureService.Instance`. Uses exclusive/inclusive C14N (`CanonicalXmlSerializer`) hardened against XML Signature Wrapping (ADR-028).

### 6. Basic Example
```csharp
using EricksonLopez.Security.Cryptography.XmlDSig;

var signer = XmlDigitalSignatureService.Instance;
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using EricksonLopez.Security.Cryptography.XmlDSig;

using var rsa = RSA.Create(2048);
using var cert = new CertificateRequest("CN=Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

var svc = XmlDigitalSignatureService.Instance;
var signed = svc.SignXml("<Doc Id=\"d1\"><Val>100</Val></Doc>", cert, new XmlSigningOptions());
var doc = new XmlDocument { PreserveWhitespace = true };
doc.LoadXml(signed.Value);
var res = svc.VerifyAndExtractSignedElement(doc, cert, new XmlVerificationOptions { RequireTrustedCertificate = true, CustomTrustAnchors = { cert } });
```

### 8. Best Practices
- Always set `doc.PreserveWhitespace = true` before loading signed XML documents.

### 9. Performance Profile
Single-DOM signature traversal with bounded document character limits (`MaxCharactersInDocument`).

### 10. Common Errors
- Loading XML with `PreserveWhitespace = false` invalidates digest verification immediately.

### 11. When to Use
Signed electronic documents, SAML assertions, and XMLDSig compliance envelopes.

### 12. When NOT to Use
JSON payloads (prefer JWS / AEAD `BinarySecurityEnvelopeSerializer`).

---

## `EricksonLopez.Security.Cryptography.Pkcs11.Signing.Pkcs11DigitalSignatureEngine.Sign`

### 1. Signature
```csharp
public Result Sign(
    ReadOnlySpan<byte> payload,
    KeyIdentifier keyId,
    Span<byte> signatureDestination,
    out int bytesWritten);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `payload` | `ReadOnlySpan<byte>` | Raw payload bytes hashed/signed inside the HSM (`CKM_SHA256_RSA_PKCS`). | Empty or arbitrary byte span processed without intermediate heap copy. | Required |
| `keyId` | `KeyIdentifier` | Target key identifier resolved on the active PKCS#11 slot/session. | Must identify an existing HSM signing key. | Required |
| `signatureDestination` | `Span<byte>` | Caller-provided destination buffer receiving the signature bytes. | Must be large enough for the HSM key modulus signature length (e.g., 256 B for RSA-2048). | Required |
| `bytesWritten` | `out int` | Exact number of signature bytes written on success. | Set to `0` on failure. | `out` |

### 3. Returns
`Result` (`Success` or `SecurityError.BufferTooSmall` / HSM error code).

### 4. Exceptions & Failure Contracts
- Hardware non-exportable rules throw `NotSupportedException` if `Pkcs11SessionRsa.ImportParameters` or raw `SignHash` bypasses hardware mechanisms; C-ABI `Sign` returns functional `Result`.

### 5. Remarks
Executes zero-copy direct C-ABI calls via `Pkcs11NativeLibrary` and `Pkcs11SessionManager` (`CULong`, `CKM_*`, `CKR_*` constants). Compatible with SoftHSM2, CloudHSM, Thales Luna, and YubiHSM2.

### 6. Basic Example
```csharp
using EricksonLopez.Security.Cryptography.Pkcs11.Interop;

uint ok = Pkcs11Constants.CKR_OK;
```

### 7. Advanced Example
```csharp
using EricksonLopez.Security.Cryptography.Pkcs11;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezPkcs11("libsofthsm2.so", slotId: 1);
```

### 8. Best Practices
- Use `Pkcs11SessionManager.OpenSession` inside `using` blocks and avoid exporting private key handles across process boundaries.

### 9. Performance Profile
Zero-allocation span interop pinning `payload` and `signatureDestination` directly into unmanaged Cryptoki `C_Sign`.

### 10. Common Errors
- Passing `signatureDestination` smaller than key modulus size returns `SecurityError.BufferTooSmall`.

### 11. When to Use
Hardware Security Module (HSM) signing where FIPS 140-3 private keys must never enter host RAM.

### 12. When NOT to Use
Software-only ephemeral keys (`RsaKeyRing` or `AesGcmSecretProtector` are simpler and faster).

---

## `EricksonLopez.Security.Pki.CertificateChainValidator.ValidateCertificate`

### 1. Signature
```csharp
public Result<bool> ValidateCertificate(
    X509Certificate2 certificate,
    CertificateValidationOptions? options = null);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `certificate` | `X509Certificate2` | Target X.509 end-entity or signing certificate to verify. | Must be non-null; untrusted/expired/revoked chains fail closed. | Required |
| `options` | `CertificateValidationOptions?` | Key size bounds, EKU OIDs, custom trust anchors, and offline flags. | Uses secure default X.509 chain & RSA/ECDSA size constraints when `null`. | `null` |

### 3. Returns
`Result<bool>` (`Success(true)` when chain trust, key length, validity dates, and EKU checks pass).

### 4. Exceptions & Failure Contracts
- Never ignores untrusted roots; returns `Result<bool>.Failure(...)` when chain policies or revocation rules fail.

### 5. Remarks
Pairs with `OcspClient`, `CrlCache`, and RFC 3161 `TimeStampClient` for full PKI lifecycle verification.

### 6. Basic Example
```csharp
using EricksonLopez.Security.Pki;

var validator = new CertificateChainValidator();
```

### 7. Advanced Example
```csharp
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Security.Pki;

using var rsa = RSA.Create(2048);
using var cert = new CertificateRequest("CN=Demo", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

var res = new CertificateChainValidator().ValidateCertificate(cert, new CertificateValidationOptions
{
    MinimumRsaKeySize = 2048,
    AllowNetworkRetrieval = false,
    CustomTrustAnchors = { cert },
});
```

### 8. Best Practices
- Enforce `MinimumRsaKeySize = 2048`, `MinimumEcdsaKeySize = 256`, and explicit `RequiredExtendedKeyUsages` OIDs.

### 9. Performance Profile
OS crypto chain validation without external calls when `AllowNetworkRetrieval = false`.

### 10. Common Errors
- Omitting `CustomTrustAnchors` for private enterprise CA chains fails OS store trust checks.

### 11. When to Use
Validating mTLS client certificates, code-signing certs, and document signer X.509 chains.

### 12. When NOT to Use
Symmetric HMAC verification workflows.

---

## `EricksonLopez.Security.Privacy.Hibp.Validators.PasswordPwnedValidator.ValidateNotPwnedAsync`

### 1. Signature
```csharp
public Task<Result> ValidateNotPwnedAsync(
    string password,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `password` | `string` | Candidate user password evaluated via k-anonymity (only 5 hex chars of SHA-1 leave the host). | Must not be null; respects configured `HibpOptions.FailurePolicy` on network faults. | Required |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to `HaveIBeenPwnedClient` HTTP request. | `default` |

### 3. Returns
`Task<Result>`: `Success` when breach frequency `<= MaxAllowedBreachCount`, else `Result.Failure`.

### 4. Exceptions & Failure Contracts
- Configurable failure policy (`HibpOptions.FailOpenOnServiceError`, default fail-closed) on transient HIBP network faults.

### 5. Remarks
Implements NIST SP 800-63B compromised-credential screening without transmitting passwords or full SHA-1 hashes.

### 6. Basic Example
```csharp
using EricksonLopez.Security.Privacy.Hibp.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;

var sp = new ServiceCollection().AddHaveIBeenPwned(o => o.UserAgent = "App/2.0").BuildServiceProvider();
```

### 7. Advanced Example
```csharp
using System;
using EricksonLopez.Security.Privacy.Hibp.Models;
using EricksonLopez.Security.Privacy.Hibp.Validators;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Testing.Fakes;
using Microsoft.Extensions.Options;

var validator = new PasswordPwnedValidator(new FakeHaveIBeenPwnedClient(), Options.Create(new HibpOptions { MaxAllowedBreachCount = 0 }));
var res = await validator.ValidateNotPwnedAsync("Sample-" + CryptographicRandom.Shared.GetUrlSafeString(12));
```

### 8. Best Practices
- Enable `AddPadding = true` in `HibpOptions` to mitigate response-size side channels.

### 9. Performance Profile
Single lightweight HTTPS GET `/range/{5-hex}` when enabled at signup/password-change boundaries.

### 10. Common Errors
- Omitting custom `UserAgent` violates HIBP API etiquette.

### 11. When to Use
User registration and password reset validation (NIST SP 800-63B compliance).

### 12. When NOT to Use
Do not call synchronously on every API login request where network latency spikes could impact availability unless cached/queued.

---

## `EricksonLopez.Security.GoogleCloud.GoogleCloudKmsKeyWrappingProvider.WrapKeyAsync`

### 1. Signature
```csharp
public ValueTask<Result<byte[]>> WrapKeyAsync(
    ReadOnlyMemory<byte> plaintextKey,
    ReadOnlyMemory<byte> associatedData = default,
    CancellationToken cancellationToken = default);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `plaintextKey` | `ReadOnlyMemory<byte>` | Data Encryption Key (DEK) plaintext bytes to envelope-wrap under Cloud KMS. | Must not be empty. | Required |
| `associatedData` | `ReadOnlyMemory<byte>` | Optional AAD cryptographically verified during `UnwrapKeyAsync`. | Required by `requireAssociatedData: true` providers; must match verbatim on unwrap. | `default` |
| `cancellationToken` | `CancellationToken` | Cooperative cancellation token. | Propagated to Cloud KMS SDK / HTTP call. | `default` |

### 3. Returns
`ValueTask<Result<byte[]>>` wrapping the cloud-encrypted DEK ciphertext bytes.

### 4. Exceptions & Failure Contracts
- Catches KMS SDK faults and converts failures cleanly into `Result<byte[]>.Failure(...)`.

### 5. Remarks
Shares identical `IKmsKeyWrappingProvider` abstraction across `GoogleCloud`, `Azure` (`AzureKeyVaultOptions`), `Aws` (`AwsSecurityOptions`), `HashiCorpVault` (`HashiCorpVaultOptions`), and `LocalAesGcmKmsKeyWrappingProvider`.

### 6. Basic Example
```csharp
using System.Security.Cryptography;
using EricksonLopez.Security.KeyManagement;

using var localKms = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
byte[] wrapped = (await localKms.WrapKeyAsync(RandomNumberGenerator.GetBytes(32), "tenant-1:dek"u8.ToArray())).Value;
```

### 7. Advanced Example
```csharp
using EricksonLopez.Security.GoogleCloud;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddGoogleCloudKmsKeyWrapping(opts =>
{
    opts.ProjectId = "enterprise-proj";
    opts.LocationId = "global";
    opts.KeyRingId = "banking-keys";
    opts.KmsCryptoKeyId = "master-kek";
});
```

### 8. Best Practices
- Always pass tenant/key identifier `associatedData` into `WrapKeyAsync` / `UnwrapKeyAsync` (`RsaKeyEnvelopeProtector` enforces this automatically).

### 9. Performance Profile
Cloud KMS RPC bound once per DEK generation/cache fill; runtime payload encryption stays local in memory.

### 10. Common Errors
- Omitting `opts.KmsClient` in offline unit tests triggers Google ADC credential lookup failures.

### 11. When to Use
Envelope wrapping of DEKs and RSA private keys under cloud-managed KMS / Cloud HSM hardware keys.

### 12. When NOT to Use
Per-record payload encryption (use `ISecretProtector` locally with DEKs instead of sending bulk user data to KMS RPCs).

---

## `EricksonLopez.Security.OpenTelemetry.SecurityOpenTelemetryExtensions.AddEricksonLopezSecurityInstrumentation`

### 1. Signature
```csharp
public static TracerProviderBuilder AddEricksonLopezSecurityInstrumentation(
    this TracerProviderBuilder builder);
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `builder` | `TracerProviderBuilder` | OpenTelemetry `TracerProviderBuilder` (or `MeterProviderBuilder` overload). | Must be non-null (`ArgumentNullException`). | Required |

### 3. Returns
The chained `TracerProviderBuilder` (or `MeterProviderBuilder`) subscribed to `SecurityActivitySource.SourceName` and `SecurityMeter.MeterName`.

### 4. Exceptions & Failure Contracts
- Throws `ArgumentNullException` if `builder` is null.

### 5. Remarks
Pure AOT-safe instrumentation wiring BCL `System.Diagnostics.ActivitySource` (`EricksonLopez.Security`) and `System.Diagnostics.Metrics.Meter` without third-party runtime reflection.

### 6. Basic Example
```csharp
using EricksonLopez.Security.Diagnostics;
using System.Diagnostics;

using var activity = SecurityActivitySource.Instance.StartActivity(SecurityActivitySource.EncryptOperation);
SecurityMeter.EncryptTotal.Add(1);
```

### 7. Advanced Example
```csharp
using EricksonLopez.Security.OpenTelemetry;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

// TracerProviderBuilder & MeterProviderBuilder registration:
// tracerBuilder.AddEricksonLopezSecurityInstrumentation();
// meterBuilder.AddEricksonLopezSecurityInstrumentation();
```

### 8. Best Practices
- Export both traces (`ActivitySource`) and metrics (`Meter`) to monitor `security.key.revocations`, encryption latencies, and ABAC denials.

### 9. Performance Profile
Zero-allocation when no `ActivityListener` / exporter is attached; tag allocation avoided on hot paths.

### 10. Common Errors
- Attaching raw secrets into `Activity.SetTag` triggers compile-time error `ELS0005`.

### 11. When to Use
Every production ASP.NET Core / worker host consuming `EricksonLopez.Security`.

### 12. When NOT to Use
Standalone minimal console tools lacking an OpenTelemetry exporter (BCL `MeterListener` / `ActivityListener` works directly).

---

## `EricksonLopez.Security.Analyzers.DiagnosticIds`

### 1. Signature
```csharp
public static class DiagnosticIds
{
    public const string NonConstantTimeComparison = "ELS0001";
    public const string UndisposedSecretBuffer = "ELS0002";
    public const string HardcodedSecret = "ELS0003";
    public const string InsecurePasswordAlgorithm = "ELS0004";
    public const string LoggingRawSecret = "ELS0005";
}
```

### 2. Parameters
| Parameter | Type | Description | Invariants / Constraints | Default |
|---|---|---|---|---|
| `None` | `DiagnosticIds` | Compile-time constant catalog evaluated by Roslyn `DiagnosticAnalyzer` rules (`OutputItemType="Analyzer"`). | Static compile-time rule IDs (`ELS0001`..`ELS0005`); not invoked with runtime arguments. | N/A |

### 3. Returns
Constant diagnostic rule strings (`ELS0001`..`ELS0005`) targeting `netstandard2.0` Roslyn hosts (`Release -warnaserror` compatible).

### 4. Exceptions & Failure Contracts
- Emits compiler `Diagnostic` warnings/errors during MSBuild / IDE editing whenever security invariants are violated.

### 5. Remarks
Pairs with `EricksonLopez.Security.Testing` (`FakeKeyStore`, `FakePasswordHasher`, `FakeSecretProtector`, `DeterministicRandomNumberGenerator`, `TestHttpMessageHandler`, `FakeLogger<T>`, `SecurityAssert`) to verify runtime invariants both at compile time and in tests.

### 6. Basic Example
```xml
<ProjectReference Include="..\..\src\EricksonLopez.Security.Analyzers\EricksonLopez.Security.Analyzers.csproj"
                  OutputItemType="Analyzer"
                  ReferenceOutputAssembly="false" />
```

### 7. Advanced Example
```csharp
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Memory;

// Complies with ELS0001..ELS0005:
using var buffer = SecretBuffer.CreateRandom(32); // ELS0002 satisfied
byte[] digestA = RandomNumberGenerator.GetBytes(32); // ELS0003/ELS0004 satisfied
byte[] digestB = RandomNumberGenerator.GetBytes(32);
bool equal = ConstantTimeComparer.Shared.FixedTimeEquals(digestA, digestB); // ELS0001 satisfied
var safeLog = new Redacted<string>("sensitive-token-value"); // ELS0005 satisfied
```

### 8. Best Practices
- Enable `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` so `ELS0001`..`ELS0005` block insecure builds in CI.

### 9. Performance Profile
Incremental `IOperation` semantic analysis during build only; zero runtime footprint (`ReferenceOutputAssembly="false"`).

### 10. Common Errors
- Forgetting `OutputItemType="Analyzer" ReferenceOutputAssembly="false"` treats the `netstandard2.0` analyzer project as a runtime binary instead of loading Roslyn diagnostics.

### 11. When to Use
Always wire into every application, library, and sample project consuming `EricksonLopez.Security`.

### 12. When NOT to Use
Never suppress `ELS0001`..`ELS0005` globally; fix the underlying code (wrap in `Redacted<T>`, use `using`, load keys from configuration, or use constant-time equality).

---

## Package-Wide Type Cross-Reference (All 23 Packages)

For the full 2,788-symbol AST table across all 23 packages, see [`docs/showcase/api-inventory.md`](./showcase/api-inventory.md) and [`docs/nuget-packages.md`](./nuget-packages.md). Core exported types by layer:

| Package | Key Public Types |
|---|---|
| `EricksonLopez.Security.Abstractions` | `KeyIdentifier`, `KeyVersion`, `KeyPurpose`, `KeyStatus`, `CryptographicKey`, `Redacted<T>`, `Secret<T>`, `ProtectedSecret`, `ISecretBuffer`, `ApiKeyId`, `ApiKey`, `OpaqueToken`, `Nonce`, `Salt`, `Fingerprint`, `SecurityEnvelope`, `SecurityError` |
| `EricksonLopez.Security` | `AesGcmEncryptionEngine`, `ChaCha20Poly1305EncryptionEngine`, `HkdfAesGcmEncryptionEngine`, `BinarySecurityEnvelopeSerializer`, `KeyLifecycleManager`, `KeyRing`, `InMemoryKeyStore`, `EnvironmentSecretStore`, `InMemoryApiKeyStore`, `Argon2idPasswordHasher`, `Pbkdf2PasswordHasher`, `ConstantTimeComparer`, `TimingSafeString`, `CryptographicRandom` |
| `EricksonLopez.Security.Cryptography` | `AesGcmAuthenticatedEncryptionEngine`, `CryptographicRandomNumberGenerator`, `CryptographyServiceCollectionExtensions` |
| `EricksonLopez.Security.AspNetCore` | `SecurityHeadersMiddleware`, `ApiKeyAuthenticationMiddleware`, `DPoPProofValidator`, `RequestSecurityContext`, `TmpfsSecretConfigurationProvider`, `AspNetCoreSecurityExtensions` |
| `EricksonLopez.Security.Mediator` | `ZeroTrustAuthorizationBehavior<TRequest, TResponse>`, `ZeroTrustMediatorOptions`, `SecurityMediatorServiceCollectionExtensions` |
| `EricksonLopez.Security.ZeroTrust` | `AbacPolicyEngine`, `AbacPolicy`, `AbacRule`, `AbacContext`, `AbacDecision`, `ITokenRevocationStore` |
| `EricksonLopez.Security.ZeroTrust.PostgreSql` | `PostgreSqlTokenRevocationStore`, `ZeroTrustPostgreSqlOptions`, `ZeroTrustPostgreSqlServiceCollectionExtensions` |
| `EricksonLopez.Security.Network` | `SafeSocketsHttpHandler`, `SafeDnsResolver`, `IpAddressRange`, `SsrfProtectionOptions` |
| `EricksonLopez.Security.Pki` | `CertificateChainValidator`, `PkiOptions`, `CertificateValidationOptions`, `OcspRequestOptions`, `CrlCheckOptions`, `TimeStampRequestOptions` |
| `EricksonLopez.Security.Mfa` | `ITotpService`, `TotpService`, `IRecoveryCodeGenerator`, `RecoveryCodeGenerator`, `DelegateTotpReplayStore`, `InMemoryTotpReplayStore`, `Base32Encoding`, `TotpOptions` |
| `EricksonLopez.Security.WebAuthn.Fido2` | `WebAuthnCeremonyService`, `PackedAttestationVerifier`, `TpmAttestationVerifier`, `AndroidSafetyNetAttestationVerifier`, `FidoU2FAttestationVerifier` |
| `EricksonLopez.Security.WebAuthn.Fido2.Mds3` | `IMds3MetadataService`, `HttpMds3MetadataService`, `Mds3Options`, `AuthenticatorMetadata` |
| `EricksonLopez.Security.Saml2` | `Saml2Service`, `Saml2XswValidator`, `Saml2AssertionDecryptor`, `Saml2Options` |
| `EricksonLopez.Security.Privacy.Hibp` | `HaveIBeenPwnedClient`, `PasswordPwnedValidator`, `HibpOptions` |
| `EricksonLopez.Security.Cryptography.XmlDSig` | `XmlDigitalSignatureService`, `IXmlDigitalSignatureVerifier`, `IXmlDigitalSigner`, `XmlSigningOptions`, `XmlVerificationOptions`, `XmlVerificationResult` |
| `EricksonLopez.Security.Cryptography.Pkcs11` | `Pkcs11DigitalSignatureEngine` |
| `EricksonLopez.Security.Azure` / `Aws` / `GoogleCloud` / `HashiCorpVault` | `AzureKeyVaultOptions`, `AwsSecurityOptions`, `GoogleCloudSecurityOptions`, `GoogleCloudKmsKeyWrappingProvider`, `HashiCorpVaultOptions` |
| `EricksonLopez.Security.OpenTelemetry` | `SecurityOpenTelemetryExtensions`, `SecurityActivitySource`, `SecurityMeter` |
| `EricksonLopez.Security.Testing` | `FakeKeyStore`, `FakePasswordHasher`, `FakeSecretProtector`, `DeterministicRandomNumberGenerator`, `TestHttpMessageHandler`, `FakeLogger<T>`, `SecurityAssert` |
| `EricksonLopez.Security.Analyzers` | `DiagnosticIds` (`ELS0001`–`ELS0005`) |
