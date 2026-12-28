# Security & Cryptography Cookbook — EricksonLopez.Security

> **Version**: v2.0.0  
> **Target Frameworks**: `.NET 10.0 LTS` (`net10.0`) and `netstandard2.0` (`EricksonLopez.Security.Analyzers`)  
> **Schema**: Problem, Solution, Complete Code (explicit `using`s), Explanation, Best Practices, and Common Pitfalls

---

## Table of Contents

1. [Recipe 1: Encrypting and Decrypting PII with Automatic Key Lifecycle](#recipe-1-encrypting-and-decrypting-pii-with-automatic-key-lifecycle)
2. [Recipe 2: Zero-Downtime Hot Key Rotation with Historical Decryption](#recipe-2-zero-downtime-hot-key-rotation-with-historical-decryption)
3. [Recipe 3: Password Storage and Verification with Argon2id and Auto-Rehash](#recipe-3-password-storage-and-verification-with-argon2id-and-auto-rehash)
4. [Recipe 4: Issuing and Verifying Scoped API Keys](#recipe-4-issuing-and-verifying-scoped-api-keys)
5. [Recipe 5: Multi-Factor Authentication (2FA) with RFC 6238 TOTP](#recipe-5-multi-factor-authentication-2fa-with-rfc-6238-totp)
6. [Recipe 6: Preventing Server-Side Request Forgery (SSRF) in Outbound HTTP](#recipe-6-preventing-server-side-request-forgery-ssrf-in-outbound-http)
7. [Recipe 7: Hardening ASP.NET Core with Security Response Headers](#recipe-7-hardening-aspnet-core-with-security-response-headers)
8. [Recipe 8: Dynamic Zero Trust Attribute-Based Access Control (ABAC)](#recipe-8-dynamic-zero-trust-attribute-based-access-control-abac)
9. [Recipe 9: Zero-Allocation In-Memory Encryption with `SecretBuffer`](#recipe-9-zero-allocation-in-memory-encryption-with-secretbuffer)
10. [Recipe 10: Multi-Cloud KMS Configuration (Azure, AWS, HashiCorp Vault & Google Cloud)](#recipe-10-multi-cloud-kms-configuration-azure-aws-hashicorp-vault--google-cloud)
11. [Recipe 11: Zero-Downtime Password Hash Algorithm Migration (`CompositePasswordHasher`)](#recipe-11-zero-downtime-password-hash-algorithm-migration-compositepasswordhasher)
12. [Recipe 12: Multi-Scheme Secret Resolution with `CompositeSecretResolver`](#recipe-12-multi-scheme-secret-resolution-with-compositesecretresolver)
13. [Recipe 13: Token Hashing for Database-Safe Storage](#recipe-13-token-hashing-for-database-safe-storage)
14. [Recipe 14: Hardened XML Digital Signature Verification with Anti-XSW Defenses](#recipe-14-hardened-xml-digital-signature-verification-with-anti-xsw-defenses)
15. [Recipe 15: Outbound Webhook Security with `SafeHttpClientFactory`](#recipe-15-outbound-webhook-security-with-safehttpclientfactory)
16. [Recipe 16: Real-Time Key Revocation Notification and Immediate Cache Eviction](#recipe-16-real-time-key-revocation-notification-and-immediate-cache-eviction)
17. [Recipe 17: Multi-Node Distributed TOTP Replay Prevention using `DelegateTotpReplayStore`](#recipe-17-multi-node-distributed-totp-replay-prevention-using-delegatetotpreplaystore)
18. [Recipe 18: Tenant-Scoped Encrypted Fields with `AuthenticatedContext`](#recipe-18-tenant-scoped-encrypted-fields-with-authenticatedcontext)
19. [Recipe 19: Zero-String Password Capture with `SecretBuffer.FromUtf8`](#recipe-19-zero-string-password-capture-with-secretbufferfromutf8)
20. [Recipe 20: SSRF-Safe Hostname Resolution with `SafeDnsResolver`](#recipe-20-ssrf-safe-hostname-resolution-with-safednsresolver)
21. [Recipe 21: Dual-Control Maker-Checker Grants & Service Credential Evaluation](#recipe-21-dual-control-maker-checker-grants--service-credential-evaluation)
22. [Recipe 22: Versioned Secrets, Anti-Rollback Cutover & Native AOT Serialization](#recipe-22-versioned-secrets-anti-rollback-cutover--native-aot-serialization)
23. [Recipe 23: Durable Fail-Closed PostgreSQL Revocation, DPoP & Generational Permission Caching](#recipe-23-durable-fail-closed-postgresql-revocation-dpop--generational-permission-caching)
24. [Recipe 24: Fail-Closed CQRS Mediator Zero-Trust & Compile-Time Roslyn Analyzers](#recipe-24-fail-closed-cqrs-mediator-zero-trust--compile-time-roslyn-analyzers)

---

## Recipe 1: Encrypting and Decrypting PII with Automatic Key Lifecycle

### Problem
You need to encrypt Personally Identifiable Information (PII) or sensitive billing references at rest with authenticated encryption (AEAD) and deterministic tenant context binding.

### Solution
Register `AddEricksonLopezSecurity()`, activate a `KeyPurpose.SecretProtection` key through `IKeyLifecycleManager`, and seal payloads using `ISecretProtector` bound to `AuthenticatedContext.ForTenant(...)`.

### Complete Code
```csharp
using System;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var provider = services.BuildServiceProvider();

var keyLifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
var protector = provider.GetRequiredService<ISecretProtector>();

using var activeKey = (await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;

byte[] plaintext = Encoding.UTF8.GetBytes("CustomerRef: acct-9041-pii");
var tenantAad = AuthenticatedContext.ForTenant("tenant-hospital-42");

var sealedResult = await protector.ProtectAsync(plaintext, KeyPurpose.SecretProtection, tenantAad);
if (sealedResult.IsFailure)
{
    Console.WriteLine($"Protection failed: {sealedResult.Error.Description}");
    return;
}

var unprotectResult = await protector.UnprotectAsync(sealedResult.Value, tenantAad);
if (unprotectResult.IsSuccess)
{
    var recovered = new Redacted<string>(Encoding.UTF8.GetString(unprotectResult.Value));
    Console.WriteLine($"Recovered payload (redacted): {recovered}, Bytes={unprotectResult.Value.Length}");
}
```

### Explanation
`ISecretProtector` resolves the currently `Active` key for `KeyPurpose.SecretProtection` from `KeyRing`, generates a fresh 12-byte CSPRNG nonce, seals plaintext with AES-256-GCM, and encodes metadata plus ciphertext into a self-describing versioned binary envelope (`BinarySecurityEnvelopeSerializer`). Binding `AuthenticatedContext.ForTenant(...)` prevents cross-tenant ciphertext transplantation.

### Best Practices
- Always pass an explicit `AuthenticatedContext` (`ForTenant`, `ForPurpose`, or `FromSegments`) when protecting multi-tenant data.
- Wrap plaintext strings or sensitive values in `Redacted<T>` before logging (`ELS0005` enforcement).

### Common Pitfalls
- Attempting to unprotect using a different `AuthenticatedContext` fails with `SecurityError.AuthenticationTagMismatch`.
- Forgetting to call `GenerateAndActivateKeyAsync` (or seeding `IKeyStore`) causes `ProtectAsync` to return `SecurityError.KeyNotFound`.

---

## Recipe 2: Zero-Downtime Hot Key Rotation with Historical Decryption

### Problem
Compliance policies mandate periodic symmetric encryption key rotation without breaking reads of legacy records sealed under older key versions.

### Solution
Call `IKeyLifecycleManager.RotateKeyAsync(KeyPurpose)` to atomically promote a new `Active` key version while transitioning the prior version to `KeyStatus.Retired`.

### Complete Code
```csharp
using System.Text;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Secrets;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var provider = services.BuildServiceProvider();

var lifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
var protector = provider.GetRequiredService<ISecretProtector>();
var aad = AuthenticatedContext.ForTenant("tenant-finance-01");

using var keyV1 = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
var historicalCipher = (await protector.ProtectAsync("Legacy-Record-2025"u8.ToArray(), KeyPurpose.SecretProtection, aad)).Value;

using var keyV2 = (await lifecycle.RotateKeyAsync(KeyPurpose.SecretProtection)).Value;
var modernCipher = (await protector.ProtectAsync("Modern-Record-2026"u8.ToArray(), KeyPurpose.SecretProtection, aad)).Value;

var readOld = await protector.UnprotectAsync(historicalCipher, aad);
var readNew = await protector.UnprotectAsync(modernCipher, aad);
Console.WriteLine($"v1->v{keyV2.Metadata.Version}: OldOk={readOld.IsSuccess}, NewOk={readNew.IsSuccess}");
```

### Explanation
The envelope header records both `KeyIdentifier` and `KeyVersion`. When `UnprotectAsync` reads `historicalCipher`, `KeyRing` fetches version 1 (`KeyStatus.Retired`) and verifies decryption succeeds, whereas `ProtectAsync` always selects the single `Active` key (version 2).

### Best Practices
- Re-encrypt high-churn records lazily during read/write cycles and purge expired `Retired` keys only after retention deadlines expire.
- Use `RevokeKeyAsync` rather than `RotateKeyAsync` during an active key compromise so legacy writes/reads are terminated immediately.

### Common Pitfalls
- Deleting retired keys prematurely permanently orphans historical envelopes.

---

## Recipe 3: Password Storage and Verification with Argon2id and Auto-Rehash

### Problem
You must store user passwords resilient to GPU/ASIC brute-force attacks using memory-hard RFC 9106 Argon2id and upgrade stored parameters automatically at login.

### Solution
Use `Argon2idPasswordHasher` (or `CompositePasswordHasher` with Argon2id as primary) and evaluate `PasswordVerificationResult.SuccessRehashNeeded`.

### Complete Code
```csharp
using System;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;

using var hasher = new Argon2idPasswordHasher(memorySizeKb: 65_536, iterations: 3, parallelism: 4);
var ephemeralInput = "Pass!" + CryptographicRandom.Shared.GetUrlSafeString(16);

string storedMcfHash = hasher.HashPassword(ephemeralInput.AsSpan());
PasswordVerificationResult verdict = hasher.VerifyPassword(ephemeralInput.AsSpan(), storedMcfHash);
bool shouldUpgrade = verdict == PasswordVerificationResult.SuccessRehashNeeded || hasher.NeedsRehash(storedMcfHash);

Console.WriteLine($"Algorithm={hasher.Algorithm}, Verdict={verdict}, NeedsRehash={shouldUpgrade}, Digest={new Redacted<string>(storedMcfHash)}");
```

### Explanation
`Argon2idPasswordHasher` derives a 16-byte CSPRNG salt per hash, runs memory-hard RFC 9106 Argon2id, formats standard PHC modular strings (`$argon2id$v=19$m=65536,t=3,p=4$...`), and verifies digests in constant time.

### Best Practices
- Wrap internet-facing login paths in `BoundedPasswordHasher` (`MaxConcurrency` + `AcquisitionTimeout`) to prevent Argon2id RAM exhaustion under credential stuffing floods.
- Dispose `Argon2idPasswordHasher` when instantiated manually outside DI.

### Common Pitfalls
- Passing plaintext passwords as `Console.WriteLine` or `ILogger` parameters triggers compile-time `ELS0005`; always use `Redacted<string>` or omit sensitive values from logs.

---

## Recipe 4: Issuing and Verifying Scoped API Keys

### Problem
Machine-to-machine connectors require prefix-indexed, scoped, time-bounded API keys where only HMAC-SHA256 digests are persisted in storage.

### Solution
Combine `IApiKeyGenerator`, `IApiKeyStore`, and `ApiKeyValidator` so the plaintext API key is returned once upon issuance while validation verifies scopes, expiration, revocation, and optional CIDR allowlists in constant time.

### Complete Code
```csharp
using System;
using System.Collections.Generic;
using System.Net;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var provider = services.BuildServiceProvider();

var generator = provider.GetRequiredService<IApiKeyGenerator>();
var store = provider.GetRequiredService<IApiKeyStore>();
var tokenHasher = provider.GetRequiredService<ITokenHasher>();
var validator = new ApiKeyValidator(store, tokenHasher);

var issued = generator.GenerateApiKey(
    ownerId: "tenant-enterprise-42",
    name: "Ledger Ingestion Worker",
    prefix: "ek_live",
    lifetime: TimeSpan.FromDays(90),
    scopes: new HashSet<string> { "ledger:write", "metrics:read" });

var keyWithAllowlist = issued.Key with { AllowedCidrs = ["203.0.113.0/24"] };
await store.SaveAsync(keyWithAllowlist);

var checkOk = await validator.ValidateApiKeyAsync(issued.PlaintextApiKey, IPAddress.Parse("203.0.113.10"));
var checkIpDenied = await validator.ValidateApiKeyAsync(issued.PlaintextApiKey, IPAddress.Parse("198.51.100.1"));
Console.WriteLine($"Authorized={checkOk.IsSuccess}, BlockedOutOfRange={checkIpDenied.IsFailure}");
```

### Explanation
`ApiKeyGenerator` mints high-entropy opaque secrets paired with a searchable `DisplayPrefix`, computes a keyed digest via `ITokenHasher`, and returns `ApiKeyGenerationResult`. `ApiKeyValidator` looks up the record by prefix, verifies expiration/revocation/CIDRs, and executes constant-time digest validation.

### Best Practices
- Display `issued.PlaintextApiKey` exactly once in the API response and persist only `issued.Key`.
- Restrict production keys with both `Scopes` and `AllowedCidrs`.

### Common Pitfalls
- Passing plaintext API keys to logs triggers `ELS0005`; log `issued.Key.DisplayPrefix` and `issued.Key.Id` instead.

---

## Recipe 5: Multi-Factor Authentication (2FA) with RFC 6238 TOTP

### Problem
Interactive admin actions require time-based OTP verification (RFC 6238) alongside single-use recovery codes.

### Solution
Use `ITotpService` (`TotpService`) for provisioning `otpauth://` URIs and verifying step codes, plus `RecoveryCodeGenerator` for keyed backup recovery digests.

### Complete Code
```csharp
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Mfa;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddSecurityMfa();
await using var provider = services.BuildServiceProvider();

var totp = provider.GetRequiredService<ITotpService>();
var opts = new TotpOptions { Digits = 8, PeriodSeconds = 30, Algorithm = TotpHashAlgorithm.Sha256, AllowedDriftSteps = 1, PreventReplay = true };

var setup = totp.GenerateSetupInfo("EricksonLopez Platform", "operator@enterprise.example", options: opts);
var code = totp.ComputeCode(setup.SecretKey, DateTimeOffset.UtcNow, opts);
var verified = totp.VerifyCode(setup.SecretKey, code, DateTimeOffset.UtcNow, opts);

using var recovery = new RecoveryCodeGenerator(RandomNumberGenerator.GetBytes(32));
var backupCodes = recovery.GenerateCodes(count: 2, codeLength: 16);
var hashes = new List<string> { recovery.ComputeCodeHash(backupCodes[0]), recovery.ComputeCodeHash(backupCodes[1]) };
bool consumed = recovery.TryConsumeRecoveryCode(backupCodes[0], hashes);

Console.WriteLine($"TotpValid={verified}, RecoveryConsumed={consumed}, Remaining={hashes.Count}, OtpPreview={new Redacted<string>(code)}");
```

### Explanation
`TotpService` computes HMAC-SHA1/256/512 codes over step windows and checks `ITotpReplayStore` when `PreventReplay = true`. `RecoveryCodeGenerator` hashes backup codes using a server pepper key so database leaks do not compromise recovery codes.

### Best Practices
- Wire `AddDistributedTotpReplayStore(...)` backed by Redis/PostgreSQL in multi-instance clusters.
- Enforce `VerifyCodeAsync` when using asynchronous distributed replay stores.

### Common Pitfalls
- Disabling `PreventReplay` permits an attacker who captures an in-window 6/8-digit code to replay it within the remaining 30–60s step window.

---

## Recipe 6: Preventing Server-Side Request Forgery (SSRF) in Outbound HTTP

### Problem
User-supplied webhook endpoints or OAuth metadata URLs can target `127.0.0.1`, cloud metadata endpoints (`169.254.169.254`), or private RFC 1918 subnets unless guarded at DNS resolution and socket connection time.

### Solution
Construct outbound clients via `SafeHttpClientFactory.CreateClient(...)` with `SsrfProtectionOptions`.

### Complete Code
```csharp
using System;
using EricksonLopez.Security.Network;

using var safeClient = SafeHttpClientFactory.CreateClient(options =>
{
    options.RequireHttps = true;
    options.BlockCloudMetadata = true;
    options.MaxRedirects = 0;
    options.AllowedPorts.Add(443);
    options.AllowedHostnames.Add("webhooks.partner.example");
    options.RestrictToAllowedHostnames = true;
    options.AllowedRanges.Add(IpAddressRange.Parse("203.0.113.0/24"));
});

var loopbackRange = IpAddressRange.Parse("127.0.0.0/8");
Console.WriteLine($"SafeHttpClient built cleanly. Loopback range: {loopbackRange}");
```

### Explanation
`SafeHttpClientFactory` configures `SafeSocketsHttpHandler` and `SafeDnsResolver` to validate resolved IPs against `BlockedRanges` (loopback, link-local metadata, private IPv4/IPv6 ranges) immediately before opening the TCP socket, closing TOCTOU DNS-rebinding gaps.

### Best Practices
- Keep `RequireHttps = true`, `BlockCloudMetadata = true`, and `MaxRedirects = 0` enabled on untrusted URL fetchers.
- Use `AllowedHostnames` + `RestrictToAllowedHostnames = true` for known partner domains.

### Common Pitfalls
- Using any `AllowedIp*` suffix instead of the canonical AST property name `SsrfProtectionOptions.AllowedRanges`.

---

## Recipe 7: Hardening ASP.NET Core with Security Response Headers

### Problem
Web APIs and applications must strip server fingerprinting headers (`Server`, `X-Powered-By`), enforce CSP/HSTS/XFO defaults, and mark sensitive auth endpoints as `no-store`.

### Solution
Register `AddSecurityAspNetCore(...)` and mount `app.UseSecurityHeaders()` early in the middleware pipeline.

### Complete Code
```csharp
using EricksonLopez.Security.AspNetCore.Configuration;
using EricksonLopez.Security.AspNetCore.Headers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

var builder = WebApplication.CreateBuilder();
builder.Services.AddSecurityAspNetCore(configureHeaders: headers =>
{
    headers.ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none';";
    headers.StrictTransportSecurity = "max-age=31536000; includeSubDomains; preload";
    headers.XFrameOptions = "DENY";
    headers.XContentTypeOptions = "nosniff";
    headers.ReferrerPolicy = "strict-origin-when-cross-origin";
    headers.RemoveServerFingerprintingHeaders = true;
    headers.NoStorePathPrefixes.Add("/api/auth");
});

var opts = new SecurityHeadersOptions();
opts.NoStorePathPrefixes.Add("/api/tokens");
Console.WriteLine($"CSP={opts.ContentSecurityPolicy}, NoStorePrefixes={opts.NoStorePathPrefixes.Count}");
```

### Explanation
`SecurityHeadersMiddleware` intercepts HTTP responses before headers flush, attaches hardened defense-in-depth headers, removes server banner headers, and adds `Cache-Control: no-store, no-cache` on configured sensitive path prefixes.

### Best Practices
- Apply `app.UseSecurityHeaders()` ahead of static files and authentication middlewares so 401/403 responses also carry security headers.

### Common Pitfalls
- Placing header middleware after exception-handling or auth challenge short-circuits leaves error payloads unprotected.

---

## Recipe 8: Dynamic Zero Trust Attribute-Based Access Control (ABAC)

### Problem
Role checks alone cannot enforce contextual restrictions (actor MFA state, security clearance vs resource sensitivity, sanctioned IP/geolocation, or time windows).

### Solution
Model policies with `AbacRule.PermitIf` / `AbacRule.DenyIf`, set `AbacCombiningAlgorithm.DenyOverrides`, and evaluate an `AbacContext` through `AbacPolicyEngine`.

### Complete Code
```csharp
using System;
using EricksonLopez.Security.ZeroTrust;

var denyNonMfaAdmin = AbacRule.DenyIf(
    "RULE_DENY_ADMIN_NO_MFA",
    ctx => ctx.Get<string>(AbacAttributeCategory.Subject, "Role") == "Admin"
           && !ctx.Get<bool>(AbacAttributeCategory.Subject, "MfaVerified"),
    "Administrative execution requires verified MFA.");

var allowClearedAccess = AbacRule.PermitIf(
    "RULE_PERMIT_CLEARANCE",
    ctx => ctx.Get<int>(AbacAttributeCategory.Subject, "Clearance")
           >= ctx.Get<int>(AbacAttributeCategory.Resource, "Classification"),
    "Actor clearance satisfies resource classification.");

var policy = new AbacPolicy(
    "POLICY_ZERO_TRUST_LEDGER",
    [denyNonMfaAdmin, allowClearedAccess],
    AbacCombiningAlgorithm.DenyOverrides);

var engine = new AbacPolicyEngine();
var context = new AbacContext()
    .WithSubject("Role", "Admin")
    .WithSubject("MfaVerified", true)
    .WithSubject("Clearance", 4)
    .WithResource("Classification", 3)
    .WithEnvironment("Country", "US")
    .WithAction("ApproveSettlement");

AbacDecision verdict = engine.Evaluate(context, [policy]);
Console.WriteLine($"Status={verdict.Status}, Permitted={verdict.IsPermitted}, Rule={verdict.MatchedRuleId}");
```

### Explanation
Under NIST SP 800-162 Deny-Overrides semantics, any matching `DenyIf` rule immediately vetoes authorization regardless of `PermitIf` rules, and missing attributes default to deny when no rule permits.

### Best Practices
- Express high-risk invariants (MFA required, geo-fencing, suspended tenants) as explicit `DenyIf` rules.

### Common Pitfalls
- Relying on `PermitOverrides` on privileged workflows allows accidental bypasses if multiple policies overlap.

---

## Recipe 9: Zero-Allocation In-Memory Encryption with `SecretBuffer`

### Problem
Long-lived `byte[]` secret material persists in the managed heap until garbage collection, increasing exposure window during memory dumps.

### Solution
Store transient keys or unwrapped secrets inside `SecretBuffer` (`ISecretBuffer`) scoped with `using`, scrubbing bytes via `CryptographicOperations.ZeroMemory` on exit.

### Complete Code
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Memory;

using var keyBuf = SecretBuffer.CreateRandom(32);
using var plainBuf = SecretBuffer.CreateRandom(48);

var aes = AesGcmEncryptionEngine.Shared;
var enc = aes.Encrypt(plainBuf.Span, keyBuf.Span).Value;
var recoveredDest = new byte[enc.Ciphertext.Length];
var dec = aes.Decrypt(enc.Ciphertext.Span, keyBuf.Span, enc.Nonce.Span, enc.Tag.Span, recoveredDest);

Console.WriteLine($"DecryptSuccess={dec.IsSuccess}, BufferCapacity={keyBuf.Length}");
```

### Explanation
`SecretBuffer` exposes `Span` / `GetWritableSpan()` directly for zero-allocation stack/span crypto operations (`AesGcmEncryptionEngine.Decrypt`) and deterministically zeroes its internal pinned/managed storage upon `Dispose()`.

### Best Practices
- Always bind `SecretBuffer` / `ISecretBuffer` / `CryptographicKey` with `using` (`ELS0002`).

### Common Pitfalls
- Copying `.Span.ToArray()` into un-scrubbed arrays negates the zero-retention benefit of `SecretBuffer`.

---

## Recipe 10: Multi-Cloud KMS Configuration (Azure, AWS, HashiCorp Vault & Google Cloud)

### Problem
Production deployments across cloud providers need unified `IKeyStore`, `ISecretStore`, and `IKmsKeyWrappingProvider` DI registrations configured strictly from `IConfiguration` or managed identities.

### Solution
Load non-sensitive coordinates via `IConfiguration` and invoke the provider-specific extensions (`AddAzureKeyVaultSecurity`, `AddAwsSecurity`, `AddHashiCorpVaultSecurity`, `AddGoogleCloudSecurity`).

### Complete Code
```csharp
using System;
using EricksonLopez.Security.Aws;
using EricksonLopez.Security.Azure;
using EricksonLopez.Security.GoogleCloud;
using EricksonLopez.Security.HashiCorpVault;
using EricksonLopez.Security.KeyManagement;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

IConfiguration cfg = new ConfigurationBuilder().Build();
var services = new ServiceCollection();

services.AddAzureKeyVaultSecurity(o =>
{
    o.VaultUri = new Uri(cfg["Kms:Azure:VaultUri"] ?? "https://example-vault.vault.azure.net/");
    o.KeyEncryptionKeyName = cfg["Kms:Azure:KekName"] ?? "master-kek";
    o.KeyWrappingProvider = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral();
});

services.AddAwsSecurity(o =>
{
    o.Region = cfg["Kms:Aws:Region"] ?? "us-east-1";
    o.KmsKeyId = cfg["Kms:Aws:KeyId"] ?? "alias/enterprise-kek";
});

services.AddHashiCorpVaultSecurity(o =>
{
    o.VaultUrl = new Uri(cfg["Kms:Vault:Url"] ?? "https://vault.internal.example.invalid:8200/");
    o.TransitKeyName = cfg["Kms:Vault:TransitKey"] ?? "app-kek";
    o.AppRoleMountPath = "approle";
});

services.AddGoogleCloudKmsKeyWrapping(o =>
{
    o.ProjectId = cfg["Kms:Gcp:ProjectId"] ?? "enterprise-sec-project";
    o.LocationId = "global";
    o.KeyRingId = cfg["Kms:Gcp:KeyRingId"] ?? "app-keyring";
    o.KmsCryptoKeyId = cfg["Kms:Gcp:CryptoKeyId"] ?? "app-kek";
});

Console.WriteLine($"Registered KMS service descriptors: {services.Count}");
```

### Explanation
Each satellite package translates `EricksonLopez.Security.Abstractions` port contracts (`IKeyStore`, `ISecretStore`, `IKmsKeyWrappingProvider`) onto official vendor SDKs or authenticated HTTP REST engines while enforcing `SecurityError` Result wrapping.

### Best Practices
- Use cloud workload identities (`Credential` / IAM roles / AppRole) rather than static bearer tokens in production (`ELS0003`).

### Common Pitfalls
- Hardcoding Vault tokens or connection strings in source code triggers `ELS0003`.

---

## Recipe 11: Zero-Downtime Password Hash Algorithm Migration (`CompositePasswordHasher`)

### Problem
An existing system holds legacy PBKDF2-SHA256 digests alongside modern PBKDF2-SHA512 hashes, and you want logins to transparently migrate toward RFC 9106 Argon2id.

### Solution
Configure `CompositePasswordHasher` with `Argon2idPasswordHasher.Default` as primary and `Pbkdf2PasswordHasher.Default` / `LegacyPbkdf2PasswordHasher.Default` as secondary verifiers.

### Complete Code
```csharp
using System;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;

using var composite = new CompositePasswordHasher(
    primaryHasher: Argon2idPasswordHasher.Default,
    additionalHashers: [Pbkdf2PasswordHasher.Default, LegacyPbkdf2PasswordHasher.Default]);

var candidate = "Migrate!" + CryptographicRandom.Shared.GetUrlSafeString(12);
string oldPbkdf2Digest = Pbkdf2PasswordHasher.Default.HashPassword(candidate.AsSpan());

PasswordVerificationResult outcome = composite.VerifyPassword(candidate.AsSpan(), oldPbkdf2Digest);
if (outcome == PasswordVerificationResult.SuccessRehashNeeded)
{
    string upgradedArgon2Digest = composite.HashPassword(candidate.AsSpan());
    Console.WriteLine($"Upgraded to {composite.Algorithm}; digest length={upgradedArgon2Digest.Length}");
}
```

### Explanation
`CompositePasswordHasher` inspects the PHC prefix of the stored digest, routes verification to the matching algorithm, and emits `SuccessRehashNeeded` whenever a non-primary algorithm matched.

### Best Practices
- Persist `upgradedArgon2Digest` asynchronously on login only after verification returns `SuccessRehashNeeded`.

### Common Pitfalls
- Checking `outcome == PasswordVerificationResult.Success` instead of accepting `SuccessRehashNeeded` locks out legacy users during migration.

---

## Recipe 12: Multi-Scheme Secret Resolution with `CompositeSecretResolver`

### Problem
Local development reads environment variables or inline dev overrides while production resolves named entries from a Vault/Key Vault `ISecretStore`.

### Solution
Compose `CompositeSecretResolver` over your `ISecretStore` + `EnvironmentSecretStore` and resolve `env:` / `store:` references.

### Complete Code
```csharp
using System;
using EricksonLopez.Security.Secrets;

var envStore = new EnvironmentSecretStore(prefix: "APP_");
Environment.SetEnvironmentVariable("APP_SERVICE_ENDPOINT", "https://api.internal.example");

var resolver = new CompositeSecretResolver(envStore, envStore, allowRawSecrets: false);
var envRes = await resolver.ResolveAsync("env:Service:Endpoint");
var blockedRaw = await resolver.ResolveAsync("raw:InlineOverride");

Console.WriteLine($"EnvResolved={envRes.IsSuccess}, RawRejectedByDefault={blockedRaw.IsFailure}");
```

### Explanation
With `allowRawSecrets: false` (default fail-closed behavior), `raw:` URIs are rejected in production, while `env:` maps colons to underscores and `store:` delegates to `ISecretStore.GetSecretAsync`.

### Best Practices
- Leave `allowRawSecrets: false` in production builds so plain literal secrets cannot accidentally slip into configuration.

### Common Pitfalls
- Prefixing `EnvironmentSecretStore` improperly (`APP_` requires `APP_*` uppercase OS variables with colons normalized to `_`).

---

## Recipe 13: Token Hashing for Database-Safe Storage

### Problem
Session tokens, refresh tokens, and password reset tokens must never be stored in plaintext inside relational databases.

### Solution
Hash high-entropy opaque tokens with `HmacSha256TokenHasher` using a >= 256-bit HMAC key and verify lookups with `VerifyToken`.

### Complete Code
```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Tokens;

byte[] pepper = RandomNumberGenerator.GetBytes(32);
using var tokenHasher = new HmacSha256TokenHasher(pepper);

string opaqueToken = "rt_" + CryptographicRandom.Shared.GetUrlSafeString(32);
string storedDigest = tokenHasher.HashToken(opaqueToken.AsSpan());
bool matched = tokenHasher.VerifyToken(opaqueToken.AsSpan(), storedDigest);

Console.WriteLine($"TokenDigestLen={storedDigest.Length}, Verified={matched}, Preview={new Redacted<string>(storedDigest)}");
```

### Explanation
`HmacSha256TokenHasher` prevents offline rainbow-table recovery if the database is leaked and performs digest equality checks via `CryptographicOperations.FixedTimeEquals`.

### Best Practices
- Dispose `HmacSha256TokenHasher` on shutdown so pepper key bytes are scrubbed cleanly.

### Common Pitfalls
- Comparing stored hex strings using standard `==` instead of `VerifyToken` introduces timing side channels (`ELS0001`).

---

## Recipe 14: Hardened XML Digital Signature Verification with Anti-XSW Defenses

### Problem
XML assertions or signed business payloads are vulnerable to XML Signature Wrapping (XSW) and DTD external entity injection (XXE) unless canonicalized and verified strictly.

### Solution
Use `XmlDigitalSignatureService.Instance` with `XmlSigningOptions` and `XmlVerificationOptions` (`RequireRootElementCoverage = true`, `AllowMultipleSignatures = false`, `CustomTrustAnchors`).

### Complete Code
```csharp
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using EricksonLopez.Security.Cryptography.XmlDSig;

using var rsa = RSA.Create(2048);
var req = new CertificateRequest("CN=XmlSigner, O=EricksonLopez", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

var xmlSvc = XmlDigitalSignatureService.Instance;
string xml = "<Order Id=\"ord-100\"><Amount>2500.00</Amount></Order>";

var signed = xmlSvc.SignXml(xml, cert, new XmlSigningOptions
{
    IncludeKeyInfo = true,
    CanonicalizationMethod = XmlDSigConstants.ExcC14nTransformUrl,
    SignatureMethod = XmlDSigConstants.RsaSha256Url,
    DigestMethod = XmlDSigConstants.Sha256DigestUrl,
});

var doc = new XmlDocument { PreserveWhitespace = true };
doc.LoadXml(signed.Value);
var extracted = xmlSvc.VerifyAndExtractSignedElement(doc, cert, new XmlVerificationOptions
{
    RequireTrustedCertificate = true,
    RequireRootElementCoverage = true,
    AllowMultipleSignatures = false,
    AllowDuplicateIds = false,
    CustomTrustAnchors = { cert },
});

Console.WriteLine($"SignedOk={signed.IsSuccess}, ExtractedTrusted={extracted.IsSuccess}");
```

### Explanation
`VerifyAndExtractSignedElement` enforces exclusive canonicalization, validates certificate trust anchors, prevents duplicate `Id` attributes, rejects multi-signature confusion, and extracts solely the cryptographically covered element—neutralizing XSW element-shadowing attacks.

### Best Practices
- Always consume the element returned by `VerifyAndExtractSignedElement`, never the unverified outer `XmlDocument`.

### Common Pitfalls
- Reading XML nodes directly from the input DOM before calling `VerifyAndExtractSignedElement` allows unsigned sibling elements to trick downstream parsers.

---

## Recipe 15: Outbound Webhook Security with `SafeHttpClientFactory`

### Problem
Dispatching tenant-configured webhooks over outbound HTTP exposes internal control planes unless redirects, ports, and CIDR blocks are restricted.

### Solution
Create a hardened `HttpClient` per webhook profile via `SafeHttpClientFactory.CreateClient(...)`.

### Complete Code
```csharp
using System;
using System.Net.Http;
using System.Threading.Tasks;
using EricksonLopez.Security.Network;

using HttpClient webhookClient = SafeHttpClientFactory.CreateClient(opts =>
{
    opts.RequireHttps = true;
    opts.AllowInsecureHttp = false;
    opts.MaxRedirects = 0;
    opts.BlockCloudMetadata = true;
    opts.AllowedPorts.Add(443);
});

try
{
    _ = await webhookClient.GetAsync("http://127.0.0.1/internal-admin");
}
catch (Exception ex)
{
    Console.WriteLine($"Webhook SSRF guard rejected insecure loopback target: {ex.GetType().Name}");
}
```

### Explanation
`SafeSocketsHttpHandler` inspects both scheme/port policies and DNS-resolved IP addresses at connect time, failing immediately on prohibited destinations before any TCP packet leaves the host.

### Best Practices
- Disable automatic redirects (`MaxRedirects = 0`) on outbound webhook deliveries so a 302 response cannot redirect onto an internal subnet.

### Common Pitfalls
- Sharing a plain `new HttpClient()` alongside SSRF-guarded code bypasses DNS/IP checks.

---

## Recipe 16: Real-Time Key Revocation Notification and Immediate Cache Eviction

### Problem
When an active encryption key is compromised and revoked on node A, cached copies inside `KeyRing` on other worker threads or cluster nodes must be invalidated immediately.

### Solution
Wire `IKeyRevocationNotifier` (`InProcessKeyRevocationNotifier` or `DelegateKeyRevocationNotifier`) into `KeyRing` and `KeyLifecycleManager`, and call `EmergencyRevokeAsync` or `RevokeKeyAsync`.

### Complete Code
```csharp
using System;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.KeyManagement;

var store = new InMemoryKeyStore();
var notifier = new InProcessKeyRevocationNotifier();
using var keyRing = new KeyRing(store, new KeyRingOptions { CacheTtl = TimeSpan.FromMinutes(15) }, notifier);
using var lifecycle = new KeyLifecycleManager(store, null, false, notifier);

bool evictionObserved = false;
using var subscription = notifier.Subscribe((id, ver, purpose) => evictionObserved = true);

using var key = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
_ = await lifecycle.EmergencyRevokeAsync(key.Metadata.KeyId, key.Metadata.Version, "Suspected host compromise");
var lookupAfterRevoke = await keyRing.GetKeyAsync(key.Metadata.KeyId, key.Metadata.Version);

Console.WriteLine($"NotifierTriggered={evictionObserved}, KeyRejectedAfterRevoke={lookupAfterRevoke.IsFailure}");
```

### Explanation
Calling `EmergencyRevokeAsync` marks the key `KeyStatus.Revoked` in `IKeyStore`, pushes a revocation event to `IKeyRevocationNotifier`, triggers `KeyRing.InvalidateKey` / `ZeroMemory` eviction, and blocks any further cryptographic operation.

### Best Practices
- Bridge `DelegateKeyRevocationNotifier` over Redis Pub/Sub or PostgreSQL `LISTEN/NOTIFY` across multi-pod deployments.

### Common Pitfalls
- Omitting the `IKeyRevocationNotifier` dependency when constructing `KeyRing` leaves cached keys usable until `CacheTtl` expires.

---

## Recipe 17: Multi-Node Distributed TOTP Replay Prevention using `DelegateTotpReplayStore`

### Problem
Single-node in-memory replay caches allow a captured TOTP code to be replayed against a second API pod during the same 30-second window.

### Solution
Register `AddDistributedTotpReplayStore(...)` with an atomic cross-node set-if-not-exists delegate backed by Redis or PostgreSQL.

### Complete Code
```csharp
using System;
using System.Collections.Concurrent;
using System.Threading.Tasks;
using EricksonLopez.Security.Mfa;
using EricksonLopez.Security.Randomness;
using Microsoft.Extensions.DependencyInjection;

var clusterState = new ConcurrentDictionary<string, DateTimeOffset>(StringComparer.Ordinal);
var services = new ServiceCollection();
services.AddSecurityMfa();
services.AddDistributedTotpReplayStore((entryId, expiresAt, ct) =>
    ValueTask.FromResult(clusterState.TryAdd(entryId, expiresAt)));

await using var provider = services.BuildServiceProvider();
var replayStore = provider.GetRequiredService<ITotpReplayStore>();

string sampleEntry = "user-42:" + CryptographicRandom.Shared.GetHexString(6);
bool firstAttempt = await replayStore.TryAddAsync(sampleEntry, DateTimeOffset.UtcNow.AddMinutes(2));
bool replayAttempt = await replayStore.TryAddAsync(sampleEntry, DateTimeOffset.UtcNow.AddMinutes(2));

Console.WriteLine($"FirstAccepted={firstAttempt}, ReplayBlocked={!replayAttempt}");
```

### Explanation
`DelegateTotpReplayStore` exposes atomic `TryAddAsync(key, expiresAt, cancellationToken)` checks used by `TotpService.VerifyCodeAsync`. Any second verification within the expiry window returns `false`.

### Best Practices
- Use Redis `SET NX EX` or PostgreSQL `INSERT ... ON CONFLICT DO NOTHING` inside the delegate so checks remain atomic under concurrency.

### Common Pitfalls
- Performing non-atomic read-then-write checks inside the delegate opens a TOCTOU race window.

---

## Recipe 18: Tenant-Scoped Encrypted Fields with `AuthenticatedContext`

### Problem
An attacker with direct database write access could copy a ciphertext column from Tenant A into Tenant B's row unless AAD cryptographically binds the tenant and record context.

### Solution
Construct deterministic context tags with `AuthenticatedContext.ForTenantSecret(...)` or `AuthenticatedContext.FromSegments(...)` and pass them into every `Protect` / `Unprotect` call.

### Complete Code
```csharp
using System;
using System.Text;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Secrets;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var provider = services.BuildServiceProvider();

var lifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
var protector = provider.GetRequiredService<ISecretProtector>();
using var key = (await lifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;

var tenantACtx = AuthenticatedContext.ForTenantSecret("vault", "iban", "tenant-A", "acct-1");
var tenantBCtx = AuthenticatedContext.ForTenantSecret("vault", "iban", "tenant-B", "acct-1");

byte[] payload = Encoding.UTF8.GetBytes("IBAN-0011223344");
var sealedForA = (await protector.ProtectAsync(payload, KeyPurpose.SecretProtection, tenantACtx)).Value;
var crossTenantAttempt = await protector.UnprotectAsync(sealedForA, tenantBCtx);

Console.WriteLine($"CrossTenantBlocked={crossTenantAttempt.IsFailure} ({crossTenantAttempt.Error.Code})");
```

### Explanation
`AuthenticatedContext` length-prefixes each segment (`app`, `purpose`, `tenant`, `record`) cleanly so segments containing delimiters cannot collide across tenants.

### Best Practices
- Always prefer length-prefixed factories (`FromSegments`, `ForPurpose`, `ForUserSecret`, `ForTenantSecret`) over naive string concatenation.

### Common Pitfalls
- Concatenating unescaped strings such as `"t1:" + "a:b"` vs `"t1:a:" + "b"` causes AAD ambiguity if length framing is omitted.

---

## Recipe 19: Zero-String Password Capture with `SecretBuffer.FromUtf8`

### Problem
Allocating managed `string` instances for incoming passwords creates immutable heap strings waiting for GC before memory clearing.

### Solution
Copy UTF-8 bytes or `ReadOnlySpan<char>` into `SecretBuffer.FromUtf8(...)` inside a `using` block and hash/scrub deterministically.

### Complete Code
```csharp
using System;
using System.Text;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Passwords;
using EricksonLopez.Security.Randomness;

string ephemeralDemo = "Capture!" + CryptographicRandom.Shared.GetUrlSafeString(10);
using var secretBuf = SecretBuffer.FromUtf8(ephemeralDemo.AsSpan());
var charBuf = new char[Encoding.UTF8.GetCharCount(secretBuf.Span)];
Encoding.UTF8.GetChars(secretBuf.Span, charBuf);

string digest = Pbkdf2PasswordHasher.Default.HashPassword(charBuf);
Array.Clear(charBuf);
Console.WriteLine($"DigestCreatedLen={digest.Length}, BufferCapacity={secretBuf.Length}");
```

### Explanation
`SecretBuffer.FromUtf8` transcodes incoming characters directly into a scrubbable memory buffer and zeros the underlying byte buffer on `Dispose()`.

### Best Practices
- Clear temporary stack/rented `char[]` slices immediately in a `finally` block or use `Array.Clear` after hashing.

### Common Pitfalls
- Omitting `using` on `SecretBuffer` violates `ELS0002` and leaves plaintext UTF-8 bytes uncleared in RAM.

---

## Recipe 20: SSRF-Safe Hostname Resolution with `SafeDnsResolver`

### Problem
Custom TCP or gRPC clients outside `HttpClient` still require DNS validation preventing resolution to internal loopback, cloud metadata, or RFC 1918 IP ranges.

### Solution
Resolve hostnames via `SafeDnsResolver.ResolveAndValidateAsync(...)` with `SsrfProtectionOptions`.

### Complete Code
```csharp
using System;
using System.Net;
using System.Threading.Tasks;
using EricksonLopez.Security.Network;

var ssrfOpts = new SsrfProtectionOptions();
var resolver = new SafeDnsResolver(
    ssrfOpts,
    dnsLookup: (host, _) => Task.FromResult(
        host == "metadata.internal"
            ? new[] { IPAddress.Parse("169.254.169.254") }
            : new[] { IPAddress.Parse("93.184.216.34") }));

var blocked = await resolver.ResolveAndValidateAsync("metadata.internal");
var allowed = await resolver.ResolveAndValidateAsync("public.example.com");

Console.WriteLine($"MetadataBlocked={blocked.IsFailure}, PublicAllowed={allowed.IsSuccess} ({allowed.Value[0]})");
```

### Explanation
`SafeDnsResolver` checks every returned A/AAAA address against `SsrfProtectionOptions.BlockedRanges` and rejects the entire host if any resolved address falls inside a prohibited subnet unless explicitly whitelisted in `AllowedRanges`.

### Best Practices
- Connect directly to the validated `IPAddress[]` array returned by `SafeDnsResolver` instead of re-resolving the hostname at TCP connect time.

### Common Pitfalls
- Validating hostname strings without inspecting every resolved IP fails against DNS CNAME chains and round-robin private/public records.

---

## Recipe 21: Dual-Control Maker-Checker Grants & Service Credential Evaluation

### Problem
Privileged actions (treasury payouts, key exports) require cryptographic dual control proving Approver != Actor, bound to a specific company, target resource, and payload SHA-256 hash, while internal service tokens require CIDR-enforced evaluation.

### Solution
Use `MakerCheckerGrantValidator` + `InMemoryMakerCheckerReplayStore` for single-use dual-control grants, and `VersionedCredentialHmacService` + `ServiceCredentialEvaluator` for CIDR-checked service credentials.

### Complete Code
```csharp
using System;
using System.Security.Cryptography;
using System.Threading;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Tokens;

var signingKey = RandomNumberGenerator.GetBytes(32);
var replayStore = new InMemoryMakerCheckerReplayStore();
using var validator = new MakerCheckerGrantValidator(signingKey, TimeProvider.System, replayStore);

Guid approver = Guid.NewGuid();
Guid actor = Guid.NewGuid();
Guid company = Guid.NewGuid();
string payloadHash = Convert.ToHexStringLower(SHA256.HashData("payout:45000:USD"u8));

string grantToken = validator.IssueGrant(approver, actor, company, "payout:approve", "payout-882", payloadHash, TimeSpan.FromMinutes(3)).Value;
var firstUse = await validator.ValidateAsync(grantToken, actor, company, "payout:approve", "payout-882", payloadHash, CancellationToken.None);
var replayUse = await validator.ValidateAsync(grantToken, actor, company, "payout:approve", "payout-882", payloadHash, CancellationToken.None);

var hmacOpts = new VersionedCredentialHmacOptions { HkdfDomainPrefix = "enterprise.svc.v1", ActivePepperVersion = 1 };
hmacOpts.AddPepperKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
using var hmacSvc = new VersionedCredentialHmacService(hmacOpts);
var issuedSvc = hmacSvc.IssueServiceCredential("svc_live");
var record = new ServiceCredentialRecord(
    CredentialId: "cred-1",
    PrincipalId: "svc-billing",
    KeyPrefix: issuedSvc.KeyPrefix,
    SecretHmacHex: issuedSvc.SecretHmacHex,
    PepperVersion: issuedSvc.PepperVersion,
    ExpiresAtUtc: DateTimeOffset.UtcNow.AddDays(30),
    GraceUntilUtc: null,
    IsRevoked: false,
    AllowedCidrs: ["198.51.100.0/24"],
    TenantId: "tenant-42",
    CompanyId: null,
    Scopes: ["billing:post"]);
var svcEval = new ServiceCredentialEvaluator(hmacSvc).Evaluate(issuedSvc.PlaintextCredential.AsSpan(), record, "198.51.100.12");

Console.WriteLine($"DualControlOk={firstUse.IsSuccess}, ReplayBlocked={replayUse.IsFailure}, ServiceCredOk={svcEval.IsSuccess}");
```

### Explanation
`MakerCheckerGrantValidator` HMAC-signs compact approval grants encoding approver, actor, company, target resource, payload digest, and expiration, and atomically marks consumed GrantIds in `IMakerCheckerReplayStore`. `ServiceCredentialEvaluator` combines HKDF-derived pepper verification with `IpAddressRange` CIDR validation.

### Best Practices
- Always pass target resource IDs and SHA-256 payload hashes into `IssueGrant` / `ValidateAsync` so an approved grant cannot be redirected to a different transaction.

### Common Pitfalls
- Issuing grants with `ApproverId == ActorId` fails closed immediately to preserve four-eyes separation of duties.

---

## Recipe 22: Versioned Secrets, Anti-Rollback Cutover & Native AOT Serialization

### Problem
Rotating master keys across stateless microservices requires anti-rollback cutover enforcement (`MinimumDecryptionKeyVersion`) and reflection-free JSON serialization under Native AOT.

### Solution
Configure `VersionedAesGcmSecretProtector`, enforce cutover via `SetMinimumDecryptionKeyVersion`, sanitize strings with `NullByteSanitizingStringJsonConverter`, and serialize envelopes with a source-generated `JsonSerializerContext`.

### Complete Code
```csharp
using System;
using System.Collections.Generic;
using System.Text.Json;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.AspNetCore.Serialization;
using EricksonLopez.Security.Secrets;

byte[] v1Master = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
byte[] v2Master = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

var opts = new VersionedSecretProtectorOptions { DefaultKeyPurpose = KeyPurpose.SecretProtection };
opts.AddMasterKeyFromBytes(1, v1Master);
using var protector = new VersionedAesGcmSecretProtector(opts);

var aad = AuthenticatedContext.ForTenant("tenant-42");
VersionedSecretEnvelope v1Envelope = protector.ProtectString("Sensitive-Config-Value", "cfg", aad).Value;

protector.RotateMasterKey(2, v2Master, purgeRetiredKeys: false);
protector.SetMinimumDecryptionKeyVersion(2);
var rollbackAttempt = protector.UnprotectString(v1Envelope.Ciphertext, "cfg", aad);

var jsonOpts = new JsonSerializerOptions
{
    Converters = { new NullByteSanitizingStringJsonConverter(NullByteHandling.Strip) },
};
Console.WriteLine($"AntiRollbackBlockedV1={rollbackAttempt.IsFailure}, ConverterConfigured={jsonOpts.Converters.Count == 1}");
```

### Explanation
`VersionedAesGcmSecretProtector` stamps envelopes with monotonic master key versions and rejects ciphertexts below `MinimumDecryptionKeyVersion` with `SecurityError.KeyVersionMismatch`. Pairing envelopes with `[JsonSerializable]` contexts and `NullByteSanitizingStringJsonConverter` guarantees zero reflection under Native AOT and removes embedded `\0` injection sequences.

### Best Practices
- Re-encrypt all persisted envelopes to `v2` before invoking `SetMinimumDecryptionKeyVersion(2)`.

### Common Pitfalls
- Applying external `[JsonSerializable(typeof(PasswordHash))]` directly fails `SYSLIB1220` in Native AOT contexts because `PasswordHash` and `OpaqueToken` use internal converters; serialize public metadata/envelopes (`VersionedSecretEnvelope`) instead.

---

## Recipe 23: Durable Fail-Closed PostgreSQL Revocation, DPoP & Generational Permission Caching

### Problem
Distributed API gateways must revoke compromised JWTs/principals durably in PostgreSQL, reject replayed RFC 9449 DPoP proofs, and invalidate L1/L2 permission snapshots atomically without failing open when caches or databases partition.

### Solution
Wire `AddZeroTrustPostgreSqlRevocationStore(...)`, `AddDPoPValidation()`, `AddFailClosedTokenDenyList()`, and `AddGenerationalPermissionCache<T>(...)`.

### Complete Code
```csharp
using System;
using EricksonLopez.Security.AspNetCore.Configuration;
using EricksonLopez.Security.AspNetCore.DPoP;
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

IConfiguration cfg = new ConfigurationBuilder().Build();
var services = new ServiceCollection();
services.AddDistributedMemoryCache();
services.AddDPoPValidation(o =>
{
    o.MaxProofAge = TimeSpan.FromMinutes(2);
    o.CanonicalScheme = "https";
    o.CanonicalHost = "api.ericksonlopez.dev";
});
services.AddFailClosedTokenDenyList();
services.AddZeroTrustPostgreSqlRevocationStore(o =>
{
    o.ConnectionString = cfg["ZeroTrust:PgConn"] ?? "Host=127.0.0.1;Port=5432;Database=security_zt;Timeout=2";
    o.SchemaName = "public";
    o.TableName = "token_revocations";
    o.CommandTimeoutSeconds = 2;
});

await using var provider = services.BuildServiceProvider();
var pgStore = provider.GetRequiredService<PostgreSqlTokenRevocationStore>();
var emptyCheck = await pgStore.IsTokenRevokedAsync(" ");
Console.WriteLine($"PostgreSQL fail-closed blank jti rejected: {emptyCheck.IsFailure}");
```

### Explanation
`PostgreSqlTokenRevocationStore` executes Native AOT-safe parameterized `NpgsqlDataSource` queries and returns `Result.Failure` on blank tokens or database faults so downstream `ZeroTrustAuthorizationHandler` never grants access during store outages. `GenerationalPermissionCache` combines sub-second L1 memory hits with epoch-versioned L2 invalidation.

### Best Practices
- Configure `CommandTimeoutSeconds` tightly (`1–3s`) and monitor `security.revocations` telemetry counters.

### Common Pitfalls
- Swallowing `Result.Failure` from `ITokenRevocationStore` converts fail-closed design back into fail-open vulnerability.

---

## Recipe 24: Fail-Closed CQRS Mediator Zero-Trust & Compile-Time Roslyn Analyzers

### Problem
CQRS handlers invoked over `EricksonLopez.Mediator` need uniform attribute enforcement (`[RequirePlane]`, `[RequireAal]`, `[RequirePermission]`), while developer IDEs/CI builds must catch secret leaks, weak hashes, non-constant comparisons, and undisposed `SecretBuffer` instances at compile time.

### Solution
Register `AddZeroTrustMediatorAuthorization(...)` alongside `EricksonLopez.Security.Analyzers` (`OutputItemType="Analyzer"`) in Release builds with `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.

### Complete Code
```csharp
using System;
using System.Collections.Generic;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Mediator;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddZeroTrustMediatorAuthorization(opts => opts.AllowBackgroundExecutionBypass = false);

// Declarative request contracts enforced by ZeroTrustAuthorizationBehavior<TRequest, TResponse>:
// [RequirePlane(SecurityPlane.Tenant)]
// [RequireAal(AuthenticationAssuranceLevel.Aal2)]
// [RequirePermission("ledger:post")]
// public sealed record PostLedgerEntryCommand(Guid TargetTenantId) : ITenantScopedRequest;
Console.WriteLine($"Mediator Zero-Trust services registered: {services.Count}");
```

### Explanation
`ZeroTrustAuthorizationBehavior<TRequest, TResponse>` inspects cached metadata per request type: combining `[AllowAnonymousRequest]` with any restrictive attribute immediately returns `Authorization.ConflictingPolicy` (SEC-109). Simultaneously, `EricksonLopez.Security.Analyzers` enforces `ELS0001` (ConstantTime), `ELS0002` (Dispose `SecretBuffer`), `ELS0003` (No hardcoded secrets), `ELS0004` (No weak KDF/PRNG), and `ELS0005` (Log `Redacted<T>` only) across every compilation unit.

### Best Practices
- Reference `EricksonLopez.Security.Analyzers` across every application and microservice `.csproj` with `TreatWarningsAsErrors=true`.
- Keep `[AllowAnonymousRequest]` isolated on dedicated public DTOs rather than mixing attributes.

### Common Pitfalls
- Annotating a single command with both `[AllowAnonymousRequest]` and `[RequirePermission(...)]` fails closed on every invocation by design.
