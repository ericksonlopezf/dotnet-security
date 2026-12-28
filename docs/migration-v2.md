# Migrating `EricksonLopez.Security` from v1.0.0 to v2.0.0

This guide covers all 16 breaking changes (`BC-001` through `BC-016`), behavioral hardenings, and new capabilities introduced between published NuGet `1.0.0` (`5614cae`, `2026-09-24`) and `2.0.0` (`2026-12-28`).

---

## 1. Ecosystem Dependency, TFM & Native AOT Alignment (`BC-016`)

`EricksonLopez.Security` `2.0.0` upgrades core sibling contracts, standardizes on `.NET 10 LTS`, and aligns Native AOT compatibility flags:

| Aspect | v1.0.0 | v2.0.0 |
|---|---|---|
| `EricksonLopez.Result` | `3.0.0` | `4.0.0` (`PublicKeyToken=3e1904026f6597df`) |
| `EricksonLopez.Mediator` | `N/A` (new integration) | `3.0.0` (`PublicKeyToken=f3a287785b2818a1`) |
| Runtime Target Frameworks | `net8.0;net9.0;net10.0` | `net10.0` (`netstandard2.0` exclusively for `Analyzers`) |
| Compiler Governance | `LangVersion=latest`, `ImplicitUsings=enable` | `LangVersion=14.0`, `ImplicitUsings=disable`, `AnalysisLevel=10.0-recommended` |
| `Saml2`, `GoogleCloud`, `OpenTelemetry` | Inherited `IsAotCompatible=true` | Explicit `<IsAotCompatible>false</IsAotCompatible>` |

---

## 2. Cryptographic, API & Security Breaking Changes

### 2.1 Removal of `InjectedError` & `EnableDevelopmentInMemoryStub` in Cloud Adapters (`BC-001` / `ADR-045`)
Production cloud adapters (`EricksonLopez.Security.Azure`, `Aws`, `GoogleCloud`, `HashiCorpVault`) no longer expose `InjectedError`, `EnableDevelopmentInMemoryStub`, or silent `ConcurrentDictionary` simulation fallbacks.

```csharp
// Before (v1.0.0)
using Azure.Security.KeyVault.Secrets;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Azure;
using Microsoft.Extensions.Options;

var options = Options.Create(new AzureKeyVaultOptions { EnableDevelopmentInMemoryStub = true });
var store = new AzureKeyVaultKeyStore(options);
store.InjectedError = SecurityError.DecryptionFailed("Simulated fault");

// After (v2.0.0) — use EricksonLopez.Security.Testing doubles in unit tests
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Testing.Fakes;

var store = new FakeKeyStore
{
    InjectedError = SecurityError.DecryptionFailed("Simulated fault")
};
```

### 2.2 Mandatory 256-Bit Key in `HmacSha256TokenHasher` & Fail-Closed DI Registration (`BC-002`)
The parameterless `new HmacSha256TokenHasher()` constructor and unkeyed SHA-256 fallback were removed. `AddEricksonLopezSecurity(IServiceCollection)` was replaced by `AddEricksonLopezSecurity(IServiceCollection, byte[]? tokenPepperKey = null)`, and resolving `ITokenHasher` throws `InvalidOperationException` unless a 32-byte+ pepper key or active `IKeyRing` key (`KeyPurpose.TokenProtection` or `KeyPurpose.Encryption`) is configured.

```csharp
// Before (v1.0.0)
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

var hasher = new HmacSha256TokenHasher();
services.AddEricksonLopezSecurity();

// After (v2.0.0)
using System.Security.Cryptography;
using EricksonLopez.Security.Tokens;
using Microsoft.Extensions.DependencyInjection;

byte[] pepperKey = RandomNumberGenerator.GetBytes(32);
using var hasher = new HmacSha256TokenHasher(pepperKey);
services.AddEricksonLopezSecurity(tokenPepperKey: pepperKey);
```

### 2.3 SAML 2.0 `ProcessResponseAsync` Replacement & Strict Signature Policy (`BC-003`, `BC-004`)
- `ISaml2Service.ProcessResponseAsync(string, string?, CancellationToken)` was replaced by `ProcessSpInitiatedResponseAsync(string, Saml2RequestId, CancellationToken)` with strongly typed `Saml2RequestId` correlation and `ISaml2ReplayCache` replay enforcement (`ProcessIdpInitiatedResponseAsync` handles unsolicited assertions).
- `Saml2SignatureValidator` enforces a single `<ds:Signature>`, unique XML `NCName` `@ID` attributes, exact `#<ID>` reference URI matching, and Enveloped + C14N 1.0/1.1/Exclusive C14N transforms only.

```csharp
// Before (v1.0.0)
using EricksonLopez.Security.Saml2.Abstractions;

ISaml2Service saml2 = serviceProvider.GetRequiredService<ISaml2Service>();
var result = await saml2.ProcessResponseAsync(samlXml, expectedInResponseTo: "_req123");

// After (v2.0.0)
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.Models;

ISaml2Service saml2 = serviceProvider.GetRequiredService<ISaml2Service>();
var requestId = new Saml2RequestId("_req123");
var result = await saml2.ProcessSpInitiatedResponseAsync(samlXml, requestId);
```

### 2.4 Pure Native AOT `XmlDSig` & Removal of `AllowUntrustedEmbeddedCertificate` (`BC-005` / `ADR-054`)
`EricksonLopez.Security.Cryptography.XmlDSig` removes `System.Security.Cryptography.Xml` (`SignedXml`) in favor of `CanonicalXmlSerializer` + `XmlDigitalSignatureService` (`<IsAotCompatible>true</IsAotCompatible>`). `XmlVerificationOptions.AllowUntrustedEmbeddedCertificate` was removed and `RequireRootElementCoverage` defaults to `true`.

```csharp
// Before (v1.0.0)
using EricksonLopez.Security.Cryptography.XmlDSig;

var options = new XmlVerificationOptions { AllowUntrustedEmbeddedCertificate = true };

// After (v2.0.0)
using System.Security.Cryptography.X509Certificates;
using EricksonLopez.Security.Cryptography.XmlDSig;

var options = new XmlVerificationOptions
{
    RequireTrustedCertificate = true,
    CustomTrustAnchors = { trustedRootCertificate }
};
```

### 2.5 `AesGcmSecretProtector`, `HkdfAesGcmEncryptionEngine`, `CompositeSecretResolver` & `Argon2idPasswordHasher` (`BC-006`–`BC-009`)
- **`BC-006` (`AesGcmSecretProtector`)**: Enforces `KeyPurpose.SecretProtection` or `KeyPurpose.Encryption` on both protection and unprotection (`KeyPurposeMismatch` otherwise), binds `FormatVersion = 2` headers into AAD, and supports `SecretBuffer.Empty`.
- **`BC-007` (`HkdfAesGcmEncryptionEngine`)**: Replaced parameterless `.ctor()` with `.ctor(bool requireAssociatedData = false)` and added `StrictAad`.
- **`BC-008` (`CompositeSecretResolver`)**: Replaced 2-arg `.ctor` with 3-arg `.ctor(ISecretStore, EnvironmentSecretStore? = null, bool allowRawSecrets = false)` and rejects `raw:` references by default (`SecurityPolicyViolation`).
- **`BC-009` (`Argon2idPasswordHasher`)**: Switched from PBKDF2-HMAC-SHA512 substrate to RFC 9106 Argon2id (`Konscious.Security.Cryptography.Argon2`), implements `IDisposable`, and returns `PasswordVerificationResult.SuccessRehashNeeded` for legacy v1.0 `$argon2id$` hashes.

### 2.6 WebAuthn MDS3/Ceremony Hardening & SSRF IANA Blocklist (`BC-010`, `BC-011`)
- **`BC-010`**: `HttpMds3MetadataService` verifies JWS signatures and `x5c` chains; `WebAuthnCeremonyService` rejects `BackupState=1` when `BackupEligibility=0` and enforces `UserVerificationRequirement.Required`; all 5 attestation verifier classes replaced `.ctor()` with optional-dependency constructors.
- **`BC-011`**: `SafeDnsResolver` / `SsrfProtectionOptions.DefaultBlockedRanges` blocks the complete IANA Special-Purpose IPv4/IPv6 registry (including `100.64.0.0/10` CGNAT, NAT64, Teredo, 6to4) and ambiguous non-canonical IPv4 encodings. Add explicit CIDRs to `SsrfProtectionOptions.AllowedRanges` if internal CGNAT subnets are intentional.

### 2.7 Binary & ABI Changes (`BC-012`–`BC-014`)
- **`BC-012` (`EncryptedData`)**: Promoted from `public readonly record struct` to `public sealed record` to eliminate >32-byte struct copy amplification inside `Result<EncryptedData>` (`RESULT001`). Recompile assemblies and avoid `default(EncryptedData)`.
- **`BC-013` (`EricksonLopez.Security.Cryptography.Pkcs11`)**: `Pkcs11SessionManager.SessionId`, `CK_MECHANISM.mechanism`, and `CK_MECHANISM.ulParameterLen` changed from `uint` to native-width `System.Runtime.InteropServices.CULong`; `Pkcs11SessionManager.SyncLock` upgraded to `System.Threading.Lock`; `Pkcs11NativeLibrary.C_*` pointers changed from `public` to `internal`; `Pkcs11DigitalSignatureEngine` 2-arg `.ctor` replaced by 3-arg `.ctor(..., bool allowNumericHandleFallback = false)`.
- **`BC-014` (Trailing Optional Parameters & `IDisposable`)**: `KeyLifecycleManager`, `KeyRing`, `ApiKeyValidator`, `InMemoryTotpReplayStore`, `CertificateChainValidator`, `GoogleCloudKmsKeyStore`, and `GoogleCloudSecretManagerStore` replaced v1.0.0 constructors with trailing optional-parameter signatures (`TimeProvider?`, `IKeyRing?`, `string? expectedPrefix`, `ILogger<T>?`), and `ProtectedSecret` / `RecoveryCodeGenerator` now implement `IDisposable`. Recompile all consuming assemblies against `2.0.0`.

### 2.8 Roslyn Analyzers `ELS0001`–`ELS0005` (`BC-015`)
`EricksonLopez.Security.Analyzers` rewrote `ELS0001`–`ELS0005` on Roslyn's `IOperation` semantic model (detecting `using`-alias, collection-expression, UTF-8 `"..."u8`, Base64/Hex secret literals, `System.Random`, and ECB/CBC ciphers) and escalated `ELS0005` (`LoggingRawSecretAnalyzer`) default severity from `Warning` to `Error`. Wrap logged sensitive values in `Redacted<T>` or `Secret<T>`.

---

## 3. New Capabilities in v2.0.0

### 3.1 PKI OCSP, CRL Caching & RFC 3161 Timestamping (`EricksonLopez.Security.Pki` — `ADR-047`)
```csharp
using System;
using EricksonLopez.Security.Pki;

services.AddSecurityPki(options =>
{
    options.Ocsp.RequireNonce = true;
    options.Crl.ClockSkew = TimeSpan.FromMinutes(5);
});
```
Resolve `IOcspClient`, `ICrlCache`, `ITimeStampClient`, and `ICertificateChainValidator` from DI.

### 3.2 Durable PostgreSQL Token Revocation & ASP.NET Core Zero-Trust Enforcement (`ADR-052`)
Install `EricksonLopez.Security.ZeroTrust.PostgreSql` alongside `EricksonLopez.Security.AspNetCore`:
```csharp
using EricksonLopez.Security.ZeroTrust.PostgreSql;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

services.AddZeroTrustPostgreSqlRevocationStore(options =>
{
    options.ConnectionString = configuration.GetConnectionString("SecurityDb");
    options.TableName = "token_revocations";
});
```
Call `EnsureSchemaAsync()` during startup/migration and enforce routes via `ZeroTrustRequirement` and `ZeroTrustAuthorizationBehavior<TRequest, TResponse>` (`EricksonLopez.Security.Mediator`).
