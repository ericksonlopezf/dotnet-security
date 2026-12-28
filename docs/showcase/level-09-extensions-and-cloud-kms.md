# Level 09: Cloud KMS Adapters, PKCS#11 HSM, PostgreSQL & Ecosystem Extensions

> **Showcase Level**: Level 9  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level9_ExtensionsAndCloudKms.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level9_ExtensionsAndCloudKms.cs)  
> **Packages**: `Azure`, `Aws`, `HashiCorpVault`, `GoogleCloud`, `Cryptography.Pkcs11`, `ZeroTrust.PostgreSql`, `WebAuthn.Fido2.Mds3`, `Privacy.Hibp`

---

## 1. Configuration-Driven Cloud KMS & Vault Registration

All cloud adapter options are hydrated cleanly from `IConfiguration` via `ShowcaseConfig` (zero hardcoded credentials, compliant with `ELS0003`):
- **Azure Key Vault (`AddAzureKeyVaultSecurity`)**: Configures `AzureKeyVaultOptions` (`KeyWrapAlgorithm.RsaOaep256`, `LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral()`).
- **AWS KMS & Secrets Manager (`AddAwsSecurity`)**: Configures `AwsSecurityOptions`.
- **HashiCorp Vault Transit & KV v2 (`AddHashiCorpVaultSecurity`)**: Configures `HashiCorpVaultOptions` with ephemeral runtime token generation.
- **Google Cloud KMS (`AddGoogleCloudSecurity` & `AddGoogleCloudKmsKeyWrapping`)**: Configures `GoogleCloudSecurityOptions` and exercises offline deterministic `IKmsKeyWrappingProvider.WrapKeyAsync` / `UnwrapKeyAsync`.

---

## 2. Live In-Process PKCS#11 C-ABI HSM Execution (`InProcessPkcs11Harness`)

Uses `[UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]` cryptoki function exports wrapped by `Pkcs11NativeLibrary` to execute live `Pkcs11SessionManager.OpenSession`, `Login`, `Pkcs11DigitalSignatureEngine.Sign`/`Verify`, and `Pkcs11SessionRsa` signing/verification without an external daemon.

---

## 3. Fail-Closed PostgreSQL Revocation, FIDO2 MDS3 & HIBP

```csharp
using Microsoft.Extensions.DependencyInjection;
using EricksonLopez.Security.ZeroTrust.PostgreSql;

// Validates offline fail-closed contracts on PostgreSqlTokenRevocationStore:
// - Blank token/principal inputs rejected deterministically
// - Database unavailability returns Result.Failure (fail-closed)
var emptyRevoke = await pgStore.RevokeTokenAsync(" ", DateTimeOffset.UtcNow.AddMinutes(5));
var purgeFail = await pgStore.PurgeExpiredAsync();
```
Also configures `Mds3Options` (`DisallowedStatuses = [AuthenticatorStatus.Revoked]`) and `AddHaveIBeenPwned(...)`.
