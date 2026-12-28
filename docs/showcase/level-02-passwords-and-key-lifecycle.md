# Level 02: Complete Configuration, Envelopes, Policies & Native AOT

> **Showcase Level**: Level 2  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level2_FullConfiguration.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level2_FullConfiguration.cs)  
> **Packages**: `EricksonLopez.Security`, `EricksonLopez.Security.Abstractions`, `EricksonLopez.Security.Cryptography`, `EricksonLopez.Security.AspNetCore`

---

## 1. Policies, Value Objects & Enumerations

`Level 2` validates enterprise configuration models (`PasswordPolicy`, `KeyRotationPolicy`, `ApiKeyPolicy`, `TokenPolicy`), domain value objects (`KeyIdentifier`, `Nonce`, `Salt`, `SecurityStamp`, `PasswordHash`, `Fingerprint`), wire-format codecs (`SecurityPlane`, `AuthenticationAssuranceLevel`), and `ApiKey` CIDR enforcement (`AllowedCidrs`).

---

## 2. Direct AEAD Engines, Blind Indexing & Versioned Secrets

```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Cryptography.Encryption;
using EricksonLopez.Security.Secrets;

byte[] material = RandomNumberGenerator.GetBytes(32);
byte[] plaintext = "Payload requiring AEAD authenticated encryption."u8.ToArray();
byte[] aad = "TenantId=org_acme_corp_01"u8.ToArray();

var aesEnc = AesGcmEncryptionEngine.Shared.Encrypt(plaintext, material, aad).Value;
AesGcmEncryptionEngine.PurgeCurrentThreadCache();

var chachaEnc = ChaCha20Poly1305EncryptionEngine.Shared.Encrypt(plaintext, material, aad).Value;
ChaCha20Poly1305EncryptionEngine.PurgeCurrentThreadCache();

// VersionedAesGcmSecretProtector with anti-rollback enforcement
var vOpts = new VersionedSecretProtectorOptions();
vOpts.AddMasterKeyFromBytes(1, RandomNumberGenerator.GetBytes(32));
using var vProtector = new VersionedAesGcmSecretProtector(vOpts);

var aadCtx = AuthenticatedContext.ForPurpose("showcase", "pii", ("tenant", "t-42"));
var env1 = vProtector.Protect(plaintext, "pii", aadCtx).Value;
vProtector.RotateMasterKey(2, RandomNumberGenerator.GetBytes(32), purgeRetiredKeys: false);
vProtector.SetMinimumDecryptionKeyVersion(2);
bool antiRollbackRejectedV1 = vProtector.Unprotect(env1.Ciphertext, "pii", aadCtx).IsFailure;
```

---

## 3. Native AOT Serialization (`SecurityShowcaseJsonContext`) & Memory Hygiene

- `SecretBuffer.CreateRandom`, `SecretBuffer.FromUtf8`, `SecretBuffer.GetWritableSpan()`, and `TimingSafeString` guarantee deterministic memory scrubbing (`ELS0002`).
- `SecurityShowcaseJsonContext` (`[JsonSerializable]`) + `NullByteSanitizingStringJsonConverter` execute reflection-free Native AOT JSON round-trips.
- `CryptographicRandom.Shared`, `ConstantTimeComparer.Shared`, `ISimplePasswordHasher`, and `ISecretProtector` AAD binding (`AuthenticatedContext.FromBytes` / `ForTenant`) are verified end-to-end.
