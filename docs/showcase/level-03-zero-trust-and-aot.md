# Level 03: Real-World Production Scenarios

> **Showcase Level**: Level 3  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level3_RealWorldUseCases.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level3_RealWorldUseCases.cs)  
> **Packages**: `EricksonLopez.Security`, `EricksonLopez.Security.Abstractions`, `EricksonLopez.Security.Mfa`

---

## 1. Key Rotation, `ProtectedSecret` & Base64Url Envelopes

`Level 3` demonstrates key rotation across `KeyStatus.Active` -> `KeyStatus.Retired` without breaking historical decryption, disposable `ProtectedSecret` wrappers, and `AesGcmSecretProtector.ProtectToBase64Url` / `UnprotectFromBase64Url`.

---

## 2. Scoped API Keys, Versioned HMAC & Dual-Control Maker-Checker Grants

```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.Tokens;

var hmacOpts = new VersionedCredentialHmacOptions
{
    HkdfDomainPrefix = "ericksonlopez.showcase.hmac.v1",
    ActivePepperVersion = 1,
};
hmacOpts.AddPepperKeyFromEncoded(1, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
using var hmacService = new VersionedCredentialHmacService(hmacOpts);

var issued = hmacService.IssueServiceCredential("sk_live");
var evaluator = new ServiceCredentialEvaluator(hmacService);

var replayStore = new InMemoryMakerCheckerReplayStore();
using var mcValidator = new MakerCheckerGrantValidator(RandomNumberGenerator.GetBytes(32), TimeProvider.System, replayStore);
```

---

## 3. RSA Key Envelope Protection, MFA (TOTP/HOTP/Recovery) & Domain Guards

- **`RsaKeyEnvelopeProtector` + `RsaKeyRing`**: Generates KMS-wrapped RSA-2048 private keys bound with key-specific AAD, activates rotated keys with grace overlap windows, and scrubs exported `RSAParameters`.
- **MFA (`TotpService`, `Base32Encoding`, `RecoveryCodeGenerator`)**: Exercises SHA-256 TOTP (`VerifyCode` and `VerifyCodeAsync`), HOTP (`ComputeHotpCode`), `Base32Encoding.TryDecode` / `DecodeLenient`, and peppered recovery code verification (`VerifyRecoveryCode`, `TryConsumeRecoveryCode`, static `VerifyCode`).
- **PCI-DSS & Binary Media Guards (`PciDataGuard`, `BinaryImageInspector`)**: Synthesizes Luhn checks at runtime without literal PANs, inspects PNG/image magic headers, and guards against polyglot payload smuggling.
