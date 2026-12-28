# Level 08: Customization, Seam Replacement & Testing Utilities

> **Showcase Level**: Level 8  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level8_CustomizationAndExtensibility.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level8_CustomizationAndExtensibility.cs)  
> **Packages**: `EricksonLopez.Security`, `EricksonLopez.Security.Abstractions`, `EricksonLopez.Security.ZeroTrust`, `EricksonLopez.Security.AspNetCore`, `EricksonLopez.Security.Testing`

---

## 1. Seam Replacement Implementations

`Level 8` provides full compilable custom implementations registered directly in `ServiceCollection`:
- `CustomAuditedKeyStore : IKeyStore`
- `CustomAuditedKmsWrappingProvider : IKmsKeyWrappingProvider, IDisposable`
- `CustomMakerCheckerReplayStore : IMakerCheckerReplayStore`
- `CustomDPoPReplayBackend : IDistributedDPoPReplayBackend`
- `CustomInMemoryTokenRevocationStore : ITokenRevocationStore`
- `CustomHmacSignatureEngine : IDigitalSignatureEngine` (using ephemeral `RandomNumberGenerator.GetBytes(32)` + `CryptographicOperations.FixedTimeEquals`)

---

## 2. Extensibility, Password Migration, Identity Bridge & Test Doubles

- **Custom ABAC Policies**: Authoring `AbacRule.PermitIf` + `AbacCombiningAlgorithm.DenyOverrides` evaluated via `IAbacPolicyEngine`.
- **Multi-Algorithm Migration**: `CompositePasswordHasher`, `Argon2idPasswordHasher`, `LegacyPbkdf2PasswordHasher`, and `IdentityPasswordHasherBridge<object>`.
- **Secret Resolvers & API Key Store**: `EnvironmentSecretStore`, `CompositeSecretResolver`, and `InMemoryApiKeyStore` CRUD + revocation lifecycle.
- **`EricksonLopez.Security.Testing`**: Full verification of `FakePasswordHasher`, `FakeSecretProtector` (including `InjectedError`), `FakeSecretStore`, `FakeKeyStore`, `DeterministicRandomNumberGenerator`, `TestHttpMessageHandler`, and `FakeLogger<T>`.
