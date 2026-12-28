# Level 06: Fault Models, `SecurityError` Catalog & Tamper Resilience

> **Showcase Level**: Level 6  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level6_ErrorHandlingAndResilience.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level6_ErrorHandlingAndResilience.cs)  
> **Packages**: `EricksonLopez.Security.Abstractions`, `EricksonLopez.Security`, `EricksonLopez.Security.Cryptography`, `EricksonLopez.Security.Privacy.Hibp`

---

## 1. Demonstrated Resilience Contracts

1. **Authenticated Tamper Detection**: Bit-flipping sealed AEAD ciphertexts fails deterministically with `SecurityError.AuthenticationTagMismatch` without leaking plaintext fragments.
2. **Emergency Key Revocation**: `EmergencyRevokeAsync` immediately transitions compromised keys to `KeyStatus.Revoked` and blocks subsequent decryption (`SecurityError.KeyRevoked`).
3. **Constant-Time Verification**: `ConstantTimeComparer.Shared.FixedTimeEquals` prevents timing side channels across matching and tampered byte digests.
4. **Full `SecurityError` Catalog**: Covers `InvalidCiphertext`, `AuthenticationTagMismatch`, `EncryptionFailed`, `DecryptionFailed`, `InvalidKey`, `InvalidNonce`, `InvalidPassword`, `KeyNotFound`, `KeyRevoked`, `KeyExpired`, `KeyPurposeMismatch`, `InvalidToken`, `TokenExpired`, `TokenRevoked`, `SecurityPolicyViolation`, `SecretNotFound`, and `UnsupportedAlgorithm`.
5. **Have I Been Pwned (HIBP) Failure Policies**: Registers `AddHaveIBeenPwned(...)` with `HibpOptions.FailOpenOnServiceError = false` (default fail-closed behavior).
