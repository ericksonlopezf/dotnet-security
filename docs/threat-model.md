# Threat Model & Security Evaluation (STRIDE Analysis)

## 1. Scope & Trust Boundaries

`EricksonLopez.Security` protects sensitive application state, persistent tokens, and cryptographic material against adversaries with various levels of access:
- **Network Adversaries**: Eavesdropping, replay attacks, man-in-the-middle (MitM).
- **Compromised Persistence / Database Adversaries**: SQL injection dumps, raw storage volume snapshots.
- **Side-Channel Adversaries**: Remote and local timing analysis.
- **Log / APM Aggregation**: Unintentional leakage of credentials and tokens into observability pipelines.

---

## 2. STRIDE Threat Matrix

| STRIDE Category | Threat Scenario | Specific Mitigation in `EricksonLopez.Security` |
|---|---|---|
| **Spoofing** | Forged API keys or stolen bearer tokens replayed across endpoints. | Structured high-entropy API keys with keyed HMAC-SHA256 digest storage (`≥ 256-bit` pepper) and RFC 9449 `DPoPProofValidator` proof-of-possession binding. |
| **Tampering** | Ciphertext alteration or cross-tenant envelope manipulation. | **AES-256-GCM** / **ChaCha20-Poly1305** authenticated encryption with 128-bit authentication tags and Associated Data (AAD) tenant binding. |
| **Repudiation** | Key rotation or revocation actions untracked. | Domain event emission (`KeyRotatedEvent`, `KeyRevokedEvent`, `ApiKeyCreatedEvent`) with immutable timestamps and key identifiers. |
| **Information Disclosure** | Plaintext API keys or credentials leaked into application logs. | `Redacted<T>`, `Secret<T>`, and `OpaqueToken` unconditionally return `[REDACTED]` in `ToString()`, enforced at compile time by `ELS0005` (`Error`). |
| **Information Disclosure** | Timing side-channel attacks on tokens or password comparisons. | `CryptographicOperations.FixedTimeEquals` enforced across `ConstantTimeComparer`, `TimingSafeString`, and `ITokenHasher` (`ELS0001`). |
| **Denial of Service** | Unbounded PBKDF2/Argon2 iteration parameters or high-cardinality metric labels. | Constructor/parse cost bounds cap computational amplification, and `SecurityMeter` strips unbounded `security.key.version` labels from counters. |
| **Elevation of Privilege** | Replay of revoked API keys or cross-plane/cross-tenant mediator commands. | Explicit key/token revocation checks plus fail-closed `ZeroTrustAuthorizationBehavior` (`EricksonLopez.Security.Mediator`) enforcing plane, tenant, and permission isolation. |

---

## 3. Defense-in-Depth Mechanisms

1. **Memory Scrubbing**: `SecretBuffer` uses `CryptographicOperations.ZeroMemory` upon disposal to minimize RAM residency of sensitive key material.
2. **Native AOT Trimming Safety**: Zero runtime reflection ensures no code stripping vulnerabilities during ahead-of-time compilation.
3. **No Unauthenticated Encryption**: Legacy unauthenticated cipher modes (AES-CBC, ECB) are completely absent from the library.
