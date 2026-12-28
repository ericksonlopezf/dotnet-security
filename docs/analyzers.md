<!-- Copyright © Erickson Lopez. MIT License. -->

# Roslyn Analyzers Reference — EricksonLopez.Security.Analyzers

`EricksonLopez.Security.Analyzers` enforces cryptographic and memory-safety invariants at compile time across `.NET 10 LTS` consumers (`OutputItemType="Analyzer"`, `netstandard2.0`).

---

## Rule Summary

| Rule ID | Analyzer | Severity | Category | Summary |
|---|---|---|---|---|
| [`ELS0001`](#els0001) | `NonConstantTimeComparisonAnalyzer` | Warning | Security | Use constant-time comparison for security-sensitive byte spans and strings |
| [`ELS0002`](#els0002) | `UndisposedSecretBufferAnalyzer` | Warning | Security | Dispose `SecretBuffer` / `CryptographicKey` deterministically to scrub memory |
| [`ELS0003`](#els0003) | `HardcodedSecretAnalyzer` | Warning | Security | Do not embed hardcoded secrets, tokens, or cryptographic keys in source |
| [`ELS0004`](#els0004) | `InsecurePasswordAlgorithmAnalyzer` | Error | Security | Prohibit weak hash functions, unauthenticated ciphers, and non-CSPRNG randomness |
| [`ELS0005`](#els0005) | `LoggingRawSecretAnalyzer` | Error | Security | Wrap security-sensitive values in `Redacted<T>` before logging or tracing |

---

### ELS0001

- **Title:** Use constant-time comparison for security-sensitive values
- **Severity:** Warning
- **Category:** Security
- **Trigger:** Short-circuiting equality or comparison operators (`==`, `!=`, `.Equals`, `.SequenceEqual`, `.Compare`) on byte sequences or security-sensitive strings.
- **Remediation:** Use `CryptographicOperations.FixedTimeEquals(...)` for byte spans or `ConstantTimeComparer.Shared.FixedTimeEquals(...)` for strings.

---

### ELS0002

- **Title:** `SecretBuffer` must be disposed to zero sensitive memory
- **Severity:** Warning
- **Category:** Security
- **Trigger:** Constructing or receiving `SecretBuffer`, `ISecretBuffer`, or `CryptographicKey` without deterministic `using` / `Dispose()` lifetime management.
- **Remediation:** Scope buffers with `using var buffer = ...;` so `CryptographicOperations.ZeroMemory` executes deterministically.

---

### ELS0003

- **Title:** Hardcoded secret or key detected
- **Severity:** Warning
- **Category:** Security
- **Trigger:** Assigning literal secret/key material to security-sensitive variables, properties, or parameters.
- **Remediation:** Load secrets at runtime via `ISecretStore`, `ISecretResolver`, `IKeyStore`, environment variables, or cloud KMS/vault configuration.

---

### ELS0004

- **Title:** Insecure cryptographic or password algorithm used
- **Severity:** Error
- **Category:** Security
- **Trigger:** Usage of `MD5`, `SHA1`, `RIPEMD160`, `DES`, `TripleDES`, `RC2`, `Rijndael`, ECB/unauthenticated CBC modes, under-iterated PBKDF2, or `System.Random` / `Guid.NewGuid` for cryptographic entropy.
- **Remediation:** Use `Argon2idPasswordHasher` / `Pbkdf2PasswordHasher`, `AesGcm` / `ChaCha20Poly1305`, and `System.Security.Cryptography.RandomNumberGenerator`.

---

### ELS0005

- **Title:** Security-sensitive value passed to logger without `Redacted<T>`
- **Severity:** Error
- **Category:** Security
- **Trigger:** Passing unredacted passwords, API keys, tokens, or secrets into `ILogger`, `Console`, `Debug`/`Trace`, or telemetry span attributes.
- **Remediation:** Wrap sensitive values in `Redacted<T>` so only `"[REDACTED]"` is emitted to log sinks.
