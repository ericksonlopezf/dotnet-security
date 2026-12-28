# Level 00: Conceptual Foundations & Cryptographic Invariants

> **Showcase Level**: Level 0  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level0_Conceptual.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level0_Conceptual.cs)  
> **Packages**: `EricksonLopez.Security.Abstractions`, `EricksonLopez.Security.Cryptography`

---

## 1. Overview & Problem Statement

Building enterprise cryptographic systems requires defense-in-depth enforced at the type and compiler boundary:
- **No Unauthenticated Ciphers**: Exposes exclusively AEAD (**AES-256-GCM** and **ChaCha20-Poly1305**).
- **Zero Accidental Log Leakage (`ELS0005`)**: `Redacted<T>` formats as `[REDACTED]` in logs, traces, and `ToString()`.
- **Timing Side-Channel Resistance (`ELS0001`)**: Equality over secrets runs via `ConstantTimeComparer` (`CryptographicOperations.FixedTimeEquals`).
- **Native AOT & Span-First Execution**: Zero runtime reflection across 19 runtime assemblies plus `netstandard2.0` Roslyn analyzers (`EricksonLopez.Security.Analyzers`).

---

## 2. Demonstrated Invariants (`Level0_Conceptual.cs`)

```csharp
using System;
using System.Security.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Randomness;

var sampleText = "Demo-PII-" + CryptographicRandom.Shared.GetHexString(8);
var sensitivePii = new Redacted<string>(sampleText);
Console.WriteLine($"Redacted<T>.ToString(): '{sensitivePii}'");

if (!ConstantTimeComparer.Equals(sensitivePii.UnsafeValue, sampleText))
{
    throw new InvalidOperationException("Redacted<T> authorized boundary check failed.");
}

var nonce = new Nonce(RandomNumberGenerator.GetBytes(12));
var salt = new Salt(RandomNumberGenerator.GetBytes(16));
var securityStamp = SecurityStamp.New();
Console.WriteLine($"Nonce={new Redacted<Nonce>(nonce)}, Salt={new Redacted<Salt>(salt)}, Stamp={securityStamp.Value}");
```

---

## 3. Architecture Comparison Matrix

| Capability | Standard DataProtection | Third-Party Crypto Wrappers | EricksonLopez.Security |
|---|---|---|---|
| **Cipher Policy** | Configurable (defaults may use CBC+HMAC) | Variable | **Strict AEAD Only (`AES-256-GCM` / `ChaCha20-Poly1305` / `HKDF-AES-GCM`)** |
| **Key Lifecycle** | XML key store auto-rotation | Manual | **Explicit State Machine (`Active` -> `Retired` -> `Revoked` -> `Destroyed`)** |
| **Memory Scrubbing** | Relies on GC | Variable | **Deterministic `CryptographicOperations.ZeroMemory` (`SecretBuffer` + `ELS0002`)** |
| **Native AOT Trimming** | Partial | Reflection-heavy | **19 Runtime Assemblies Verified via `AotSmokeTest`** |
| **Error Handling** | Exception-driven | Exception-driven | **Functional `Result` / `Result<T>` with `SecurityError`** |
