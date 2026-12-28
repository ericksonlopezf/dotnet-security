# Level 07: Scalability, Concurrency & Zero-Allocation Primitives

> **Showcase Level**: Level 7  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level7_ScalabilityAndPerformance.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level7_ScalabilityAndPerformance.cs)  
> **Packages**: `EricksonLopez.Security`, `EricksonLopez.Security.Abstractions`, `EricksonLopez.Security.Cryptography`

---

## 1. High-Throughput & Concurrency Contracts

1. **Zero-Allocation Span AEAD Encryption**: Benchmarks synchronous `AesGcmEncryptionEngine.Shared.Encrypt` / `Decrypt` into caller-provided `Span<byte>` buffers (`stackalloc`) measuring heap delta via `GC.GetAllocatedBytesForCurrentThread()`.
2. **In-Place `CryptographicOperations.ZeroMemory` Scrubbing**: Verifies deterministic zeroing of sensitive temporary spans after execution.
3. **Concurrency-Gated Password Hashing (`BoundedPasswordHasher`)**: Guards memory-hard password hashes with bounded concurrency (`AvailableSlots`, `HashPasswordAsync`, `VerifyPasswordAsync`, `AddBoundedArgon2PasswordHasher`).
4. **Single-Flight Auth Refresh (`ConcurrentTokenRefreshHttpHandler`)**: Coalesces concurrent outbound HTTP bearer token refreshes under stampede conditions.
5. **Native BCL Telemetry (`SecurityActivitySource` & `SecurityMeter`)**: Emits metrics captured live via `System.Diagnostics.Metrics.MeterListener`.
6. **Keyed Token Digests (`HmacSha256TokenHasher`)**: Constant-time verification of opaque bearer digests without storing plaintext tokens.
