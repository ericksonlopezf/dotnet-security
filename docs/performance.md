# Performance & Memory Allocation Engineering

## 1. Zero-Allocation Design Principles

High-throughput enterprise services execute millions of cryptographic operations per second. GC allocations in cryptographic pipelines degrade application latency and throughput.

`EricksonLopez.Security` adheres to strict allocation rules:
1. **Span-First Core**: All core cryptographic methods provide `ReadOnlySpan<byte>` and `Span<byte>` overloads with zero heap allocations (`0 B Allocated`).
2. **`stackalloc` for Short Buffers**: Hashes, nonces (12 bytes), and tags (16 bytes) reside strictly on the execution stack.
3. **Memory Pooling with Zeroing**: Buffers exceeding stack thresholds utilize `ArrayPool<byte>.Shared` with mandatory `CryptographicOperations.ZeroMemory` before return.

---

## 2. Benchmark Profiles (BenchmarkDotNet)

> [!NOTE]
> **Reproducibility & Reference Environment**: Benchmark profiles represent reference measurements executed via BenchmarkDotNet on .NET 10 (Release build, x64 architecture with AES-NI and AVX2 hardware acceleration). To run and reproduce these benchmarks in your environment:
> ```bash
> dotnet run -c Release --project benchmarks/EricksonLopez.Security.Benchmarks
> ```

### 2.1 Measured BenchmarkDotNet Report (`.NET 10.0.12`, `BenchmarkDotNet v0.15.8`)

Measured directly in [`BenchmarkDotNet.Artifacts/results/EricksonLopez.Security.Benchmarks.SecurityBenchmarks-report-github.md`](../BenchmarkDotNet.Artifacts/results/EricksonLopez.Security.Benchmarks.SecurityBenchmarks-report-github.md) on **AMD Ryzen 7 9800X3D 4.70GHz (8 cores), Windows 11, .NET 10.0.12 (X64 RyuJIT x86-64-v4)**:

| Benchmark Method | Mean Latency | Error | StdDev | Allocated Memory |
|---|---:|---:|---:|---:|
| **`SecurityEnvelope Serialize (Span, Zero-Alloc)`** | **17.50 ns** | 0.519 ns | 0.135 ns | **0 B** |
| **`SecurityEnvelope Deserialize (Span)`** | **35.71 ns** | 0.928 ns | 0.241 ns | **472 B** |
| **`ConstantTime FixedTimeEquals (32 bytes)`** | **89.38 ns** | 5.646 ns | 1.466 ns | **0 B** |
| **`Token Generation (URL-Safe 32 bytes)`** | **122.31 ns** | 3.308 ns | 0.859 ns | **388 B** |
| **`Token Hash (SHA-256)`** | **144.28 ns** | 6.155 ns | 1.599 ns | **184 B** |
| **`SecretBuffer Allocate & Dispose (ZeroMemory)`** | **37.33 ns** | 0.712 ns | 0.185 ns | **32 B** |

### 2.2 CI Regression Gate Baselines (`benchmarks/results/baseline.json`)

Thresholds enforced in CI by `scripts/verify-benchmark-gate.ps1` against [`benchmarks/results/baseline.json`](../benchmarks/results/baseline.json) (.NET 10.0 Release build, x64 RyuJIT, AES-NI / AVX2 hardware acceleration):

| Benchmark Method | Baseline Mean Latency | Allocated Memory | Zero-Alloc Gate |
|---|---:|---:|:---:|
| **`AesGcm_Encrypt_Span`** (64 B, Span) | **1,139.57 ns** | **0 B** | ✅ Required |
| **`AesGcm_Decrypt_Span`** (64 B, Span) | **1,009.78 ns** | **0 B** | ✅ Required |
| **`ChaCha20_Encrypt_Span`** (64 B, Span) | **1,250.00 ns** | **0 B** | ✅ Required |
| **`ChaCha20_Decrypt_Span`** (64 B, Span) | **1,100.00 ns** | **0 B** | ✅ Required |
| **`Envelope_Serialize_Span`** (Binary Wire Format) | **57.98 ns** | **0 B** | ✅ Required |
| **`Envelope_Deserialize`** (Heap `SecurityEnvelope`) | **195.00 ns** | **360 B** | — |
| **`ConstantTime_Compare`** (32 bytes) | **215.13 ns** | **0 B** | ✅ Required |
| **`Token_Generate`** (32 bytes URL-Safe) | **276.79 ns** | **388 B** | — |
| **`Token_Hash`** (Keyed HMAC-SHA256, 256-bit key) | **386.29 ns** | **184 B** | — |
| **`SecretBuffer_RentAndScrub`** | **82.64 ns** | **32 B** | — |
| **`Pbkdf2_HashPassword`** (10k micro-bench iters)* | **6.88 ms** | **539 B** | — |
| **`Pbkdf2_HashPassword_Production`** (210k OWASP iters) | **146.50 ms** | **6,048 B** | — |

> *\*Note on Allocation & Benchmark Profiles*: Section 2.1 reflects the current `.NET 10.0.12` Ryzen 7 9800X3D BenchmarkDotNet run (`472 B` for `SecurityEnvelope Deserialize (Span)`), whereas Section 2.2 reflects the historical CI regression ceiling in `benchmarks/results/baseline.json` (`360 B` for `Envelope_Deserialize` under an earlier envelope fixture).
>
> *\*Note on PBKDF2 Benchmark Profile*: The 10,000-iteration profile isolates framework overhead for fast regression gating. In production, `Pbkdf2PasswordHasher` defaults to 210,000 iterations (`Pbkdf2_HashPassword_Production`) per NIST SP 800-63B / OWASP recommendations to prevent offline GPU-assisted brute-force attacks.

---

## 3. Allocation Comparison Matrix

```text
[AES-256-GCM Encryption]
Standard .NET Stream/CryptoStream :  ~1,420 B / op (Multiple allocations, GC Gen0 pressure)
EricksonLopez.Security Span Engine:       0 B / op (Zero Allocations, 100% Stack/Hardware)
```
