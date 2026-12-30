# EricksonLopez.Security

Cryptographic and perimeter security library suite for .NET 10 LTS. Native AOT-first AEAD cryptography, multi-version key lifecycle, Passkeys (WebAuthn/FIDO2), SAML 2.0, RFC 9106 Argon2id, SSRF perimeter defense, and Zero Trust (ABAC) authorization.

[![CI](https://img.shields.io/github/actions/workflow/status/ericksonlopezf/dotnet-security/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/ericksonlopezf/dotnet-security/actions)
[![Coverage](https://img.shields.io/codecov/c/github/ericksonlopezf/dotnet-security?style=for-the-badge&logo=codecov&logoColor=white)](https://codecov.io/gh/ericksonlopezf/dotnet-security)
[![Quality Gate](https://img.shields.io/sonar/quality_gate/ericksonlopezf_dotnet-security?server=https%3A%2F%2Fsonarcloud.io&style=for-the-badge&logo=sonarcloud&logoColor=white)](https://sonarcloud.io/summary/new_code?id=ericksonlopezf_dotnet-security)
[![Mutation Score](https://img.shields.io/badge/Mutation_Score-%E2%89%A595%25-brightgreen?style=for-the-badge&logo=stryker&logoColor=white)](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/testing.md)
[![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security?style=for-the-badge&logo=nuget&logoColor=white&color=512BD4)](https://www.nuget.org/packages/EricksonLopez.Security)
[![NuGet Downloads](https://img.shields.io/nuget/dt/EricksonLopez.Security?style=for-the-badge&logo=nuget&logoColor=white&color=004880)](https://www.nuget.org/packages/EricksonLopez.Security)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://github.com/ericksonlopezf/dotnet-security/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET_10_LTS-512BD4?style=for-the-badge&logo=dotnet&logoColor=white)](https://dotnet.microsoft.com)
[![NativeAOT](https://img.shields.io/badge/NativeAOT-Compatible-brightgreen?style=for-the-badge)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot)

---

`EricksonLopez.Security` is a cryptographic and perimeter security library suite targeting **.NET 10.0 LTS**. It eliminates systemic vulnerability classes—such as padding oracle attacks, insecure cipher modes (CBC, ECB), variable-time side-channel leaks, hardcoded credentials, and sensitive memory exposure—by making secure cryptographic practices the default, zero-friction path. Built on a strict Native AOT foundation with zero runtime reflection in core modules, span-first memory pipelines, five dedicated Roslyn diagnostic analyzers, and functional error handling via `EricksonLopez.Result`, it delivers sub-microsecond latency and **0 B heap allocations** on primary cryptographic operations.

> - **Core & Cryptography**: Production engines across **23 modular packages** with zero-allocation span pipelines and Native AOT verification across all **19 AOT-compatible runtime assemblies** (including pure Native AOT `XmlDSig` per ecosystem `ADR-054`, RFC 6960/5280/3161 PKI OCSP/CRL/TSA per ecosystem `ADR-047`, and PostgreSQL `ZeroTrust.PostgreSql` per ecosystem `ADR-052`; repository-scoped decisions live in [`docs/adr/`](https://github.com/ericksonlopezf/dotnet-security/tree/main/docs/adr) `adr-001..adr-031`).
> - **Cloud Adapters (AWS, Azure, HashiCorp Vault, Google Cloud)**: Production satellite packages providing live cloud SDK and HTTP API integrations (`Azure.Security.KeyVault.*`, `AWSSDK.*`, `Google.Cloud.*`, HashiCorp Vault Transit & KV v2 REST API) with KMS/Transit envelope key wrapping, paired with dedicated offline test doubles in `EricksonLopez.Security.Testing` (`FakeKeyStore`, `FakeSecretProtector`, `FakeSecretStore`) for local unit testing ([ADR-011](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-011-azure-key-vault-integration.md), [ADR-012](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-012-aws-kms-and-secrets-manager-integration.md), [ADR-013](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-013-hashicorp-vault-transit-and-kv-integration.md)).
> - **Password Hashing & HKDF Envelope Status**: Documented per [ADR-025](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-025-hkdf-enhanced-encryption-engine-pqc-roadmap.md), [ADR-030](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-030-explicit-legacy-pbkdf2-password-hasher-format-segregation.md), and [ADR-031](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-031-konscious-argon2id-rfc9106-adoption.md). `Pbkdf2PasswordHasher` (`210,000` default SHA-512 iterations) is the default primary hasher, `Argon2idPasswordHasher` implements genuine memory-hard RFC 9106 Argon2id (64 MiB RAM, 3 iterations, 4 lanes via `Konscious.Security.Cryptography.Argon2`), `LegacyPbkdf2PasswordHasher` segregates `$legacy-pbkdf2$` migrations, and `HkdfAesGcmEncryptionEngine` implements classical per-message HKDF-SHA256/512 + AES-256-GCM key derivation (not post-quantum ML-KEM).

---

## Table of Contents

- [What Problem It Solves](#-what-problem-it-solves)
- [Key Features](#-key-features)
- [Ecosystem](#-ecosystem)
- [Documentation](#-documentation)
  - [Interactive Showcase (Levels 00 to 11)](#-step-by-step-interactive-showcase-levels-00-to-11)
  - [Technical Reference & Architecture Guides](#-technical-reference--architecture-guides)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Core Use Cases](#-core-use-cases)
- [Configuration & Integrations](#-configuration--integrations)
  - [ASP.NET Core & Security Headers](#aspnet-core--security-headers)
  - [Token Security & Scoped API Keys](#token-security--scoped-api-keys)
  - [OpenTelemetry Tracing & Metrics](#opentelemetry-tracing--metrics)
  - [Multi-Cloud Key & Secret Storage Adapters](#multi-cloud-key--secret-storage-adapters)
  - [Zero Trust Mediator Authorization Pipeline](#zero-trust-mediator-authorization-pipeline)
  - [Roslyn Diagnostic Analyzers](#roslyn-diagnostic-analyzers)
- [Testing & Quality](#-testing--quality)
- [Performance Benchmarks](#-performance-benchmarks)
- [Compatibility & Technical Matrix](#-compatibility--technical-matrix)
- [Architecture & Design Principles](#-architecture--design-principles)
  - [Architectural Boundaries & Non-Goals](#architectural-boundaries--non-goals)
- [Best Practices & Anti-Patterns](#-best-practices--anti-patterns)
- [Troubleshooting & Common Pitfalls](#-troubleshooting--common-pitfalls)
- [Part of the EricksonLopez Ecosystem](#-part-of-the-ericksonlopez-ecosystem)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🎯 What Problem It Solves

### The Traditional Pains and Security Anti-Patterns

1. **Insecure Cryptographic Defaults & Padding Oracles**: Legacy .NET codebases frequently rely on `AesManaged` or `RijndaelManaged` with Cipher Block Chaining (CBC) or Electronic Codebook (ECB) modes. Without message authentication codes (MAC), ciphertext is vulnerable to padding oracle attacks (POODLE, Lucky13) and silent bit-flipping manipulation.
2. **Fragile Key Lifecycle & Breaking Legacy Decryption**: Teams often encrypt data with static connection strings or hardcoded symmetric keys. When security policies mandate key rotation, updating the key invalidates historical records, resulting in production outages or complex manual migration scripts.
3. **Remote Side-Channel Timing Attacks**: Using standard equality operators (`==`, `string.Equals()`, `SequenceEqual()`) to validate passwords, HMAC signatures, or bearer tokens leaks byte-level timing differences, enabling attackers to reconstruct secrets remotely.
4. **Sensitive Memory Leaks & Log Poisoning**: Sensitive keys, bearer tokens, and passwords stored in managed `string` objects remain indefinitely on the GC heap. Furthermore, structured loggers routinely serialize DTOs containing plaintext credentials into central logging sinks.
5. **Excessive Heap Allocation Overhead**: Traditional stream-based encryption wrappers (`CryptoStream`) allocate intermediate byte arrays, buffers, and objects on every invocation, triggering Garbage Collection (GC) pauses that degrade throughput in high-volume microservices.

### How EricksonLopez.Security Solves This

- **Sole Authenticated Encryption (AEAD)**: Exclusively implements **AES-256-GCM** (NIST SP 800-38D) and **ChaCha20-Poly1305** (RFC 8439). Corrupted or manipulated ciphertext is rejected at the hardware layer before decryption.
- **Automated Multi-Version Key Lifecycle**: Manages keys across an explicit state machine (`Active` $\rightarrow$ `Retired` $\rightarrow$ `Revoked` $\rightarrow$ `Destroyed`). New data is encrypted with the active version, while historical records continue to decrypt using retired keys.
- **Constant-Time Operations Everywhere**: Enforces `CryptographicOperations.FixedTimeEquals` across all comparison routines, preventing timing side-channel leaks.
- **Deterministic Memory Scrubbing & Redaction**: Wraps sensitive keys in `SecretBuffer`, scrubbing buffers with `CryptographicOperations.ZeroMemory` upon `Dispose()`. Types like `Redacted<T>`, `Secret<T>`, and `OpaqueToken` ensure credentials render as `[REDACTED]` in logs.
- **0 B Heap Allocation Span Pipelines**: Core symmetric encryption, token hashing, and secret protection provide `ReadOnlySpan<byte>` overloads utilizing `stackalloc` and `ArrayPool<byte>.Shared` to eliminate GC allocations.

---

## ⚡ Key Features

- ⚡ **Zero Heap Allocations**: Core AES-256-GCM and ChaCha20-Poly1305 span pipelines achieve **0 B allocated** on execution paths.
- 🚀 **Native AOT & Trimming First**: Engineered without runtime reflection or dynamic IL code generation; verified via automated Native AOT smoke testing.
- 🔑 **Multi-Version Key Lifecycle**: Automatic key rotation policies, versioned binary security envelopes, and instant key revocation.
- 🛡️ **Side-Channel Timing Resistance**: Strict constant-time comparisons across all token, password, and signature authenticators.
- 🔒 **Zero Trust ABAC Policy Engine**: NIST SP 800-162 and XACML compliant multidimensional attribute-based access control with Deny-Overrides.
- 🌐 **SSRF Defense & Perimeter Hardening**: Socket-level `SafeSocketsHttpHandler` blocking loopback, link-local, and RFC 1918 cloud metadata exfiltration.
- 🪪 **Passkeys WebAuthn Level 3 & SAML 2.0**: FIDO2 ceremony orchestration with MDS3 metadata caching and enterprise SAML 2.0 with anti-XML Signature Wrapping (XSW) defenses.
- 🔍 **Compile-Time Roslyn Analyzers**: Five diagnostic analyzers (`ELS0001`–`ELS0005`) that enforce constant-time checks, buffer disposal, and log redaction during build.
- 📊 **Native Observability**: BCL-native `ActivitySource` and `Meter` built directly into core modules with zero external SDK overhead.
- 🧱 **Functional Error Handling**: Direct integration with `EricksonLopez.Result` returning typed `SecurityError` codes instead of throwing control-flow exceptions.

---

## 📦 Ecosystem

The ecosystem is partitioned into 23 modular, specialized NuGet packages:

| Package | Version | Description |
|---|:---:|---|
| [`EricksonLopez.Security.Abstractions`](https://www.nuget.org/packages/EricksonLopez.Security.Abstractions) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Abstractions?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Abstractions) | Core domain primitives, value objects, error catalog, policies, and contracts. |
| [`EricksonLopez.Security`](https://www.nuget.org/packages/EricksonLopez.Security) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security) | Central engine: AEAD envelopes, key management, passwords, tokens, and secrets. |
| [`EricksonLopez.Security.Cryptography`](https://www.nuget.org/packages/EricksonLopez.Security.Cryptography) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Cryptography?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Cryptography) | Direct cryptographic engines, blind indexing, constant-time primitives, and key derivation. |
| [`EricksonLopez.Security.AspNetCore`](https://www.nuget.org/packages/EricksonLopez.Security.AspNetCore) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.AspNetCore?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.AspNetCore) | Security headers middleware, RFC 9449 DPoP validation, API key authentication, and Identity bridge. |
| [`EricksonLopez.Security.Mediator`](https://www.nuget.org/packages/EricksonLopez.Security.Mediator) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Mediator?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Mediator) | Zero Trust authorization pipeline behavior enforcing plane, tenant, and permission attributes. |
| [`EricksonLopez.Security.Network`](https://www.nuget.org/packages/EricksonLopez.Security.Network) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Network?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Network) | SSRF defense, CIDR range validation, tenant IP access evaluation, and `SafeSocketsHttpHandler`. |
| [`EricksonLopez.Security.Mfa`](https://www.nuget.org/packages/EricksonLopez.Security.Mfa) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Mfa?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Mfa) | RFC 6238 TOTP, HOTP, recovery code engine, and otpauth URI generator. |
| [`EricksonLopez.Security.ZeroTrust`](https://www.nuget.org/packages/EricksonLopez.Security.ZeroTrust) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.ZeroTrust?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.ZeroTrust) | NIST SP 800-162 / XACML Attribute-Based Access Control (ABAC) engine and `ITokenRevocationStore` contract. |
| [`EricksonLopez.Security.ZeroTrust.PostgreSql`](https://www.nuget.org/packages/EricksonLopez.Security.ZeroTrust.PostgreSql) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.ZeroTrust.PostgreSql?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.ZeroTrust.PostgreSql) | Fail-closed PostgreSQL durable token & principal revocation store (`token_revocations` + TTL index). |
| [`EricksonLopez.Security.WebAuthn.Fido2`](https://www.nuget.org/packages/EricksonLopez.Security.WebAuthn.Fido2) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.WebAuthn.Fido2?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.WebAuthn.Fido2) | WebAuthn Level 3 Passkeys registration, ceremony authentication, and attestation. |
| [`EricksonLopez.Security.WebAuthn.Fido2.Mds3`](https://www.nuget.org/packages/EricksonLopez.Security.WebAuthn.Fido2.Mds3) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.WebAuthn.Fido2.Mds3?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.WebAuthn.Fido2.Mds3) | FIDO Alliance Metadata Service v3 client and JWS BLOB validator. |
| [`EricksonLopez.Security.Saml2`](https://www.nuget.org/packages/EricksonLopez.Security.Saml2) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Saml2?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Saml2) | SAML 2.0 Service Provider with anti-XSW validation, SLO, and metadata generation. |
| [`EricksonLopez.Security.Pki`](https://www.nuget.org/packages/EricksonLopez.Security.Pki) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Pki?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Pki) | X.509 certificate chain validation, custom trust anchors, and CRL/OCSP checking. |
| [`EricksonLopez.Security.Privacy.Hibp`](https://www.nuget.org/packages/EricksonLopez.Security.Privacy.Hibp) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Privacy.Hibp?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Privacy.Hibp) | Have I Been Pwned k-anonymity breach detection client. |
| [`EricksonLopez.Security.Cryptography.XmlDSig`](https://www.nuget.org/packages/EricksonLopez.Security.Cryptography.XmlDSig) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Cryptography.XmlDSig?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Cryptography.XmlDSig) | W3C XML Digital Signatures (RFC 3275) enveloped/enveloping/detached signing. |
| [`EricksonLopez.Security.Cryptography.Pkcs11`](https://www.nuget.org/packages/EricksonLopez.Security.Cryptography.Pkcs11) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Cryptography.Pkcs11?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Cryptography.Pkcs11) | Hardware Security Module (HSM) and smartcard adapter via PKCS#11 (Cryptoki). |
| [`EricksonLopez.Security.Azure`](https://www.nuget.org/packages/EricksonLopez.Security.Azure) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Azure?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Azure) | Azure Key Vault Keys (envelope key wrapping) and Secrets Store SDK adapter. |
| [`EricksonLopez.Security.Aws`](https://www.nuget.org/packages/EricksonLopez.Security.Aws) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Aws?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Aws) | AWS KMS (envelope key wrapping) and AWS Secrets Manager SDK adapter. |
| [`EricksonLopez.Security.HashiCorpVault`](https://www.nuget.org/packages/EricksonLopez.Security.HashiCorpVault) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.HashiCorpVault?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.HashiCorpVault) | HashiCorp Vault Transit Engine and KV v2 Secret Store REST API adapter. |
| [`EricksonLopez.Security.GoogleCloud`](https://www.nuget.org/packages/EricksonLopez.Security.GoogleCloud) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.GoogleCloud?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.GoogleCloud) | Google Cloud KMS (envelope key wrapping) and Secret Manager SDK adapter. |
| [`EricksonLopez.Security.OpenTelemetry`](https://www.nuget.org/packages/EricksonLopez.Security.OpenTelemetry) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.OpenTelemetry?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.OpenTelemetry) | OpenTelemetry distributed tracing and metrics instrumentation satellite. |
| [`EricksonLopez.Security.Testing`](https://www.nuget.org/packages/EricksonLopez.Security.Testing) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Testing?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Testing) | In-memory test doubles, deterministic RNG, and cryptographic assertions. |
| [`EricksonLopez.Security.Analyzers`](https://www.nuget.org/packages/EricksonLopez.Security.Analyzers) | [![NuGet](https://img.shields.io/nuget/v/EricksonLopez.Security.Analyzers?style=flat-square)](https://www.nuget.org/packages/EricksonLopez.Security.Analyzers) | Roslyn Diagnostic Analyzers (`ELS0001`–`ELS0005`) for compile-time security gates. |

---

## 📚 Documentation

> 🌐 **Official Portal & Landing:** [ericksonlopez.dev/libraries/security/](https://ericksonlopez.dev/libraries/security/) · [Conceptual Docs](https://ericksonlopez.dev/docs/security/) · [API Reference](https://ericksonlopez.dev/api-reference/security/)  
> 📚 **Repository Documentation Hub:** [https://github.com/ericksonlopezf/dotnet-security/tree/main/docs](https://github.com/ericksonlopezf/dotnet-security/tree/main/docs)

### 🎓 Step-by-Step Interactive Showcase (Levels 00 to 11)

| Level | Topic | Description |
|---|---|---|
| [**Level 00**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-00-introduction.md) | **Architecture & Mental Model** | Core architectural foundations, value objects (`KeyIdentifier`, `Nonce`, `Salt`), and design invariants. |
| [**Level 01**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-01-authenticated-encryption.md) | **AEAD & Binary Envelopes** | Authenticated encryption (AES-256-GCM), tenant context binding (AAD), and binary envelopes. |
| [**Level 02**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-02-passwords-and-key-lifecycle.md) | **Passwords & Key Lifecycle** | Multi-version key rotation, historical decryption, PBKDF2/Argon2id hashing, and auto-rehash. |
| [**Level 03**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-03-zero-trust-and-aot.md) | **Zero Trust ABAC & Native AOT** | Dynamic attribute-based authorization, XACML evaluation, and reflection-free AOT safety. |
| [**Level 04**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-04-advanced-integration-and-perimeter.md) | **Perimeter Defense & PKI** | ASP.NET Core security headers, SSRF mitigation with `SafeSocketsHttpHandler`, and X.509 PKI validation. |
| [**Level 05**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-05-protocols-and-ceremonies.md) | **Protocols & Ceremonies** | Passkeys FIDO2 / WebAuthn Level 3 ceremonies, SAML 2.0 with anti-XSW, and W3C XmlDSig. |
| [**Level 06**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-06-error-resilience-and-tamper-detection.md) | **Error Handling & Resilience** | Functional `Result<T>` error handling, `SecurityError` catalog, and AEAD tamper detection. |
| [**Level 07**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-07-scalability-and-zero-allocation.md) | **Scalability & Zero-Allocation** | High-throughput in-place span encryption, `SecretBuffer`, and microsecond benchmarks. |
| [**Level 08**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-08-customization-and-extensibility.md) | **Customization & Extensibility** | Custom `IKeyStore` decorators, auditing pipelines, and domain-specific ABAC rules. |
| [**Level 09**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-09-extensions-and-cloud-kms.md) | **Cloud KMS & Satellite Extensions** | Azure Key Vault, AWS KMS, HashiCorp Vault, Google Cloud KMS, PKCS#11 HSM, FIDO MDS3, and HIBP breach detection. |
| [**Level 10**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-10-enterprise-zero-trust.md) | **Enterprise Zero Trust & Telemetry** | NIST SP 800-162 policy coordination and OpenTelemetry distributed tracing and metrics. |
| [**Level 11**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/level-11-comprehensive-api-coverage.md) | **Comprehensive Public API Coverage** | Exhaustive live verification of all public APIs across all 23 ecosystem packages. |
| [**Showcase Spec**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase-specification.md) | **Executable Specification** | Authoritative 12-level implementation reference and assertion suite. |
| [**API Inventory**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/api-inventory.md) | **9-Column AST API Inventory** | Complete Roslyn AST catalog across all 23 `src/` packages (`2,788` symbols). |
| [**Functional Map**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/showcase/functional-map.md) | **Archetype II Functional Map** | Formal 5-axis invariants, per-transition contracts, and Mermaid diagrams. |

### 📖 Technical Reference & Architecture Guides

- [**Getting Started Guide**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/getting-started.md) — Comprehensive developer onboarding, architecture mental model, and production checklist.
- [**Architecture & Invariants**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/architecture.md) — Architectural blueprint, layer boundaries, and Mermaid diagrams.
- [**Architectural Decision Records (ADRs)**](https://github.com/ericksonlopezf/dotnet-security/tree/main/docs/adr) — Comprehensive index of all 31 architectural decisions.
- [**Security Model & Invariants**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/security-model.md) — Six non-negotiable architectural security invariants.
- [**Threat Model (STRIDE)**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/threat-model.md) — Complete threat classification and defense matrix.
- [**Public API Reference**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/api-reference.md) — Complete contract specifications and type definitions.
- [**Cookbook (Practical Recipes)**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/cookbook.md) — 24 production recipes for enterprise security scenarios.
- [**Native AOT Compatibility**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/aot.md) — Ahead-of-time compilation, trimming analysis, and smoke test guide.
- [**Performance & Zero Allocations**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/performance.md) — BenchmarkDotNet profiles and memory allocation analysis.
- [**Testing & Mutation Strategy**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/testing.md) — Test suite breakdown, coverage metrics, and Stryker.NET results.
- [**Build, CI/CD & Quality Gates**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/build-and-quality.md) — GitHub Actions, SonarCloud, Strong Naming, and Release Please.
- [**NuGet Ecosystem & Packages**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/nuget-packages.md) — Package dependency graph and Central Package Management.
- [**Migration Guide (v1.0.0 → v2.0.0)**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/migration-v2.md) — Breaking change guide and upgrade steps from `v1.0.0`.
- [**Migration from DataProtection**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/migration-from-dataprotection.md) — Zero-downtime migration from `Microsoft.AspNetCore.DataProtection`.
- [**Migration from Identity PasswordHasher**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/migration-from-identity-passwordhasher.md) — Transparent rehash migration from ASP.NET Identity.
- [**Troubleshooting Guide**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/troubleshooting.md) — Symptom-to-resolution diagnostics catalog.
- [**Best Practices Guide**](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/best-practices.md) — Practical implementation and hardening rules.

---

## 📥 Installation

Install the required core packages via the .NET CLI:

### 1. Core Packages (Required)

```bash
dotnet add package EricksonLopez.Security
dotnet add package EricksonLopez.Security.Abstractions
```

### 2. Optional Framework & Specialized Packages

```bash
# ASP.NET Core Middleware & Security Headers
dotnet add package EricksonLopez.Security.AspNetCore

# SSRF Mitigation & Safe Sockets
dotnet add package EricksonLopez.Security.Network

# Multi-Factor Authentication (RFC 6238 TOTP/HOTP)
dotnet add package EricksonLopez.Security.Mfa

# Attribute-Based Access Control (ABAC) & PostgreSQL Revocation Store
dotnet add package EricksonLopez.Security.ZeroTrust
dotnet add package EricksonLopez.Security.ZeroTrust.PostgreSql

# Zero Trust Mediator Authorization Pipeline
dotnet add package EricksonLopez.Security.Mediator

# WebAuthn / FIDO2 Passkeys Level 3
dotnet add package EricksonLopez.Security.WebAuthn.Fido2

# SAML 2.0 Service Provider
dotnet add package EricksonLopez.Security.Saml2

# OpenTelemetry Tracing & Metrics
dotnet add package EricksonLopez.Security.OpenTelemetry

# Compile-Time Roslyn Analyzers
dotnet add package EricksonLopez.Security.Analyzers
```

### 3. Testing & Assertion Packages

```bash
dotnet add package EricksonLopez.Security.Testing
```

---

## 🚀 Quick Start

### 1. Register Services in Dependency Injection

```csharp
using Microsoft.Extensions.DependencyInjection;
using EricksonLopez.Security;

var services = new ServiceCollection();

// Registers core AEAD engines, multi-version key management, passwords, and tokens
services.AddEricksonLopezSecurity();

using var serviceProvider = services.BuildServiceProvider();
```

### 2. Authenticated Encryption with Context Binding (AEAD + AAD)

```csharp
using System.Text;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;

var keyLifecycle = serviceProvider.GetRequiredService<IKeyLifecycleManager>();
var protector = serviceProvider.GetRequiredService<ISecretProtector>();

// 1. Ensure an active multi-version key exists for SecretProtection
await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);

// 2. Encrypt payload with tenant context as Authenticated Associated Data (AAD)
//    AuthenticatedContext is a strongly-typed struct — use ForTenant() or FromBytes() to construct it.
byte[] plaintext = Encoding.UTF8.GetBytes("Confidential Patient Record");
var tenantContext = AuthenticatedContext.ForTenant("hospital-42");

var protectResult = await protector.ProtectAsync(
    secret: plaintext,
    purpose: KeyPurpose.SecretProtection,
    expectedAssociatedData: tenantContext);

if (protectResult.IsFailure)
{
    Console.WriteLine($"Protection failed: {protectResult.Error.Description}");
    return;
}

byte[] binaryEnvelope = protectResult.Value;

// 3. Decrypt and verify authentic payload — same context required
var unprotectResult = await protector.UnprotectAsync(
    protectedData: binaryEnvelope,
    expectedAssociatedData: tenantContext);

if (unprotectResult.IsSuccess)
{
    string decrypted = Encoding.UTF8.GetString(unprotectResult.Value);
    Console.WriteLine($"Decrypted payload: {decrypted}");
}
```

### 3. Zero-Allocation Span-Based Encryption via `SecretBuffer`

```csharp
using System.Security.Cryptography;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Memory;

// Rent a scrubbed 32-byte secret buffer
using var keyBuffer = SecretBuffer.CreateRandom(32);

// Direct AES-GCM engine operating over execution stack/spans
var engine = new AesGcmEncryptionEngine();

Span<byte> plaintext = stackalloc byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
Span<byte> ciphertext = stackalloc byte[plaintext.Length];
Span<byte> nonceDestination = stackalloc byte[12]; // Written by Encrypt — do not pre-fill
Span<byte> tagDestination = stackalloc byte[16];

// Zero heap allocation execution path — nonceDestination is auto-generated internally
var encryptResult = engine.Encrypt(
    plaintext: plaintext,
    key: keyBuffer.Span,
    nonceDestination: nonceDestination,
    ciphertextDestination: ciphertext,
    tagDestination: tagDestination,
    associatedData: "audit-context"u8);

// Upon exiting using block, keyBuffer is scrubbed via CryptographicOperations.ZeroMemory
```

### 4. Password Hashing (OWASP Compliant) & Auto-Rehash

```csharp
using EricksonLopez.Security.Abstractions.Passwords;

var passwordHasher = serviceProvider.GetRequiredService<IPasswordHasher>();

// Hash password with PBKDF2-HMAC-SHA512 (210,000 iterations) in modular crypt format
string hash = passwordHasher.HashPassword("CorrectHorseBatteryStaple!2026".AsSpan());

// Verify password using constant-time evaluation
var verification = passwordHasher.VerifyPassword("CorrectHorseBatteryStaple!2026".AsSpan(), hash);

if (verification == PasswordVerificationResult.Success)
{
    Console.WriteLine("Password authenticated.");
}
else if (verification == PasswordVerificationResult.SuccessRehashNeeded || passwordHasher.NeedsRehash(hash))
{
    // Transparently upgrade legacy hash to the latest parameters
    string upgradedHash = passwordHasher.HashPassword("CorrectHorseBatteryStaple!2026".AsSpan());
    // Persist upgradedHash to your database to complete the migration
}
```

### 5. Scoped API Key Issuance and Verification

```csharp
using EricksonLopez.Security.Abstractions.Tokens;

var keyGenerator = serviceProvider.GetRequiredService<IApiKeyGenerator>();
var keyValidator = serviceProvider.GetRequiredService<IApiKeyValidator>();

// Issue a structured API key: ek_live_<prefix>_<secret>
var issuance = keyGenerator.GenerateApiKey(
    ownerId: "tenant-org-42",
    name: "Billing Webhook Key",
    prefix: "ek_live",
    lifetime: TimeSpan.FromDays(365),
    scopes: new HashSet<string> { "invoices:read", "payments:write" });

string plaintextKey = issuance.PlaintextApiKey; // Send to user once; never persist

// Validate presented plaintext API key using constant-time hash comparison
var validationResult = await keyValidator.ValidateApiKeyAsync(plaintextKey);
if (validationResult.IsSuccess)
{
    var apiKey = validationResult.Value;
    Console.WriteLine($"Authenticated API key owner: {apiKey.OwnerId}");
}
```

---

## 💡 Core Use Cases

### 1. Protecting Customer PII with Multi-Tenant Context Binding
In multi-tenant SaaS environments, encrypting PII without contextual binding leaves records susceptible to cross-tenant ciphertext transplant attacks. `ISecretProtector` binds the tenant identifier directly into the AEAD authenticated associated data (AAD). If ciphertext from Tenant A is injected into Tenant B's storage, decryption fails immediately with `SecurityError.AuthenticationTagMismatch`.

### 2. Zero-Downtime Hot Key Rotation with Historical Decryption
Compliance standards (PCI-DSS 4.0, SOC 2) require periodic cryptographic key rotation. Calling `IKeyLifecycleManager.RotateKeyAsync(KeyPurpose.SecretProtection)` generates a new active key version while moving the previous key to `Retired`. All subsequent encryptions use the new key, while existing database records decrypt using retained retired key versions without batch migrations or downtime.

### 3. Dynamic Zero Trust Attribute-Based Access Control (ABAC)
Role-Based Access Control (RBAC) is insufficient for distributed microservices. `EricksonLopez.Security.ZeroTrust` implements NIST SP 800-162 multidimensional ABAC. Access decisions evaluate subject attributes (department, clearance), resource metadata (classification), action type, and environmental context (IP subnet, device posture, time of day) using a strict Deny-Overrides resolution algorithm.

### 4. Hardening Outbound HTTP Clients Against SSRF
Microservices making outbound requests to third-party webhooks are prime targets for Server-Side Request Forgery (SSRF) and DNS rebinding attacks aimed at cloud instance metadata endpoints (e.g., `169.254.169.254`). `SafeSocketsHttpHandler` intercepts socket connection establishment, resolving DNS and rejecting private IP ranges (RFC 1918), loopback (`127.0.0.0/8`), link-local, and cloud metadata addresses before opening TCP sockets.

### 5. WebAuthn / Passkeys Level 3 Ceremony Authentication
Replace phishing-vulnerable passwords with hardware-bound Passkeys. `EricksonLopez.Security.WebAuthn.Fido2` orchestrates complete FIDO2 ceremonies: generating cryptographic challenges, decoding CBOR authenticator data, validating attestation statements (Packed, TPM, Android SafetyNet, FIDO-U2F), verifying authenticator counters to prevent clone attacks, and integrating with FIDO MDS3 metadata.

### 6. Deterministic Blind Indexing for Encrypted PII Equality Lookups (`IBlindIndexService`)
Because AEAD encryption (`AES-256-GCM` / `ChaCha20-Poly1305`) uses unique random nonces per operation, encrypting the same national ID, tax number, or email address twice yields different ciphertexts—preventing direct `WHERE tax_id = @TaxId` SQL queries. `HmacBlindIndexService` (`IBlindIndexService`) solves this by deriving a dedicated 256-bit subkey via `HKDF-SHA256` (`info: "EricksonLopez.Security.PII.BlindIndex"`) from your master key and computing a canonical, uppercase 64-character hexadecimal `HMAC-SHA256` digest over normalized plaintext (stripping spaces and hyphens). Store the blind index in a dedicated indexed column (`tax_id_bidx`) alongside the AEAD ciphertext to perform fast, index-backed equality queries without exposing PII.

---

## 🔌 Configuration & Integrations

### ASP.NET Core & Security Headers

Inject enterprise security headers (Content Security Policy, Strict-Transport-Security, X-Content-Type-Options) and configure API key authentication middleware:

```csharp
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

var builder = WebApplication.CreateBuilder(args);

// Register ASP.NET Core security services
builder.Services.AddSecurityAspNetCore(
    configureHeaders: options =>
    {
        // All properties accept header value strings — sensible defaults are pre-configured
        options.StrictTransportSecurity = "max-age=31536000; includeSubDomains; preload";
        options.XFrameOptions = "DENY";
        options.XContentTypeOptions = "nosniff";
        options.ContentSecurityPolicy = "default-src 'self'; script-src 'self'; frame-ancestors 'none';";
        options.ReferrerPolicy = "strict-origin-when-cross-origin";
    },
    configureApiKeyAuth: options =>
    {
        options.HeaderName = "X-Api-Key";
    });

var app = builder.Build();

// Enforce security headers early in the pipeline
app.UseSecurityHeaders();
app.UseApiKeyAuthentication();

app.MapGet("/api/secure-data", () => Results.Ok(new { Status = "Authorized" }));
```

### Token Security & Scoped API Keys

Protect session tokens and API keys using keyed HMAC-SHA256 digests:

```csharp
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Tokens;

// Option A (recommended): use AddEricksonLopezSecurity() — registers all token services automatically.
// The pepper key is injected via AddTokenSecurity(pepperKey) as part of AddEricksonLopezSecurity().

// Option B (manual, standalone — use only when NOT calling AddEricksonLopezSecurity()):
// Load a persistent 256-bit (32+ byte) pepper from ISecretStore or KMS in production:
byte[] pepper = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
services.AddSingleton<ITokenHasher>(new HmacSha256TokenHasher(pepper));
services.AddSingleton<IApiKeyStore, InMemoryApiKeyStore>(); // Replace with a persistent DB store in production
services.AddSingleton<IApiKeyGenerator, ApiKeyGenerator>();
services.AddSingleton<IApiKeyValidator, ApiKeyValidator>();
// Note: Do NOT combine Option B with AddEricksonLopezSecurity() — this will cause duplicate DI registrations.
```

### OpenTelemetry Tracing & Metrics

Instrument your application with zero runtime reflection using the OpenTelemetry satellite package:

```csharp
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using EricksonLopez.Security.OpenTelemetry;

builder.Services.AddOpenTelemetry()
    .WithTracing(tracing => tracing
        .AddEricksonLopezSecurityInstrumentation()
        .AddOtlpExporter())
    .WithMetrics(metrics => metrics
        .AddEricksonLopezSecurityInstrumentation()
        .AddOtlpExporter());
```

### Multi-Cloud Key & Secret Storage Adapters

The cloud satellite packages integrate directly with official vendor SDKs and KMS/Transit envelope key-wrapping APIs ([ADR-011](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-011-azure-key-vault-integration.md), [ADR-012](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-012-aws-kms-and-secrets-manager-integration.md), [ADR-013](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-013-hashicorp-vault-transit-and-kv-integration.md)). For isolated offline unit tests, use `FakeKeyStore`, `FakeSecretProtector`, and `FakeSecretStore` from `EricksonLopez.Security.Testing`:

```csharp
// Azure Key Vault Adapter (Azure.Security.KeyVault.Keys + Secrets SDK)
services.AddAzureKeyVaultSecurity(options =>
{
    options.VaultUri = new Uri("https://my-vault.vault.azure.net/");
});

// AWS KMS & Secrets Manager Adapter (AWSSDK.KeyManagementService + SecretsManager)
services.AddAwsSecurity(options =>
{
    options.Region = "us-east-1";
    options.KmsKeyId = "alias/enterprise-master-kek";
});

// HashiCorp Vault Transit & KV v2 Adapter (Vault REST API + SafeSocketsHttpHandler)
services.AddHashiCorpVaultSecurity(options =>
{
    options.VaultUrl = new Uri("https://vault.internal.example.com:8200");
});

// Google Cloud KMS & Secret Manager Adapter (Google.Cloud.Kms.V1 + SecretManager.V1)
services.AddGoogleCloudSecurity(options =>
{
    options.ProjectId = "enterprise-sec-prod";
});
```

### Zero Trust Mediator Authorization Pipeline

Enforce plane isolation (`[RequirePlane]`), authentication assurance step-up (`[RequireAal]`), tenant context matching (`ITenantScopedRequest`), and fine-grained permissions (`[RequirePermission]`) across `EricksonLopez.Mediator` command and query pipelines—failing closed automatically into `Result` or `Result<T>`:

```csharp
using EricksonLopez.Security.Mediator;

services.AddZeroTrustMediatorAuthorization();
```

### Roslyn Diagnostic Analyzers

The `EricksonLopez.Security.Analyzers` package enforces semantic `IOperation`-based compile-time security guardrails directly inside the compiler pipeline:

| Diagnostic ID | Severity | Category | Description | Recommended Remediation |
|---|:---:|---|---|---|
| `ELS0001` | **Warning** | Security | Non-constant-time string or byte equality comparison on secret/MAC/hash identifiers. | Replace with `CryptographicOperations.FixedTimeEquals` or `ConstantTimeComparer`. |
| `ELS0002` | **Warning** | Security | `SecretBuffer`, `CryptographicKey`, or `ProtectedSecret` local variable not deterministically disposed or transferred. | Enclose in `using` or dispose deterministically in `finally`. |
| `ELS0003` | **Warning** | Security | Hardcoded cryptographic key, collection literal, Base64/Hex key, or secret literal detected. | Retrieve secrets via `ISecretStore`, `ISecretResolver`, or `IKeyRing`. |
| `ELS0004` | **Error** | Security | Weak cipher/hash/PRNG (`MD5`, `SHA1`, `DES`, `3DES`, `RC2`, `ECB`/`CBC`, weak `PBKDF2`, `System.Random`) used. | Use `AesGcm`, `ChaCha20Poly1305`, `IPasswordHasher`, and `RandomNumberGenerator`. |
| `ELS0005` | **Error** | Security | Sensitive secret, `.UnsafeValue`, or unredacted credential passed to logging or telemetry sink. | Wrap sensitive values in `Redacted<T>` or `Secret<T>` and never log raw buffers. |

---

## 🧪 Testing & Quality

`EricksonLopez.Security` enforces exhaustive quality assurance across all 23 architectural units through automated multi-TFM unit/adversarial/property-based test suites, architecture boundary tests across all 23 assemblies, Native AOT runtime verification across all 19 AOT-compatible assemblies, and **Stryker.NET** mutation gates (`high: 100`, `low: 98`, `break: 95`, `concurrency: 2`):

| # | Package / Architectural Unit | Type | Measured Coverage (Line / Branch) | Mutation Gate (`break` / `low` / `high`) | Dedicated Test Suite |
|:---:|---|---|:---:|:---:|---|
| **01** | `EricksonLopez.Security.Abstractions` | `CONTRACT` | **100.00% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Abstractions.Tests` |
| **02** | `EricksonLopez.Security` | `CORE` | **99.11% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Tests` |
| **03** | `EricksonLopez.Security.Cryptography` | `FEATURE` | **99.57% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Cryptography.Tests` |
| **04** | `EricksonLopez.Security.Mfa` | `FEATURE` | **99.33% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Mfa.Tests` |
| **05** | `EricksonLopez.Security.ZeroTrust` | `FEATURE` | **100.00% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.ZeroTrust.Tests` |
| **06** | `EricksonLopez.Security.Mediator` | `INTEGRATION` | **100.00% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Mediator.Tests` |
| **07** | `EricksonLopez.Security.Network` | `INFRASTRUCTURE` | **98.66% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Network.Tests` |
| **08** | `EricksonLopez.Security.Pki` | `FEATURE` | **100.00% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Pki.Tests` |
| **09** | `EricksonLopez.Security.Privacy.Hibp` | `INTEGRATION` | **100.00% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Privacy.Hibp.Tests` |
| **10** | `EricksonLopez.Security.Saml2` | `PARSER` | **99.06% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Saml2.Tests` |
| **11** | `EricksonLopez.Security.WebAuthn.Fido2` | `PARSER` | **98.99% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.WebAuthn.Fido2.Tests` |
| **12** | `EricksonLopez.Security.WebAuthn.Fido2.Mds3` | `INTEGRATION` | **99.03% / 99.01%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests` |
| **13** | `EricksonLopez.Security.Cryptography.XmlDSig` | `FEATURE` | **99.81% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Cryptography.XmlDSig.Tests` |
| **14** | `EricksonLopez.Security.Cryptography.Pkcs11` | `ADAPTER` | **99.77% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Cryptography.Pkcs11.Tests` |
| **15** | `EricksonLopez.Security.AspNetCore` | `INTEGRATION` | **98.72% / 99.63%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.AspNetCore.Tests` |
| **16** | `EricksonLopez.Security.Azure` | `ADAPTER` | **98.86% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Azure.Tests` |
| **17** | `EricksonLopez.Security.Aws` | `ADAPTER` | **97.95% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Aws.Tests` |
| **18** | `EricksonLopez.Security.GoogleCloud` | `ADAPTER` | **98.33% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.GoogleCloud.Tests` |
| **19** | `EricksonLopez.Security.HashiCorpVault` | `ADAPTER` | **99.44% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.HashiCorpVault.Tests` |
| **20** | `EricksonLopez.Security.Testing` | `UTILITY` | **99.36% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Testing.Tests` |
| **21** | `EricksonLopez.Security.OpenTelemetry` | `INTEGRATION` | **100.00% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.OpenTelemetry.Tests` |
| **22** | `EricksonLopez.Security.Analyzers` | `ANALYZER` | **99.79% / 100.00%** | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.Analyzers.Tests` |
| **23** | `EricksonLopez.Security.ZeroTrust.PostgreSql` | `INFRASTRUCTURE` | Verified | `≥ 95%` / `98%` / `100%` | `EricksonLopez.Security.ZeroTrust.PostgreSql.Tests` |

### Cryptographic Assertions & In-Memory Test Doubles

`EricksonLopez.Security.Testing` provides specialized test doubles and assertions for xUnit, NUnit, and MSTest test runners:

```csharp
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Testing.Assertions;
using EricksonLopez.Security.Testing.Fakes;

// 1. In-memory deterministic key store for isolated test suites
var keyStore = new FakeKeyStore();

// 2. Sensitive wrapper redaction assertion (ensures secrets never leak via ToString)
var secret = new Secret<string>("TopSecretApiToken42");
SecurityAssert.IsRedacted(secret); // Passes: secret.ToString() returns "[REDACTED]"

// 3. Constant-time equality assertion for byte buffers
byte[] expectedMac = [0x01, 0x02, 0x03, 0x04];
byte[] actualMac = [0x01, 0x02, 0x03, 0x04];
SecurityAssert.AreConstantTimeEqual(expectedMac, actualMac);

// 4. Deterministic memory scrubbing verification
using (var buffer = SecretBuffer.CreateRandom(32))
{
    // Cryptographic operation in secure scope...
    SecurityAssert.IsDisposed(buffer); // Throws InvalidOperationException (still active)
}
// Upon leaving using scope, CryptographicOperations.ZeroMemory scrubs the buffer
```

### Executing Quality Commands

```bash
# Execute complete test suite (.NET 10.0 LTS)
dotnet test EricksonLopez.Security.slnx

# Execute test suite with OpenCover code coverage
dotnet test EricksonLopez.Security.slnx --collect:"XPlat Code Coverage"

# Execute Native AOT Ahead-Of-Time Smoke Test
dotnet run --project tests/EricksonLopez.Security.AotSmokeTest -c Release

# Execute Mutation Testing via Stryker.NET
dotnet stryker --config-file stryker-config.json
```

---

## ⚡ Performance Benchmarks

> **Measured BenchmarkDotNet Report:** [`BenchmarkDotNet.Artifacts/results/EricksonLopez.Security.Benchmarks.SecurityBenchmarks-report-github.md`](https://github.com/ericksonlopezf/dotnet-security/blob/main/BenchmarkDotNet.Artifacts/results/EricksonLopez.Security.Benchmarks.SecurityBenchmarks-report-github.md) — .NET 10.0.12 (AMD Ryzen 7 9800X3D 4.70GHz, X64 RyuJIT x86-64-v4, BenchmarkDotNet v0.15.8).  
> **CI Regression Gate Baseline:** [`benchmarks/results/baseline.json`](https://github.com/ericksonlopezf/dotnet-security/blob/main/benchmarks/results/baseline.json) — .NET 10.0 (x64 RyuJIT, AES-NI / AVX2 hardware acceleration, enforced in CI via `scripts/verify-benchmark-gate.ps1`).

### Measured BenchmarkDotNet Results (`.NET 10.0.12`, `v0.15.8`)

| Benchmark Method | Mean Latency | Error | StdDev | Allocated Memory |
|---|---:|---:|---:|---:|
| **`SecurityEnvelope Serialize (Span, Zero-Alloc)`** | **17.50 ns** | 0.519 ns | 0.135 ns | **0 B** |
| **`SecurityEnvelope Deserialize (Span)`** | **35.71 ns** | 0.928 ns | 0.241 ns | **472 B** |
| **`ConstantTime FixedTimeEquals (32 bytes)`** | **89.38 ns** | 5.646 ns | 1.466 ns | **0 B** |
| **`Token Generation (URL-Safe 32 bytes)`** | **122.31 ns** | 3.308 ns | 0.859 ns | **388 B** |
| **`Token Hash (SHA-256)`** | **144.28 ns** | 6.155 ns | 1.599 ns | **184 B** |
| **`SecretBuffer Allocate & Dispose (ZeroMemory)`** | **37.33 ns** | 0.712 ns | 0.185 ns | **32 B** |

### CI Regression Gate Baseline (`benchmarks/results/baseline.json`)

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

*\*Note on PBKDF2: The 10,000-iteration profile isolates framework overhead for micro-benchmark regression gating. In production, `Pbkdf2PasswordHasher` defaults to 210,000 iterations (`Pbkdf2_HashPassword_Production`) per NIST SP 800-63B / OWASP guidelines.*

### Allocation Comparison Matrix

```text
[AES-256-GCM Encryption Workflow]
Standard .NET Stream / CryptoStream :  ~1,420 B / op (Multiple buffer allocations, GC Gen0 pressure)
EricksonLopez.Security Span Engine   :      0 B / op (Zero Allocations, 100% Stack & Hardware Accelerated)
```

---

## 🌐 Compatibility & Technical Matrix

### Target Frameworks & Native AOT Compatibility

All 23 packages are assessed for Native AOT and trimming safety (19 AOT-compatible `net10.0` runtime packages verified via `tests/EricksonLopez.Security.AotSmokeTest`, 3 non-AOT `net10.0` runtime packages, and 1 `netstandard2.0` build-time Roslyn analyzer):

| Package | Target Framework | Native AOT | Trimmable | Notes |
|---|:---:|:---:|:---:|---|
| `EricksonLopez.Security.Abstractions` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Minimal dependencies (`EricksonLopez.Result`); domain primitives and contracts. |
| `EricksonLopez.Security` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | AES-256-GCM, ChaCha20-Poly1305, classical HKDF-AES-256-GCM, RFC 9106 Argon2id. |
| `EricksonLopez.Security.Cryptography` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Direct CSPRNG, blind indexing, constant-time, and span key derivation. |
| `EricksonLopez.Security.AspNetCore` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Security headers, RFC 9449 DPoP validator, API key auth, and Identity bridge. |
| `EricksonLopez.Security.Mediator` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Zero Trust mediator authorization pipeline behavior. |
| `EricksonLopez.Security.Network` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Custom `SafeSocketsHttpHandler` SSRF filter and CIDR IP range evaluation. |
| `EricksonLopez.Security.Mfa` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | RFC 6238 TOTP/HOTP span-based math and recovery codes. |
| `EricksonLopez.Security.ZeroTrust` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Strongly-typed multidimensional ABAC policy evaluation. |
| `EricksonLopez.Security.ZeroTrust.PostgreSql` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Durable PostgreSQL token revocation store (`NpgsqlDataSource`, `<IsAotCompatible>true</IsAotCompatible>`). |
| `EricksonLopez.Security.WebAuthn.Fido2` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Native CBOR decoding and source-generated `WebAuthnJsonContext`. |
| `EricksonLopez.Security.WebAuthn.Fido2.Mds3` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Source-generated `Mds3JsonContext` and JWS BLOB validation. |
| `EricksonLopez.Security.Saml2` | `net10.0` | ❌ Excluded* | ❌ No | *Depends on `System.Security.Cryptography.Xml` (`<IsAotCompatible>false</IsAotCompatible>`). |
| `EricksonLopez.Security.Pki` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | In-box `X509Chain`, `X509CertificateLoader`, RFC 6960 OCSP, CRL, and RFC 3161 TSA. |
| `EricksonLopez.Security.Privacy.Hibp` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Span-based SHA-1 k-anonymity range queries over HTTP. |
| `EricksonLopez.Security.Cryptography.XmlDSig` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Pure Native AOT W3C C14N 1.0/1.1/Exclusive C14N and XMLDSig engine (ecosystem `ADR-054`). |
| `EricksonLopez.Security.Cryptography.Pkcs11` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Direct unmanaged Cryptoki P/Invoke interop (`<IsAotCompatible>true</IsAotCompatible>`). |
| `EricksonLopez.Security.Azure` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Azure Key Vault Keys (envelope wrapping) and Secrets SDK adapter. |
| `EricksonLopez.Security.Aws` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | AWS KMS (envelope wrapping) and Secrets Manager SDK adapter. |
| `EricksonLopez.Security.GoogleCloud` | `net10.0` | ❌ Excluded* | ❌ No | *`Google.Cloud.*` gRPC/Protobuf dependencies require dynamic code (`<IsAotCompatible>false</IsAotCompatible>`). |
| `EricksonLopez.Security.HashiCorpVault` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | Vault Transit and KV v2 REST adapter using `Utf8JsonWriter`/`JsonDocument`. |
| `EricksonLopez.Security.OpenTelemetry` | `net10.0` | ❌ Excluded* | ❌ No | *OpenTelemetry SDK requires reflection (`<IsAotCompatible>false</IsAotCompatible>`, [ADR-019](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-019-opentelemetry-satellite-strategy.md)). |
| `EricksonLopez.Security.Testing` | `net10.0` | ✅ Compatible | ✅ Trim-Safe | In-memory test doubles (`FakeKeyStore`, `FakeSecretProtector`) and deterministic RNG. |
| `EricksonLopez.Security.Analyzers` | `netstandard2.0` | N/A | N/A | Build-time Roslyn diagnostic analyzer (`netstandard2.0`). |

### Security Error Domain Mapping (RFC 9457 Problem Details)

All security errors return typed `SecurityError` codes conforming to `EricksonLopez.Result`:

| Security Error Code | Error Type | HTTP Status (RFC 9457) | Domain Semantics |
|---|---|:---:|---|
| `Security.InvalidCiphertext` | `Error.Failure` | **400 Bad Request** | Ciphertext buffer is corrupted, malformed, or has invalid length. |
| `Security.AuthenticationTagMismatch` | `Error.Validation` | **400 Bad Request** | Authentication tag verification failed; payload or AAD was tampered with. |
| `Security.InvalidKey` | `Error.Validation` | **400 Bad Request** | Key material length or format does not meet algorithm requirements. |
| `Security.InvalidNonce` | `Error.Validation` | **400 Bad Request** | Cryptographic nonce is invalid, wrong length, or reused. |
| `Security.BufferTooSmall` | `Error.Validation` | **400 Bad Request** | Destination span buffer is too small for the requested output. |
| `Security.KeyNotFound` | `Error.NotFound` | **404 Not Found** | Cryptographic key identifier is missing from the configured key ring/store. |
| `Security.SecretNotFound` | `Error.NotFound` | **404 Not Found** | Named secret is absent from the configured secret store. |
| `Security.KeyRevoked` | `Error.Failure` | **403 Forbidden** | Key has been explicitly revoked and cannot be used for operations. |
| `Security.KeyExpired` | `Error.Failure` | **410 Gone** | Cryptographic key expiration timestamp has elapsed. |
| `Security.KeyPurposeMismatch` | `Error.Validation` | **403 Forbidden** | Key authorized purpose does not permit the requested operation. |
| `Security.InvalidToken` | `Error.Validation` | **401 Unauthorized** | Security token signature, format, or HMAC verification failed. |
| `Security.TokenExpired` | `Error.Failure` | **401 Unauthorized** | Security token lifetime window has expired. |
| `Security.TokenRevoked` | `Error.Failure` | **401 Unauthorized** | Security token has been explicitly revoked before expiry. |
| `Security.InvalidPassword` | `Error.Validation` | **401 Unauthorized** | Password verification failed (wrong password). |
| `Security.EncryptionFailed` | `Error.Failure` | **500 Internal Server Error** | Cryptographic encryption operation failed (internal fault). |
| `Security.DecryptionFailed` | `Error.Failure` | **500 Internal Server Error** | Cryptographic decryption operation failed (internal fault). |
| `Security.UnsupportedAlgorithm` | `Error.Failure` | **400 Bad Request** | Requested cryptographic algorithm is not supported by this engine. |
| `Security.PolicyViolation` | `Error.Validation` | **403 Forbidden** | Cryptographic operation violates a configured security policy rule. |
| `Security.AuditFailed` | `Error.Failure` | **500 Internal Server Error** | Publishing mandatory security audit event failed. |
| `Security.AssociatedDataMismatch` | `Error.Validation` | **400 Bad Request** | Authenticated associated data (AAD) does not match the envelope context. |
| `Security.StoreCapacityExceeded` | `Error.Failure` | **507 Insufficient Storage** | Cryptographic key store capacity limit has been reached. |
| `Security.PayloadTooLarge` | `Error.Validation` | **413 Payload Too Large** | Payload size exceeds the configured maximum permitted limit. |
| `Security.KeyVersionMismatch` | `Error.Unauthorized` | **401 Unauthorized** | Envelope key version does not match the expected key version. |
| `Security.ClientIpRejected` | `Error.Forbidden` | **403 Forbidden** | Client IP address could not be parsed or verified against the CIDR allowlist. |
| `Security.ClientIpNotAllowed` | `Error.Forbidden` | **403 Forbidden** | Client IP address is outside the permitted CIDR network ranges. |

---

> **Target Framework & Lifecycle Policy**: Pure `.NET 10` (`net10.0` Modern LTS) runtime floor with zero legacy polyfills and Native AOT & trimming compliance across 19 of 22 runtime packages (3 explicit opt-outs: `Saml2`, `GoogleCloud`, `OpenTelemetry`) — alongside `.NET Standard 2.0` (`netstandard2.0`) exclusively for Roslyn diagnostic analyzers (`EricksonLopez.Security.Analyzers`).

## 🏛️ Architecture & Design Principles

### Authenticated Encryption & Context Binding Pipeline

```mermaid
flowchart TD
    subgraph ClientApp ["Client Application"]
        P["Plaintext Data"]
        AAD["Associated Data: Tenant/Context Binding"]
    end

    subgraph KeyRingSub ["KeyRing Subsystem"]
        KR["IKeyRing / IKeyLifecycleManager"]
        K["Active CryptographicKey"]
        KR -->|"Query Active Version"| K
    end

    subgraph AeadEngine ["Authenticated Encryption Engine"]
        CSPRNG["CSPRNG Nonce Generator"]
        AEAD["AES-256-GCM / ChaCha20-Poly1305"]
        CSPRNG -->|"12-Byte Unique Nonce"| AEAD
        K -->|"32-Byte Secret Key"| AEAD
        P -->|"Plaintext Span"| AEAD
        AAD -->|"Context Span"| AEAD
        AEAD -->|"Hardware Acceleration"| CT["Encrypted Ciphertext"]
        AEAD -->|"16-Byte Tag"| TAG["Authentication Tag"]
    end

    subgraph BinaryEnvelope ["Binary Security Envelope"]
        ENV["Compact Binary Envelope"]
        CT --> ENV
        TAG --> ENV
        K -->|"KeyId + Version"| ENV
    end

    ENV -->|"Tamper-Proof Serialized Output"| OUT["Storage / Network Stream"]
```

### Multi-Version Key Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Active: "GenerateAndActivateKeyAsync()"
    Active --> Retired: "RotateKeyAsync() - Read-Only for Legacy Decryption"
    Active --> Revoked: "RevokeKeyAsync() - Immediate Kill-Switch"
    Retired --> Revoked: "RevokeKeyAsync() - Compromised Historical Key"
    Retired --> Destroyed: "Key Deletion Policy - Permanent Scrubbing"
    Revoked --> Destroyed: "Key Deletion Policy - Permanent Scrubbing"
    Destroyed --> [*]
```

### Architectural Boundaries & Non-Goals

- **What `EricksonLopez.Security` Guarantees**: Authenticated AEAD encryption (`AES-256-GCM`, `ChaCha20-Poly1305`), HKDF key derivation, multi-version key lifecycle management, OWASP-compliant PBKDF2/Argon2id hashing, constant-time comparisons, scrubbed `SecretBuffer` primitives, SSRF socket perimeter defense, WebAuthn/FIDO2, SAML 2.0, PKI/XmlDSig, and NIST SP 800-162 ABAC authorization.
- **Explicit Non-Goals (Delegated Elsewhere)**: Full OAuth2/OIDC Identity Provider or JWT token issuance ([ADR-015](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-015-reject-jwt-issuance-and-oauth-server.md)), HTTP rate limiting and brute-force throttling (delegated to `EricksonLopez.RateLimiting` per [ADR-020](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/adr/adr-020-reject-rate-limiting-captcha-full-ca-proprietary-crypto.md)), and XSD schema validation / XXE perimeter sanitization (delegated to `EricksonLopez.Xml.Validation`). See [`docs/boundary.md`](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/boundary.md).

---

## 🛡️ Best Practices & Anti-Patterns

| Scenario | ❌ Avoid | ✅ Recommended |
|---|---|---|
| **Cipher Selection** | Using AES-CBC or AES-ECB without MAC authentication. | Exclusively using AEAD ciphers (**AES-256-GCM** or **ChaCha20-Poly1305**). |
| **Tenant Isolation** | Encrypting multi-tenant data with raw keys without context. | Binding the tenant ID as **Authenticated Associated Data (AAD)** in `ISecretProtector`. |
| **Key Rotation** | Updating a static key and breaking historical database records. | Utilizing `IKeyLifecycleManager.RotateKeyAsync()` with versioned envelopes. |
| **Credential Comparison** | Comparing token or password strings using `==` or `string.Equals()`. | Using constant-time comparisons via `CryptographicOperations.FixedTimeEquals`. |
| **Password Storage** | Hashing passwords with fast algorithms (MD5, SHA-256). | Using memory-hardened **PBKDF2-HMAC-SHA512** (210,000+ rounds) or **Argon2id**. |
| **Token Handling** | Storing raw plaintext API tokens in database tables. | Persisting single-use tokens via **HMAC-SHA256 keyed digests** (`HmacSha256TokenHasher`). |
| **Memory Security** | Holding sensitive byte keys in unmanaged or unscrubbed memory. | Wrapping keys in `SecretBuffer` and calling `CryptographicOperations.ZeroMemory`. |
| **Logging Sinks** | Passing DTOs with plaintext keys or passwords to `ILogger`. | Wrapping sensitive properties in `Redacted<T>`, `Secret<T>`, or `OpaqueToken`. |
| **Outbound Webhooks** | Issuing outbound HTTP calls directly via standard `HttpClient`. | Wrapping outbound calls in `SafeSocketsHttpHandler` to block SSRF exfiltration. |

---

## ⚠️ Troubleshooting & Common Pitfalls

> [!CAUTION]
> The default `InMemoryKeyStore` registered by `AddEricksonLopezSecurity()` (as well as `FakeKeyStore` in `EricksonLopez.Security.Testing`) holds keys exclusively in process memory and does not persist keys across restarts. In multi-instance production deployments, register a persistent KMS-backed `IKeyStore` (`AddAzureKeyVaultSecurity`, `AddAwsSecurity`, `AddGoogleCloudSecurity`, `AddHashiCorpVaultSecurity`, or a custom database store with envelope key wrapping).

### 1. `SecurityError.KeyNotFound` when calling `UnprotectAsync`
- **Symptom**: Decryption of stored ciphertext fails with `SecurityError.KeyNotFound`.
- **Low-Level Cause**: The ciphertext envelope specifies a `KeyId` and `Version` that does not exist in the current `IKeyStore`. When using `InMemoryKeyStore`, restarting the application process clears all in-memory keys.
- **Resolution**: Ensure keys are stored in a persistent backend, or pre-seed required keys during container bootstrap.

### 2. Password Verification Fails with Known Good Password
- **Symptom**: `VerifyPassword` returns `Failed` for candidate credentials known to be valid.
- **Low-Level Cause**: Hash format mismatch. If the hash was created with another hasher not registered in `CompositePasswordHasher`, or if raw strings were encoded with different text encodings (UTF-16 vs UTF-8), constant-time verification fails.
- **Resolution**: Ensure all historical hasher formats (`$pbkdf2-sha512$`, `$argon2id$`) are registered in `CompositePasswordHasher.additionalHashers`.

### 3. `ApiKeyValidator` Fails Valid API Keys
- **Symptom**: Legitimate raw API keys fail validation with `SecurityError.InvalidToken`.
- **Low-Level Cause**: The `HmacSha256TokenHasher` pepper key used during validation differs from the pepper used during key generation, or the key string was URL-encoded/trimmed inconsistently.
- **Resolution**: Register `ITokenHasher` as a singleton with a consistent, secured pepper key across all application instances.

### 4. `ObjectDisposedException` Accessing `SecretBuffer`
- **Symptom**: Application throws `ObjectDisposedException` when accessing `SecretBuffer.Span`.
- **Low-Level Cause**: The buffer was accessed after exiting the enclosing `using` scope, at which point `CryptographicOperations.ZeroMemory` had already scrubbed and released the buffer.
- **Associated Rule**: [`ELS0002`](https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/cookbook.md#recipe-24-fail-closed-cqrs-mediator-zero-trust--compile-time-roslyn-analyzers) (`SecretBuffer` instantiated without deterministic disposal).
- **Resolution**: Confine cryptographic operations that consume `SecretBuffer.Span` strictly within the active `using` block.

### 5. `SafeSocketsHttpHandler` Blocks Legitimate Internal Services
- **Symptom**: Outbound HTTP requests to internal microservices fail with socket access exceptions.
- **Low-Level Cause**: By default, `SafeSocketsHttpHandler` blocks all RFC 1918 private IP ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) to prevent SSRF attacks.
- **Resolution**: Configure `SsrfProtectionOptions.AllowedRanges` explicitly to whitelist trusted internal subnets while keeping loopback and link-local addresses blocked.

---

## 🌐 Part of the EricksonLopez Ecosystem

`EricksonLopez.Security` is part of the standardized, high-performance, Native AOT-first .NET ecosystem:

- ⚡ [**EricksonLopez.Result**](https://github.com/ericksonlopezf/dotnet-result) — High-Performance Struct-Based Result Pattern & Telemetry.
- 🧱 [**EricksonLopez.SharedKernel**](https://github.com/ericksonlopezf/dotnet-shared-kernel) — Domain Primitives, Specifications, and Domain Events.
- 🔍 [**EricksonLopez.Specification**](https://github.com/ericksonlopezf/dotnet-specification) — Composable AOT-First Specification Pattern.
- 📬 [**EricksonLopez.Mediator**](https://github.com/ericksonlopezf/dotnet-mediator) — Zero-Allocation Struct-Based In-Memory Mediator Pipeline.
- 🔄 [**EricksonLopez.Transaction**](https://github.com/ericksonlopezf/dotnet-transaction) — Robust Distributed & Database Transaction Coordination.
- 🔁 [**EricksonLopez.Idempotency**](https://github.com/ericksonlopezf/dotnet-idempotency) — Fault-Tolerant Request Idempotency Engine.
- 🏢 [**EricksonLopez.MultiTenancy**](https://github.com/ericksonlopezf/dotnet-multitenancy) — Multi-Tenant Isolation & PostgreSQL RLS Integration.
- ⏱️ [**EricksonLopez.Concurrency**](https://github.com/ericksonlopezf/dotnet-concurrency) — Checked Version Transitions & Optimistic Concurrency Control.
- 🗄️ [**EricksonLopez.DapperExtensions**](https://github.com/ericksonlopezf/dotnet-dapper-extensions) — High-Performance Micro-ORM Multi-Mapping & Dialect Adapters.

---

## 🤝 Contributing

We welcome community contributions! Please review our guidelines prior to opening pull requests:

### Development Environment Prerequisites
- [.NET 10.0 LTS SDK](https://dotnet.microsoft.com/download)
- Visual Studio 2022 (v17.12+) or VS Code with C# Dev Kit
- PowerShell 7.4+

### Local Verification Commands

```bash
# 1. Clone the repository
git clone https://github.com/ericksonlopezf/dotnet-security.git
cd dotnet-security

# 2. Build entire solution in Release configuration
dotnet build EricksonLopez.Security.slnx -c Release

# 3. Run all unit and integration test suites
dotnet test EricksonLopez.Security.slnx -c Release

# 4. Verify Native AOT compilation
dotnet run --project tests/EricksonLopez.Security.AotSmokeTest -c Release

# 5. Run mutation testing via Stryker.NET
dotnet stryker --config-file stryker-config.json
```

Please review the following guides before submitting pull requests:
- [**Contributing Guide**](https://github.com/ericksonlopezf/dotnet-security/blob/main/CONTRIBUTING.md) — Development workflow, branching, and PR checklist.
- [**Code of Conduct**](https://github.com/ericksonlopezf/dotnet-security/blob/main/CODE_OF_CONDUCT.md) — Contributor Covenant v2.1 standards.
- [**Security Policy**](https://github.com/ericksonlopezf/dotnet-security/blob/main/SECURITY.md) — Vulnerability reporting SLA and supply chain security.
- [**Support Policy**](https://github.com/ericksonlopezf/dotnet-security/blob/main/SUPPORT.md) — Community support channels and enterprise assistance.
- [**Governance**](https://github.com/ericksonlopezf/dotnet-security/blob/main/GOVERNANCE.md) — Project leadership and architectural decision process.

---

## 📄 License

Distributed under the [MIT License](https://github.com/ericksonlopezf/dotnet-security/blob/main/LICENSE).

Copyright © 2026 Erickson Lopez. All rights reserved.
