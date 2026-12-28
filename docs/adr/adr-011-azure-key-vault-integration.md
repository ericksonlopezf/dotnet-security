# ADR-011: Azure Key Vault Key and Secret Store Satellite Integration

## Status
Accepted

## Date
2026-09-04

## Context
Enterprise cloud architectures hosted on Microsoft Azure require persisting and resolving cryptographic keys and application secrets from Azure Key Vault (AKV) with hardware-security module (HSM) backing and Managed Identity / Azure RBAC access controls.

## Decision
1. **Satellite Package Segregation**: `EricksonLopez.Security.Azure` is implemented as an optional satellite adapter package, keeping `EricksonLopez.Security.Abstractions` and core libraries 100% free of cloud SDK dependencies.
2. **Adapter Implementation**:
   - `AzureKeyVaultKeyStore`: Implements `IKeyStore` to persist, retrieve, and transition cryptographic key metadata in Key Vault.
   - `AzureKeyVaultSecretStore`: Implements `ISecretStore` with secret prefix namespace isolation.
3. **DI Registration**: Exposes `services.AddAzureKeyVaultSecurity(...)` for easy DI configuration.

## Implementation Status (Production SDK & Testing)
The v2.0.0 implementation of `AzureKeyVaultKeyStore` and `AzureKeyVaultSecretStore` provides production-grade integration directly with `Azure.Security.KeyVault.Keys` (with KMS DEK envelope key wrapping via `CryptographyClient`) and `Azure.Security.KeyVault.Secrets` (via `SecretClient`); see [Showcase Level 09](../../samples/EricksonLopez.Security.Showcase/Levels/Level9_ExtensionsAndCloudKms.cs). For local development and CI testing environments without active Azure credentials, consumers use the dedicated in-memory test doubles in `EricksonLopez.Security.Testing` (`FakeKeyStore`, `FakeSecretProtector`, `FakeSecretStore`).

## Consequences
- **Positive**: Native Azure Key Vault integration with enterprise hardware-backed key protection is fully operational in v1.0, while local test doubles remain strictly isolated in `EricksonLopez.Security.Testing`.
- **Negative**: Applications targeting live Key Vault require configuring appropriate Azure credentials (`TokenCredential` / `DefaultAzureCredential`).
