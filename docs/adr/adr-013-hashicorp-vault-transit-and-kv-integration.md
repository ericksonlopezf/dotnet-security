# ADR-013: HashiCorp Vault Transit and KV v2 Satellite Integration

## Status
Accepted

## Date
2026-09-04

## Context
Multi-cloud, hybrid, and on-premises enterprise environments frequently utilize HashiCorp Vault for centralized key management and dynamic secret distribution across container clusters (Kubernetes).

## Decision
1. **Satellite Package**: `EricksonLopez.Security.HashiCorpVault` encapsulates Vault-specific API mechanics.
2. **Adapter Implementations**:
   - `HashiCorpVaultKeyStore`: Implements `IKeyStore` leveraging the Vault Transit secrets engine.
   - `HashiCorpVaultSecretStore`: Implements `ISecretStore` leveraging the Vault KV v2 engine.
3. **DI Registration**: Exposes `services.AddHashiCorpVaultSecurity(...)`.

## Implementation Status (Production API & Testing)
The v2.0.0 implementation of `HashiCorpVaultKeyStore` and `HashiCorpVaultSecretStore` provides production-grade integration directly with HashiCorp Vault's Transit secrets engine (DEK wrap/unwrap) and KV v2 secrets engine via authenticated HTTP/REST API endpoints (`HashiCorpVaultClient` + `VaultPathValidator` over `SafeSocketsHttpHandler`); see [Showcase Level 09](../../samples/EricksonLopez.Security.Showcase/Levels/Level9_ExtensionsAndCloudKms.cs). For local development and CI testing environments without an active Vault cluster, consumers use the dedicated in-memory test doubles in `EricksonLopez.Security.Testing` (`FakeKeyStore`, `FakeSecretProtector`, `FakeSecretStore`).

## Consequences
- **Positive**: Cloud-neutral secrets and key management contracts with genuine Vault Transit / KV-v2 integration are fully operational in v1.0, while local test doubles remain strictly isolated in `EricksonLopez.Security.Testing`.
- **Negative**: Applications targeting live Vault require configured Vault address and authentication tokens (`VAULT_TOKEN`).
