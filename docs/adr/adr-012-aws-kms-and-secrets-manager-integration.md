# ADR-012: AWS KMS and Secrets Manager Satellite Integration

## Status
Accepted

## Date
2026-09-04

## Context
Deployments hosted on Amazon Web Services (AWS) require managing cryptographic keys in AWS Key Management Service (KMS) and application secrets in AWS Secrets Manager using IAM roles and AWS encryption envelopes.

## Decision
1. **Satellite Package Segregation**: `EricksonLopez.Security.Aws` provides isolated AWS integration without cloud vendor lock-in inside the core libraries.
2. **Adapter Implementations**:
   - `AwsKmsKeyStore`: Implements `IKeyStore` for persisting and resolving cryptographic keys via KMS data key envelopes.
   - `AwsSecretsManagerSecretStore`: Implements `ISecretStore` for managing application secrets.
3. **DI Registration**: Exposes `services.AddAwsSecurity(...)`.

## Implementation Status (Production SDK & Testing)
The v2.0.0 implementation of `AwsKmsKeyStore` and `AwsSecretsManagerSecretStore` provides production-grade integration directly with `AWSSDK.KeyManagementService` (KMS DEK envelope key wrapping via `IAmazonKeyManagementService`) and `AWSSDK.SecretsManager` (via `IAmazonSecretsManager`); see [Showcase Level 09](../../samples/EricksonLopez.Security.Showcase/Levels/Level9_ExtensionsAndCloudKms.cs). For local development and CI testing environments without active AWS credentials, consumers use the dedicated in-memory test doubles in `EricksonLopez.Security.Testing` (`FakeKeyStore`, `FakeSecretProtector`, `FakeSecretStore`).

## Consequences
- **Positive**: Native AWS KMS and Secrets Manager integration with hardware-backed KMS customer managed keys (CMK) is fully operational in v1.0, while local test doubles remain strictly isolated in `EricksonLopez.Security.Testing`.
- **Negative**: Applications targeting live AWS KMS require configured AWS IAM credentials or IAM Roles for Service Accounts (IRSA).
