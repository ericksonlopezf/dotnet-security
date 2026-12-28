# Level 04: Advanced Integration, Perimeter Hardening, DPoP & PKI

> **Showcase Level**: Level 4  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level4_AdvancedIntegration.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level4_AdvancedIntegration.cs)  
> **Packages**: `EricksonLopez.Security.AspNetCore`, `EricksonLopez.Security.Network`, `EricksonLopez.Security.Pki`, `EricksonLopez.Security.Abstractions`

---

## 1. Overview & Architectural Role

`Level 4` executes perimeter, ASP.NET Core, network SSRF, and PKI revocation checks deterministically offline:
- **ASP.NET Core Security Headers & Auth Context**: `SecurityHeadersOptions`, `ApiKeyAuthenticationOptions`, `RequestSecurityContext`, `BoundedAuthSchemeNames`, `AuthorizationFailureConstants`.
- **RFC 9449 DPoP & Generational Permission Cache**: `DPoPProofValidator`, `InMemoryDPoPReplayStore`, `GenerationalPermissionCache`, `DistributedCacheFailClosedTokenDenyList`, and `SafeMultiSchemeAuthorizationResultHandler`.
- **Kestrel Dual-Port & Tmpfs Secrets**: `KestrelDualPortExtensions`, `TmpfsSecretConfigurationSource`, `TmpfsSecretConfigurationProvider`.
- **SSRF & Tenant CIDR Evaluation**: `SafeHttpClientFactory`, `SafeSocketsHttpHandler`, `SafeDnsResolver`, `IpAddressRange` (`Contains`, equality operators), `TenantIpRule`.
- **PKI Revocation & Timestamping**: `CertificateChainValidator`, `OcspClient`, `CrlCache`, and `TimeStampClient` wired against `TestHttpMessageHandler`.
- **Domain Events & Key Ring**: `KeyRotatedEvent`, `KeyRevokedEvent`, `ApiKeyCreatedEvent`, `ApiKeyRevokedEvent`, `SecretRotatedEvent`, `SecurityPolicyViolatedEvent`, `IKeyRing`, and `IEncryptionKeyProvider`.
