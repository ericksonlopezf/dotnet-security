# Level 10: Enterprise Zero Trust Architecture & OpenTelemetry

> **Showcase Level**: Level 10  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level10_EnterpriseZeroTrust.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level10_EnterpriseZeroTrust.cs)  
> **Packages**: `EricksonLopez.Security.ZeroTrust`, `EricksonLopez.Security.OpenTelemetry`, `EricksonLopez.Security`

---

## 1. Multidimensional Zero Trust ABAC (`AbacPolicyEngine`)

Evaluates NIST SP 800-162 / XACML policies under `AbacCombiningAlgorithm.DenyOverrides`:
- **Scenario A**: MFA-verified Admin with Clearance 5 accessing Classification 4 from `US` -> `Permit`.
- **Scenario B**: Admin without MFA -> `Deny` (`RULE_DENY_NON_MFA_ADMIN`).
- **Scenario C**: Sanctioned country access -> `Deny` (`RULE_DENY_UNAPPROVED_GEOLOCATION`).

---

## 2. OpenTelemetry Cryptographic Tracing & Metrics

Listens directly to `SecurityActivitySource.SourceName` (`EricksonLopez.Security`) via `ActivityListener` and registers telemetry pipelines via both `AddEricksonLopezSecurityInstrumentation()` and `AddSecurityInstrumentation()` over `TracerProviderBuilder` and `MeterProviderBuilder`.
