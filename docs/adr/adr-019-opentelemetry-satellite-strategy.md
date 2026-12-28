# ADR-019: OpenTelemetry Observability Satellite Strategy

## Status
Accepted

## Date
2026-09-01

**Date**: 2026-09-01  
**Status**: Accepted  
**Deciders**: EricksonLopez.Security Core Team

---

## Context

Enterprise teams that adopt `EricksonLopez.Security` need observability into security operations:

- **Latency** — How long do KMS calls take? Is Argon2id adding latency spikes?
- **Key lifecycle events** — How often are keys being rotated? Are there unexpected revocations?
- **Authentication signals** — How many failed API key validations occur per minute?
- **Encryption volume** — How many encrypt/decrypt operations per service instance?

Competitors rarely provide cohesive out-of-the-box security metrics and distributed traces without pulling heavy SDK dependencies into domain assemblies.

However, introducing OpenTelemetry (OTel) into the core packages would violate two critical invariants:
1. **`EricksonLopez.Security.Abstractions` must be zero-dependency** (ADR-001).
2. **`EricksonLopez.Security` core must minimize transitive dependencies** to maintain AOT compatibility and portability.

---

## Decision

### Architecture: Optional Satellite Package

Introduce a new optional NuGet package: **`EricksonLopez.Security.OpenTelemetry`**.

#### Invariants (Non-Negotiable)

1. **OTel SDK NEVER enters `Abstractions` or `Core`** — The `OpenTelemetry`, `OpenTelemetry.Api`, and `System.Diagnostics.DiagnosticSource` packages are dependencies of `EricksonLopez.Security.OpenTelemetry` ONLY.
2. **Core uses `System.Diagnostics.Activity` source pattern** — The core package publishes `ActivitySource` named `"EricksonLopez.Security"` for opt-in tracing. This uses the zero-dependency BCL `System.Diagnostics.DiagnosticSource` which is inbox in .NET 5+. No OTel reference needed in core.
3. **The satellite is strictly additive** — Adding or removing the OTel package does not change any behavior in the core. It only subscribes to the `ActivitySource` and `Meter` events emitted by core.

#### Shipped Instrumentation Surface

| Signal | Instrument | Name |
|---|---|---|
| Trace span | `Activity` | `security.encrypt`, `security.decrypt`, `security.secret.protect`, `security.secret.unprotect` |
| Trace span | `Activity` | `security.password.hash`, `security.password.verify` |
| Trace span | `Activity` | `security.key.wrap`, `security.key.unwrap` |
| Counter | `Counter<long>` | `security.encrypt.total`, `security.decrypt.total` |
| Counter | `Counter<long>` | `security.key.rotations_total`, `security.key.revocations_total`, `security.key.destructions_total` (zero high-cardinality `security.key.version` metric tags) |
| Counter | `Counter<long>` | `security.apikey.validations_total` (`security.result`) |
| Counter | `Counter<long>` | `security.password.verifications_total` (`security.result`, `security.hash.algorithm`) |
| Histogram | `Histogram<double>` | `security.passwords.argon2id.duration` (`SecurityMeter.Argon2idHashingDurationMs`) |
| Histogram | `Histogram<double>` | `security.pbkdf2.hashing_duration_ms`, `security.legacypbkdf2.hashing_duration_ms` |

#### Attribute Conventions

- `security.algorithm` — e.g., `aes-256-gcm`, `chacha20-poly1305`, `hkdf-aes-256-gcm`
- `security.hash.algorithm` — e.g., `argon2id`, `pbkdf2-sha512`
- `security.key.version` — trace span attribute only (never attached to `Meter` counters/histograms to prevent cardinality exhaustion)
- `security.error.code` — `SecurityError` discriminant on failure spans

#### DI Registration

```csharp
builder.Services.AddOpenTelemetry()
    .WithTracing(t => t.AddEricksonLopezSecurityInstrumentation()) // or .AddSecurityInstrumentation()
    .WithMetrics(m => m.AddEricksonLopezSecurityInstrumentation()); // or .AddSecurityInstrumentation()
```

#### ActivitySource & Meter in Core

`EricksonLopez.Security.Diagnostics` exposes:

```csharp
public static class SecurityActivitySource
{
    public const string SourceName = "EricksonLopez.Security";
    public static readonly ActivitySource Instance = new(SourceName, "1.1.0");
}
```

This is a zero-dependency addition using inbox BCL types. The OpenTelemetry SDK subscribes to `SecurityActivitySource.SourceName` and `SecurityMeter.MeterName` only when `EricksonLopez.Security.OpenTelemetry` is registered.

---

## Implementation Status

**Implemented & Shipped (`v1.0.0` – `v2.0.0`)** in `src/EricksonLopez.Security/Diagnostics/` and `src/EricksonLopez.Security.OpenTelemetry/`.

---

## Consequences

- **Positive**: Becomes the only .NET security library with first-class OTel observability. Highly attractive to enterprise teams already invested in OTel (Jaeger, Tempo, Datadog, Honeycomb). Zero impact on core if not installed.
- **Negative**: Adds a new package to maintain. If `System.Diagnostics.ActivitySource` API surface changes (unlikely), minor updates to core are required. Teams not using OTel see no benefit from this investment.

---

## References

- [ADR-001: Bounded Context and Package Strategy](./adr-001-bounded-context-and-package-strategy.md)
- [product-strategy.md §8 — LATER-1](../product-strategy.md)
- [OpenTelemetry .NET SDK](https://github.com/open-telemetry/opentelemetry-dotnet)
- [OpenTelemetry Semantic Conventions for Security](https://opentelemetry.io/docs/specs/semconv/)
- [System.Diagnostics.ActivitySource — BCL](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.activitysource)
