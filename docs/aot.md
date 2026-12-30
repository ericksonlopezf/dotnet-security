# Native AOT Compilation & Trimming Compatibility — EricksonLopez.Security

> **Version**: v2.0.0  
> **Target Frameworks**: .NET 10.0 LTS (`net10.0`) | `netstandard2.0` (`EricksonLopez.Security.Analyzers`)  
> **Native AOT Status**: 19 of 22 runtime packages are trim-safe & verified under `PublishAot=true`; 3 runtime packages explicitly opt out (see matrix below)

---

## 1. Native AOT Mandate & Architectural Invariants

`EricksonLopez.Security` is engineered under the strict constraint that modern cloud-native .NET applications require deterministic startup latency, reduced memory footprints, and minimized container image sizes achieved through **Native AOT compilation** (`dotnet publish -c Release /p:PublishAot=true`).

To guarantee Native AOT publishing without trimming warnings or runtime reflection failures, the entire ecosystem adheres to five non-negotiable invariants:

1. **Zero Runtime Reflection**: No `Type.GetType(string)`, `Activator.CreateInstance()`, or private member reflection across any core or satellite package.
2. **Deterministic Binary Serialization**: Binary payloads and security envelopes (`SecurityEnvelope`) are serialized and parsed exclusively using deterministic span operations via `System.Buffers.Binary.BinaryPrimitives`.
3. **Zero Dynamic Code Generation**: No `System.Reflection.Emit`, expression tree compilation (`Compile()`), or runtime IL weaving.
4. **Explicit Dependency Injection**: Service registrations avoid ambient assembly scanning; all DI descriptors use explicit factory delegates or open-generic registrations vetted by the trimming analyzer.
5. **Strict MSBuild Compilation Guardrails**:
   ```xml
   <IsAotCompatible Condition="'$(IsAotCompatible)' == ''">true</IsAotCompatible>
   <EnableTrimAnalyzer Condition="'$(EnableTrimAnalyzer)' == ''">true</EnableTrimAnalyzer>
   <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
   ```

---

## 2. Package-by-Package AOT Compatibility Matrix

All 23 packages are assessed for Native AOT and trimming safety (22 runtime packages + 1 build-time analyzer). All **19** AOT-compatible runtime packages are directly referenced and executed in [`tests/EricksonLopez.Security.AotSmokeTest`](../tests/EricksonLopez.Security.AotSmokeTest). The build-time diagnostic analyzer package (`EricksonLopez.Security.Analyzers`) targets `netstandard2.0` and runs inside the compiler process. Three runtime packages explicitly set `<IsAotCompatible>false</IsAotCompatible>` due to XML canonicalization reflection (`Saml2`), gRPC/Protobuf dynamic code (`GoogleCloud`), or OTel SDK constraints (`OpenTelemetry`) (see `❌ No` entries below):

| # | Package Name | Target Frameworks | Native AOT | Trimming Verification |
|:---:|---|---|:---:|---|
| **01** | `EricksonLopez.Security.Abstractions` | `net10.0` | ✅ Yes | Minimal dependency (`EricksonLopez.Result`); domain primitives and contracts. |
| **02** | `EricksonLopez.Security` | `net10.0` | ✅ Yes | AES-256-GCM, ChaCha20-Poly1305, classical HKDF-AES-256-GCM, RFC 9106 Argon2id, and binary envelope. |
| **03** | `EricksonLopez.Security.Cryptography` | `net10.0` | ✅ Yes | CSPRNG, blind indexing, constant-time primitives, and span key derivation. |
| **04** | `EricksonLopez.Security.AspNetCore` | `net10.0` | ✅ Yes | Security headers, RFC 9449 DPoP validator, API key auth, and Identity bridge. |
| **05** | `EricksonLopez.Security.Mediator` | `net10.0` | ✅ Yes | Fail-closed `ZeroTrustAuthorizationBehavior` pipeline over `Result` / `Result<T>`. |
| **06** | `EricksonLopez.Security.Network` | `net10.0` | ✅ Yes | Custom `SafeSocketsHttpHandler` SSRF filters and `TenantIpAccessEvaluator`. |
| **07** | `EricksonLopez.Security.Mfa` | `net10.0` | ✅ Yes | RFC 6238 TOTP/HOTP span-based integer math, Base32, and recovery codes. |
| **08** | `EricksonLopez.Security.ZeroTrust` | `net10.0` | ✅ Yes | Strongly-typed multidimensional ABAC policy rule evaluation. |
| **09** | `EricksonLopez.Security.ZeroTrust.PostgreSql` | `net10.0` | ✅ Yes | Durable PostgreSQL token revocation store (`NpgsqlDataSource`, `<IsAotCompatible>true</IsAotCompatible>`, ecosystem ADR-052). |
| **10** | `EricksonLopez.Security.WebAuthn.Fido2` | `net10.0` | ✅ Yes | Span CBOR parsing via `CborReader` and source-generated `WebAuthnJsonContext`. |
| **11** | `EricksonLopez.Security.WebAuthn.Fido2.Mds3` | `net10.0` | ✅ Yes | Source-generated `Mds3JsonContext` and JWS certificate-chain BLOB validation. |
| **12** | `EricksonLopez.Security.Saml2` | `net10.0` | ❌ No | Depends on `System.Security.Cryptography.Xml` which uses runtime reflection for XML canonicalization (`<IsAotCompatible>false</IsAotCompatible>`). |
| **13** | `EricksonLopez.Security.Pki` | `net10.0` | ✅ Yes | In-box `X509Chain` and `X509CertificateLoader`. |
| **14** | `EricksonLopez.Security.Privacy.Hibp` | `net10.0` | ✅ Yes | Span-based SHA-1 k-anonymity range comparison over HTTP responses. |
| **15** | `EricksonLopez.Security.Cryptography.XmlDSig` | `net10.0` | ✅ Yes | Pure Native AOT W3C C14N 1.0/1.1/Exclusive C14N (`CanonicalXmlSerializer`) and XMLDSig engine (`<IsAotCompatible>true</IsAotCompatible>`, zero `System.Security.Cryptography.Xml` dependency per ecosystem ADR-054). |
| **16** | `EricksonLopez.Security.Cryptography.Pkcs11` | `net10.0` | ✅ Yes | Direct native Cryptoki P/Invoke interop (`<IsAotCompatible>true</IsAotCompatible>`); managed surface and struct layout verified in `AotSmokeTest`. |
| **17** | `EricksonLopez.Security.Azure` | `net10.0` | ✅ Yes | Azure Key Vault Keys (envelope wrapping) and Secrets SDK adapter verified under `PublishAot=true`. |
| **18** | `EricksonLopez.Security.Aws` | `net10.0` | ✅ Yes | AWS KMS (envelope wrapping) and Secrets Manager SDK adapter verified under `PublishAot=true`. |
| **19** | `EricksonLopez.Security.GoogleCloud` | `net10.0` | ❌ No | `Google.Cloud.Kms.V1` / `SecretManager.V1` gRPC and Protobuf dependencies require dynamic code (`<IsAotCompatible>false</IsAotCompatible>`). |
| **20** | `EricksonLopez.Security.HashiCorpVault` | `net10.0` | ✅ Yes | Vault Transit & KV v2 REST adapter using reflection-free `Utf8JsonWriter` and `JsonDocument`. |
| **21** | `EricksonLopez.Security.OpenTelemetry` | `net10.0` | ❌ No | OpenTelemetry SDK requires reflection (`<IsAotCompatible>false</IsAotCompatible>` per [ADR-019](./adr/adr-019-opentelemetry-satellite-strategy.md)). |
| **22** | `EricksonLopez.Security.Testing` | `net10.0` | ✅ Yes | In-memory test doubles (`FakeKeyStore`, `FakeSecretProtector`) and deterministic RNG. |
| **23** | `EricksonLopez.Security.Analyzers` | `netstandard2.0` | N/A | Build-time Roslyn diagnostic analyzer executed inside compiler. |

---

## 3. Reflection-Free Design Patterns

### 1. Span-Based Binary Parsing with `BinaryPrimitives`
Rather than relying on reflection-based serialization, all security envelope fields are packed deterministically:

```csharp
// Zero reflection, zero trimming ambiguity
public static void WriteEnvelopeHeader(Span<byte> destination, byte formatVersion, byte algorithmId, ushort keyIdLength)
{
    destination[0] = formatVersion;
    destination[1] = algorithmId;
    BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(2, 2), keyIdLength);
}
```

### 2. High-Performance CBOR Decoding without Code Generation
`EricksonLopez.Security.WebAuthn.Fido2` parses WebAuthn authenticator data and attestation statements using the runtime's native `System.Formats.Cbor.CborReader`, navigating maps, byte strings, and integer tags without reflection or source generation overhead.

### 3. XML Digital Signatures & SAML Hardening
`EricksonLopez.Security.Saml2` and `EricksonLopez.Security.Cryptography.XmlDSig` explicitly instantiate `XmlDocument` with safe `XmlReaderSettings`:
```csharp
var settings = new XmlReaderSettings
{
    DtdProcessing = DtdProcessing.Prohibit,
    XmlResolver = null,
    MaxCharactersInDocument = 10_000_000
};
```

---

## 4. Automated Native AOT Verification (Smoke Test)

The repository includes an executable Native AOT smoke test application located in [`tests/EricksonLopez.Security.AotSmokeTest`](../tests/EricksonLopez.Security.AotSmokeTest):

### Project Configuration
```xml
<PropertyGroup>
  <OutputType>Exe</OutputType>
  <TargetFramework>net10.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <InvariantGlobalization>true</InvariantGlobalization>
  <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
</PropertyGroup>
```

### Running the Smoke Test
Execute full ahead-of-time publishing to compile the application down to a native machine executable:

```bash
# Windows
dotnet publish tests/EricksonLopez.Security.AotSmokeTest/EricksonLopez.Security.AotSmokeTest.csproj -c Release -r win-x64 --self-contained

# Linux
dotnet publish tests/EricksonLopez.Security.AotSmokeTest/EricksonLopez.Security.AotSmokeTest.csproj -c Release -r linux-x64 --self-contained
```

### Verified Subsystems under AOT Execution (All 19 AOT-Compatible Assemblies)
1. **Core & Primitives (`Abstractions`, `Security`, `Cryptography`)**: AES-256-GCM, ChaCha20-Poly1305, binary security envelope serialize/deserialize, `Argon2idPasswordHasher` (RFC 9106 `Konscious`), `Pbkdf2PasswordHasher`, `SecretBuffer` scrubbing, `KeyRing`, `HmacBlindIndexService`, `MakerChecker`, `BinaryImageInspector`, and `PciDataGuard`.
2. **HSM & XML Digital Signatures (`Cryptography.Pkcs11`, `Cryptography.XmlDSig`)**: Unmanaged struct layout sizing and `Pkcs11Options` DI registration surface without requiring physical HSM hardware; pure Native AOT `CanonicalXmlSerializer` and `XmlDigitalSignatureService` enveloped signing/verification without `System.Security.Cryptography.Xml`.
3. **Authentication & Passkeys (`Mfa`, `WebAuthn.Fido2`, `WebAuthn.Fido2.Mds3`)**: RFC 6238 TOTP, Base32, recovery codes, `CoseKeyParser`, RFC 8032 `Ed25519Verifier`, and `Mds3AttestationTrustStore` status enforcement.
4. **Zero Trust, PostgreSQL & Mediator (`ZeroTrust`, `ZeroTrust.PostgreSql`, `Mediator`)**: `AbacPolicyEngine` Deny-Overrides evaluation, `PostgreSqlTokenRevocationStore` (`NpgsqlDataSource`), and `ZeroTrustAuthorizationBehavior` over `Result<string>` requests across `SecurityPlane.Tenant`.
5. **Perimeter, PKI & Breach Detection (`Network`, `Pki`, `Privacy.Hibp`, `AspNetCore`)**: `IpAddressRange`, `TenantIpAccessEvaluator`, `CertificateChainValidator` (ephemeral RSA-2048 self-signed cert), `HaveIBeenPwnedClient` padded k-anonymity range parsing, `DPoPProofValidator`, and `NullByteSanitizingStringJsonConverter`.
6. **Cloud KMS & Testing Fakes (`Azure`, `Aws`, `HashiCorpVault`, `Testing`)**: Cloud options/store instantiation, `VaultPathValidator` + `HashiCorpVaultClient` JSON wire path, `FakeKeyStore`, `FakeSecretProtector` AAD/purpose verification, and `DeterministicRandomNumberGenerator`.
