# Security Policy

## Supported Versions

We provide security updates and patches for active major and minor releases across all 23 packages of `EricksonLopez.Security`:

| Version | Supported          | Security Status |
| ------- | ------------------ | --------------- |
| 2.0.x   | :white_check_mark: | Current Active Candidate Release |
| 1.0.x   | :white_check_mark: | Published NuGet Baseline (upgrade to 2.0.0 recommended) |
| < 1.0.0 | :x:                | Unsupported (End of Life) |

---

## Reporting a Vulnerability

The security of `EricksonLopez.Security` and downstream systems relying upon it is paramount. If you discover a potential vulnerability or security flaw, we appreciate your help in disclosing it responsibly.

### Disclosure Process

1. **Do not open public GitHub issues or discussions for suspected security vulnerabilities.**
2. Send an email to **`ericksonlopezf@gmail.com`** with:
   - Detailed steps to reproduce the issue.
   - Proof of concept (PoC) code or demonstration script.
   - Potential impact assessment (e.g., side-channel leakage, plaintext exposure, denial of service).
   - Affected package(s) and version(s).
3. **Acknowledgment**: You will receive an initial response within 24 hours acknowledging receipt.
4. **Coordination & Patching**: The maintainers will investigate, reproduce, and prepare a patch within a private security advisory branch.
5. **Release & Advisory**: Once verified, a patched release will be published to NuGet, and a security advisory will be published with full credit to the reporter.

---

## Supply Chain Security

`EricksonLopez.Security` adheres to strict supply chain security standards:

- **Strong Name Signing**: All shipped assemblies are strong-name signed (public key committed in `EricksonLopez.public.snk` for deterministic public-signed CI builds; private signing key isolated exclusively inside the protected release publishing environment).
  - **Public Key**:
    ```text
    0024000004800000940000000602000000240000525341310004000001000100655c867cb6d2e3a8d53e10d858994a49ea6b428de6e1e2eec19c71f0409345a7bf1649e9208282982347d90153f237f1aef003468e4a913598faa0b96815de53ede401790587fef88c7869884cdbf4372e74a44facf7dd6995e9b832285f8c548f531e1886d6712632139b617cd4f13988021b7cc32b5c3af18f52e19ae2a6cc
    ```
- **Deterministic Builds**: Build outputs are reproducible across environments (`EmbedUntrackedSources=true`).
- **Sigstore Build Provenance Attestation**: Package artifacts (`.nupkg`) are cryptographically attested using GitHub's artifact attestation via Sigstore (`actions/attest-build-provenance@v2.4.0`), establishing verifiable tamper-proof supply chain lineage (`gh attestation verify`).
- **NuGet Trusted Publishing (OIDC)**: Automated package release utilizes OpenID Connect (OIDC) short-lived identity tokens (`NuGet/login@v1.2.0`), eliminating persistent long-lived API keys.
- **SourceLink**: All packages embed SourceLink metadata and symbol packages (`.snupkg`) enabling verified source debugging against GitHub commits.
- **Central Package Management (CPM)**: All package dependencies and versions are pinned centrally in `Directory.Packages.props` with strict transitive dependency auditing.

---

## Security Invariants & Boundaries

`EricksonLopez.Security` enforces the following defense-in-depth invariants by design:

1. **Authenticated Encryption (AEAD)**: Only AEAD ciphers (AES-256-GCM, ChaCha20-Poly1305, and classical HKDF-SHA256/512 + AES-256-GCM) are permitted. Legacy CBC or unauthenticated modes are not implemented and cannot be configured.
2. **Memory Scrubbing**: Sensitive buffers (`SecretBuffer`, `ProtectedSecret`, `CryptographicKey`) implement `IDisposable` and immediately zero their contents via `CryptographicOperations.ZeroMemory` inside deterministic `Dispose()`.
3. **Side-Channel Timing Resistance**: All credential, token, HMAC digest, and hash verifications use constant-time operations (`CryptographicOperations.FixedTimeEquals`, `ConstantTimeComparer`, and branchless hex decoding in `HmacSha256TokenHasher`).
4. **Misuse-Resistant Envelopes & Key Handling**: Payloads are bound to versioned binary security envelopes with unique 12-byte CSPRNG nonces, 16-byte authentication tags, and tenant AAD context; key stores enforce `KeyStatus` transitions (`Active` -> `Retired` -> `Revoked` -> `Destroyed`) with immediate cache invalidation and KMS/Transit envelope wrapping in cloud adapters.
5. **Anti-SSRF & XML Hardening**: Outbound HTTP clients wrapped with `SafeSocketsHttpHandler` / `SafeDnsResolver` block loopback, RFC 1918, link-local, and cloud IMDS (`169.254.169.254`) endpoints at socket connection time; `Saml2` and `Cryptography.XmlDSig` prohibit DTD/XXE (`DtdProcessing.Prohibit`, `XmlResolver = null`) and reject XML Signature Wrapping (XSW) transformations.
6. **Type-Safe Redaction**: Sensitive values wrapped in `Redacted<T>`, `Secret<T>`, and `OpaqueToken` never emit plaintext in `ToString()` or debugger representations (`ELS0005`).
7. **Native AOT & Trimming Safety**: 19 of 22 runtime packages (`IsAotCompatible=true`) are verified under `PublishAot=true`; 3 runtime packages (`Saml2`, `GoogleCloud`, `OpenTelemetry`) explicitly opt out (`IsAotCompatible=false`) due to upstream reflection/gRPC dependencies.
