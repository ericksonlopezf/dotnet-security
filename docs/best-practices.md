# Best Practices — EricksonLopez.Security

> **Version**: v2.0.0  
> **Format**: Actionable security and implementation guidelines derived from the public API.

---

## 1. Key Management

### ✅ DO: Generate keys with explicit purpose binding
```csharp
await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.TokenProtection);
```
Each purpose has an isolated key. This prevents key reuse attacks between subsystems.

### ❌ DON'T: Reuse a single key for all operations
A compromised `SecretProtection` key must not expose `TokenProtection` data and vice versa.

### ✅ DO: Automate key rotation with `KeyRotationPolicy`
```csharp
var policy = new KeyRotationPolicy(ValidityPeriod: TimeSpan.FromDays(90), GracePeriod: TimeSpan.FromDays(7));
```
Set `ValidityPeriod` based on your threat model. Rotate at least every 90 days for production PII data.

### ✅ DO: Use a persistent `IKeyStore` backend in production
`InMemoryKeyStore` is designed for development, testing, and transient workloads. In multi-instance production environments, replace it with a persistent or distributed key store.

> [!IMPORTANT]
> **Cloud KMS & Secret Adapters (`ADR-011`/`012`/`013`)**: In production, register a live cloud KMS/Vault adapter (`AddAzureKeyVaultSecurity`, `AddAwsSecurity`, `AddGoogleCloudSecurity`, or `AddHashiCorpVaultSecurity`) so data-encryption keys are envelope-wrapped by hardware/cloud KEKs. Reserve `FakeKeyStore` and `FakeSecretProtector` (`EricksonLopez.Security.Testing`) strictly for offline unit tests.

---

## 2. Password Hashing

### ✅ DO: Use Argon2id for all new deployments
```csharp
// Configure CompositePasswordHasher with Argon2id as primary:
services.AddSingleton<IPasswordHasher>(sp =>
    new CompositePasswordHasher(
        primaryHasher: sp.GetRequiredService<Argon2idPasswordHasher>(),
        additionalHashers: [sp.GetRequiredService<Pbkdf2PasswordHasher>()]));
```
`Argon2idPasswordHasher` implements genuine memory-hard RFC 9106 Argon2id (`64 MiB` memory, `3` iterations, `4` lanes by default via `Konscious.Security.Cryptography.Argon2`, [ADR-031](./adr/adr-031-konscious-argon2id-rfc9106-adoption.md)).

> [!NOTE]
> `AddPasswordSecurity()` registers `Pbkdf2PasswordHasher` (210,000 iterations) as primary by default. To designate `Argon2idPasswordHasher` as primary for new user credentials, configure `CompositePasswordHasher` as shown above.

### ✅ DO: Check `NeedsRehash()` and transparently rehash on login
```csharp
var result = passwordHasher.VerifyPassword(password.AsSpan(), storedHash);
if (result == PasswordVerificationResult.SuccessRehashNeeded)
{
    await db.UpdateHashAsync(userId, passwordHasher.HashPassword(password.AsSpan()));
}
```

### ✅ DO: Tune Argon2id cost parameters to target 300–500ms hash time
```csharp
var hasher = new Argon2idPasswordHasher(memorySizeKb: 131072, iterations: 4, parallelism: 8);
```
Measure on production hardware. Increase `memorySizeKb` until hash time is in target range.

### ❌ DON'T: Use SHA-256/SHA-512 directly for password hashing
These are not KDFs — they don't include salts, iterations, or memory-hardening. Always use `IPasswordHasher`.

### ❌ DON'T: Pass `PasswordHash.Value` to logging frameworks
`PasswordHash.ToString()` is safe (returns `[REDACTED PASSWORD HASH]`). Accessing `.Value` should be limited to storage operations.

---

## 3. Token & API Key Security

### ✅ DO: Store only token hashes, never plaintext tokens
```csharp
var tokenHash = tokenHasher.HashToken(rawToken.AsSpan());
await db.SaveAsync(tokenHash); // Store hash only
// Send rawToken to user in HTTP response — never persist it
```

### ✅ DO: Use HMAC-SHA256 with a pepper key for token hashing
```csharp
var pepperKey = await keyVault.GetKeyAsync("token-pepper-key"); // byte[32]
var hasher = new HmacSha256TokenHasher(pepperKey);
```
`HmacSha256TokenHasher` enforces a minimum 32-byte (256-bit) pepper key at construction time (unkeyed hashing is rejected) so a database dump never exposes token digests to offline rainbow-table attacks.

### ✅ DO: Use `OpaqueToken` for log-safe token handling
`OpaqueToken.ToString()` returns `[REDACTED]`. Pass `OpaqueToken` through the call stack; access `.Value` only at the HTTP response boundary.

### ✅ DO: Revoke API keys immediately when compromised
```csharp
await apiKeyStore.RevokeAsync(keyId);
```
`ApiKeyValidator` checks `IsActive()` on every validation — revoked keys are immediately rejected.

### ❌ DON'T: Compare token strings with `==` or `string.Equals`
Always use `ConstantTimeComparer.FixedTimeEquals` or `HmacSha256TokenHasher.VerifyToken` for token comparison.

---

## 4. Memory Safety

### ✅ DO: Always wrap key material in `using` scopes
```csharp
using (var secretBuffer = SecretBuffer.CreateRandom(32))
{
    // Use secretBuffer.Span for cryptographic operations
} // CryptographicOperations.ZeroMemory called here
```

### ✅ DO: Use `Redacted<T>` for all sensitive fields in DTOs
```csharp
public record UserDto(string UserId, Redacted<string> ApiKey, Redacted<string> Password);
```
Prevents accidental logging of sensitive data through ASP.NET serialization or structured logging.

### ❌ DON'T: Store plaintext secrets in `string` variables beyond their immediate scope
Strings are immutable and GC-managed — their memory cannot be reliably zeroed. Use `SecretBuffer` for key material and `Redacted<T>` for strings.

---

## 5. Dependency Injection

### ✅ DO: Use granular DI methods when you don't need all services
```csharp
// Password-only service (no key management overhead)
services.AddPasswordSecurity();
services.AddTokenSecurity();
```

### ✅ DO: Replace `InMemoryApiKeyStore` with a persistent store in production
```csharp
services.AddSingleton<IApiKeyStore>(sp => new DatabaseApiKeyStore(connectionString));
```

### ✅ DO: Replace `InMemoryKeyStore` with a persistent store in production
```csharp
// Example: Live Azure Key Vault KMS adapter or custom database store
services.AddAzureKeyVaultSecurity(options => options.VaultUri = new Uri("https://prod-kv.vault.azure.net/"));
```
*(For offline unit tests without cloud accounts, use `FakeKeyStore` from `EricksonLopez.Security.Testing`).*

---

## 6. Secret Resolution

### ✅ DO: Use URI-scheme references in configuration, not raw values
```json
{
  "DatabasePassword": "env:Database:Password",
  "ThirdPartyApiKey": "store:third-party-api-key"
}
```
Load with `CompositeSecretResolver.ResolveAsync()`. This allows switching between backends (env in dev, vault in prod) without code changes.

### ❌ DON'T: Enable `raw:` scheme in production
`raw:VALUE` is disabled by default (`allowRawSecrets: false`) in `CompositeSecretResolver`. Never enable `allowRawSecrets: true` outside isolated local unit tests.

---

## 7. Zero Trust ABAC

### ✅ DO: Default to `DenyOverrides` combining algorithm
In Zero Trust, explicit Deny should always win over any number of Permit rules. `DenyOverrides` is the default and the correct choice.

### ✅ DO: Include all relevant subject attributes in `AbacContext`
```csharp
var context = new AbacContext()
    .WithSubject("Role", "Manager")
    .WithSubject("MfaVerified", true)
    .WithSubject("ClearanceLevel", 3)
    .WithResource("Classification", "Confidential")
    .WithAction("Export");
```
Incomplete contexts may result in incorrect Deny decisions due to missing attributes.

### ❌ DON'T: Rely solely on role-based access control
Combine role attributes (`Role == "Admin"`) with context attributes (`MfaVerified == true`, `SourceIP in TrustedRange`) for true Zero Trust enforcement.

---

## 8. Observability

### ✅ DO: Subscribe to `SecurityActivitySource` before any operations
```csharp
using var listener = new ActivityListener
{
    ShouldListenTo = source => source.Name == SecurityActivitySource.SourceName,
    Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
    ActivityStarted = activity => Console.WriteLine($"[TRACE] {activity.OperationName}"),
};
ActivitySource.AddActivityListener(listener);
```

### ✅ DO: Monitor `SecurityMeter.Argon2idHashingDurationMs` histogram in production
A sudden increase in `"security.passwords.argon2id.duration"` signals server overload or a DoS attack targeting the password hashing endpoint. Alert on P99 > 2000ms.

### ✅ DO: Alert on spikes in `PasswordVerificationsTotal` with `result=Failed` tag
Unusual volumes of failed verifications indicate a credential stuffing attack.

---

## 9. Native AOT

### ✅ DO: Use the Span-based API overloads in AOT-published applications
```csharp
// Zero-allocation, AOT-safe
engine.Encrypt(plaintextSpan, keySpan, aadSpan);
comparer.FixedTimeEquals(left, right);
hasher.HashPassword(password.AsSpan());
```

### ❌ DON'T: Use reflection-based serialization of `SecurityEnvelope`
Use `BinarySecurityEnvelopeSerializer` — it uses deterministic binary format with no reflection.
