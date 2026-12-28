# Level 01: Quick Start — AEAD Encryption, Password Hashing & Tokens

> **Showcase Level**: Level 1  
> **Source Code**: [`samples/EricksonLopez.Security.Showcase/Levels/Level1_QuickStart.cs`](../../samples/EricksonLopez.Security.Showcase/Levels/Level1_QuickStart.cs)  
> **Packages**: `EricksonLopez.Security`, `EricksonLopez.Security.Abstractions`

---

## 1. Minimum Functional Configuration

`AddEricksonLopezSecurity()` wires all core cryptographic engines, key lifecycle managers, default password hashers (`Pbkdf2PasswordHasher` with 210,000 SHA-512 rounds + `Argon2idPasswordHasher`), token generators, and `ISecretProtector`:

```csharp
using System;
using System.Text;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Randomness;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddEricksonLopezSecurity();
await using var provider = services.BuildServiceProvider();

var keyLifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
var secretProtector = provider.GetRequiredService<ISecretProtector>();
var hasher = provider.GetRequiredService<IPasswordHasher>();
var tokenGenerator = provider.GetRequiredService<ITokenGenerator>();

using var key = (await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;

byte[] plaintext = Encoding.UTF8.GetBytes("TaxId=demo-" + CryptographicRandom.Shared.GetHexString(6));
var encrypted = (await secretProtector.ProtectAsync(plaintext, KeyPurpose.SecretProtection)).Value;
var decrypted = (await secretProtector.UnprotectAsync(encrypted)).Value;

var credential = "DemoPass!" + CryptographicRandom.Shared.GetUrlSafeString(16);
string digest = hasher.HashPassword(credential.AsSpan());
var verified = hasher.VerifyPassword(credential.AsSpan(), digest);
bool needsRehash = hasher.NeedsRehash(digest);

var opaque = tokenGenerator.GenerateToken(32);
Console.WriteLine($"Decrypted={decrypted.Length}b, Verify={verified}, NeedsRehash={needsRehash}, Token={new Redacted<OpaqueToken>(opaque)}");
```
