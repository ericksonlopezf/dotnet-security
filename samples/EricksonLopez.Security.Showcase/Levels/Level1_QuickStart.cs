// Copyright © Erickson Lopez. MIT License.

using System;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Abstractions.Tokens;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Showcase;
using Microsoft.Extensions.DependencyInjection;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level1_QuickStart : ILevel
{
    public int LevelNumber => 1;

    public string Title => "Quick Start (Core Encryption, Hashes & Tokens)";

    Task ILevel.RunAsync() => RunAsync();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 1: QUICK START — MINIMUM FUNCTIONAL CONFIGURATION");
        Console.WriteLine("================================================================================");

        // 1. Minimum Dependency Injection Setup
        var services = new ServiceCollection();
        services.AddEricksonLopezSecurity();
        using var provider = services.BuildServiceProvider();

        // 2. Resolve Core Security Services
        var keyLifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
        var protector = provider.GetRequiredService<ISecretProtector>();
        var hasher = provider.GetRequiredService<IPasswordHasher>();
        var tokenGenerator = provider.GetRequiredService<ITokenGenerator>();

        Console.WriteLine("\n[1] Initializing Cryptographic Key Ring:");
        var activeKeyResult = await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection);
        using var activeKey = activeKeyResult.Value;
        Console.WriteLine($"  -> Active Key: {new Redacted<string>(activeKey.Metadata.KeyId.Value)} (v{activeKey.Metadata.Version}, Purpose: {activeKey.Metadata.Purpose})");

        Console.WriteLine("\n[2] Encrypting & Decrypting Sensitive Data (Authenticated Envelope):");
        var runtimePayload = "AccountRef=demo-acct-" + CryptographicRandom.Shared.GetHexString(6);
        var payloadBytes = Encoding.UTF8.GetBytes(runtimePayload);
        var envelopeResult = await protector.ProtectAsync(payloadBytes, KeyPurpose.SecretProtection);
        var envelopeBytes = envelopeResult.Value;
        Console.WriteLine($"  -> Plaintext length: {payloadBytes.Length} bytes");
        Console.WriteLine($"  -> Encrypted envelope length: {envelopeBytes.Length} bytes (Includes header, IV, ciphertext & GCM tag)");

        var decryptedResult = await protector.UnprotectAsync(envelopeBytes);
        var decryptedText = Encoding.UTF8.GetString(decryptedResult.Value);
        if (!ConstantTimeComparer.Equals(decryptedText, runtimePayload))
        {
            throw new InvalidOperationException("Decrypted payload mismatch.");
        }

        Console.WriteLine($"  -> Successfully Decrypted & Verified ({decryptedResult.Value.Length} bytes, redacted: {new Redacted<string>(decryptedText)})");

        Console.WriteLine("\n[3] Password Hashing with PBKDF2-HMAC-SHA512 / Argon2id:");
        var generatedCredential = "DemoPass!" + CryptographicRandom.Shared.GetUrlSafeString(16);
        var encodedDigest = hasher.HashPassword(generatedCredential.AsSpan());
        Console.WriteLine($"  -> Formatted Modular Hash: {new Redacted<string>(encodedDigest)}");

        var verificationResult = hasher.VerifyPassword(generatedCredential.AsSpan(), encodedDigest);
        Console.WriteLine($"  -> Password Verification: {verificationResult} (Success={verificationResult == PasswordVerificationResult.Success})");

        Console.WriteLine("\n[4] Cryptographic Token & OTP Generation:");
        var opaque = tokenGenerator.GenerateToken(32);
        var hexValue = tokenGenerator.GenerateHexToken(32);
        var urlSafeValue = tokenGenerator.GenerateUrlSafeToken(32);
        var numericValue = tokenGenerator.GenerateNumericCode(6);
        Console.WriteLine($"  -> OpaqueToken (auto-redacted): {new Redacted<OpaqueToken>(opaque)} (char length: {opaque.Value.Length})");
        Console.WriteLine($"  -> Hex Token (redacted): {new Redacted<string>(hexValue)} (char length: {hexValue.Length})");
        Console.WriteLine($"  -> URL-Safe Token (redacted): {new Redacted<string>(urlSafeValue)} (char length: {urlSafeValue.Length})");
        Console.WriteLine($"  -> Numeric 6-Digit OTP (redacted): {new Redacted<string>(numericValue)} (char length: {numericValue.Length})");

        Console.WriteLine("\n[5] Password Hasher Algorithm & Rehash Detection:");
        Console.WriteLine($"  -> Active Password Algorithm: {hasher.Algorithm}");
        var rehashSample = hasher.HashPassword(generatedCredential.AsSpan());
        var needsRehash = hasher.NeedsRehash(rehashSample);
        Console.WriteLine($"  -> Current Hash NeedsRehash: {needsRehash} (false = current parameters are up-to-date)");

        Console.WriteLine("--------------------------------------------------------------------------------");
    }
}
