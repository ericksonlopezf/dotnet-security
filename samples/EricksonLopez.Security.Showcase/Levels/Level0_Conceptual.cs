// Copyright © Erickson Lopez. MIT License.

using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Showcase;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level0_Conceptual : ILevel
{
    public int LevelNumber => 0;

    public string Title => "Conceptual Foundations & Cryptographic Invariants";

    Task ILevel.RunAsync()
    {
        Run();
        return Task.CompletedTask;
    }

    public static void Run()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 0: CONCEPTUAL FOUNDATIONS & ARCHITECTURAL INVARIANTS");
        Console.WriteLine("================================================================================");

        Console.WriteLine("\n[1] Architectural Mission & Security Invariants:");
        Console.WriteLine("  - Misuse-Resistance: Impossible to encrypt with weak defaults (AES-256-GCM / ChaCha20-Poly1305 mandatory).");
        Console.WriteLine("  - Memory Safety: Ephemeral key buffers and secrets wiped via CryptographicOperations.ZeroMemory.");
        Console.WriteLine("  - Native AOT Ready: Zero runtime code generation, zero reflection in hot cryptographic paths.");
        Console.WriteLine("  - Pure Clean Architecture: Abstractions layer depends strictly on EricksonLopez.Result.");
        Console.WriteLine("  - Cryptographic Agility: Versioned binary envelopes and HKDF-SHA512 + AES-256-GCM subkey isolation (ADR-025).");

        Console.WriteLine("\n[2] Foundational Value Objects & Type Safety:");

        // 1. KeyIdentifier & KeyVersion
        var identifier = KeyIdentifier.New();
        var keyVersion = KeyVersion.Initial;
        Console.WriteLine($"  -> KeyIdentifier: {identifier.Value} (Length: {identifier.Value.Length} chars)");
        Console.WriteLine($"  -> KeyVersion: {keyVersion.Value} (Next: {keyVersion.Next().Value})");

        // 2. Redacted<T> - Zero Accidental Log Leakage
        var sampleText = "Demo-PII-" + CryptographicRandom.Shared.GetHexString(8);
        var sensitivePii = new Redacted<string>(sampleText);
        Console.WriteLine($"  -> Redacted<T>.ToString() output: '{sensitivePii}' (Safe for structured logging)");
        if (!ConstantTimeComparer.Equals(sensitivePii.UnsafeValue, sampleText))
        {
            throw new InvalidOperationException("Redacted<T> authorized boundary check failed.");
        }

        // 3. High-Entropy Cryptographic Primitives
        var nonce = new Nonce(RandomNumberGenerator.GetBytes(12));
        var salt = new Salt(RandomNumberGenerator.GetBytes(16));
        var securityStamp = SecurityStamp.New();

        Console.WriteLine($"  -> Nonce (12-byte GCM IV): {new Redacted<Nonce>(nonce)}");
        Console.WriteLine($"  -> Salt (16-byte KDF Salt): {new Redacted<Salt>(salt)}");
        Console.WriteLine($"  -> SecurityStamp (State Invalidation): {securityStamp.Value}");

        Console.WriteLine("\n[3] Comparison with Alternative Solutions:");
        Console.WriteLine("  - vs. Microsoft.AspNetCore.DataProtection: Native AOT compatible, explicit key lifecycle, structured envelopes.");
        Console.WriteLine("  - vs. BCrypt.Net: OWASP 210,000-round PBKDF2-HMAC-SHA512 & RFC 9106 64 MiB memory-hard Argon2id with transparent migration.");
        Console.WriteLine("  - vs. Sustainsys.Saml2: Native XSW (XML Signature Wrapping) defense engine, strict schema validation.");
        Console.WriteLine("  - vs. Fido2NetLib: Allocation-conscious WebAuthn L3 ceremony engine with zero binary serialization overhead.");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }
}
