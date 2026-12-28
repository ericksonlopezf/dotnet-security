// Copyright © Erickson Lopez. MIT License.

using System;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Privacy.Hibp.DependencyInjection;
using EricksonLopez.Security.Privacy.Hibp.Models;
using EricksonLopez.Security.Randomness;
using EricksonLopez.Security.Showcase;
using EricksonLopez.Security.Showcase.Support;
using Microsoft.Extensions.DependencyInjection;

namespace EricksonLopez.Security.Sample.Levels;

public sealed class Level6_ErrorHandlingAndResilience : ILevel
{
    public int LevelNumber => 6;

    public string Title => "Fault Models, SecurityError Catalog & Tamper Resilience";

    Task ILevel.RunAsync() => RunAsync();

    public static async Task RunAsync()
    {
        Console.WriteLine("\n================================================================================");
        Console.WriteLine("  LEVEL 6: FUNCTIONAL ERROR HANDLING & RESILIENCE");
        Console.WriteLine("================================================================================");

        var services = new ServiceCollection();
        services.AddEricksonLopezSecurity();
        await using var provider = services.BuildServiceProvider();

        var keyLifecycle = provider.GetRequiredService<IKeyLifecycleManager>();
        var secretProtector = provider.GetRequiredService<ISecretProtector>();

        Console.WriteLine("\n[1] Tamper Detection & Cryptographic Tag Mismatch Failure:");

        using var activeKey = (await keyLifecycle.GenerateAndActivateKeyAsync(KeyPurpose.SecretProtection)).Value;
        var originalData = Encoding.UTF8.GetBytes("FinancialTransfer: $1,000,000 to Account #998877");
        var envelope = (await secretProtector.ProtectAsync(originalData, KeyPurpose.SecretProtection)).Value;

        var tamperedEnvelope = (byte[])envelope.Clone();
        tamperedEnvelope[^1] ^= 0xFF;

        var tamperResult = await secretProtector.UnprotectAsync(tamperedEnvelope);
        Console.WriteLine($"  -> Tampered Envelope Decryption Result: {(tamperResult.IsSuccess ? "PASSED (FLAW)" : "FAILED (Tamper Detected)")}");
        Console.WriteLine($"     Description: {tamperResult.Error.Description}");

        Console.WriteLine("\n[2] Emergency Cryptographic Key Revocation & Real-Time Cache Eviction:");

        var criticalData = Encoding.UTF8.GetBytes("Critical Infrastructure Payload");
        var encryptedWithRevokable = (await secretProtector.ProtectAsync(criticalData, KeyPurpose.SecretProtection)).Value;

        var revocationNotifier = provider.GetRequiredService<IKeyRevocationNotifier>();
        var keyRing = provider.GetRequiredService<IKeyRing>();

        bool revocationSignalReceived = false;
        using var subscription = revocationNotifier.Subscribe((revokedId, revokedVer, revokedPurpose) =>
        {
            revocationSignalReceived = true;
            Console.WriteLine($"     [REVOCATION BROADCAST] KeyId={new Redacted<string>(revokedId.Value)}, Version={revokedVer.Value}, Purpose={revokedPurpose}");
        });

        var revokeResult = await keyLifecycle.RevokeKeyAsync(
            activeKey.Metadata.KeyId,
            activeKey.Metadata.Version,
            "Compromise suspected in Security Incident #SEC-2026-0042");
        Console.WriteLine($"  -> Revocation Status: {(revokeResult.IsSuccess ? "REVOKED" : "FAILED")}, Signal={revocationSignalReceived}");

        var decryptRevokedResult = await secretProtector.UnprotectAsync(encryptedWithRevokable);
        Console.WriteLine($"  -> Decrypt Attempt with Revoked Key: {(decryptRevokedResult.IsSuccess ? "SUCCESS" : "REJECTED (Access Terminated)")}");

        keyRing.InvalidateKey(activeKey.Metadata.KeyId, activeKey.Metadata.Version);
        keyRing.InvalidateActiveKey(KeyPurpose.SecretProtection);
        keyRing.InvalidateAll();
        Console.WriteLine("  -> IKeyRing Invalidation: InvalidateKey(), InvalidateActiveKey(), InvalidateAll() executed.");

        Console.WriteLine("\n[3] Constant-Time Comparison against Side-Channel Timing Attacks:");

        var sigExpected = new byte[32];
        var sigReceived = new byte[32];
        CryptographicRandom.Shared.Fill(sigExpected);
        Buffer.BlockCopy(sigExpected, 0, sigReceived, 0, 32);

        Console.WriteLine($"  -> FixedTimeEquals (Match): {ConstantTimeComparer.Shared.FixedTimeEquals(sigExpected, sigReceived)}");
        sigReceived[0] ^= 0x01;
        Console.WriteLine($"  -> FixedTimeEquals (Tampered): {ConstantTimeComparer.Shared.FixedTimeEquals(sigExpected, sigReceived)}");

        Console.WriteLine("\n[4] SecurityError Catalog — Strongly-Typed Error Factories:");
        var errCfg = ShowcaseConfig.Create(
            ("Err:SampleKeyId", "key_abc123"),
            ("Err:SampleSecretRef", "Db:Connection"));
        var sampleKeyRef = ShowcaseConfig.Get(errCfg, "Err:SampleKeyId");
        var sampleSecretRef = ShowcaseConfig.Get(errCfg, "Err:SampleSecretRef");

        var catalogErrors = new[]
        {
            SecurityError.InvalidCiphertext("Envelope header magic bytes mismatch."),
            SecurityError.AuthenticationTagMismatch(),
            SecurityError.EncryptionFailed("AEAD buffer sealing failed."),
            SecurityError.DecryptionFailed("AEAD envelope decryption failed."),
            SecurityError.InvalidKey("Symmetric key length must be 32 bytes."),
            SecurityError.InvalidNonce("Nonce length must be 12 bytes."),
            SecurityError.InvalidPassword("Password failed complexity or encoding check."),
            SecurityError.KeyNotFound(sampleKeyRef),
            SecurityError.KeyRevoked(sampleKeyRef, "Compromised during Security Incident #SEC-2026-0042."),
            SecurityError.KeyExpired(sampleKeyRef),
            SecurityError.KeyPurposeMismatch("Signing", "SecretProtection"),
            SecurityError.InvalidToken("Credential length mismatch."),
            SecurityError.TokenExpired(),
            SecurityError.TokenRevoked(),
            SecurityError.SecurityPolicyViolation("PasswordPolicy", "Minimum length 14 required."),
            SecurityError.SecretNotFound(sampleSecretRef),
            SecurityError.UnsupportedAlgorithm("RC4", "RC4 is prohibited by security policy."),
        };

        foreach (var err in catalogErrors)
        {
            Console.WriteLine($"  -> {err.Description}");
        }

        Console.WriteLine("\n[5] Have I Been Pwned — k-Anonymity Configuration & Failure Policy:");
        var hibpServices = new ServiceCollection();
        hibpServices.AddHaveIBeenPwned(opts =>
        {
            opts.UserAgent = "EricksonLopez-Security-Showcase/2.0";
            opts.BaseUrl = "https://api.pwnedpasswords.com/";
            opts.AddPadding = true;
            opts.Timeout = TimeSpan.FromSeconds(5);
            opts.FailurePolicy = HibpFailurePolicy.FailClosed;
            opts.MaxAllowedBreachCount = 0;
        });

        var cleanResult = new PwnedPasswordCheckResult(hashPrefix: "5BAA6", breachCount: 0);
        var pwnedResult = new PwnedPasswordCheckResult(hashPrefix: "5BAA6", breachCount: 9874387);
        Console.WriteLine($"  -> HIBP Configured (FailClosed, AddPadding=true): Clean={cleanResult.IsPwned}, Pwned={pwnedResult.IsPwned} ({pwnedResult.BreachCount:N0} breaches)");
        Console.WriteLine("--------------------------------------------------------------------------------");
    }
}
