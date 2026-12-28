// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.Secrets;

using System;
using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Secrets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class VersionedAesGcmSecretProtectorTests
{
    private static byte[] CreateKeyBytes(byte seed)
    {
        var key = new byte[32];
        for (int i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(seed + i);
        }

        return key;
    }

    [Fact]
    public void Options_AddMasterKeyFromEncoded_SupportsBase64TruncatesLongBase64AndDerivesFromUtf8()
    {
        var exact32 = Convert.ToBase64String(CreateKeyBytes(0x10));
        var long48 = Convert.ToBase64String(new byte[48]);
        var shortBase64LongUtf8 = "this-is-not-base64-but-has-well-over-32-utf8-bytes!";

        var options = new VersionedSecretProtectorOptions()
            .AddMasterKeyFromEncoded(1, exact32)
            .AddMasterKeyFromEncoded(2, long48)
            .AddMasterKeyFromEncoded(3, shortBase64LongUtf8);

        options.MasterKeys[1].Should().HaveCount(32);
        options.MasterKeys[2].Should().HaveCount(32);
        options.MasterKeys[3].Should().HaveCount(32);

        // Short Base64 (< 32 decoded bytes) that is also >= 32 UTF-8 chars falls back to UTF-8 SHA-256
        var base64Of24Bytes = Convert.ToBase64String(new byte[24]); // 32 chars in UTF-8
        options.AddMasterKeyFromEncoded(4, base64Of24Bytes);
        options.MasterKeys[4].Should().HaveCount(32);

        Assert.Throws<ArgumentOutOfRangeException>("version", () => options.AddMasterKeyFromEncoded(0, exact32));
        Assert.Throws<ArgumentOutOfRangeException>("version", () => options.AddMasterKeyFromEncoded(70000, exact32));
        Assert.Throws<ArgumentException>("encodedMaterial", () => options.AddMasterKeyFromEncoded(1, "   "));
        Assert.Throws<ArgumentException>(() => options.AddMasterKeyFromEncoded(1, "too-short-secret"));
    }

    [Fact]
    public void Constructor_InvalidOptions_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentNullException>(() => new VersionedAesGcmSecretProtector((VersionedSecretProtectorOptions)null!));
        Assert.Throws<ArgumentNullException>(() => new VersionedAesGcmSecretProtector((IOptions<VersionedSecretProtectorOptions>)null!));

        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(new VersionedSecretProtectorOptions
        {
            HkdfDomainPrefix = "   "
        }));

        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(new VersionedSecretProtectorOptions()));

        var badVersion = new VersionedSecretProtectorOptions();
        badVersion.MasterKeys[0] = CreateKeyBytes(1);
        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(badVersion));

        var badKeyLen = new VersionedSecretProtectorOptions();
        badKeyLen.MasterKeys[1] = new byte[16];
        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(badKeyLen));

        var missingActive = new VersionedSecretProtectorOptions { ActiveKeyVersion = 9 };
        missingActive.MasterKeys[1] = CreateKeyBytes(1);
        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(missingActive));
    }

    [Fact]
    public void ProtectAndUnprotect_BytesStringAndSecretBuffer_RoundTripsWithZeroLeakage()
    {
        var options = new VersionedSecretProtectorOptions { HkdfDomainPrefix = "contosovault.aead.v1" };
        options.MasterKeys[1] = CreateKeyBytes(0x21);
        using var protector = new VersionedAesGcmSecretProtector(Options.Create(options));

        protector.ActiveKeyVersion.Should().Be(1);

        var aad = AuthenticatedContext.ForUserSecret("contosovault", "TOTP_SECRET", "user-42");

        var stringProtected = protector.ProtectString("JBSWY3DPEHPK3PXP", "totp_secret", aad);
        stringProtected.IsSuccess.Should().BeTrue();
        stringProtected.Value.Ciphertext.Should().StartWith("v1.");
        stringProtected.Value.KeyVersion.Should().Be(1);

        var stringUnprotected = protector.UnprotectString(stringProtected.Value.Ciphertext, "TOTP_SECRET", aad, expectedKeyVersion: 1);
        stringUnprotected.IsSuccess.Should().BeTrue();
        stringUnprotected.Value.Should().Be("JBSWY3DPEHPK3PXP");

        // Empty byte payload roundtrip
        var emptyProtected = protector.Protect(ReadOnlySpan<byte>.Empty, "EMPTY_TEST", aad);
        emptyProtected.IsSuccess.Should().BeTrue();
        var emptyBytes = protector.Unprotect(emptyProtected.Value.Ciphertext, "EMPTY_TEST", aad);
        emptyBytes.IsSuccess.Should().BeTrue();
        emptyBytes.Value.Should().BeEmpty();

        // SecretBuffer roundtrip
        var rawSecret = Encoding.UTF8.GetBytes("high-value-webhook-signing-key");
        var binProtected = protector.Protect(rawSecret, "WEBHOOK", aad);
        var secretBufResult = protector.UnprotectToSecretBuffer(binProtected.Value.Ciphertext, "WEBHOOK", aad, expectedKeyVersion: 1);
        secretBufResult.IsSuccess.Should().BeTrue();
        using (var buf = secretBufResult.Value)
        {
            buf.Span.ToArray().Should().Equal(rawSecret);
        }
    }

    [Fact]
    public void Unprotect_ConfusedDeputyRowSwapOrTampering_FailsClosedWithAuthenticationTagMismatch()
    {
        var options = new VersionedSecretProtectorOptions();
        options.MasterKeys[1] = CreateKeyBytes(0x33);
        using var protector = new VersionedAesGcmSecretProtector(options);

        var tenant1Aad = AuthenticatedContext.ForTenantSecret("contosovault", "SMTP_PASS", "tenant-1", "company-1");
        var tenant2Aad = AuthenticatedContext.ForTenantSecret("contosovault", "SMTP_PASS", "tenant-2", "company-1");

        var envelope = protector.ProtectString("super-secret-smtp-password", "SMTP_PASS", tenant1Aad).Value;

        // Cross-tenant row-swap attack: copying v1.<base64url> to tenant-2 fails because AAD is external
        var crossTenantAttempt = protector.UnprotectString(envelope.Ciphertext, "SMTP_PASS", tenant2Aad, envelope.KeyVersion);
        crossTenantAttempt.IsFailure.Should().BeTrue();
        crossTenantAttempt.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Cross-purpose attack
        var crossPurposeAttempt = protector.Unprotect(envelope.Ciphertext, "OTHER_PURPOSE", tenant1Aad, envelope.KeyVersion);
        crossPurposeAttempt.IsFailure.Should().BeTrue();
        crossPurposeAttempt.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Tamper last character of Base64Url ciphertext/tag
        char lastChar = envelope.Ciphertext[^1];
        char flipped = lastChar == 'A' ? 'B' : 'A';
        var tampered = string.Concat(envelope.Ciphertext[..^1], flipped.ToString());
        var tamperedAttempt = protector.UnprotectString(tampered, "SMTP_PASS", tenant1Aad);
        tamperedAttempt.IsFailure.Should().BeTrue();
        tamperedAttempt.Error.Code.Should().Be("Security.AuthenticationTagMismatch");
    }

    [Fact]
    public void KeyRotation_HistoricalV1DecryptsWhileV2SignsNewEnvelopes_ZeroDowntime()
    {
        var v1Options = new VersionedSecretProtectorOptions();
        v1Options.MasterKeys[1] = CreateKeyBytes(0x41);
        using var v1Protector = new VersionedAesGcmSecretProtector(v1Options);

        var aad = AuthenticatedContext.ForUserSecret("contosovault", "TOTP", "u-100");
        var v1Envelope = v1Protector.ProtectString("SECRET-V1", "TOTP", aad).Value;
        v1Envelope.KeyVersion.Should().Be(1);

        var rotatedOptions = new VersionedSecretProtectorOptions();
        rotatedOptions.MasterKeys[1] = CreateKeyBytes(0x41);
        rotatedOptions.MasterKeys[2] = CreateKeyBytes(0x82);
        using var rotatedProtector = new VersionedAesGcmSecretProtector(rotatedOptions);

        rotatedProtector.ActiveKeyVersion.Should().Be(2);

        // Historical v1 still decrypts cleanly
        rotatedProtector.UnprotectString(v1Envelope.Ciphertext, "TOTP", aad, expectedKeyVersion: 1).Value.Should().Be("SECRET-V1");
        rotatedProtector.UnprotectString(v1Envelope.Ciphertext, "TOTP", aad, expectedKeyVersion: 0).Value.Should().Be("SECRET-V1");

        // Expected key version mismatch is rejected explicitly
        var versionMismatch = rotatedProtector.UnprotectString(v1Envelope.Ciphertext, "TOTP", aad, expectedKeyVersion: 2);
        versionMismatch.IsFailure.Should().BeTrue();
        versionMismatch.Error.Code.Should().Be("Security.KeyVersionMismatch");

        // New encryptions use v2; protector missing v2 returns KeyNotFound
        var v2Envelope = rotatedProtector.ProtectString("SECRET-V2", "TOTP", aad).Value;
        v2Envelope.KeyVersion.Should().Be(2);

        var missingKeyAttempt = v1Protector.UnprotectString(v2Envelope.Ciphertext, "TOTP", aad);
        missingKeyAttempt.IsFailure.Should().BeTrue();
        missingKeyAttempt.Error.Code.Should().Be("Security.KeyNotFound");
    }

    [Fact]
    public void ValidationAndMalformedEnvelopes_ReturnTypedFailuresWithoutThrowing()
    {
        var options = new VersionedSecretProtectorOptions();
        options.MasterKeys[1] = CreateKeyBytes(0x55);
        using var protector = new VersionedAesGcmSecretProtector(options);
        var aad = AuthenticatedContext.ForTenant("tenant-x");

        protector.Protect([1, 2], "", aad).Error.Code.Should().Be("Security.PolicyViolation");
        protector.Protect([1, 2], "P", AuthenticatedContext.Empty).Error.Code.Should().Be("Security.AssociatedDataMismatch");
        protector.ProtectString("", "P", aad).Error.Code.Should().Be("Security.PolicyViolation");

        protector.Unprotect("v1.abc", " ", aad).Error.Code.Should().Be("Security.PolicyViolation");
        protector.Unprotect("v1.abc", "P", AuthenticatedContext.Empty).Error.Code.Should().Be("Security.AssociatedDataMismatch");
        protector.Unprotect("", "P", aad).Error.Code.Should().Be("Security.InvalidCiphertext");
        protector.Unprotect("v2.abc", "P", aad).Error.Code.Should().Be("Security.InvalidCiphertext");
        protector.Unprotect("v1.a", "P", aad).Error.Code.Should().Be("Security.InvalidCiphertext"); // mod 4 == 1
        protector.Unprotect("v1.ab+c", "P", aad).Error.Code.Should().Be("Security.InvalidCiphertext"); // non-url-safe '+'
        protector.Unprotect("v1.ab/c", "P", aad).Error.Code.Should().Be("Security.InvalidCiphertext"); // non-url-safe '/'
        protector.Unprotect("v1.ab==", "P", aad).Error.Code.Should().Be("Security.InvalidCiphertext"); // standard padding '='
        protector.Unprotect("v1.AAAA", "P", aad).Error.Code.Should().Be("Security.InvalidCiphertext"); // truncated
        var dashUnderscorePayload = new byte[32];
        dashUnderscorePayload[0] = 0x01;
        dashUnderscorePayload[2] = 0x01;
        dashUnderscorePayload[3] = 0xFB;
        dashUnderscorePayload[4] = 0xFF;
        var dashUnderscoreEnv = "v1." + Convert.ToBase64String(dashUnderscorePayload).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        dashUnderscoreEnv.Should().Contain("-").And.Contain("_");
        protector.Unprotect(dashUnderscoreEnv, "P", aad).Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Unsupported format byte 0x02 inside otherwise valid length payload (31 bytes >= 3 + 12 + 16)
        var unsupportedPayload = new byte[31];
        unsupportedPayload[0] = 0x02;
        var unsupportedEnv = "v1." + Convert.ToBase64String(unsupportedPayload).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        protector.Unprotect(unsupportedEnv, "P", aad).Error.Code.Should().Be("Security.UnsupportedAlgorithm");
    }

    [Fact]
    public void DisposeAndDependencyInjection_EnforceLifecycleContracts()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddVersionedSecretProtection(null!, _ => { }));
        Assert.Throws<ArgumentNullException>(() => services.AddVersionedSecretProtection(null!));

        var rawKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        services.AddVersionedSecretProtection(opt => opt.AddMasterKeyFromEncoded(1, rawKey));

        var provider = services.BuildServiceProvider();
        var protector = (VersionedAesGcmSecretProtector)provider.GetRequiredService<IVersionedSecretProtector>();
        protector.IsDisposed.Should().BeFalse();

        protector.Dispose();
        protector.Dispose(); // idempotent
        protector.IsDisposed.Should().BeTrue();

        var aad = AuthenticatedContext.ForTenant("t-1");
        Assert.Throws<ObjectDisposedException>(() => protector.Protect([1], "P", aad));
        Assert.Throws<ObjectDisposedException>(() => protector.ProtectString("x", "P", aad));
        Assert.Throws<ObjectDisposedException>(() => protector.Unprotect("v1.x", "P", aad));
        Assert.Throws<ObjectDisposedException>(() => protector.UnprotectToSecretBuffer("v1.x", "P", aad));
        Assert.Throws<ObjectDisposedException>(() => protector.UnprotectString("v1.x", "P", aad));

        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(new VersionedSecretProtectorOptions()));
        var nullKeyValueOpts = new VersionedSecretProtectorOptions();
        nullKeyValueOpts.MasterKeys[1] = null!;
        Assert.Throws<ArgumentException>(() => new VersionedAesGcmSecretProtector(nullKeyValueOpts));

        // Exercise KeyRing resolution branches in AddTokenSecurity
        var servicesWithTokenKey = new ServiceCollection();
        servicesWithTokenKey.AddKeyManagement();
        servicesWithTokenKey.AddTokenSecurity();
        using (var sp1 = servicesWithTokenKey.BuildServiceProvider())
        {
            var mgr1 = sp1.GetRequiredService<EricksonLopez.Security.Abstractions.KeyManagement.IKeyLifecycleManager>();
            using var k1 = mgr1.GenerateAndActivateKeyAsync(EricksonLopez.Security.Abstractions.Primitives.KeyPurpose.TokenProtection).AsTask().GetAwaiter().GetResult().Value;
            sp1.GetRequiredService<EricksonLopez.Security.Abstractions.Tokens.ITokenHasher>().Should().NotBeNull();
        }

        var servicesWithEncKey = new ServiceCollection();
        servicesWithEncKey.AddKeyManagement();
        servicesWithEncKey.AddTokenSecurity();
        using (var sp2 = servicesWithEncKey.BuildServiceProvider())
        {
            var mgr2 = sp2.GetRequiredService<EricksonLopez.Security.Abstractions.KeyManagement.IKeyLifecycleManager>();
            using var k2 = mgr2.GenerateAndActivateKeyAsync(EricksonLopez.Security.Abstractions.Primitives.KeyPurpose.Encryption).AsTask().GetAwaiter().GetResult().Value;
            sp2.GetRequiredService<EricksonLopez.Security.Abstractions.Tokens.ITokenHasher>().Should().NotBeNull();
        }
    }

    [Fact]
    public async System.Threading.Tasks.Task MinimumDecryptionKeyVersion_And_ConcurrentRotateMasterKey_PreventRollbackAndZeroKeyRaces_SEC022()
    {
        var options = new VersionedSecretProtectorOptions();
        options.MasterKeys[1] = CreateKeyBytes(0x10);
        options.MasterKeys[2] = CreateKeyBytes(0x20);
        using var protector = new VersionedAesGcmSecretProtector(options);
        var aad = AuthenticatedContext.ForTenant("tenant-rollback");

        // Encrypt under v1 specifically using a v1-only instance
        var v1Opts = new VersionedSecretProtectorOptions();
        v1Opts.MasterKeys[1] = CreateKeyBytes(0x10);
        using var v1Only = new VersionedAesGcmSecretProtector(v1Opts);
        var v1Env = v1Only.ProtectString("legacy-v1-secret", "API_TOKEN", aad).Value;

        // Before raising floor, v1 decrypts
        protector.UnprotectString(v1Env.Ciphertext, "API_TOKEN", aad).Value.Should().Be("legacy-v1-secret");

        // Raise floor to v2 -> v1 ciphertexts rejected with KeyVersionMismatch
        protector.SetMinimumDecryptionKeyVersion(2);
        protector.MinimumDecryptionKeyVersion.Should().Be(2);
        var blockedV1 = protector.UnprotectString(v1Env.Ciphertext, "API_TOKEN", aad);
        blockedV1.IsFailure.Should().BeTrue();
        blockedV1.Error.Code.Should().Be("Security.KeyVersionMismatch");

        // Negative expectedKeyVersion rejected
        protector.UnprotectString(v1Env.Ciphertext, "API_TOKEN", aad, expectedKeyVersion: -1).IsFailure.Should().BeTrue();

        // Concurrent RotateMasterKey + Protect/Unprotect stress (P0 zero-key race verification)
        var tasks = new System.Threading.Tasks.Task[12];
        for (int t = 0; t < 10; t++)
        {
            int workerId = t;
            tasks[t] = System.Threading.Tasks.Task.Run(() =>
            {
                for (int i = 0; i < 40; i++)
                {
                    var p = protector.ProtectString($"secret-{workerId}-{i}", "CONCURRENT", aad);
                    p.IsSuccess.Should().BeTrue();
                    var u = protector.UnprotectString(p.Value.Ciphertext, "CONCURRENT", aad);
                    u.IsSuccess.Should().BeTrue();
                    u.Value.Should().Be($"secret-{workerId}-{i}");
                }
            });
        }

        tasks[10] = System.Threading.Tasks.Task.Run(() =>
        {
            for (int v = 3; v <= 12; v++)
            {
                protector.RotateMasterKey(v, CreateKeyBytes((byte)(0x30 + v)), purgeRetiredKeys: false);
            }
        });

        tasks[11] = System.Threading.Tasks.Task.Run(() =>
        {
            for (int i = 0; i < 20; i++)
            {
                var p = protector.ProtectString($"verify-{i}", "CONCURRENT", aad);
                p.IsSuccess.Should().BeTrue();
            }
        });

        await System.Threading.Tasks.Task.WhenAll(tasks);
    }
}
