// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.KeyManagement;

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.KeyManagement;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class RsaKeyRingTests
{
    private sealed class MutableTimeProvider : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 11, 21, 18, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    [Fact]
    public void ConstructorsAndCreateEphemeral_ValidateInputsAndMinimum2048BitStrength()
    {
        Assert.Throws<ArgumentException>("activeKeyId", () => RsaKeyRing.CreateEphemeral(" "));
        Assert.Throws<ArgumentOutOfRangeException>("keySizeInBits", () => RsaKeyRing.CreateEphemeral("kid-1", 1024));

        Assert.Throws<ArgumentException>("activeKeyId", () => new RsaKeyRing("", "-----BEGIN PRIVATE KEY-----"));
        Assert.Throws<ArgumentException>("privateKeyPem", () => new RsaKeyRing("kid-1", "   "));
        Assert.Throws<ArgumentException>("privateKeyPem", () => new RsaKeyRing("kid-1", "not-a-valid-pem"));

        using var rsa1024 = RSA.Create(1024);
        var weakPem = rsa1024.ExportPkcs8PrivateKeyPem();
        var weakParams = rsa1024.ExportParameters(includePrivateParameters: true);
        Assert.Throws<ArgumentException>("privateKeyPem", () => new RsaKeyRing("kid-weak", weakPem));
        Assert.Throws<ArgumentException>("source", () => new RsaKeyRing("kid-weak", weakParams));

        using var rsa2048 = RSA.Create(2048);
        var pubOnlyPem = rsa2048.ExportSubjectPublicKeyInfoPem();
        var pubOnlyParams = rsa2048.ExportParameters(includePrivateParameters: false);
        Assert.Throws<ArgumentException>("privateKeyPem", () => new RsaKeyRing("kid-pub", pubOnlyPem));
        Assert.Throws<ArgumentException>("activeKeyId", () => new RsaKeyRing("", rsa2048.ExportParameters(true)));
        Assert.Throws<ArgumentException>("source", () => new RsaKeyRing("kid-pub", pubOnlyParams));

        // Corrupt D parameter triggers CryptographicException -> ArgumentException
        var corrupt = rsa2048.ExportParameters(includePrivateParameters: true);
        corrupt.P = [0x01];
        Assert.Throws<ArgumentException>("source", () => new RsaKeyRing("kid-corrupt", corrupt));

        // Valid PEM import
        var validPem = rsa2048.ExportPkcs8PrivateKeyPem();
        using var ring = new RsaKeyRing("kid-pem-v1", validPem);
        ring.ActiveKeyId.Should().Be("kid-pem-v1");
        var activePub = ring.ExportActivePublicKey();
        activePub.KeyId.Should().Be("kid-pem-v1");
        activePub.ModulusBase64Url.Should().NotContain("+").And.NotContain("/").And.NotContain("=");
        activePub.ExponentBase64Url.Should().Be("AQAB");
    }

    [Fact]
    public void RotationOverlapVerificationAndPruning_AllowZeroDowntimeRs256Verification()
    {
        var clock = new MutableTimeProvider();
        using var ring = RsaKeyRing.CreateEphemeral("kid-v1", 2048, clock);

        var payload = Encoding.UTF8.GetBytes("header.payload");
        var sigV1 = ring.SignDataSha256(payload);

        ring.VerifyDataSha256(payload, sigV1, "kid-v1").Should().BeTrue();
        ring.VerifyDataSha256(payload, sigV1, null).Should().BeTrue();
        ring.VerifyDataSha256(payload, ReadOnlySpan<byte>.Empty).Should().BeFalse();
        ring.VerifyDataSha256(payload, sigV1, "unknown-kid").Should().BeFalse();

        // Rotate to kid-v2 with 2-hour overlap for kid-v1
        var v2Pub = ring.GenerateAndActivateKey("kid-v2", 2048, TimeSpan.FromHours(2));
        v2Pub.KeyId.Should().Be("kid-v2");
        ring.ActiveKeyId.Should().Be("kid-v2");
        ring.GetValidationKeys().Select(k => k.KeyId).Should().BeEquivalentTo(["kid-v1", "kid-v2"]);

        var sigV2 = ring.SignDataSha256(payload);
        ring.VerifyDataSha256(payload, sigV1, "kid-v1").Should().BeTrue();
        ring.VerifyDataSha256(payload, sigV1, null).Should().BeTrue();
        ring.VerifyDataSha256(payload, sigV2, "kid-v2").Should().BeTrue();

        // Advance clock past 2-hour overlap -> kid-v1 is pruned and rejected!
        clock.UtcNow = clock.UtcNow.AddHours(2).AddSeconds(1);
        ring.VerifyDataSha256(payload, sigV1, "kid-v1").Should().BeFalse();
        ring.VerifyDataSha256(payload, sigV1, null).Should().BeFalse();
        ring.GetValidationKeys().Should().ContainSingle(k => k.KeyId == "kid-v2");

        // Rotate with zero overlap immediately evicts kid-v2
        ring.GenerateAndActivateKey("kid-v3", 2048, TimeSpan.Zero);
        ring.GetValidationKeys().Should().ContainSingle(k => k.KeyId == "kid-v3");
    }

    [Fact]
    public void PublicValidationKeysRemovalAndConcurrency_RemainThreadSafe()
    {
        using var ring = RsaKeyRing.CreateEphemeral("active-kid");
        using var externalRsa = RSA.Create(2048);
        var extPubPem = externalRsa.ExportSubjectPublicKeyInfoPem();

        Assert.Throws<ArgumentException>("keyId", () => ring.RegisterPublicValidationKeyPem("", extPubPem));
        Assert.Throws<ArgumentException>("publicKeyPem", () => ring.RegisterPublicValidationKeyPem("ext-kid", "  "));
        Assert.Throws<InvalidOperationException>(() => ring.RegisterPublicValidationKeyPem("active-kid", extPubPem));
        Assert.Throws<ArgumentException>("publicKeyPem", () => ring.RegisterPublicValidationKeyPem("ext-kid", "invalid-pem"));

        using var weakRsa = RSA.Create(1024);
        Assert.Throws<ArgumentException>("publicKeyPem", () => ring.RegisterPublicValidationKeyPem("weak-ext", weakRsa.ExportSubjectPublicKeyInfoPem()));

        ring.RegisterPublicValidationKeyPem("legacy-kid", extPubPem);
        var extData = "jwt-signed-by-previous-node"u8.ToArray();
        var extSig = externalRsa.SignData(extData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        ring.VerifyDataSha256(extData, extSig, "legacy-kid").Should().BeTrue();

        // Cannot remove active key or empty key
        ring.RemoveValidationKey("").Should().BeFalse();
        ring.RemoveValidationKey("active-kid").Should().BeFalse();
        ring.RemoveValidationKey("legacy-kid").Should().BeTrue();
        ring.VerifyDataSha256(extData, extSig, "legacy-kid").Should().BeFalse();

        Assert.Throws<ArgumentException>("newKeyId", () => ring.GenerateAndActivateKey(" "));
        Assert.Throws<ArgumentOutOfRangeException>("keySizeInBits", () => ring.GenerateAndActivateKey("k2", 1024));
        var (exportedKid, exportedParams) = ring.ExportActiveSigningParameters();
        exportedKid.Should().Be("active-kid");
        Assert.Throws<ArgumentException>("newKeyId", () => ring.RegisterRotatedKey("", exportedParams));

        // Partial RSAParameters missing CRT fields triggers CloneBuffer(null), import failure, and ZeroBuffer(null/nonNull)
        var incompleteCrt = new RSAParameters
        {
            Modulus = exportedParams.Modulus,
            Exponent = exportedParams.Exponent,
            D = exportedParams.D
        };
        Assert.Throws<ArgumentException>(() => new RsaKeyRing("bad-crt", incompleteCrt));
        Assert.Throws<ArgumentException>(() => new RsaKeyRing("null-mod", new RSAParameters { D = [1], Modulus = null, Exponent = [1, 0, 1] }));
        Assert.Throws<ArgumentException>(() => new RsaKeyRing("null-exp", new RSAParameters { D = [1], Modulus = [1], Exponent = null }));

        // Explicit padding on VerifyDataSha256 + default overlap window (null) + rotating with identical kid + PEM ctor with explicit TimeProvider
        var sampleMsg = Encoding.UTF8.GetBytes("explicit-padding-test");
        var sampleSig = ring.SignDataSha256(sampleMsg, RSASignaturePadding.Pkcs1);
        ring.VerifyDataSha256(sampleMsg, sampleSig, padding: RSASignaturePadding.Pkcs1).Should().BeTrue();
        ring.GenerateAndActivateKey("active-kid", 2048, previousKeyOverlapWindow: null);
        ring.GenerateAndActivateKey("next-default-overlap-kid", 2048, previousKeyOverlapWindow: null);

        using (var rsaPem = RSA.Create(2048))
        {
            using var pemRingWithClock = new RsaKeyRing("pem-clock-kid", rsaPem.ExportPkcs8PrivateKeyPem(), TimeProvider.System);
            pemRingWithClock.ActiveKeyId.Should().Be("pem-clock-kid");
        }

        // Concurrent sign + verify + rotate stress
        Parallel.For(0, 24, i =>
        {
            var msg = Encoding.UTF8.GetBytes($"msg-{i}");
            if (i == 12)
            {
                ring.GenerateAndActivateKey("rotated-concurrent-kid", 2048, TimeSpan.FromMinutes(30));
            }
            else
            {
                var s = ring.SignDataSha256(msg);
                ring.VerifyDataSha256(msg, s).Should().BeTrue();
            }
        });
    }

    [Fact]
    public void DisposeAndDependencyInjection_WipesMaterialAndThrowsObjectDisposed()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => SecurityServiceCollectionExtensions.AddRsaKeyRing(null!, _ => RsaKeyRing.CreateEphemeral()));
        Assert.Throws<ArgumentNullException>(() => services.AddRsaKeyRing(null!));

        services.AddRsaKeyRing(_ => RsaKeyRing.CreateEphemeral("di-kid"));
        var sp = services.BuildServiceProvider();
        var ring = (RsaKeyRing)sp.GetRequiredService<IRsaKeyRing>();
        ring.ActiveKeyId.Should().Be("di-kid");

        ring.Dispose();
        ring.Dispose();
        ring.IsDisposed.Should().BeTrue();

        Assert.Throws<ObjectDisposedException>(() => _ = ring.ActiveKeyId);
        Assert.Throws<ObjectDisposedException>(() => ring.ExportActiveSigningParameters());
        Assert.Throws<ObjectDisposedException>(() => ring.ExportActivePublicKey());
        Assert.Throws<ObjectDisposedException>(() => ring.GetValidationKeys());
        Assert.Throws<ObjectDisposedException>(() => ring.SignDataSha256([1, 2]));
        Assert.Throws<ObjectDisposedException>(() => ring.VerifyDataSha256([1], [2]));
        Assert.Throws<ObjectDisposedException>(() => ring.GenerateAndActivateKey("k2"));
        Assert.Throws<ObjectDisposedException>(() => ring.RegisterRotatedKey("k2", default));
        Assert.Throws<ObjectDisposedException>(() => ring.RegisterPublicValidationKeyPem("k2", "pem"));
        Assert.Throws<ObjectDisposedException>(() => ring.RemoveValidationKey("k2"));
    }
}
