// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Approvals;
using EricksonLopez.Security.KeyManagement;
using EricksonLopez.Security.Media;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Pci;
using EricksonLopez.Security.Secrets;
using EricksonLopez.Security.Testing.Fakes;
using Xunit;

public sealed class AesGcmSecretProtectorMalleabilityTests
{
    [Fact]
    public void VersionedAesGcmSecretProtector_MalleatedTrailingBase64UrlPaddingBit_IsRejected()
    {
        var masterKey = new byte[32];
        RandomNumberGenerator.Fill(masterKey);

        var options = new VersionedSecretProtectorOptions
        {
            HkdfDomainPrefix = "test.domain",
            RequireAssociatedData = true
        };
        options.MasterKeys[1] = masterKey;

        using var protector = new VersionedAesGcmSecretProtector(options);

        // 1 byte plaintext -> 3 header + 12 nonce + 16 tag + 1 cipher = 32 bytes -> 32 % 3 == 2 -> 43 Base64Url chars (2 unused trailing bits)
        var envelopeResult = protector.ProtectString("A", "api-secret", "tenant-1");
        envelopeResult.IsSuccess.Should().BeTrue();

        var canonical = envelopeResult.Value.Ciphertext;
        var chars = canonical.ToCharArray();
        chars[^1] = FlipLeastSignificantBase64UrlBit(chars[^1]);
        var malleated = new string(chars);

        malleated.Should().NotBe(canonical);

        var unprotectResult = protector.UnprotectString(malleated, "api-secret", "tenant-1");
        unprotectResult.IsFailure.Should().BeTrue();
    }

    [Fact]
    public async Task AesGcmSecretProtector_Base64UrlRoundTripAndNonCanonicalBitRejection_Succeeds()
    {
        var fakeStore = new FakeKeyStore();
        var rawKey = new byte[32];
        RandomNumberGenerator.Fill(rawKey);
        var keyMeta = new KeyMetadata(
            new KeyIdentifier("sec-key-1"),
            new KeyVersion(1),
            KeyPurpose.SecretProtection,
            KeyStatus.Active,
            "AES-256-GCM",
            DateTimeOffset.UtcNow);
        using var initialKey = new CryptographicKey(keyMeta, SecretBuffer.FromSpan(rawKey));
        _ = await fakeStore.SaveKeyAsync(initialKey);

        using var keyRing = new KeyRing(fakeStore);
        var protector = new AesGcmSecretProtector(keyRing);
        var aad = AuthenticatedContext.ForTenant("alpha");

        var plain = Encoding.UTF8.GetBytes("s3cr3t!");
        var encoded = protector.ProtectToBase64Url(plain, KeyPurpose.SecretProtection, aad);
        encoded.IsSuccess.Should().BeTrue();
        if (encoded.Value.Length % 4 == 0)
        {
            plain = Encoding.UTF8.GetBytes("s3cr3t!!");
            encoded = protector.ProtectToBase64Url(plain, KeyPurpose.SecretProtection, aad);
        }

        var roundTrip = protector.UnprotectFromBase64Url(encoded.Value, aad);
        roundTrip.IsSuccess.Should().BeTrue();
        roundTrip.Value.Should().Equal(plain);

        var tamperedChars = encoded.Value.ToCharArray();
        tamperedChars[^1] = FlipLeastSignificantBase64UrlBit(tamperedChars[^1]);
        var malleated = new string(tamperedChars);

        var rejected = protector.UnprotectFromBase64Url(malleated, aad);
        rejected.IsFailure.Should().BeTrue();
    }

    [Fact]
    public void PciDataGuard_DetectsPanTrackAndCvv_AndRedactsCleanly()
    {
        PciDataGuard.ValidateNoCardholderData("Note with Visa 4111 1111 1111 1111 embedded").IsFailure.Should().BeTrue();
        PciDataGuard.ValidateNoCardholderData("%B4111111111111111^DOE/JOHN^29121010000000000?").IsFailure.Should().BeTrue();
        PciDataGuard.ValidatePaymentToken("123").IsFailure.Should().BeTrue();
        PciDataGuard.ValidatePaymentToken("tok_live_9f8a7b6c5d4e3f2a1b").IsSuccess.Should().BeTrue();

        var scrubbed = PciDataGuard.RedactPanSequences("Card 4111-1111-1111-1111 declined");
        scrubbed.Should().Be("Card [REDACTED-PAN] declined");
    }

    [Fact]
    public void BinaryImageInspector_AcceptsGenuinePng_AndRejectsSvgPolyglotAndDimensionBomb()
    {
        // Complete valid 16x16 PNG container (8-byte sig + 25-byte IHDR + 13-byte IDAT + 12-byte IEND)
        byte[] validPng =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10,
            0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0xF3, 0xFF, 0x61,
            0x00, 0x00, 0x00, 0x01, 0x49, 0x44, 0x41, 0x54, 0x78, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82
        ];

        var ok = BinaryImageInspector.Inspect(validPng, originalFileName: "avatar.png");
        ok.IsSuccess.Should().BeTrue();
        ok.Value.MimeType.Should().Be("image/png");
        ok.Value.WidthPx.Should().Be(16);
        ok.Value.HeightPx.Should().Be(16);

        var polyglot = Encoding.UTF8.GetBytes("\x89PNG\r\n\x1a\n<svg onload=\"alert(1)\"></svg>");
        BinaryImageInspector.Inspect(polyglot, originalFileName: "avatar.png").IsFailure.Should().BeTrue();

        // 20000x20000 dimension bomb
        byte[] bombPng =
        [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x4E, 0x20, 0x00, 0x00, 0x4E, 0x20,
            0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x49, 0x44, 0x41, 0x54, 0x78, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82
        ];
        BinaryImageInspector.Inspect(bombPng).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void MakerCheckerGrantValidator_EnforcesDualControlAndScopeIsolation()
    {
        var signingKey = RandomNumberGenerator.GetBytes(32);
        using var validator = new MakerCheckerGrantValidator(signingKey);

        var actorId = Guid.NewGuid();
        var approverId = Guid.NewGuid();
        var companyId = Guid.NewGuid();

        // Self-approval MUST fail
        validator.IssueGrant(actorId, actorId, companyId, "override.discount").IsFailure.Should().BeTrue();

        var issued = validator.IssueGrant(approverId, actorId, companyId, "override.discount");
        issued.IsSuccess.Should().BeTrue();

        var verified = validator.Validate(issued.Value, actorId, companyId, "override.discount");
        verified.IsSuccess.Should().BeTrue();
        verified.Value.ApproverId.Should().Be(approverId);

        // Wrong company or wrong scope MUST fail
        validator.Validate(issued.Value, actorId, Guid.NewGuid(), "override.discount").IsFailure.Should().BeTrue();
        validator.Validate(issued.Value, actorId, companyId, "void.transaction").IsFailure.Should().BeTrue();
    }

    [Fact]
    public void RsaKeyRingProvider_CachesActiveRsaHandleAndRotatesCleanly()
    {
        using var rsa1 = RSA.Create(2048);
        using var provider = new RsaKeyRingProvider("kid-2026-01", rsa1.ExportRSAPrivateKeyPem());

        var (firstKid, firstHandle) = provider.GetActiveSigningKey();
        var (_, secondHandle) = provider.GetActiveSigningKey();

        firstKid.Should().Be("kid-2026-01");
        secondHandle.Should().BeSameAs(firstHandle);

        using var rsa2 = RSA.Create(2048);
        provider.RotateSigningKey("kid-2026-02", rsa2.ExportParameters(includePrivateParameters: true));

        provider.ActiveKeyId.Should().Be("kid-2026-02");
        provider.GetValidationKeys().Should().HaveCount(2);
    }

    private static char FlipLeastSignificantBase64UrlBit(char ch)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var idx = alphabet.IndexOf(ch);
        return alphabet[idx ^ 1];
    }
}
