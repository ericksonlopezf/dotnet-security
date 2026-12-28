// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.Cryptography;

using System;
using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Cryptography;
using EricksonLopez.Security.Secrets;
using Xunit;

public sealed class HkdfAndVersionedAeadContextualTests
{
    [Fact]
    public void HkdfAesGcmEncryptionEngine_StrictAadAndContextualHelpers_EnforceMandatoryAadFailClosed()
    {
        var strictEngine = HkdfAesGcmEncryptionEngine.StrictAad;
        strictEngine.RequireAssociatedData.Should().BeTrue();

        var key = RandomNumberGenerator.GetBytes(32);
        var plaintext = "sensitive-subject-record"u8.ToArray();

        // Empty AAD rejected on StrictAad across all core methods
        strictEngine.Encrypt(plaintext, key).Error.Code.Should().Be("Security.AssociatedDataMismatch");

        Span<byte> nonce = stackalloc byte[12];
        Span<byte> cipher = stackalloc byte[plaintext.Length];
        Span<byte> tag = stackalloc byte[16];
        strictEngine.Encrypt(plaintext, key, nonce, cipher, tag).Error.Code.Should().Be("Security.AssociatedDataMismatch");
        strictEngine.Decrypt(cipher, key, nonce, tag, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, out _).Error.Code.Should().Be("Security.AssociatedDataMismatch");

        // Packed binary helpers with string and span AAD
        var engine = HkdfAesGcmEncryptionEngine.Shared;
        engine.EncryptWithAssociatedData(plaintext, key, ReadOnlySpan<byte>.Empty).Error.Code.Should().Be("Security.AssociatedDataMismatch");
        engine.EncryptWithAssociatedData(plaintext, key, "   ").Error.Code.Should().Be("Security.AssociatedDataMismatch");

        var packed = engine.EncryptWithAssociatedData(plaintext, key, "tenant:t1|subject:u1");
        packed.IsSuccess.Should().BeTrue();

        engine.DecryptWithAssociatedData(packed.Value, key, "tenant:t2|subject:u1").Error.Code.Should().Be("Security.AuthenticationTagMismatch");
        engine.DecryptWithAssociatedData(packed.Value, key, "").Error.Code.Should().Be("Security.AssociatedDataMismatch");
        engine.DecryptWithAssociatedData(new byte[10], key, "tenant:t1|subject:u1").Error.Code.Should().Be("Security.InvalidCiphertext");

        var unpacked = engine.DecryptWithAssociatedData(packed.Value, key, "tenant:t1|subject:u1");
        unpacked.IsSuccess.Should().BeTrue();
        unpacked.Value.Should().Equal(plaintext);

        // String Base64 helpers with mandatory AAD
        engine.EncryptStringWithAssociatedData("", key, "tenant:t1").Error.Code.Should().Be("Security.PolicyViolation");
        engine.EncryptStringWithAssociatedData("alice@example.com", key, (string?)null).Error.Code.Should().Be("Security.AssociatedDataMismatch");

        var encStr = engine.EncryptStringWithAssociatedData("alice@example.com", key, "tenant:t1|col:email");
        encStr.IsSuccess.Should().BeTrue();

        engine.DecryptStringWithAssociatedData(encStr.Value, key, "tenant:t2|col:email").Error.Code.Should().Be("Security.AuthenticationTagMismatch");
        engine.DecryptStringWithAssociatedData("not-valid-base64!!!", key, "tenant:t1|col:email").Error.Code.Should().Be("Security.InvalidCiphertext");
        engine.DecryptStringWithAssociatedData("", key, "tenant:t1|col:email").Error.Code.Should().Be("Security.InvalidCiphertext");

        var decStr = engine.DecryptStringWithAssociatedData(encStr.Value, key, "tenant:t1|col:email");
        decStr.IsSuccess.Should().BeTrue();
        decStr.Value.Should().Be("alice@example.com");
    }

    [Fact]
    public void VersionedAesGcmSecretProtector_HexKeysBinaryPayloadsAndStringSpanAadOverloads_OperateDeterministically()
    {
        var hexKeyV1 = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var hexKeyV2 = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

        var options = new VersionedSecretProtectorOptions()
            .AddMasterKeyFromEncoded(1, hexKeyV1)
            .AddMasterKeyFromEncoded(2, hexKeyV2);

        options.RequireAssociatedData.Should().BeTrue();

        using var protector = new VersionedAesGcmSecretProtector(options);
        protector.RequireAssociatedData.Should().BeTrue();
        protector.ActiveKeyVersion.Should().Be(2);

        // String AAD context overloads (text envelope + binary BYTEA envelope)
        var textEnv = protector.ProtectString("sensitive-tax-id-001", "PII_IDENTIFIER", "tenant:10|user:99");
        textEnv.IsSuccess.Should().BeTrue();

        protector.UnprotectString(textEnv.Value.Ciphertext, "PII_IDENTIFIER", "tenant:11|user:99").Error.Code
            .Should().Be("Security.AuthenticationTagMismatch");
        protector.UnprotectString(textEnv.Value.Ciphertext, "PII_IDENTIFIER", (string?)null).Error.Code
            .Should().Be("Security.AssociatedDataMismatch");
        protector.UnprotectString(textEnv.Value.Ciphertext, "PII_IDENTIFIER", "tenant:10|user:99").Value
            .Should().Be("sensitive-tax-id-001");

        // Binary BYTEA payload overloads with span and string AAD
        var aadSpan = Encoding.UTF8.GetBytes("tenant:10|record:abc");
        var binCipher = protector.ProtectStringToBytes("confidential-note", "PII_NOTE", aadSpan);
        binCipher.IsSuccess.Should().BeTrue();

        protector.UnprotectStringFromBytes(binCipher.Value, "PII_NOTE", "tenant:99|record:abc").Error.Code
            .Should().Be("Security.AuthenticationTagMismatch");
        protector.UnprotectStringFromBytes(binCipher.Value, "PII_NOTE", aadSpan).Value
            .Should().Be("confidential-note");

        var rawBytes = new byte[] { 10, 20, 30, 40 };
        var rawProtected = protector.ProtectToBytes(rawBytes, "RAW_DATA", "ctx:1");
        rawProtected.IsSuccess.Should().BeTrue();
        protector.UnprotectFromBytes(rawProtected.Value, "RAW_DATA", "ctx:1").Value.Should().Equal(rawBytes);

        // Optional AAD mode when explicitly configured false
        var optOutOptions = new VersionedSecretProtectorOptions { RequireAssociatedData = false }
            .AddMasterKeyFromEncoded(1, hexKeyV1);
        using var optOutProtector = new VersionedAesGcmSecretProtector(optOutOptions);
        optOutProtector.RequireAssociatedData.Should().BeFalse();

        var uncontextualEnv = optOutProtector.ProtectString("legacy-compatible", "LEGACY", (string?)null);
        uncontextualEnv.IsSuccess.Should().BeTrue();
        optOutProtector.UnprotectString(uncontextualEnv.Value.Ciphertext, "LEGACY", AuthenticatedContext.Empty).Value
            .Should().Be("legacy-compatible");
    }
}
