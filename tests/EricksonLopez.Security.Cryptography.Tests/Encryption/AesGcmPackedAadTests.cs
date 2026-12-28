// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Tests.Encryption;

using System;
using System.Security.Cryptography;
using AwesomeAssertions;
using EricksonLopez.Security.Cryptography.Encryption;
using Xunit;

public sealed class AesGcmPackedAadTests
{
    [Fact]
    public void EncryptAndDecryptPackedBase64_WithMandatoryAad_FailsClosedOnMismatchOrTampering()
    {
        var engine = AesGcmAuthenticatedEncryptionEngine.Shared;
        var key = RandomNumberGenerator.GetBytes(32);

        engine.EncryptToPackedBase64("", key, "ctx:1").Error.Code.Should().Be("Security.PolicyViolation");
        engine.EncryptToPackedBase64("secret-data", key, ReadOnlySpan<byte>.Empty).Error.Code.Should().Be("Security.AssociatedDataMismatch");
        engine.EncryptToPackedBase64("secret-data", key, "   ").Error.Code.Should().Be("Security.AssociatedDataMismatch");

        var encrypted = engine.EncryptToPackedBase64("confidential-value", key, "tenant:alpha|entity:user-7");
        encrypted.IsSuccess.Should().BeTrue();

        engine.DecryptFromPackedBase64(encrypted.Value, key, "tenant:beta|entity:user-7").Error.Code
            .Should().Be("Security.AuthenticationTagMismatch");
        engine.DecryptFromPackedBase64(encrypted.Value, key, ReadOnlySpan<byte>.Empty).Error.Code
            .Should().Be("Security.AssociatedDataMismatch");
        engine.DecryptFromPackedBase64("$$invalid-base64$$", key, "tenant:alpha|entity:user-7").Error.Code
            .Should().Be("Security.InvalidCiphertext");
        engine.DecryptFromPackedBase64(Convert.ToBase64String(new byte[8]), key, "tenant:alpha|entity:user-7").Error.Code
            .Should().Be("Security.InvalidCiphertext");

        var decrypted = engine.DecryptFromPackedBase64(encrypted.Value, key, "tenant:alpha|entity:user-7");
        decrypted.IsSuccess.Should().BeTrue();
        decrypted.Value.Should().Be("confidential-value");
    }
}
