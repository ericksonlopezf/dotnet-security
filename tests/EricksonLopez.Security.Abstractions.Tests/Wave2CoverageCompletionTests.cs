// Copyright © Erickson Lopez. MIT License.

using System;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Tokens;
using Xunit;

namespace EricksonLopez.Security.Abstractions.Tests;

public sealed class Wave2CoverageCompletionTests
{
    [Fact]
    public void RedactedEquals_NonStringNonByteArrayValues_UsesDefaultEqualityComparer()
    {
        var first = new Redacted<int>(42);
        var second = new Redacted<int>(42);
        var different = new Redacted<int>(99);

        Assert.True(first.Equals(second));
        Assert.True(first == second);
        Assert.False(first != second);
        Assert.False(first.Equals(different));
        Assert.False(first == different);
        Assert.True(first != different);

        var mixedString = new Redacted<object>("secret");
        var mixedInt = new Redacted<object>(123);
        var mixedBytes = new Redacted<object>(new byte[] { 1, 2, 3 });

        Assert.False(mixedString.Equals(mixedInt));
        Assert.False(mixedBytes.Equals(mixedInt));
    }

    [Fact]
    public void GenerateTokenSecretBuffer_DefaultInterfaceImplementation_ThrowsNotSupportedException()
    {
        ITokenGenerator generator = new MinimalTokenGenerator();

        var exception = Assert.Throws<NotSupportedException>(() => generator.GenerateTokenSecretBuffer(32));
        Assert.Equal(
            "GenerateTokenSecretBuffer must be implemented by the token generator provider.",
            exception.Message);
    }

    [Fact]
    public void SecurityEnvelope_PositionalConstruction_ExposesExpectedMetadataAndBuffers()
    {
        byte[] nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        byte[] tag = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];
        byte[] ciphertext = [0xAA, 0xBB, 0xCC];
        byte[] aad = [0x01, 0x02];
        var keyId = new KeyIdentifier("k-1");

        var envelope = new SecurityEnvelope(
            SecurityEnvelope.CurrentFormatVersion,
            AeadAlgorithm.Aes256Gcm,
            keyId,
            KeyVersion.Initial,
            nonce,
            tag,
            ciphertext,
            aad);

        Assert.Equal(SecurityEnvelope.CurrentFormatVersion, envelope.FormatVersion);
        Assert.Equal(AeadAlgorithm.Aes256Gcm, envelope.Algorithm);
        Assert.Equal(keyId, envelope.KeyId);
        Assert.Equal(KeyVersion.Initial, envelope.KeyVersion);
        Assert.True(envelope.Nonce.Span.SequenceEqual(nonce));
        Assert.True(envelope.Tag.Span.SequenceEqual(tag));
        Assert.True(envelope.Ciphertext.Span.SequenceEqual(ciphertext));
        Assert.True(envelope.AssociatedData.Span.SequenceEqual(aad));
        Assert.Equal(3, envelope.CiphertextLength);
        Assert.True(envelope.HasAssociatedData);
    }

    private sealed class MinimalTokenGenerator : ITokenGenerator
    {
        public OpaqueToken GenerateToken(int byteLength = 32) => new(new string('a', byteLength));

        public string GenerateUrlSafeToken(int byteLength = 32) => new('a', byteLength);

        public string GenerateHexToken(int byteLength = 32) => new('f', byteLength * 2);

        public string GenerateNumericCode(int digits = 6) => new('1', digits);
    }
}
