// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Tests;

using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Testing.Fakes;
using Xunit;

public sealed class FakeSecretProtectorTests
{
    [Fact]
    public async Task ProtectAndUnprotect_Bytes_RoundtripsSuccessfully()
    {
        var protector = new FakeSecretProtector();
        byte[] original = [10, 20, 30, 40, 50];

        var protectResult = await protector.ProtectAsync(original);
        protectResult.IsSuccess.Should().BeTrue();
        protectResult.Value.Should().NotEqual(original);

        var unprotectResult = await protector.UnprotectAsync(protectResult.Value);
        unprotectResult.IsSuccess.Should().BeTrue();
        unprotectResult.Value.Should().Equal(original);
    }

    [Fact]
    public async Task ProtectAndUnprotect_EnforcesAssociatedDataAndTamperVerification()
    {
        var protector = new FakeSecretProtector();
        byte[] secret = [1, 2, 3, 4];

        var tenantA = AuthenticatedContext.ForTenant("tenant-a");
        var tenantB = AuthenticatedContext.ForTenant("tenant-b");

        var protectResult = await protector.ProtectAsync(secret, KeyPurpose.SecretProtection, tenantA);
        protectResult.IsSuccess.Should().BeTrue();

        var validUnprotect = await protector.UnprotectAsync(protectResult.Value, tenantA);
        validUnprotect.IsSuccess.Should().BeTrue();
        validUnprotect.Value.Should().Equal(secret);

        // Cross-tenant AAD mismatch MUST fail
        var wrongTenant = await protector.UnprotectAsync(protectResult.Value, tenantB);
        wrongTenant.IsFailure.Should().BeTrue();
        wrongTenant.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Missing AAD when protected with AAD MUST fail
        var missingAad = await protector.UnprotectAsync(protectResult.Value, AuthenticatedContext.Empty);
        missingAad.IsFailure.Should().BeTrue();
        missingAad.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Tampered payload byte MUST fail
        var tampered = (byte[])protectResult.Value.Clone();
        tampered[^1] ^= 0x01;
        var tamperedResult = protector.Unprotect(tampered, tenantA);
        tamperedResult.IsFailure.Should().BeTrue();
        tamperedResult.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Truncated or non-framed ciphertext MUST fail with InvalidCiphertext
        var truncatedResult = protector.Unprotect([1, 2, 3], tenantA);
        truncatedResult.IsFailure.Should().BeTrue();
        truncatedResult.Error.Code.Should().Be("Security.InvalidCiphertext");
    }

    [Theory]
    [InlineData(KeyPurpose.Signing)]
    [InlineData(KeyPurpose.Hashing)]
    [InlineData(KeyPurpose.KeyWrapping)]
    public async Task Protect_InvalidKeyPurpose_ReturnsKeyPurposeMismatch(KeyPurpose invalidPurpose)
    {
        var protector = new FakeSecretProtector();
        byte[] secret = [10, 20, 30];

        var asyncResult = await protector.ProtectAsync(secret, invalidPurpose);
        asyncResult.IsFailure.Should().BeTrue();
        asyncResult.Error.Code.Should().Be("Security.KeyPurposeMismatch");

        var syncResult = protector.Protect(secret, invalidPurpose);
        syncResult.IsFailure.Should().BeTrue();
        syncResult.Error.Code.Should().Be("Security.KeyPurposeMismatch");
    }

    [Fact]
    public void ExpectedPurpose_WhenMismatchedOnUnprotect_ReturnsKeyPurposeMismatch()
    {
        var protector = new FakeSecretProtector
        {
            ExpectedPurpose = KeyPurpose.TokenProtection,
        };

        var protectedEncryption = protector.Protect([1, 2, 3], KeyPurpose.Encryption);
        protectedEncryption.IsSuccess.Should().BeTrue();

        var mismatch = protector.Unprotect(protectedEncryption.Value);
        mismatch.IsFailure.Should().BeTrue();
        mismatch.Error.Code.Should().Be("Security.KeyPurposeMismatch");

        var matching = protector.Protect([1, 2, 3], KeyPurpose.TokenProtection);
        protector.Unprotect(matching.Value).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task InjectedError_ReturnsFailureOnAllMethods()
    {
        var protector = new FakeSecretProtector
        {
            InjectedError = SecurityError.InvalidCiphertext("Simulated encryption failure")
        };

        byte[] data = [1, 2, 3];
        (await protector.ProtectAsync(data)).IsFailure.Should().BeTrue();
        (await protector.UnprotectAsync(data)).IsFailure.Should().BeTrue();
        protector.Protect(data).IsFailure.Should().BeTrue();
        protector.Unprotect(data).IsFailure.Should().BeTrue();
    }

    [Fact]
    public void SynchronousProtectAndUnprotect_RoundtripsSuccessfully()
    {
        var protector = new FakeSecretProtector();
        byte[] original = [10, 20, 30, 40, 50];
        byte[] aad = [1, 2, 3];

        var aadContext = AuthenticatedContext.FromBytes(aad);

        var protectResult = protector.Protect(original, KeyPurpose.SecretProtection, aadContext);
        protectResult.IsSuccess.Should().BeTrue();
        protectResult.Value.Should().NotEqual(original);

        var unprotectResult = protector.Unprotect(protectResult.Value, aadContext);
        unprotectResult.IsSuccess.Should().BeTrue();
        unprotectResult.Value.Should().Equal(original);
    }

    [Fact]
    public async Task UnprotectToSecretBufferAsync_RoundtripsAndHandlesEmptyPayloadWithoutThrowing()
    {
        var protector = new FakeSecretProtector();
        byte[] original = [10, 20, 30, 40, 50];

        var protectResult = await protector.ProtectAsync(original);
        protectResult.IsSuccess.Should().BeTrue();

        var unprotectBufferResult = await protector.UnprotectToSecretBufferAsync(protectResult.Value);
        unprotectBufferResult.IsSuccess.Should().BeTrue();
        using var buffer = unprotectBufferResult.Value;
        buffer.Length.Should().Be(original.Length);
        buffer.Span.ToArray().Should().Equal(original);

        // 0-byte secret roundtrips to SecretBuffer.Empty without ArgumentOutOfRangeException
        var emptyProtected = await protector.ProtectAsync(ReadOnlyMemory<byte>.Empty);
        emptyProtected.IsSuccess.Should().BeTrue();
        var emptyUnprotected = await protector.UnprotectToSecretBufferAsync(emptyProtected.Value);
        emptyUnprotected.IsSuccess.Should().BeTrue();
        emptyUnprotected.Value.Should().BeSameAs(SecretBuffer.Empty);
    }

    [Fact]
    public async Task UnprotectToSecretBufferAsync_WithInjectedError_ReturnsFailure()
    {
        var protector = new FakeSecretProtector
        {
            InjectedError = SecurityError.InvalidCiphertext("Simulated secret buffer unprotect failure")
        };

        byte[] data = [1, 2, 3];
        var result = await protector.UnprotectToSecretBufferAsync(data);
        result.IsFailure.Should().BeTrue();
        result.Error.Description.Should().Be("Simulated secret buffer unprotect failure");
    }

    [Fact]
    public async Task ProtectAsync_LargeAssociatedDataExceeding256Bytes_EncodesBigEndianHeaderCleanly()
    {
        var protector = new FakeSecretProtector();
        var ctxLong = AuthenticatedContext.FromSegments("seg", new string('x', 300));
        byte[] secret = [1, 2, 3, 4];

        var p = await protector.ProtectAsync(secret, KeyPurpose.SecretProtection, ctxLong);
        p.IsSuccess.Should().BeTrue();

        var ctxShort = AuthenticatedContext.FromSegments("seg", new string('x', 44));
        (await protector.UnprotectAsync(p.Value, ctxShort)).IsFailure.Should().BeTrue();
        (await protector.UnprotectAsync(p.Value, ctxLong)).Value.Should().Equal(secret);
    }
}
