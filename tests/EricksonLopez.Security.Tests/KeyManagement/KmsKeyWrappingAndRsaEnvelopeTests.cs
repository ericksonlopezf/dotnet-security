// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests.KeyManagement;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.KeyManagement;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class KmsKeyWrappingAndRsaEnvelopeTests
{
    [Fact]
    public async Task LocalAesGcmKmsKeyWrappingProvider_RoundTripsAndEnforcesAadAndLifecycle()
    {
        Assert.Throws<ArgumentException>(() => new LocalAesGcmKmsKeyWrappingProvider(new byte[16]));
        Assert.Throws<ArgumentException>(() => new LocalAesGcmKmsKeyWrappingProvider(ReadOnlySpan<byte>.Empty));

        using var kekProvider = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
        kekProvider.RequireAssociatedData.Should().BeTrue();
        kekProvider.IsDisposed.Should().BeFalse();

        var dek = RandomNumberGenerator.GetBytes(32);
        var aad = "tenant:t-100|purpose:dek"u8.ToArray();

        // Empty plaintext rejected
        (await kekProvider.WrapKeyAsync(ReadOnlyMemory<byte>.Empty, aad)).Error.Code.Should().Be("Security.InvalidKey");

        // Empty AAD rejected when requireAssociatedData is true
        (await kekProvider.WrapKeyAsync(dek, ReadOnlyMemory<byte>.Empty)).Error.Code.Should().Be("Security.AssociatedDataMismatch");

        var wrapResult = await kekProvider.WrapKeyAsync(dek, aad);
        wrapResult.IsSuccess.Should().BeTrue();
        wrapResult.Value.Should().NotEqual(dek);

        (await kekProvider.UnwrapKeyAsync(wrapResult.Value, ReadOnlyMemory<byte>.Empty)).Error.Code.Should().Be("Security.AssociatedDataMismatch");
        (await kekProvider.UnwrapKeyAsync(new byte[10], aad)).Error.Code.Should().Be("Security.InvalidCiphertext");

        var badVersion = (byte[])wrapResult.Value.Clone();
        badVersion[0] = 0x09;
        (await kekProvider.UnwrapKeyAsync(badVersion, aad)).Error.Code.Should().Be("Security.UnsupportedAlgorithm");

        // Wrong AAD fails closed
        var wrongAad = "tenant:t-999|purpose:dek"u8.ToArray();
        (await kekProvider.UnwrapKeyAsync(wrapResult.Value, wrongAad)).Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Tampered ciphertext fails closed
        var tampered = (byte[])wrapResult.Value.Clone();
        tampered[^1] ^= 0xFF;
        (await kekProvider.UnwrapKeyAsync(tampered, aad)).Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Valid unwrap into zeroizable ISecretBuffer
        var unwrapResult = await kekProvider.UnwrapKeyAsync(wrapResult.Value, aad);
        unwrapResult.IsSuccess.Should().BeTrue();
        using (var secretBuf = unwrapResult.Value)
        {
            secretBuf.Span.ToArray().Should().Equal(dek);
        }

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => kekProvider.WrapKeyAsync(dek, aad, cts.Token).AsTask());
        await Assert.ThrowsAsync<OperationCanceledException>(() => kekProvider.UnwrapKeyAsync(wrapResult.Value, aad, cts.Token).AsTask());

        kekProvider.Dispose();
        kekProvider.Dispose();
        kekProvider.IsDisposed.Should().BeTrue();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => kekProvider.WrapKeyAsync(dek, aad).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => kekProvider.UnwrapKeyAsync(wrapResult.Value, aad).AsTask());
    }

    [Fact]
    public async Task RsaKeyEnvelopeProtector_Generates3072BitDefault_BindsKidAadAndActivatesKeyRingWithoutHandleLeaks()
    {
        Assert.Throws<ArgumentNullException>(() => new RsaKeyEnvelopeProtector(null!));
        using var kekProvider = LocalAesGcmKmsKeyWrappingProvider.CreateEphemeral(requireAssociatedData: true);
        Assert.Throws<ArgumentException>(() => new RsaKeyEnvelopeProtector(kekProvider, aadDomainPrefix: "   "));

        var protector = new RsaKeyEnvelopeProtector(kekProvider);

        // Reject invalid key sizes and empty kid
        (await protector.GenerateAndWrapKeyAsync("", 3072)).Error.Code.Should().Be("Security.InvalidKey");
        (await protector.GenerateAndWrapKeyAsync("kid-weak", 1024)).Error.Code.Should().Be("Security.InvalidKey");
        (await protector.GenerateAndWrapKeyAsync("kid-huge", 16384)).Error.Code.Should().Be("Security.InvalidKey");

        var extraContext = "plane:control"u8.ToArray();
        var genResult = await protector.GenerateAndWrapKeyAsync("jwt-rs256-2026-v1", additionalAssociatedData: extraContext);
        genResult.IsSuccess.Should().BeTrue();

        var material = genResult.Value;
        material.KeyId.Should().Be("jwt-rs256-2026-v1");
        material.KeySizeInBits.Should().Be(RsaKeyEnvelopeProtector.DefaultRsaKeySizeBits);
        material.PublicKeyPem.Should().Contain("BEGIN PUBLIC KEY");
        material.WrappedPrivateKeyPkcs8.Should().NotBeEmpty();

        // Adversarial kid-swap attack: attempting to unwrap kid-v1 envelope as kid-v2 MUST fail closed!
        var kidSwapAttempt = await protector.UnwrapToRsaParametersAsync(
            "jwt-rs256-2026-v2",
            material.WrappedPrivateKeyPkcs8,
            additionalAssociatedData: extraContext);
        kidSwapAttempt.IsFailure.Should().BeTrue();
        kidSwapAttempt.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Missing or wrong additional AAD context MUST fail closed!
        var missingCtxAttempt = await protector.UnwrapToRsaParametersAsync(
            "jwt-rs256-2026-v1",
            material.WrappedPrivateKeyPkcs8);
        missingCtxAttempt.IsFailure.Should().BeTrue();
        missingCtxAttempt.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Initialize IRsaKeyRing from wrapped key and sign/verify
        var ringResult = await protector.CreateKeyRingFromWrappedAsync(
            "jwt-rs256-2026-v1",
            material.WrappedPrivateKeyPkcs8,
            additionalAssociatedData: extraContext);
        ringResult.IsSuccess.Should().BeTrue();

        using var keyRing = ringResult.Value;
        keyRing.ActiveKeyId.Should().Be("jwt-rs256-2026-v1");

        var message = "merkle-root:9f86d081884c7d659a2feaa0c55ad015"u8.ToArray();
        var signatureV1 = keyRing.SignDataSha256(message);
        keyRing.VerifyDataSha256(message, signatureV1, "jwt-rs256-2026-v1").Should().BeTrue();

        // Generate v2 (2048-bit) and rotate into existing keyRing with overlap verification
        var genV2 = (await protector.GenerateAndWrapKeyAsync("jwt-rs256-2026-v2", keySizeInBits: 2048)).Value;
        var rotateResult = await protector.UnwrapAndActivateInKeyRingAsync(
            keyRing,
            "jwt-rs256-2026-v2",
            genV2.WrappedPrivateKeyPkcs8,
            previousKeyOverlapWindow: TimeSpan.FromHours(1));
        rotateResult.IsSuccess.Should().BeTrue();
        keyRing.ActiveKeyId.Should().Be("jwt-rs256-2026-v2");

        // Both v1 (overlap) and v2 (active) signatures verify
        keyRing.VerifyDataSha256(message, signatureV1, "jwt-rs256-2026-v1").Should().BeTrue();
        var signatureV2 = keyRing.SignDataSha256(message);
        keyRing.VerifyDataSha256(message, signatureV2, "jwt-rs256-2026-v2").Should().BeTrue();
    }

    [Fact]
    public async Task DependencyInjection_AddLocalKmsKeyWrappingAndRsaEnvelopeProtector_ResolvesCleanly()
    {
        var services = new ServiceCollection();
        var kek = RandomNumberGenerator.GetBytes(32);

        services.AddLocalKmsKeyWrapping(kek, requireAssociatedData: true);
        services.AddRsaKeyEnvelopeProtector();

        await using var sp = services.BuildServiceProvider();
        var wrappingProvider = sp.GetRequiredService<IKmsKeyWrappingProvider>();
        var protector = sp.GetRequiredService<RsaKeyEnvelopeProtector>();

        wrappingProvider.Should().BeOfType<LocalAesGcmKmsKeyWrappingProvider>();
        var wrapped = await protector.GenerateAndWrapKeyAsync("di-kid-1", 2048);
        wrapped.IsSuccess.Should().BeTrue();
    }
}
