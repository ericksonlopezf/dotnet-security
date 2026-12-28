// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud.Tests;

using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.GoogleCloud;
using EricksonLopez.Security.KeyManagement;
using Google.Cloud.Kms.V1;
using Google.Cloud.SecretManager.V1;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;

public sealed class GoogleCloudKmsKeyWrappingProviderTests
{
    [Fact]
    public void Constructor_AndDependencyInjection_ValidateParameters()
    {
        var kmsClient = Substitute.For<KeyManagementServiceClient>();
        var secretClient = Substitute.For<SecretManagerServiceClient>();
        var validOptions = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "gcp-sec-test",
            LocationId = "us-east1",
            KeyRingId = "kek-ring",
            KmsCryptoKeyId = "rsa-kek",
            KmsClient = kmsClient,
            SecretManagerClient = secretClient
        });

        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyWrappingProvider(null!, validOptions));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyWrappingProvider(kmsClient, null!));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyWrappingProvider((IOptions<GoogleCloudSecurityOptions>)null!));
        Assert.Throws<ArgumentNullException>(() => new GoogleCloudKmsKeyWrappingProvider(validOptions, null!));
        Assert.Throws<InvalidOperationException>(() => new GoogleCloudKmsKeyWrappingProvider(Options.Create(new GoogleCloudSecurityOptions())));

        Assert.Throws<ArgumentNullException>(() => GoogleCloudSecurityExtensions.AddGoogleCloudKmsKeyWrapping(null!));

        var services = new ServiceCollection();
        services.AddGoogleCloudKmsKeyWrapping(o =>
        {
            o.ProjectId = "gcp-sec-test";
            o.KeyRingId = "kek-ring";
            o.KmsCryptoKeyId = "rsa-kek";
            o.KmsClient = kmsClient;
        });

        using var sp = services.BuildServiceProvider();
        sp.GetRequiredService<IKmsKeyWrappingProvider>().Should().BeOfType<GoogleCloudKmsKeyWrappingProvider>();
    }

    [Fact]
    public async Task WrapAndUnwrapKeyAsync_ForwardsAdditionalAuthenticatedDataAndFailsClosedOnMismatch()
    {
        var kmsClient = Substitute.For<KeyManagementServiceClient>();
        byte[]? lastAadEncrypted = null;

        kmsClient.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(callInfo =>
            {
                var req = callInfo.Arg<EncryptRequest>();
                lastAadEncrypted = req.AdditionalAuthenticatedData.ToByteArray();
                var masked = req.Plaintext.ToByteArray();
                for (int i = 0; i < masked.Length; i++)
                {
                    masked[i] ^= 0x5A;
                }

                return Task.FromResult(new EncryptResponse { Ciphertext = ByteString.CopyFrom(masked) });
            });

        kmsClient.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns(callInfo =>
            {
                var req = callInfo.Arg<DecryptRequest>();
                var providedAad = req.AdditionalAuthenticatedData.ToByteArray();
                if (!CryptographicOperations.FixedTimeEquals(providedAad, lastAadEncrypted))
                {
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "Decryption failed: AAD verification failed."));
                }

                var unmasked = req.Ciphertext.ToByteArray();
                for (int i = 0; i < unmasked.Length; i++)
                {
                    unmasked[i] ^= 0x5A;
                }

                return Task.FromResult(new DecryptResponse { Plaintext = ByteString.CopyFrom(unmasked) });
            });

        var options = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "acme-kms-prod",
            LocationId = "us-east1",
            KeyRingId = "signing-ring",
            KmsCryptoKeyId = "jwt-kek",
            KmsClient = kmsClient
        });

        var provider = new GoogleCloudKmsKeyWrappingProvider(options);
        var protector = new RsaKeyEnvelopeProtector(provider);

        var generated = await protector.GenerateAndWrapKeyAsync("gcp-jwt-kid-2026", 2048);
        generated.IsSuccess.Should().BeTrue();

        // Wrong kid triggers InvalidArgument in Cloud KMS -> mapped to Security.AuthenticationTagMismatch
        var wrongKidAttempt = await protector.UnwrapToRsaParametersAsync("gcp-jwt-kid-tampered", generated.Value.WrappedPrivateKeyPkcs8);
        wrongKidAttempt.IsFailure.Should().BeTrue();
        wrongKidAttempt.Error.Code.Should().Be("Security.AuthenticationTagMismatch");

        // Matching kid unwraps cleanly into IRsaKeyRing
        var keyRingResult = await protector.CreateKeyRingFromWrappedAsync("gcp-jwt-kid-2026", generated.Value.WrappedPrivateKeyPkcs8);
        keyRingResult.IsSuccess.Should().BeTrue();
        using var ring = keyRingResult.Value;
        var sig = ring.SignDataSha256("payload"u8);
        ring.VerifyDataSha256("payload"u8, sig, "gcp-jwt-kid-2026").Should().BeTrue();
    }

    [Fact]
    public async Task WrapAndUnwrapKeyAsync_HandlesMissingConfigNotFoundAndOutages()
    {
        var kmsClient = Substitute.For<KeyManagementServiceClient>();
        var incompleteOpts = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "acme-kms-prod",
            KmsClient = kmsClient
        });

        var misconfigured = new GoogleCloudKmsKeyWrappingProvider(incompleteOpts);
        (await misconfigured.WrapKeyAsync(new byte[] { 1, 2, 3 })).Error.Code.Should().Be("Security.EncryptionFailed");
        (await misconfigured.UnwrapKeyAsync(new byte[] { 1, 2, 3 })).Error.Code.Should().Be("Security.DecryptionFailed");
        (await misconfigured.WrapKeyAsync(ReadOnlyMemory<byte>.Empty)).Error.Code.Should().Be("Security.InvalidKey");
        (await misconfigured.UnwrapKeyAsync(ReadOnlyMemory<byte>.Empty)).Error.Code.Should().Be("Security.InvalidCiphertext");

        var fullOpts = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "acme-kms-prod",
            LocationId = "global",
            KeyRingId = "ring-1",
            KmsCryptoKeyId = "key-1",
            KmsClient = kmsClient
        });
        var provider = new GoogleCloudKmsKeyWrappingProvider(fullOpts);

        kmsClient.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Throws(new RpcException(new Status(StatusCode.NotFound, "CryptoKey missing")));
        kmsClient.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Throws(new RpcException(new Status(StatusCode.NotFound, "CryptoKey missing")));

        (await provider.WrapKeyAsync(new byte[] { 1, 2 })).Error.Code.Should().Be("Security.KeyNotFound");
        (await provider.UnwrapKeyAsync(new byte[] { 1, 2 })).Error.Code.Should().Be("Security.KeyNotFound");

        kmsClient.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Throws(new RpcException(new Status(StatusCode.Unavailable, "KMS unavailable")));
        kmsClient.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Throws(new RpcException(new Status(StatusCode.Unavailable, "KMS unavailable")));

        (await provider.WrapKeyAsync(new byte[] { 1, 2 })).Error.Code.Should().Be("Security.EncryptionFailed");
        (await provider.UnwrapKeyAsync(new byte[] { 1, 2 })).Error.Code.Should().Be("Security.DecryptionFailed");
    }
}
