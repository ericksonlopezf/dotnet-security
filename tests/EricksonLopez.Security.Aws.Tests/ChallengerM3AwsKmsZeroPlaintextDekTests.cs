// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Aws.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Aws;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;
using Tag = Amazon.SecretsManager.Model.Tag;
using TagResourceRequest = Amazon.SecretsManager.Model.TagResourceRequest;
using TagResourceResponse = Amazon.SecretsManager.Model.TagResourceResponse;

public sealed class ChallengerM3AwsKmsZeroPlaintextDekTests
{
    [Fact]
    public async Task AwsKmsKeyStore_UpdateStatusAsync_ZeroPlaintextDekExposure_NeverInvokesKmsEncryptOrDecrypt()
    {
        var kmsClient = Substitute.For<IAmazonKeyManagementService>();
        var secretsClient = Substitute.For<IAmazonSecretsManager>();

        var rawEncryptedDekBytes = new byte[64];
        Random.Shared.NextBytes(rawEncryptedDekBytes);
        var base64CiphertextBlob = Convert.ToBase64String(rawEncryptedDekBytes);

        var keyId = new KeyIdentifier("adversarial-aws-key");
        var version = new KeyVersion(1);
        var secretName = $"test-prefix/kms-keys/{keyId.Value}/v{version.Value}";

        var initialRecordJson = $$"""
        {
            "key_bytes": "{{base64CiphertextBlob}}",
            "key_id": "{{keyId.Value}}",
            "version": "1",
            "purpose": "Encryption",
            "status": "Active",
            "algorithm": "AES-256-GCM",
            "created_at": "2026-01-01T00:00:00.0000000Z"
        }
        """;

        // Trap KMS client: if Decrypt or Encrypt is invoked, throw immediately
        kmsClient.DecryptAsync(Arg.Any<DecryptRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<DecryptResponse>>(_ => throw new InvalidOperationException("ADVERSARIAL VIOLATION: KMS Decrypt was invoked during status update!"));

        kmsClient.EncryptAsync(Arg.Any<EncryptRequest>(), Arg.Any<CancellationToken>())
            .Returns<Task<EncryptResponse>>(_ => throw new InvalidOperationException("ADVERSARIAL VIOLATION: KMS Encrypt was invoked during status update!"));

        secretsClient.GetSecretValueAsync(Arg.Is<GetSecretValueRequest>(r => r.SecretId == secretName), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GetSecretValueResponse
            {
                SecretString = initialRecordJson
            }));

        string? capturedPutSecretString = null;
        secretsClient.PutSecretValueAsync(Arg.Any<PutSecretValueRequest>(), Arg.Any<CancellationToken>())
            .Returns(callInfo =>
            {
                var req = callInfo.Arg<PutSecretValueRequest>();
                capturedPutSecretString = req.SecretString;
                return Task.FromResult(new PutSecretValueResponse());
            });

        secretsClient.TagResourceAsync(Arg.Any<TagResourceRequest>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new TagResourceResponse()));

        var options = Options.Create(new AwsSecurityOptions
        {
            Region = "us-east-1",
            KmsKeyId = "arn:aws:kms:us-east-1:123456789012:key/test-cmk-id",
            SecretPrefix = "test-prefix/"
        });

        using var store = new AwsKmsKeyStore(kmsClient, secretsClient, options);

        // Act: Update key status from Active to Revoked
        var result = await store.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);

        // Assert:
        result.IsSuccess.Should().BeTrue();

        // 1. Assert KMS Encrypt and Decrypt calls are strictly ZERO
        await kmsClient.DidNotReceiveWithAnyArgs().DecryptAsync(default!, default);
        await kmsClient.DidNotReceiveWithAnyArgs().EncryptAsync(default!, default);

        // 2. Assert SecretString was updated with the exact same encrypted ciphertext blob
        capturedPutSecretString.Should().NotBeNull();
        using var doc = JsonDocument.Parse(capturedPutSecretString!);
        var root = doc.RootElement;

        root.GetProperty("key_bytes").GetString().Should().Be(base64CiphertextBlob,
            "Ciphertext blob must be preserved verbatim without decrypting or re-encrypting");
        root.GetProperty("status").GetString().Should().Be("Revoked");
        root.TryGetProperty("revoked_at", out var revokedProp).Should().BeTrue();
        revokedProp.GetString().Should().NotBeNullOrWhiteSpace();
    }
}
