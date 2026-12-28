// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.GoogleCloud.Tests;

using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.GoogleCloud;
using Google.Cloud.Kms.V1;
using Google.Cloud.SecretManager.V1;
using Google.Protobuf;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;

public sealed class ChallengerM3GoogleCloudZeroPlaintextDekTests
{
    [Fact]
    public async Task GoogleCloudKmsKeyStore_UpdateStatusAsync_ZeroPlaintextDekExposure_NeverInvokesKmsEncryptOrDecrypt()
    {
        var kmsClient = Substitute.For<KeyManagementServiceClient>();
        var secretClient = Substitute.For<SecretManagerServiceClient>();

        var rawEncryptedDekBytes = new byte[64];
        Random.Shared.NextBytes(rawEncryptedDekBytes);
        var base64CiphertextBlob = Convert.ToBase64String(rawEncryptedDekBytes);

        var keyId = new KeyIdentifier("adversarial-gcp-key");
        var version = new KeyVersion(1);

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

        secretClient.AccessSecretVersionAsync(Arg.Any<SecretVersionName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new AccessSecretVersionResponse
            {
                Payload = new SecretPayload { Data = ByteString.CopyFromUtf8(initialRecordJson) }
            }));

        string? capturedAddedPayloadJson = null;
        secretClient.AddSecretVersionAsync(Arg.Any<SecretName>(), Arg.Any<SecretPayload>(), Arg.Any<CancellationToken>())
            .Returns(callInfo =>
            {
                var payload = callInfo.Arg<SecretPayload>();
                capturedAddedPayloadJson = payload.Data.ToStringUtf8();
                return Task.FromResult(new SecretVersion());
            });

        var secret = new Secret { Name = "projects/test-proj/secrets/test-secret" };
        secretClient.GetSecretAsync(Arg.Any<SecretName>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(secret));

        secretClient.UpdateSecretAsync(Arg.Any<Secret>(), Arg.Any<Google.Protobuf.WellKnownTypes.FieldMask>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(secret));

        var options = Options.Create(new GoogleCloudSecurityOptions
        {
            ProjectId = "test-proj",
            KeyRingId = "test-ring",
            KmsCryptoKeyId = "test-crypto-key",
            LocationId = "us-central1"
        });

        // Test with trapping kmsClient
        using var storeWithTrap = new GoogleCloudKmsKeyStore(kmsClient, secretClient, options);
        var resultWithTrap = await storeWithTrap.UpdateStatusAsync(keyId, version, KeyStatus.Revoked);

        resultWithTrap.IsSuccess.Should().BeTrue();
        await kmsClient.DidNotReceiveWithAnyArgs().DecryptAsync(default(DecryptRequest)!, default(CancellationToken));
        await kmsClient.DidNotReceiveWithAnyArgs().EncryptAsync(default(EncryptRequest)!, default(CancellationToken));

        capturedAddedPayloadJson.Should().NotBeNull();
        using (var doc = JsonDocument.Parse(capturedAddedPayloadJson!))
        {
            var root = doc.RootElement;
            root.GetProperty("key_bytes").GetString().Should().Be(base64CiphertextBlob,
                "Encrypted DEK blob must be preserved verbatim in GCP Secret Manager");
            root.GetProperty("status").GetString().Should().Be("Revoked");
        }

        // Also test with null kmsClient to guarantee mathematically zero dereferencing of KMS client
        using var storeWithNullKms = new GoogleCloudKmsKeyStore(null, secretClient, options);
        var resultNullKms = await storeWithNullKms.UpdateStatusAsync(keyId, version, KeyStatus.Retired);
        resultNullKms.IsSuccess.Should().BeTrue("Store must safely update status even when kmsClient is null");
    }
}
