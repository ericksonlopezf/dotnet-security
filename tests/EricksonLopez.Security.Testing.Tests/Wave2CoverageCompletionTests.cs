// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Tests;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Abstractions.KeyManagement;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Memory;
using EricksonLopez.Security.Testing.Fakes;
using Xunit;

[CollectionDefinition("DeterministicRngEnvironmentSerial", DisableParallelization = true)]
public sealed class DeterministicRngEnvironmentCollectionDefinition;

[Collection("DeterministicRngEnvironmentSerial")]
public sealed class Wave2CoverageCompletionTests
{
    [Theory]
    [InlineData("ASPNETCORE_ENVIRONMENT", "Production")]
    [InlineData("ASPNETCORE_ENVIRONMENT", "Prod")]
    [InlineData("ASPNETCORE_ENVIRONMENT", "Live")]
    [InlineData("DOTNET_ENVIRONMENT", "Production")]
    [InlineData("DOTNET_ENVIRONMENT", "prod")]
    [InlineData("DOTNET_ENVIRONMENT", "live")]
    public void DeterministicRandomNumberGenerator_InProductionEnvironment_ThrowsNotSupportedException(
        string variableName,
        string environmentValue)
    {
        var originalAspNet = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        var originalDotNet = Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");

        try
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Development");
            Environment.SetEnvironmentVariable("DOTNET_ENVIRONMENT", "Development");
            Environment.SetEnvironmentVariable(variableName, environmentValue);

            var act = () => new DeterministicRandomNumberGenerator(42);
            act.Should().Throw<NotSupportedException>()
                .WithMessage("*prohibited in production environments*");
        }
        finally
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", originalAspNet);
            Environment.SetEnvironmentVariable("DOTNET_ENVIRONMENT", originalDotNet);
        }
    }

    [Fact]
    public async Task FakeKeyStore_UpdateStatusAsync_WithUndefinedCurrentKeyStatus_ReturnsInvalidKeyTransition()
    {
        var store = new FakeKeyStore();
        var keyId = new KeyIdentifier("undefined-status-key");
        var version = new KeyVersion(1);
        var metadata = new KeyMetadata(
            KeyId: keyId,
            Version: version,
            Purpose: KeyPurpose.Encryption,
            Status: (KeyStatus)999,
            AlgorithmId: "AES-256-GCM",
            CreatedAtUtc: DateTimeOffset.UtcNow,
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddDays(1),
            RevokedAtUtc: null);

        using var key = new CryptographicKey(metadata, SecretBuffer.FromSpan([1, 2, 3, 4]));
        var saveResult = await store.SaveKeyAsync(key);
        saveResult.IsSuccess.Should().BeTrue();

        var transitionResult = await store.UpdateStatusAsync(keyId, version, KeyStatus.Destroyed);
        transitionResult.IsFailure.Should().BeTrue();
        transitionResult.Error.Code.Should().Be("Security.InvalidKeyTransition");
    }

    [Fact]
    public void FakeSecretProtector_Unprotect_ForgedValidTagWithDisallowedStoredPurpose_ReturnsKeyPurposeMismatch()
    {
        var protector = new FakeSecretProtector();
        var hmacKey = Encoding.ASCII.GetBytes("TEST-ONLY-FAKE-SECRET-PROTECTOR!");
        const KeyPurpose disallowedPurpose = KeyPurpose.Signing;
        byte[] maskedPayload = [0x01 ^ 0xAA, 0x02 ^ 0xAA];

        var forgedEnvelope = new byte[4 + 1 + 32 + maskedPayload.Length];
        Encoding.ASCII.GetBytes("FSP1").CopyTo(forgedEnvelope, 0);
        forgedEnvelope[4] = (byte)disallowedPurpose;
        maskedPayload.CopyTo(forgedEnvelope, 37);

        using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, hmacKey))
        {
            hmac.AppendData([(byte)'F', (byte)'S', (byte)'P', (byte)'1', (byte)disallowedPurpose]);
            hmac.AppendData([0, 0, 0, 0]);
            hmac.AppendData(maskedPayload);
            hmac.GetHashAndReset(forgedEnvelope.AsSpan(5, 32));
        }

        var result = protector.Unprotect(forgedEnvelope);
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.KeyPurposeMismatch");
    }
}
