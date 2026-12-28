// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Tests;

using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Secrets;
using EricksonLopez.Security.Testing.Fakes;
using Xunit;

public sealed class FakeSecretStoreTests
{
    [Fact]
    public async Task SetSecretAsync_And_GetSecretAsync_RoundtripsSuccessfully()
    {
        var store = new FakeSecretStore();

        var setResult = await store.SetSecretAsync("api-key", "secret-value-123");
        setResult.IsSuccess.Should().BeTrue();
        store.Count.Should().Be(1);

        var getResult = await store.GetSecretAsync("api-key");
        getResult.IsSuccess.Should().BeTrue();
        getResult.Value.UnsafeValue.Should().Be("secret-value-123");
        getResult.Value.ToString().Should().Be("[REDACTED]");
    }

    [Fact]
    public async Task GetSecretAsync_NonExistentSecret_ReturnsNotFound()
    {
        var store = new FakeSecretStore();

        var result = await store.GetSecretAsync("missing-key");
        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.SecretNotFound");
        result.Error.Description.Should().Contain("missing-key");
    }

    [Fact]
    public async Task GetSecretAsync_NullOrWhitespace_ReturnsNotFound()
    {
        var store = new FakeSecretStore();

        var nullResult = await store.GetSecretAsync(null!);
        nullResult.IsFailure.Should().BeTrue();
        nullResult.Error.Code.Should().Be("Security.SecretNotFound");

        var emptyResult = await store.GetSecretAsync("");
        emptyResult.IsFailure.Should().BeTrue();
        emptyResult.Error.Code.Should().Be("Security.SecretNotFound");

        var wsResult = await store.GetSecretAsync("   ");
        wsResult.IsFailure.Should().BeTrue();
        wsResult.Error.Code.Should().Be("Security.SecretNotFound");
        wsResult.Error.Description.Should().Contain("Empty");
    }

    [Fact]
    public async Task SetSecretAsync_NullOrWhitespace_ReturnsNotFound()
    {
        var store = new FakeSecretStore();

        var nullResult = await store.SetSecretAsync(null!, "val");
        nullResult.IsFailure.Should().BeTrue();
        nullResult.Error.Code.Should().Be("Security.SecretNotFound");

        var emptyResult = await store.SetSecretAsync("", "val");
        emptyResult.IsFailure.Should().BeTrue();
        emptyResult.Error.Code.Should().Be("Security.SecretNotFound");

        var wsResult = await store.SetSecretAsync("   ", "val");
        wsResult.IsFailure.Should().BeTrue();
        wsResult.Error.Code.Should().Be("Security.SecretNotFound");
        wsResult.Error.Description.Should().Contain("Empty");

        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.SetSecretAsync("k", null!));
    }

    [Fact]
    public async Task InjectedError_ForcesFailuresOnAllOperations()
    {
        var store = new FakeSecretStore
        {
            InjectedError = SecurityError.InvalidCiphertext("Injected simulated secret failure")
        };

        var setResult = await store.SetSecretAsync("k1", "v1");
        setResult.IsFailure.Should().BeTrue();
        setResult.Error.Should().Be(store.InjectedError);

        var getResult = await store.GetSecretAsync("k1");
        getResult.IsFailure.Should().BeTrue();
        getResult.Error.Should().Be(store.InjectedError);
    }

    [Fact]
    public async Task Reset_ClearsAllSecretsAndError()
    {
        var store = new FakeSecretStore();
        await store.SetSecretAsync("k1", "v1");
        store.Count.Should().Be(1);

        store.InjectedError = SecurityError.InvalidCiphertext("error");

        store.Reset();
        store.Count.Should().Be(0);
        store.InjectedError.Should().BeNull();

        var getAfterReset = await store.GetSecretAsync("k1");
        getAfterReset.IsFailure.Should().BeTrue();
        getAfterReset.Error.Code.Should().Be("Security.SecretNotFound");
    }
}
