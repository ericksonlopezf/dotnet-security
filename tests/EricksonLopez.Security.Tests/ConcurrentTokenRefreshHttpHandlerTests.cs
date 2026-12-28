// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tests;

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Tokens;
using Xunit;

public sealed class ConcurrentTokenRefreshHttpHandlerTests
{
    [Fact]
    public async Task SendAsync_TenConcurrent401Responses_CoalescesIntoExactlyOneTokenRefresh()
    {
        var currentToken = "expired-token";
        var refreshInvocations = 0;

        using var inner = new StampedeStubHttpMessageHandler("fresh-token-v2");
        using var handler = new ConcurrentTokenRefreshHttpHandler(
            _ => ValueTask.FromResult<string?>(Volatile.Read(ref currentToken)),
            async ct =>
            {
                Interlocked.Increment(ref refreshInvocations);
                await Task.Delay(30, ct);
                Volatile.Write(ref currentToken, "fresh-token-v2");
                return true;
            })
        {
            InnerHandler = inner
        };

        using var client = new HttpClient(handler) { BaseAddress = new Uri("https://api.example.test") };

        var responses = await Task.WhenAll(
            Enumerable.Range(0, 10).Select(i => client.GetAsync($"/v1/items/{i}")));

        refreshInvocations.Should().Be(1);
        responses.Should().OnlyContain(r => r.StatusCode == HttpStatusCode.OK);
        foreach (var response in responses)
        {
            response.Dispose();
        }
    }
}
