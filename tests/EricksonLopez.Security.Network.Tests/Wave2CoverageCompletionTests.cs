// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network.Tests;

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Result;
using EricksonLopez.Security.Testing.Http;
using Xunit;

public sealed class Wave2CoverageCompletionTests
{
    [Fact]
    public void IpAccessDecision_PropertiesAndNullIpEvaluation_ReturnExpectedValues()
    {
        var range = IpAddressRange.Parse("10.10.0.0/16");
        var rule = new TenantIpRule("allow-corp", range, IpAccessEffect.Allow);

        var allowed = TenantIpAccessEvaluator.Instance.Evaluate(IPAddress.Parse("10.10.1.5"), [rule]);
        allowed.IsAllowed.Should().BeTrue();
        allowed.Reason.Should().Be(IpAccessDecisionReason.AllowedByMatchingRule);
        allowed.MatchedRuleId.Should().Be("allow-corp");
        allowed.MatchedRange.Should().Be(range);

        var nullIpDecision = TenantIpAccessEvaluator.Instance.Evaluate((IPAddress?)null, [rule]);
        nullIpDecision.IsAllowed.Should().BeFalse();
        nullIpDecision.Reason.Should().Be(IpAccessDecisionReason.DeniedInvalidClientIp);
        nullIpDecision.MatchedRuleId.Should().BeNull();
        nullIpDecision.MatchedRange.Should().BeNull();
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("...")]
    [InlineData("[   ]")]
    public async Task SafeDnsResolver_HostNormalizesToEmpty_ReturnsEmptyHostValidationError(string rawHost)
    {
        var resolver = new SafeDnsResolver();
        var result = await resolver.ResolveAndValidateAsync(rawHost);

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("SafeDnsResolver.EmptyHost");
    }

    [Fact]
    public async Task SafeDnsResolver_NonAllowlistedLookupCanceled_PropagatesOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        var resolver = new SafeDnsResolver(
            new SsrfProtectionOptions(),
            (_, ct) =>
            {
                cts.Cancel();
                throw new OperationCanceledException(ct);
            });

        var act = async () => await resolver.ResolveAndValidateAsync("public.example.com", cts.Token);
        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task SafeDnsResolver_FiveLabelAndInvalidHexPrefixHostnames_ResolveNormallyWhenPublic()
    {
        var publicIp = IPAddress.Parse("93.184.216.34");
        var resolver = new SafeDnsResolver(
            new SsrfProtectionOptions(),
            (_, _) => Task.FromResult(new[] { publicIp }));

        var fivePartResult = await resolver.ResolveAndValidateAsync("a.b.c.d.e");
        fivePartResult.IsSuccess.Should().BeTrue();
        fivePartResult.Value.Should().ContainSingle().Which.Should().Be(publicIp);

        var nonHexPrefixResult = await resolver.ResolveAndValidateAsync("0xz.example.com");
        nonHexPrefixResult.IsSuccess.Should().BeTrue();
        nonHexPrefixResult.Value.Should().ContainSingle().Which.Should().Be(publicIp);
    }

    [Fact]
    public void SafeDnsResolver_TryExtractEmbeddedIPv4_NonZeroPrefixWithSiitMiddleBytes_ReturnsFalse()
    {
        var nonSiitAddress = IPAddress.Parse("2001:db8::ffff:0:7f00:1");

        var extracted = SafeDnsResolver.TryExtractEmbeddedIPv4(nonSiitAddress, out var embedded);
        extracted.Should().BeFalse();
        embedded.Should().BeNull();
    }

    [Fact]
    public async Task SafeSocketsHttpHandler_ConnectCallback_BlocksZeroAndUnlistedPorts_AndAllowsListedPort()
    {
        var publicIp = IPAddress.Parse("93.184.216.34");
        var resolver = new SafeDnsResolver(
            new SsrfProtectionOptions(),
            (_, _) => Task.FromResult(new[] { publicIp }));

        var options = new SsrfProtectionOptions { RequireHttps = false };
        options.AllowedPorts.Add(80);

        using var handler = new SafeSocketsHttpHandler(resolver, options)
        {
            StreamConnector = (_, _, _) => ValueTask.FromResult<Stream>(
                new MemoryStream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"u8.ToArray())),
        };

        // Calling InnerHandler directly tests defense-in-depth port filtering inside ConnectCallbackAsync
        using var innerInvoker = new HttpMessageInvoker(handler.InnerHandler, disposeHandler: false);

        using var disallowedRequest = new HttpRequestMessage(HttpMethod.Get, "http://example.com:8443/test");
        var disallowedAct = async () => await innerInvoker.SendAsync(disallowedRequest, CancellationToken.None);
        await disallowedAct.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*destination port '8443' is not permitted*");

        var socketsHandler = (SocketsHttpHandler)handler.InnerHandler;
        using var initialZeroPortMsg = new HttpRequestMessage(HttpMethod.Get, "http://example.com");
        var zeroPortCtx = (SocketsHttpConnectionContext)Activator.CreateInstance(
            typeof(SocketsHttpConnectionContext),
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
            binder: null,
            args: [new DnsEndPoint("example.com", 0), initialZeroPortMsg],
            culture: null)!;
        var zeroPortAct = async () => await socketsHandler.ConnectCallback!(zeroPortCtx, CancellationToken.None);
        await zeroPortAct.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*destination port '0' is not permitted*");

        using var allowedRequest = new HttpRequestMessage(HttpMethod.Get, "http://example.com:80/test");
        var allowedPortCtx = (SocketsHttpConnectionContext)Activator.CreateInstance(
            typeof(SocketsHttpConnectionContext),
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
            binder: null,
            args: [new DnsEndPoint("example.com", 80), allowedRequest],
            culture: null)!;
        await using var stream = await socketsHandler.ConnectCallback!(allowedPortCtx, CancellationToken.None);
        stream.Should().NotBeNull();
    }

    [Fact]
    public async Task SafeSocketsHttpHandler_ConnectCallback_WhenStreamConnectorCancels_PropagatesOperationCanceledException()
    {
        var publicIp = IPAddress.Parse("93.184.216.34");
        var resolver = new SafeDnsResolver(
            new SsrfProtectionOptions(),
            (_, _) => Task.FromResult(new[] { publicIp }));

        using var cts = new CancellationTokenSource();
        using var handler = new SafeSocketsHttpHandler(resolver, new SsrfProtectionOptions { RequireHttps = false })
        {
            StreamConnector = (_, _, ct) =>
            {
                cts.Cancel();
                throw new OperationCanceledException(ct);
            },
        };

        using var client = new HttpClient(handler);
        var act = async () => await client.GetAsync("http://example.com/test", cts.Token);
        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task SafeSocketsHttpHandler_SendAsync_NullOrRelativeRequestUri_ThrowsHttpRequestException()
    {
        using var handler = new SafeSocketsHttpHandler();
        using var invoker = new HttpMessageInvoker(handler);

        using var nullUriRequest = new HttpRequestMessage();
        var nullAct = async () => await invoker.SendAsync(nullUriRequest, CancellationToken.None);
        await nullAct.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*Target URI must be a non-null absolute HTTP or HTTPS URI*");

        using var relativeUriRequest = new HttpRequestMessage(HttpMethod.Get, new Uri("/relative/path", UriKind.Relative));
        var relativeAct = async () => await invoker.SendAsync(relativeUriRequest, CancellationToken.None);
        await relativeAct.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*Target URI must be a non-null absolute HTTP or HTTPS URI*");
    }

    [Fact]
    public async Task SafeSocketsHttpHandler_SendAsync_MalformedRedirectLocation_ThrowsForbiddenHttpRequestException()
    {
        using var innerHandler = new TestHttpMessageHandler(_ =>
        {
            var redirect = new HttpResponseMessage(HttpStatusCode.Found);
            redirect.Headers.Location = new Uri("//invalid-host:999999/target", UriKind.Relative);
            return redirect;
        });

        using var handler = new SafeSocketsHttpHandler(resolver: null, options: null, innerHandler: innerHandler);
        using var client = new HttpClient(handler);

        var act = async () => await client.GetAsync("https://example.com/start");
        var ex = await act.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*Redirect Location header is not a valid URI*");
        ex.Which.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task SafeSocketsHttpHandler_SendAsync_SameOrigin307RedirectWithPayload_PreservesMethodAndContentAcrossChainedRedirects()
    {
        var seenMethods = new System.Collections.Generic.List<HttpMethod>();
        var seenBodies = new System.Collections.Generic.List<string>();

        using var innerHandler = new TestHttpMessageHandler(async (req, ct) =>
        {
            seenMethods.Add(req.Method);
            seenBodies.Add(req.Content is not null ? await req.Content.ReadAsStringAsync(ct) : string.Empty);

            if (req.RequestUri!.AbsolutePath == "/step1")
            {
                var r1 = new HttpResponseMessage(HttpStatusCode.TemporaryRedirect);
                r1.Headers.Location = new Uri("https://example.com/step2");
                return r1;
            }

            if (req.RequestUri.AbsolutePath == "/step2")
            {
                var r2 = new HttpResponseMessage(HttpStatusCode.PermanentRedirect);
                r2.Headers.Location = new Uri("https://example.com/final");
                return r2;
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("done"),
            };
        });

        using var handler = new SafeSocketsHttpHandler(resolver: null, options: null, innerHandler: innerHandler);
        using var client = new HttpClient(handler);
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://example.com/step1")
        {
            Content = new StringContent("payload-body"),
        };

        using var response = await client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        seenMethods.Should().Equal(HttpMethod.Post, HttpMethod.Post, HttpMethod.Post);
        seenBodies.Should().Equal("payload-body", "payload-body", "payload-body");
    }

    [Fact]
    public async Task NetworkBranchCompletion_CoversRemainingCidrDnsAndRedirectBranches()
    {
        // IpAddressRange same family + same prefix length, different network bytes
        var range10 = IpAddressRange.Parse("10.0.0.0/8");
        var range192 = IpAddressRange.Parse("192.0.0.0/8");
        range10.Equals(range192).Should().BeFalse();
        default(IpAddressRange).Equals(default(IpAddressRange)).Should().BeTrue();
        default(IpAddressRange).Contains(IPAddress.Loopback).Should().BeFalse();

        // TenantIpRule with default IpAddressRange
        var uninitializedRule = new TenantIpRule("r-uninit", default, IpAccessEffect.Allow);
        uninitializedRule.IsActiveAt(DateTimeOffset.UtcNow).Should().BeFalse();

        // SafeDnsResolver: RestrictToAllowedHostnames = true with empty AllowedHostnames
        var strictEmptyAllowlistResolver = new SafeDnsResolver(
            new SsrfProtectionOptions { RestrictToAllowedHostnames = true });
        var blockedHost = await strictEmptyAllowlistResolver.ResolveAndValidateAsync("example.com");
        blockedHost.IsFailure.Should().BeTrue();
        blockedHost.Error.Code.Should().Be("SafeDnsResolver.HostNotAllowed");

        // SafeDnsResolver: %25 without ':', uppercase hex, non-hex ASCII < '0', hyphen < '0', empty string
        SafeDnsResolver.HasAmbiguousNumericFormat(string.Empty).Should().BeFalse();
        SafeDnsResolver.HasAmbiguousNumericFormat("0xAB.0.0.1").Should().BeTrue();
        SafeDnsResolver.HasAmbiguousNumericFormat("0x0@.0.0.1").Should().BeFalse();
        SafeDnsResolver.HasAmbiguousNumericFormat("127-0.0.1").Should().BeFalse();

        var publicIp = IPAddress.Parse("93.184.216.34");
        var mockDnsResolver = new SafeDnsResolver(
            new SsrfProtectionOptions(),
            (_, _) => Task.FromResult(new[] { publicIp }));
        (await mockDnsResolver.ResolveAndValidateAsync("host%25zone.example.com")).IsSuccess.Should().BeTrue();

        // SafeDnsResolver: TryExtractEmbeddedIPv4 byte-position branches in IPv4-compatible IPv6
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("::0.1.0.0"), out var emb13).Should().BeTrue();
        emb13.Should().Be(IPAddress.Parse("0.1.0.0"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("::0.0.1.0"), out var emb14).Should().BeTrue();
        emb14.Should().Be(IPAddress.Parse("0.0.1.0"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("::0.0.0.2"), out var emb15).Should().BeTrue();
        emb15.Should().Be(IPAddress.Parse("0.0.0.2"));

        // SafeSocketsHttpHandler: initial vs redirect unsupported scheme, AllowedPorts in ValidateTargetUri, chained 302 after POST
        var handlerOptions = new SsrfProtectionOptions();
        handlerOptions.AllowedPorts.Add(443);

        using var inner = new TestHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/to-ftp")
            {
                var r = new HttpResponseMessage(HttpStatusCode.Found);
                r.Headers.Location = new Uri("ftp://example.com/file");
                return r;
            }

            if (req.RequestUri.AbsolutePath == "/c1")
            {
                var r1 = new HttpResponseMessage(HttpStatusCode.Found);
                r1.Headers.Location = new Uri("https://example.com:443/c2");
                return r1;
            }

            if (req.RequestUri.AbsolutePath == "/c2")
            {
                var r2 = new HttpResponseMessage(HttpStatusCode.Found);
                r2.Headers.Location = new Uri("https://example.com:443/c3");
                return r2;
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var safeHandler = new SafeSocketsHttpHandler(resolver: null, options: handlerOptions, innerHandler: inner);
        using var client = new HttpClient(safeHandler);

        var initialUnsupportedAct = async () => await client.GetAsync("ftp://example.com/file");
        await initialUnsupportedAct.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*Unsupported scheme 'ftp'*");

        var redirectUnsupportedAct = async () => await client.GetAsync("https://example.com:443/to-ftp");
        await redirectUnsupportedAct.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*Redirect to unsupported scheme 'ftp'*");

        var disallowedPortAct = async () => await client.GetAsync("https://example.com:8443/c3");
        await disallowedPortAct.Should().ThrowAsync<HttpRequestException>()
            .WithMessage("*Destination port '8443' is prohibited*");

        using var postWithChained302 = new HttpRequestMessage(HttpMethod.Post, "https://example.com:443/c1")
        {
            Content = new StringContent("initial-post"),
        };
        using var okResp = await client.SendAsync(postWithChained302);
        okResp.StatusCode.Should().Be(HttpStatusCode.OK);
    }
}
