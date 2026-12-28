// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Network.Tests;

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Testing.Http;
using Xunit;

public sealed class NetworkGapClosureMutationTests
{
    [Fact]
    public void IpAddressRange_NonCanonicalIpv4EqualityAndHashCode_KillMutants()
    {
        // Non-canonical single IPv4 and network prefix formats (both leading-zero and short-form)
        foreach (string badSingle in new[] { "0127.0.0.1", "127.1", "192.168.01.1" })
        {
            Action act = () => IpAddressRange.Parse(badSingle);
            act.Should().Throw<FormatException>().WithMessage("*Non-canonical IPv4 address format*");
        }

        foreach (string badPrefix in new[] { "010.0.0.0/8", "10.0/8", "192.168.001.0/24" })
        {
            Action act = () => IpAddressRange.Parse(badPrefix);
            act.Should().Throw<FormatException>().WithMessage("*Non-canonical IPv4 network prefix*");
        }

        // Equality across different AddressFamily with same prefix length (/0), different prefix length, default vs non-default
        var allV4 = IpAddressRange.Parse("0.0.0.0/0");
        var allV6 = IpAddressRange.Parse("::/0");
        allV4.Equals(allV6).Should().BeFalse();

        var v4_8 = IpAddressRange.Parse("10.0.0.0/8");
        var v4_16 = IpAddressRange.Parse("10.0.0.0/16");
        v4_8.Equals(v4_16).Should().BeFalse();
        v4_8.Equals(IpAddressRange.Parse("10.0.0.0/8")).Should().BeTrue();

        var def = default(IpAddressRange);
        def.Equals(v4_8).Should().BeFalse();
        v4_8.Equals(def).Should().BeFalse();
        def.Equals(def).Should().BeTrue();

        // HashCode consistency & differentiation
        def.GetHashCode().Should().Be(HashCode.Combine(System.Net.Sockets.AddressFamily.Unspecified, 0));
        def.GetHashCode().Should().NotBe(v4_8.GetHashCode());
        allV4.GetHashCode().Should().NotBe(allV6.GetHashCode());
        v4_8.GetHashCode().Should().NotBe(IpAddressRange.Parse("192.0.0.0/8").GetHashCode());
        v4_8.GetHashCode().Should().Be(IpAddressRange.Parse("10.0.0.0/8").GetHashCode());

        // Non-canonical IPv6 (leading zero in hextet) must succeed (kills AddressFamily != InterNetwork on L86 & L105!)
        IpAddressRange.Parse("2001:0db8::1").Contains(IPAddress.Parse("2001:db8::1")).Should().BeTrue();
        IpAddressRange.Parse("2001:0db8::/32").Contains(IPAddress.Parse("2001:db8::1")).Should().BeTrue();
    }

    [Fact]
    public void TenantIpAccessEvaluator_AndRule_BoundariesAndNullHandling_KillMutants()
    {
        var evaluator = TenantIpAccessEvaluator.Instance;
        var validRule = new TenantIpRule("allow-10", IpAddressRange.Parse("10.0.0.0/8"), IpAccessEffect.Allow);

        // Null rules throws ArgumentNullException on both overloads (use invalid IP string so L28 doesn't defer to L57!)
        Action actIp = () => evaluator.Evaluate(IPAddress.Parse("10.0.0.1"), null!);
        actIp.Should().Throw<ArgumentNullException>();
        Action actStr = () => evaluator.Evaluate("not-an-ip", null!);
        actStr.Should().Throw<ArgumentNullException>();

        // Invalid & whitespace string IP returns DeniedInvalidClientIp with IsAllowed == false
        var invalidStrDecision = evaluator.Evaluate("not-an-ip", new[] { validRule });
        invalidStrDecision.IsAllowed.Should().BeFalse();
        invalidStrDecision.Reason.Should().Be(IpAccessDecisionReason.DeniedInvalidClientIp);
        var blankStrDecision = evaluator.Evaluate("   ", new[] { validRule });
        blankStrDecision.IsAllowed.Should().BeFalse();
        blankStrDecision.Reason.Should().Be(IpAccessDecisionReason.DeniedInvalidClientIp);

        foreach (string nonCanon in new[] { "0127.0.0.1", "127.1" })
        {
            var nonCanonDecision = evaluator.Evaluate(nonCanon, new[] { validRule });
            nonCanonDecision.IsAllowed.Should().BeFalse();
            nonCanonDecision.Reason.Should().Be(IpAccessDecisionReason.DeniedInvalidClientIp);
        }

        // Explicit evaluationTimeUtc respected over DateTimeOffset.UtcNow (check MatchedRuleId to avoid defaultBehavior ambiguity)
        var pastTime = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var expiredRule = new TenantIpRule("allow-past", IpAddressRange.Parse("10.0.0.0/8"), IpAccessEffect.Allow, ExpiresAtUtc: pastTime.AddHours(1));
        var pastDecision = evaluator.Evaluate(IPAddress.Parse("10.0.0.5"), new[] { expiredRule }, evaluationTimeUtc: pastTime);
        pastDecision.IsAllowed.Should().BeTrue();
        pastDecision.MatchedRuleId.Should().Be("allow-past");
        var nowDecision = evaluator.Evaluate(IPAddress.Parse("10.0.0.5"), new[] { expiredRule }, evaluationTimeUtc: null);
        nowDecision.MatchedRuleId.Should().BeNull();
        nowDecision.Reason.Should().NotBe(IpAccessDecisionReason.AllowedByMatchingRule);

        // Also test with Deny rule expired vs active at pastTime
        var expiredDeny = new TenantIpRule("deny-past", IpAddressRange.Parse("10.0.0.0/8"), IpAccessEffect.Deny, ExpiresAtUtc: pastTime.AddHours(1));
        evaluator.Evaluate(IPAddress.Parse("10.0.0.5"), new[] { expiredDeny }, evaluationTimeUtc: pastTime).Reason.Should().Be(IpAccessDecisionReason.DeniedByMatchingRule);
        evaluator.Evaluate(IPAddress.Parse("10.0.0.5"), new[] { expiredDeny }).Reason.Should().NotBe(IpAccessDecisionReason.DeniedByMatchingRule);

        // TenantIpRule.IsActiveAt at exact ExpiresAtUtc boundary must be false (>)
        expiredRule.IsActiveAt(pastTime.AddHours(1)).Should().BeFalse();
        expiredRule.IsActiveAt(pastTime.AddHours(1).AddTicks(-1)).Should().BeTrue();

        // Null rule entry in array is skipped cleanly
        var afterNullDecision = evaluator.Evaluate(IPAddress.Parse("10.0.0.5"), new TenantIpRule[] { null!, validRule });
        afterNullDecision.IsAllowed.Should().BeTrue();
        afterNullDecision.MatchedRuleId.Should().Be("allow-10");

        // Inactive Allow rule must NOT allow by matching rule (kills || -> && on L95)
        var disabledAllow = new TenantIpRule("disabled-allow", IpAddressRange.Parse("10.0.0.0/8"), IpAccessEffect.Allow, IsEnabled: false);
        var disabledDecision = evaluator.Evaluate(IPAddress.Parse("10.0.0.5"), new[] { disabledAllow });
        disabledDecision.MatchedRuleId.Should().BeNull();
        disabledDecision.Reason.Should().NotBe(IpAccessDecisionReason.AllowedByMatchingRule);

        // Tunneled IPv6 embedding public IPv4 (2002:0808:0808::1 => 8.8.8.8) must NOT match deny 10.0.0.0/8 (kills && -> || on L80)
        var deny10 = new TenantIpRule("deny-10", IpAddressRange.Parse("10.0.0.0/8"), IpAccessEffect.Deny);
        var allowAllV6 = new TenantIpRule("allow-v6", IpAddressRange.Parse("::/0"), IpAccessEffect.Allow);
        var tunneledPublic = IPAddress.Parse("2002:0808:0808::1");
        evaluator.Evaluate(tunneledPublic, new[] { deny10, allowAllV6 }).IsAllowed.Should().BeTrue();

        // Pure IPv4 client evaluated against IPv4-mapped IPv6 range (::ffff:10.0.0.0/104) (kills L132-134!)
        var allowMappedV6 = new TenantIpRule("allow-mapped-v6", IpAddressRange.Parse("::ffff:10.0.0.0/104"), IpAccessEffect.Allow);
        evaluator.Evaluate(IPAddress.Parse("10.0.0.5"), new[] { allowMappedV6 }).IsAllowed.Should().BeTrue();
        evaluator.Evaluate(IPAddress.Parse("11.0.0.5"), new[] { allowMappedV6 }).IsAllowed.Should().BeFalse();

        // Specific IPv6 client against specific non-::/0 IPv6 range (kills || on L132 because MapToIPv6 mangles IPv6!)
        var allowDocV6 = new TenantIpRule("allow-doc-v6", IpAddressRange.Parse("2001:db8::/32"), IpAccessEffect.Allow);
        evaluator.Evaluate(IPAddress.Parse("2001:db8::1"), new[] { allowDocV6 }).IsAllowed.Should().BeTrue();
        evaluator.Evaluate(IPAddress.Parse("2001:db9::1"), new[] { allowDocV6 }).IsAllowed.Should().BeFalse();

        // 2001:db9::1.MapToIPv6() == ::ffff:0.0.0.1! Must NOT match ::ffff:0.0.0.1/128 (kills || on L132 directly!)
        var allowMappedOne = new TenantIpRule("allow-mapped-1", IpAddressRange.Parse("::ffff:0.0.0.1/128"), IpAccessEffect.Allow);
        evaluator.Evaluate(IPAddress.Parse("2001:db9::1"), new[] { allowMappedOne }).IsAllowed.Should().BeFalse();
    }

    [Fact]
    public async Task SafeDnsResolver_TryExtractEmbeddedIPv4_CoversAllTunnelFormatsAndNegatives_KillMutants()
    {
        // IPv4 address returns false; IPv4-mapped IPv6 (::ffff:8.8.8.8) returns true (kills L264!)
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("8.8.8.8"), out var embV4).Should().BeFalse();
        embV4.Should().BeNull();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("::ffff:8.8.8.8"), out var embMapped).Should().BeTrue();
        embMapped.Should().Be(IPAddress.Parse("8.8.8.8"));

        // IPv4-compatible (::a.b.c.d): ::0.0.0.0 and ::0.0.0.1 are NOT extracted; ::0.0.0.2 and ::8.8.8.8 ARE; non-zero byte[11] is NOT
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.IPv6Any, out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.IPv6Loopback, out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("::0.0.0.2"), out var emb2).Should().BeTrue();
        emb2.Should().Be(IPAddress.Parse("0.0.0.2"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("::8.8.8.8"), out var embCompat).Should().BeTrue();
        embCompat.Should().Be(IPAddress.Parse("8.8.8.8"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("0:0:0:0:0:1:0808:0808"), out _).Should().BeFalse();

        // NAT64 well-known 64:ff9b::/96 (middle bytes 4..11 must all be 0)
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("64:ff9b::8.8.8.8"), out var embNat64).Should().BeTrue();
        embNat64.Should().Be(IPAddress.Parse("8.8.8.8"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("65:ff9b::8.8.8.8"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("64:fe9b::8.8.8.8"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("64:ff9c::8.8.8.8"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("64:ff9b:0:0:0:1:0808:0808"), out _).Should().BeFalse();

        // NAT64 local-use 64:ff9b:1::/48 does not have middle bytes 0 -> returns false
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("64:ff9b:1::8.8.8.8"), out _).Should().BeFalse();

        // 6to4 2002::/16
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("2002:0808:0808::1"), out var emb6to4).Should().BeTrue();
        emb6to4.Should().Be(IPAddress.Parse("8.8.8.8"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("2003:0808:0808::1"), out _).Should().BeFalse();

        // Teredo 2001:0000::/32 with 4 distinct client bytes (kills ~bytes[12..15] individually!) and all 4 prefix byte checks
        // Client IP 1.2.3.4 inverted => FE.FD.FC.FB
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("2001:0000:4136:e378:8000:63bf:fefd:fcfb"), out var embTeredo).Should().BeTrue();
        embTeredo.Should().Be(IPAddress.Parse("1.2.3.4"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("2101:0000:4136:e378:8000:63bf:fefd:fcfb"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("2000:0000:4136:e378:8000:63bf:fefd:fcfb"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("2001:0100:4136:e378:8000:63bf:fefd:fcfb"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("2001:0001:4136:e378:8000:63bf:fefd:fcfb"), out _).Should().BeFalse();

        // SIIT ::ffff:0:a.b.c.d (first 8 bytes 0, bytes[8..11] = ff,ff,00,00) + all byte mismatch checks
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("::ffff:0:8.8.8.8"), out var embSiit).Should().BeTrue();
        embSiit.Should().Be(IPAddress.Parse("8.8.8.8"));
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("0:0:0:1:ffff:0:0808:0808"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("0:0:0:0:feff:0:0808:0808"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("0:0:0:0:fffe:0:0808:0808"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("0:0:0:0:ffff:0100:0808:0808"), out _).Should().BeFalse();
        SafeDnsResolver.TryExtractEmbeddedIPv4(IPAddress.Parse("0:0:0:0:ffff:0001:0808:0808"), out _).Should().BeFalse();

        // Embedded public IPv4 inside NAT64 succeeds when 64:ff9b::/96 is in AllowedRanges,
        // while embedded private IPv4 inside 64:ff9b::10.0.0.1 is STILL blocked by TryExtractEmbeddedIPv4 (kills L213-217!)
        var nat64Opts = new SsrfProtectionOptions();
        nat64Opts.AllowedRanges.Add(IpAddressRange.Parse("64:ff9b::/96"));
        var nat64Public = IPAddress.Parse("64:ff9b::93.184.216.34");
        var resolver = new SafeDnsResolver(nat64Opts, (_, _) => Task.FromResult(new[] { nat64Public }));
        (await resolver.ResolveAndValidateAsync("public-nat64.example.com")).IsSuccess.Should().BeTrue();

        var nat64Private = IPAddress.Parse("64:ff9b::10.0.0.1");
        var resolverPriv = new SafeDnsResolver(nat64Opts, (_, _) => Task.FromResult(new[] { nat64Private }));
        var privRes = await resolverPriv.ResolveAndValidateAsync("priv-nat64.example.com");
        privRes.IsFailure.Should().BeTrue();
        privRes.Error.Code.Should().Be("SafeDnsResolver.ProhibitedIpRange");
    }

    [Fact]
    public async Task SafeDnsResolver_NormalizeHostAndHasAmbiguousNumericFormat_KillMutants()
    {
        // Bracket & %25 zone normalization via ResolveAndValidateAsync
        string? lastLookup = null;
        var resolver = new SafeDnsResolver(new SsrfProtectionOptions(), (h, _) =>
        {
            lastLookup = h;
            return Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") });
        });

        // [2001:4860:4860::8888%251] -> brackets stripped AND %25 -> %1 -> ScopeId == 1 (if zoneIdx-3 or %25->"" or bracket broken, ScopeId != 1 or fails!)
        var v6WithZone = await resolver.ResolveAndValidateAsync("[2001:4860:4860::8888%251]");
        v6WithZone.IsSuccess.Should().BeTrue();
        v6WithZone.Value.Should().ContainSingle().Which.ScopeId.Should().Be(1);

        // [%25eth0] and [%25eth0:1] (zoneIdx == 0 with ':') must NOT strip %25 (kills zoneIdx >= 0 on L376!)
        await resolver.ResolveAndValidateAsync("[%25eth0]");
        lastLookup.Should().Be("%25eth0");
        await resolver.ResolveAndValidateAsync("[%25eth0:1]");
        lastLookup.Should().Be("%25eth0:1");

        // Unmatched brackets & length-1 "[" must NOT strip brackets -> passed raw to lookup
        await resolver.ResolveAndValidateAsync("[example.com");
        lastLookup.Should().Be("[example.com");
        await resolver.ResolveAndValidateAsync("example.com]");
        lastLookup.Should().Be("example.com]");
        await resolver.ResolveAndValidateAsync("[");
        lastLookup.Should().Be("[");

        // HasAmbiguousNumericFormat part counts, colons, single '0', 3-char hex '0x1', uppercase '0X', and hex boundaries
        SafeDnsResolver.HasAmbiguousNumericFormat("1:2:3:4").Should().BeFalse();
        SafeDnsResolver.HasAmbiguousNumericFormat("127.0.0.0.1").Should().BeFalse(); // > 4 parts
        SafeDnsResolver.HasAmbiguousNumericFormat("127.0.1").Should().BeTrue(); // 3 numeric parts
        SafeDnsResolver.HasAmbiguousNumericFormat("10.0.0.1").Should().BeFalse(); // canonical 4-part with single "0"
        SafeDnsResolver.HasAmbiguousNumericFormat("010.0.0.1").Should().BeTrue();
        SafeDnsResolver.HasAmbiguousNumericFormat("0x1.0.0.1").Should().BeTrue(); // part.Length == 3
        SafeDnsResolver.HasAmbiguousNumericFormat("0X7f.0.0.1").Should().BeTrue(); // uppercase X
        SafeDnsResolver.HasAmbiguousNumericFormat("0x.0.0.1").Should().BeFalse(); // part.Length < 3

        // Hex char range boundary checks: '0','9','a','f','A','F' valid; '/',':','`','g','@','G' invalid
        SafeDnsResolver.HasAmbiguousNumericFormat("0x09afAF.0.0.1").Should().BeTrue();
        foreach (char badHex in new[] { '/', ':', '`', 'g', '@', 'G' })
        {
            SafeDnsResolver.HasAmbiguousNumericFormat($"0x0{badHex}.0.0.1").Should().BeFalse();
        }

        // Pure integer boundary digits '0' and '9'
        SafeDnsResolver.HasAmbiguousNumericFormat("2130706439").Should().BeTrue(); // includes '0' and '9'
    }

    [Fact]
    public async Task SafeSocketsHttpHandler_PortsSchemeMessagesAndDisposal_KillMutants()
    {
        var publicIp = IPAddress.Parse("93.184.216.34");
        var resolver = new SafeDnsResolver(new SsrfProtectionOptions(), (_, _) => Task.FromResult(new[] { publicIp }));

        // Initial unsupported scheme vs insecure http messages (must NOT say "Redirect to")
        using (var handler = new SafeSocketsHttpHandler(resolver, new SsrfProtectionOptions { RequireHttps = true }))
        using (var client = new HttpClient(handler))
        {
            var ftpEx = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("ftp://example.com/resource"));
            ftpEx.Message.Should().StartWith("Unsupported scheme 'ftp' is prohibited");

            var httpEx = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("http://example.com/resource"));
            httpEx.Message.Should().StartWith("Insecure scheme 'http' is prohibited");
        }

        // Port 65535 allowed when AllowedPorts is empty (kills >= 65535 on both ValidateTargetUri and ConnectCallbackAsync!)
        using (var handler65535 = new SafeSocketsHttpHandler(resolver, new SsrfProtectionOptions { RequireHttps = false })
        {
            StreamConnector = (_, _, _) => ValueTask.FromResult<Stream>(
                new DummyHttpStream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"u8.ToArray()))
        })
        using (var client65535 = new HttpClient(handler65535))
        {
            var ok = await client65535.GetAsync("http://example.com:65535/ok");
            ok.StatusCode.Should().Be(HttpStatusCode.OK);

            // Port 0 in URI rejected at ValidateTargetUri BEFORE ConnectCallback (kills <= 0 -> < 0 on L271!)
            var uri0Ex = await Assert.ThrowsAsync<HttpRequestException>(() => client65535.GetAsync("http://example.com:0/ok"));
            uri0Ex.Message.Should().Contain("Destination port '0' is prohibited");

            // Port 0 via ConnectCallback when AllowedPorts is empty (kills <= 0 -> < 0 on L63!)
            var sockets = (SocketsHttpHandler)handler65535.InnerHandler;
            using var msg0 = new HttpRequestMessage(HttpMethod.Get, "http://example.com");
            var ctx0 = (SocketsHttpConnectionContext)Activator.CreateInstance(
                typeof(SocketsHttpConnectionContext),
                System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
                binder: null,
                args: new object[] { new DnsEndPoint("example.com", 0), msg0 },
                culture: null)!;
            var p0Ex = await Assert.ThrowsAsync<HttpRequestException>(() => sockets.ConnectCallback!(ctx0, CancellationToken.None).AsTask());
            p0Ex.Message.Should().Contain("destination port '0' is not permitted");
        }

        // StreamConnector throwing IOException or HttpRequestException propagates cleanly via ConnectCallback catch block (kills L104!)
        using (var throwingHandler = new SafeSocketsHttpHandler(resolver, new SsrfProtectionOptions { RequireHttps = false })
        {
            StreamConnector = (_, _, _) => ValueTask.FromException<Stream>(new IOException("tcp connect failed"))
        })
        using (var throwingClient = new HttpClient(throwingHandler))
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => throwingClient.GetAsync("http://example.com/fail"));
        }

        using (var hreHandler = new SafeSocketsHttpHandler(resolver, new SsrfProtectionOptions { RequireHttps = false })
        {
            StreamConnector = (_, _, _) => ValueTask.FromException<Stream>(new HttpRequestException("explicit hre failure"))
        })
        using (var hreClient = new HttpClient(hreHandler))
        {
            var hreEx = await Assert.ThrowsAsync<HttpRequestException>(() => hreClient.GetAsync("http://example.com/fail-hre"));
            hreEx.Message.Should().Contain("Unable to connect");
        }

        // Direct ConnectCallback invocation with pre-canceled StreamConnector hits catch (OperationCanceledException) when (ct.IsCancellationRequested) -> throw; (kills L104!)
        using var cts = new CancellationTokenSource();
        using (var cancelHandler = new SafeSocketsHttpHandler(resolver, new SsrfProtectionOptions { RequireHttps = false })
        {
            StreamConnector = (_, _, ct) =>
            {
                cts.Cancel();
                throw new OperationCanceledException(ct);
            }
        })
        {
            var sockets = (SocketsHttpHandler)cancelHandler.InnerHandler;
            using var msgCancel = new HttpRequestMessage(HttpMethod.Get, "http://example.com:80");
            var ctxCancel = (SocketsHttpConnectionContext)Activator.CreateInstance(
                typeof(SocketsHttpConnectionContext),
                System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
                binder: null,
                args: new object[] { new DnsEndPoint("example.com", 80), msgCancel },
                culture: null)!;
            await Assert.ThrowsAsync<OperationCanceledException>(() => sockets.ConnectCallback!(ctxCancel, cts.Token).AsTask());
        }

        // Original request must NOT be disposed on redirect, while intermediate synthetic redirect request IS disposed
        HttpRequestMessage? firstSyntheticRedirect = null;
        using var inner = new TestHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/start")
            {
                var r1 = new HttpResponseMessage(HttpStatusCode.Redirect);
                r1.Headers.Location = new Uri("https://example.com/hop1");
                return r1;
            }

            if (req.RequestUri.AbsolutePath == "/hop1")
            {
                firstSyntheticRedirect = req;
                var r2 = new HttpResponseMessage(HttpStatusCode.Redirect);
                r2.Headers.Location = new Uri("https://example.com/done");
                return r2;
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var redirectHandler = new SafeSocketsHttpHandler(resolver: null, options: null, innerHandler: inner);
        using var redirectClient = new HttpClient(redirectHandler);
        using var origReq = new HttpRequestMessage(HttpMethod.Post, "https://example.com/start")
        {
            Content = new StringContent("keep-me")
        };

        using var finalResp = await redirectClient.SendAsync(origReq);
        finalResp.StatusCode.Should().Be(HttpStatusCode.OK);
        (await origReq.Content.ReadAsStringAsync()).Should().Be("keep-me");
        firstSyntheticRedirect.Should().NotBeNull();
    }

    private sealed class DummyHttpStream(byte[] responseBytes) : Stream
    {
        private readonly MemoryStream _readStream = new(responseBytes);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _readStream.Length;
        public override long Position { get => _readStream.Position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => _readStream.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _readStream.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
    }
}
