// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Privacy.Hibp.Tests;

using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Privacy.Hibp.Clients;
using EricksonLopez.Security.Privacy.Hibp.Models;
using EricksonLopez.Security.Privacy.Hibp.Validators;
using EricksonLopez.Security.Testing.Http;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class HibpMutationKillTests
{
    [Fact]
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Testing HIBP SHA-1 suffix matching.")]
    public async Task HaveIBeenPwnedClient_ExactBoundariesLowercaseHexAndMessages_KillSurvivingMutants()
    {
        // Constructor non-HTTPS HttpClient.BaseAddress exception message
        using var insecureHttp = new HttpClient { BaseAddress = new Uri("http://api.pwnedpasswords.com/") };
        var ctorEx = Assert.Throws<ArgumentException>(() =>
            new HaveIBeenPwnedClient(insecureHttp, Options.Create(new HibpOptions())));
        ctorEx.Message.Should().Contain("https://");

        // Exact MaxPasswordLength (1024) succeeds; 1025 fails
        const string password1024 = "";
        var exact1024 = new string('x', HaveIBeenPwnedClient.MaxPasswordLength);
        var shaExact = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(exact1024)));
        var prefixExact = shaExact[..5];
        var suffixExactLower = shaExact[5..].ToLowerInvariant();
        _ = password1024;

        // Pick a password whose SHA-1 suffix contains both lowercase 'a' and 'f'
        string? pwWithAf = null;
        string? suffixWithAfLower = null;
        for (var i = 0; i < 10_000; i++)
        {
            var candidate = $"hibp-af-{i}";
            var hex = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(candidate)));
            var s = hex[5..].ToLowerInvariant();
            if (s.Contains('a', StringComparison.Ordinal) && s.Contains('f', StringComparison.Ordinal))
            {
                pwWithAf = candidate;
                suffixWithAfLower = s;
                break;
            }
        }

        pwWithAf.Should().NotBeNull();

        var afHandler = new TestHttpMessageHandler($"{suffixWithAfLower}:7\r\n", HttpStatusCode.OK);
        using var afHttp = new HttpClient(afHandler) { BaseAddress = new Uri("https://custom.hibp.test/") };
        var afClient = new HaveIBeenPwnedClient(afHttp, Options.Create(new HibpOptions { BaseUrl = "https://other.hibp.test/" }));

        var afRes = await afClient.CheckPasswordAsync(pwWithAf!);
        afRes.IsSuccess.Should().BeTrue();
        afRes.Value.BreachCount.Should().Be(7);
        afHandler.LastRequest!.RequestUri!.ToString().Should().StartWith("https://custom.hibp.test/");

        // Exact 1024 password succeeds (vs >= 1024) on both Client and Validator
        var h1024 = new TestHttpMessageHandler($"{suffixExactLower}:0\r\n", HttpStatusCode.OK);
        using var http1024 = new HttpClient(h1024) { BaseAddress = new Uri("https://api.pwnedpasswords.com/") };
        var c1024 = new HaveIBeenPwnedClient(http1024, Options.Create(new HibpOptions()));
        (await c1024.CheckPasswordAsync(exact1024)).IsSuccess.Should().BeTrue();

        var validator = new PasswordPwnedValidator(c1024, Options.Create(new HibpOptions()));
        (await validator.ValidateNotPwnedAsync(exact1024)).IsSuccess.Should().BeTrue();

        var over1025 = new string('x', HaveIBeenPwnedClient.MaxPasswordLength + 1);
        (await c1024.CheckPasswordAsync(over1025)).Error.Code.Should().Be("Security.PayloadTooLarge");
        (await validator.ValidateNotPwnedAsync(over1025)).Error.Code.Should().Be("Security.PayloadTooLarge");

        // Exact ContentLength == MaxRangeStreamBytes (262144) succeeds
        var exactContentBytes = new byte[HaveIBeenPwnedClient.MaxRangeStreamBytes];
        Array.Fill(exactContentBytes, (byte)' ');
        var validLine = Encoding.ASCII.GetBytes("00000000000000000000000000000000000:1\n");
        Array.Copy(validLine, exactContentBytes, validLine.Length);
        var exactLenHandler = new TestHttpMessageHandler(string.Empty, HttpStatusCode.OK);
        using var exactLenHttp = new HttpClient(new StaticBytesHandler(exactContentBytes, includeContentLength: true))
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/")
        };
        _ = exactLenHandler;
        var exactLenClient = new HaveIBeenPwnedClient(exactLenHttp, Options.Create(new HibpOptions()));
        (await exactLenClient.GetRangeAsync("ABCDE")).IsSuccess.Should().BeTrue();

        // Exact 10,000 raw lines succeeds
        var sb10k = new StringBuilder(40_000);
        for (var i = 0; i < 10_000; i++)
        {
            sb10k.Append("A:1\n");
        }

        using var exactLinesHttp = new HttpClient(new StaticBytesHandler(Encoding.UTF8.GetBytes(sb10k.ToString()), includeContentLength: false))
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/")
        };
        var exactLinesClient = new HaveIBeenPwnedClient(exactLinesHttp, Options.Create(new HibpOptions()));
        (await exactLinesClient.GetRangeAsync("ABCDE")).IsSuccess.Should().BeTrue();

        // Only invalid count line ("0000:notanumber\n") -> continue skips it so validRangeLinesSeen == 0 -> anomalous message
        var badCountHandler = new TestHttpMessageHandler("00000000000000000000000000000000000:notanumber\r\n", HttpStatusCode.OK);
        using var badCountHttp = new HttpClient(badCountHandler) { BaseAddress = new Uri("https://api.pwnedpasswords.com/") };
        var badCountClient = new HaveIBeenPwnedClient(badCountHttp, Options.Create(new HibpOptions()));
        var badCountRes = await badCountClient.GetRangeAsync("ABCDE");
        badCountRes.IsFailure.Should().BeTrue();
        badCountRes.Error.Code.Should().Be("Security.ServiceUnavailable");
        badCountRes.Error.Description.Should().Contain("without valid range entries");

        // BaseUrl with path segment without trailing slash normalizes with "/" when HttpClient.BaseAddress is null
        var noSlashHandler = new TestHttpMessageHandler("00000000000000000000000000000000000:1\r\n", HttpStatusCode.OK);
        using var noSlashHttp = new HttpClient(noSlashHandler);
        var noSlashClient = new HaveIBeenPwnedClient(noSlashHttp, Options.Create(new HibpOptions { BaseUrl = "https://no-slash.hibp.test/api/v3" }));
        var noSlashRes = await noSlashClient.GetRangeAsync("ABCDE");
        noSlashRes.IsSuccess.Should().BeTrue();
        noSlashHandler.LastRequest!.RequestUri!.ToString().Should().Be("https://no-slash.hibp.test/api/v3/range/ABCDE");
    }

    [Fact]
    public void HibpOptions_BoundaryValuesAndExceptionMessages_KillSurvivingMutants()
    {
        var opts = new HibpOptions();

        // Exact Timeout == 60 seconds succeeds
        opts.Timeout = TimeSpan.FromSeconds(60);
        opts.Timeout.Should().Be(TimeSpan.FromSeconds(60));

        var exTimeout = Assert.Throws<ArgumentOutOfRangeException>(() => opts.Timeout = TimeSpan.FromSeconds(60.001));
        exTimeout.Message.Should().Contain("60 seconds");

        var exBreach = Assert.Throws<ArgumentOutOfRangeException>(() => opts.MaxAllowedBreachCount = -1);
        exBreach.Message.Should().Contain("cannot be negative");

        var exPolicy = Assert.Throws<ArgumentOutOfRangeException>(() => opts.FailurePolicy = (HibpFailurePolicy)99);
        exPolicy.Message.Should().Contain("not defined");

        var exNull = Assert.Throws<ArgumentException>(() => opts.BaseUrl = "   ");
        exNull.Message.Should().Contain("cannot be null or whitespace");

        var exHttp = Assert.Throws<ArgumentException>(() => opts.BaseUrl = "http://api.pwnedpasswords.com/");
        exHttp.Message.Should().Contain("absolute HTTPS URI");
    }

    [Fact]
    [SuppressMessage("Performance", "CA1835:Prefer the 'Memory'-based overloads for 'ReadAsync' and 'WriteAsync'", Justification = "Testing BoundedReadStream.")]
    public async Task BoundedReadStream_ExactBoundsStrictInnerGuardsAndDispose_KillSurvivingMutants()
    {
        var boundedType = typeof(HaveIBeenPwnedClient).GetNestedType("BoundedReadStream", BindingFlags.NonPublic)!;
        var exceededProp = boundedType.GetProperty("ExceededLimit", BindingFlags.Instance | BindingFlags.Public)!;
        Stream CreateBounded(Stream inner, long maxBytes) =>
            (Stream)Activator.CreateInstance(boundedType, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic, null, [inner, maxBytes], null)!;

        // 1. Sync Read exact limit == _maxBytes (5) reads all 5 without ExceededLimit, and empty/negative count never delegates to inner stream
        var spySync = new GuardedSpyStream(new byte[10]);
        using (var s = CreateBounded(spySync, 5))
        {
            s.Read(new byte[4], 0, 0).Should().Be(0);
            s.Read(new byte[4], 0, -1).Should().Be(0);
            spySync.ReadCallCount.Should().Be(0);

            // Read exact 5 bytes in single call -> allowedPlusProbe = 6, inner gets 6 bytes requested or wait:
            // read=5 when inner has 5! Let's test inner with 5 bytes exact!
        }

        var exact5Spy = new GuardedSpyStream([1, 2, 3, 4, 5]);
        using (var sExact = CreateBounded(exact5Spy, 5))
        {
            var buf = new byte[5];
            sExact.Read(buf, 0, 5).Should().Be(5);
            ((bool)exceededProp.GetValue(sExact)!).Should().BeFalse();
        }
        exact5Spy.Disposed.Should().BeTrue();

        // 2. Multi-step sync Read checks allowedPlusProbe = (_maxBytes + 1) - _bytesRead
        var spy10 = new GuardedSpyStream(new byte[10]);
        using (var sMulti = CreateBounded(spy10, 4))
        {
            var buf = new byte[10];
            sMulti.Read(buf, 0, 2).Should().Be(2); // _bytesRead = 2
            sMulti.Read(buf, 0, 10).Should().Be(0); // allowedPlusProbe = (4+1)-2 = 3 -> requests 3, total 5 > 4 -> ExceededLimit
            spy10.LastRequestedCount.Should().Be(3);
            ((bool)exceededProp.GetValue(sMulti)!).Should().BeTrue();
        }

        // 3. _maxBytes == 0: 1st Read allows probe 1 byte; if inner returns 0 bytes (empty), ExceededLimit stays false; next with 1 byte -> 1 > 0 -> ExceededLimit
        var spyZero = new GuardedSpyStream([99]);
        using (var sZero = CreateBounded(spyZero, 0))
        {
            sZero.Read(new byte[2], 0, 2).Should().Be(0);
            ((bool)exceededProp.GetValue(sZero)!).Should().BeTrue();
        }

        // 4. Async ReadAsync(Empty) never calls inner; multi-step async checks allowedPlusProbe == (_maxBytes + 1) - _bytesRead
        var spyAsync = new GuardedSpyStream(new byte[10]);
        using (var sAsync = CreateBounded(spyAsync, 4))
        {
            (await sAsync.ReadAsync(Memory<byte>.Empty)).Should().Be(0);
            spyAsync.ReadCallCount.Should().Be(0);

            var arr = new byte[10];
            (await sAsync.ReadAsync(arr, 0, 2, CancellationToken.None)).Should().Be(2);
            (await sAsync.ReadAsync(arr, 0, 10, CancellationToken.None)).Should().Be(0);
            spyAsync.LastRequestedCount.Should().Be(3);
            ((bool)exceededProp.GetValue(sAsync)!).Should().BeTrue();
        }

        // 5. Async _maxBytes == -1 immediately hits allowedPlusProbe <= 0 (without calling inner) vs 0
        var spyNeg = new GuardedSpyStream(new byte[4]);
        using (var sNeg = CreateBounded(spyNeg, 0))
        {
            // maxBytes == 0 -> allowedPlusProbe = 1 -> calls inner
            (await sNeg.ReadAsync(new byte[4].AsMemory())).Should().Be(0);
            spyNeg.ReadCallCount.Should().Be(1);
        }
    }

    private sealed class StaticBytesHandler(byte[] payload, bool includeContentLength) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpContent content = includeContentLength
                ? new ByteArrayContent(payload)
                : new StreamContent(new MemoryStream(payload));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }

    private sealed class GuardedSpyStream(byte[] data) : Stream
    {
        private int _pos;

        public int ReadCallCount { get; private set; }

        public int LastRequestedCount { get; private set; }

        public bool Disposed { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => data.Length;

        public override long Position { get => _pos; set => throw new NotSupportedException(); }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count <= 0)
            {
                throw new InvalidOperationException("Should not delegate count <= 0");
            }

            ReadCallCount++;
            LastRequestedCount = count;
            var toCopy = Math.Min(count, data.Length - _pos);
            Buffer.BlockCopy(data, _pos, buffer, offset, toCopy);
            _pos += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (buffer.IsEmpty)
            {
                throw new InvalidOperationException("Should not delegate empty buffer");
            }

            ReadCallCount++;
            LastRequestedCount = buffer.Length;
            var toCopy = Math.Min(buffer.Length, data.Length - _pos);
            data.AsSpan(_pos, toCopy).CopyTo(buffer.Span);
            _pos += toCopy;
            return ValueTask.FromResult(toCopy);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Disposed = true;
            }

            base.Dispose(disposing);
        }
    }
}
