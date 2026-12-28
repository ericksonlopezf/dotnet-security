// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Privacy.Hibp.Tests;

using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using EricksonLopez.Security.Privacy.Hibp.Abstractions;
using EricksonLopez.Security.Privacy.Hibp.Clients;
using EricksonLopez.Security.Privacy.Hibp.DependencyInjection;
using EricksonLopez.Security.Privacy.Hibp.Models;
using EricksonLopez.Security.Testing.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class Wave2CoverageCompletionTests
{
    [Fact]
    public async Task GetRangeAsync_NonHex5CharPrefix_NullBaseAddress_And_PreconfiguredUserAgent_AreHandled()
    {
        var handler = new TestHttpMessageHandler("00000000000000000000000000000000000:3\r\n", HttpStatusCode.OK);
        using var httpClient = new HttpClient(handler); // BaseAddress intentionally null
        httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("PreconfiguredAgent/2.0");

        var client = new HaveIBeenPwnedClient(httpClient, Options.Create(new HibpOptions
        {
            BaseUrl = "https://api.pwnedpasswords.com",
            UserAgent = "IgnoredFallbackAgent/1.0"
        }));

        var services = new ServiceCollection();
        services.AddHaveIBeenPwned(o => o.UserAgent = string.Empty);
        using var sp = services.BuildServiceProvider();
        sp.GetRequiredService<IHaveIBeenPwnedClient>().Should().NotBeNull();

        var invalidHex = await client.GetRangeAsync("1234Z");
        invalidHex.IsFailure.Should().BeTrue();
        invalidHex.Error.Code.Should().Be("Security.InvalidKey");

        var valid = await client.GetRangeAsync("1234F");
        valid.IsSuccess.Should().BeTrue();
        handler.LastRequest!.RequestUri!.ToString().Should().Be("https://api.pwnedpasswords.com/range/1234F");
        handler.LastRequestHeaders!.UserAgent.ToString().Should().Contain("PreconfiguredAgent/2.0");
    }

    [Fact]
    public async Task GetRangeAsync_And_CheckPasswordAsync_NonHexSuffixes_EmptyTrimmedSuffix_And_Non35CharSuffix_AreSkipped()
    {
        const string body =
            "   :10\r\n" +
            "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ:15\r\n" +
            "AABBCC:25\r\n" +
            "00000000000000000000000000000000000:4\r\n";

        var handler = new TestHttpMessageHandler(body, HttpStatusCode.OK);
        using var httpClient = new HttpClient(handler) { BaseAddress = new Uri("https://api.pwnedpasswords.com/") };
        var client = new HaveIBeenPwnedClient(httpClient, Options.Create(new HibpOptions()));

        var rangeRes = await client.GetRangeAsync("ABCDE");
        rangeRes.IsSuccess.Should().BeTrue();
        rangeRes.Value.Should().HaveCount(2);

        var checkRes = await client.CheckPasswordAsync("non_matching_password_value!");
        checkRes.IsSuccess.Should().BeTrue();
        checkRes.Value.BreachCount.Should().Be(0);
    }

    [Fact]
    public async Task GetRangeAsync_ExceedingMaxRawLines_ReturnsPayloadTooLarge()
    {
        var sb = new StringBuilder(45_000);
        for (var i = 0; i < 10_005; i++)
        {
            sb.Append("A:1\n");
        }

        using var handler = new ChunkedStreamHandler(() => new NonSeekableChunkStream([Encoding.UTF8.GetBytes(sb.ToString())]));
        using var httpClient = new HttpClient(handler) { BaseAddress = new Uri("https://api.pwnedpasswords.com/") };
        var client = new HaveIBeenPwnedClient(httpClient, Options.Create(new HibpOptions()));

        var result = await client.GetRangeAsync("ABCDE");

        result.IsFailure.Should().BeTrue();
        result.Error.Code.Should().Be("Security.PayloadTooLarge");
        result.Error.Description.Should().Contain("line count");
    }

    [Fact]
    public async Task GetRangeAsync_ChunkedStreamWithoutContentLength_ExceedingLimitMidLoopAndPostLoop_FailsClosed()
    {
        // 1. Mid-loop overflow: single chunk of 280,000 bytes with valid lines (no Content-Length header)
        var sbMid = new StringBuilder(290_000);
        for (var i = 0; i < 7_000; i++)
        {
            sbMid.Append(i.ToString("X35", System.Globalization.CultureInfo.InvariantCulture)).Append(":5\r\n");
        }

        using var midHandler = new ChunkedStreamHandler(() => new NonSeekableChunkStream([Encoding.UTF8.GetBytes(sbMid.ToString())]));
        using var midClient = new HttpClient(midHandler) { BaseAddress = new Uri("https://api.pwnedpasswords.com/") };
        var midHibp = new HaveIBeenPwnedClient(midClient, Options.Create(new HibpOptions()));

        var midResult = await midHibp.GetRangeAsync("ABCDE");
        midResult.IsFailure.Should().BeTrue();
        midResult.Error.Code.Should().Be("Security.PayloadTooLarge");

        // 2. Post-loop overflow: Chunk 1 has 6,720 complete lines (6,720 * 39 = 262,080 bytes <= 262,144).
        //    After StreamReader drains all 6,720 lines, Chunk 2 delivers 65 bytes in one read (total 262,145 > 262,144),
        //    causing BoundedReadStream.ReadAsync to set ExceededLimit=true and return 0 (EOF) so the while-loop exits to line 301.
        var sbExact = new StringBuilder(262_144);
        for (var i = 0; i < 6_720; i++)
        {
            sbExact.Append(i.ToString("X35", System.Globalization.CultureInfo.InvariantCulture)).Append(":5\r\n");
        }

        var chunk1 = Encoding.UTF8.GetBytes(sbExact.ToString());
        chunk1.Length.Should().Be(262_080);
        var chunk2 = new byte[HaveIBeenPwnedClient.MaxRangeStreamBytes - chunk1.Length + 1];
        Array.Fill(chunk2, (byte)'A');

        using var postHandler = new ChunkedStreamHandler(() => new NonSeekableChunkStream([chunk1, chunk2]));
        using var postClient = new HttpClient(postHandler) { BaseAddress = new Uri("https://api.pwnedpasswords.com/") };
        var postHibp = new HaveIBeenPwnedClient(postClient, Options.Create(new HibpOptions()));

        var postResult = await postHibp.GetRangeAsync("ABCDE");
        postResult.IsFailure.Should().BeTrue();
        postResult.Error.Code.Should().Be("Security.PayloadTooLarge");
    }

    [Fact]
    [SuppressMessage("Performance", "CA1835:Prefer the 'Memory'-based overloads for 'ReadAsync' and 'WriteAsync'", Justification = "Explicitly testing the legacy byte[] Stream.ReadAsync override on BoundedReadStream.")]
    public async Task BoundedReadStream_SyncAndAsyncReadContracts_And_UnsupportedSeekWriteMembers_BehaveCorrectly()
    {
        var boundedType = typeof(HaveIBeenPwnedClient).GetNestedType("BoundedReadStream", BindingFlags.NonPublic);
        boundedType.Should().NotBeNull();
        var exceededProp = boundedType!.GetProperty("ExceededLimit", BindingFlags.Instance | BindingFlags.Public)!;

        Stream CreateBounded(Stream inner, long maxBytes) =>
            (Stream)Activator.CreateInstance(boundedType, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic, null, [inner, maxBytes], null)!;

        // 1. Metadata & unsupported Stream mutations
        var backing = new MemoryStream([1, 2, 3, 4, 5, 6]);
        using (var s = CreateBounded(backing, 4))
        {
            s.CanRead.Should().BeTrue();
            s.CanSeek.Should().BeFalse();
            s.CanWrite.Should().BeFalse();
            s.Length.Should().Be(6);
            s.Position.Should().Be(0);
            s.Flush();

            Assert.Throws<NotSupportedException>(() => s.Position = 1);
            Assert.Throws<NotSupportedException>(() => s.Seek(0, SeekOrigin.Begin));
            Assert.Throws<NotSupportedException>(() => s.SetLength(2));
            Assert.Throws<NotSupportedException>(() => s.Write([1], 0, 1));

            // Sync Read: count == 0
            var buf = new byte[8];
            s.Read(buf, 0, 0).Should().Be(0);

            // Sync Read within limit (3 bytes <= 4)
            s.Read(buf, 0, 3).Should().Be(3);
            ((bool)exceededProp.GetValue(s)!).Should().BeFalse();

            // Sync Read exceeding limit (reads remaining 2 bytes -> total 5 > 4 -> ExceededLimit = true, returns 0)
            s.Read(buf, 0, 4).Should().Be(0);
            ((bool)exceededProp.GetValue(s)!).Should().BeTrue();

            // Sync Read after ExceededLimit returns 0 immediately
            s.Read(buf, 0, 2).Should().Be(0);
        }

        // 2. Sync Read when maxBytes == -1 (allowedPlusProbe <= 0 guard)
        using (var sNeg = CreateBounded(new MemoryStream([1, 2]), -1))
        {
            sNeg.Read(new byte[2], 0, 2).Should().Be(0);
            ((bool)exceededProp.GetValue(sNeg)!).Should().BeTrue();
        }

        // 3. Async ReadAsync(Memory<byte>.Empty), ReadAsync(byte[], int, int, ct), and allowedPlusProbe <= 0 guard
        using (var sAsync = CreateBounded(new MemoryStream([10, 20, 30, 40]), 2))
        {
            (await sAsync.ReadAsync(Memory<byte>.Empty)).Should().Be(0);

            var arr = new byte[4];
            (await sAsync.ReadAsync(arr, 0, 2, CancellationToken.None)).Should().Be(2);
            ((bool)exceededProp.GetValue(sAsync)!).Should().BeFalse();

            (await sAsync.ReadAsync(arr, 0, 2, CancellationToken.None)).Should().Be(0);
            ((bool)exceededProp.GetValue(sAsync)!).Should().BeTrue();

            (await sAsync.ReadAsync(arr, 0, 2, CancellationToken.None)).Should().Be(0);
        }

        using (var sAsyncNeg = CreateBounded(new MemoryStream([10, 20]), -1))
        {
            (await sAsyncNeg.ReadAsync(new byte[2].AsMemory())).Should().Be(0);
            ((bool)exceededProp.GetValue(sAsyncNeg)!).Should().BeTrue();
        }
    }

    private sealed class ChunkedStreamHandler : HttpMessageHandler
    {
        private readonly Func<Stream> _streamFactory;

        public ChunkedStreamHandler(Func<Stream> streamFactory) => _streamFactory = streamFactory;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(_streamFactory())
            };
            return Task.FromResult(response);
        }
    }

    private sealed class NonSeekableChunkStream : Stream
    {
        private readonly byte[][] _chunks;
        private int _chunkIndex;
        private int _chunkOffset;

        public NonSeekableChunkStream(byte[][] chunks) => _chunks = chunks;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_chunkIndex >= _chunks.Length || count <= 0)
            {
                return 0;
            }

            var current = _chunks[_chunkIndex];
            var toCopy = Math.Min(count, current.Length - _chunkOffset);
            Buffer.BlockCopy(current, _chunkOffset, buffer, offset, toCopy);
            _chunkOffset += toCopy;
            if (_chunkOffset >= current.Length)
            {
                _chunkIndex++;
                _chunkOffset = 0;
            }

            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_chunkIndex >= _chunks.Length || buffer.IsEmpty)
            {
                return ValueTask.FromResult(0);
            }

            var current = _chunks[_chunkIndex];
            var toCopy = Math.Min(buffer.Length, current.Length - _chunkOffset);
            current.AsSpan(_chunkOffset, toCopy).CopyTo(buffer.Span);
            _chunkOffset += toCopy;
            if (_chunkOffset >= current.Length)
            {
                _chunkIndex++;
                _chunkOffset = 0;
            }

            return ValueTask.FromResult(toCopy);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
