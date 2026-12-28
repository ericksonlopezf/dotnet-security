// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Tokens;

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Outbound HTTP <see cref="DelegatingHandler"/> that coalesces concurrent <c>401 Unauthorized</c> bearer token refreshes
/// into a single flight decoupled from individual request cancellation tokens, supports explicit refresh token providers,
/// bounds concurrent refresh waiters, and safely buffers replayable <see cref="HttpContent"/> bodies prior to retry.
/// </summary>
public sealed class ConcurrentTokenRefreshHttpHandler : DelegatingHandler
{
    /// <summary>
    /// Specifies the default maximum request body size (10 MiB) buffered in memory to allow transparent <c>401 Unauthorized</c> retries.
    /// </summary>
    public const int DefaultMaxBufferedContentBytes = 10 * 1024 * 1024;

    /// <summary>
    /// Specifies the default maximum number of concurrent HTTP requests allowed to await an in-flight token refresh before shedding load.
    /// </summary>
    public const int DefaultMaxConcurrentWaiters = 256;

    private static readonly TimeSpan DefaultRefreshTimeout = TimeSpan.FromSeconds(30);

    private readonly Func<CancellationToken, ValueTask<string?>> _getAccessTokenAsync;
    private readonly Func<CancellationToken, ValueTask<string?>>? _getRefreshTokenAsync;
    private readonly Func<string?, CancellationToken, ValueTask<bool>> _refreshWithTokenAsync;
    private readonly TimeSpan _refreshTimeout;
    private readonly int _maxConcurrentWaiters;
    private readonly int _maxBufferedContentBytes;
    private readonly Lock _sync = new();
    private readonly CancellationTokenSource _disposeCts = new();
    private Task<bool>? _inFlightRefreshTask;
    private int _activeWaiters;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="ConcurrentTokenRefreshHttpHandler"/> class.
    /// </summary>
    /// <param name="getAccessTokenAsync">Delegate returning the current cached bearer access token.</param>
    /// <param name="refreshTokensAsync">Delegate performing the token rotation and returning <see langword="true"/> when refreshed.</param>
    /// <exception cref="ArgumentNullException"><paramref name="getAccessTokenAsync"/> or <paramref name="refreshTokensAsync"/> is <see langword="null"/>.</exception>
    public ConcurrentTokenRefreshHttpHandler(
        Func<CancellationToken, ValueTask<string?>> getAccessTokenAsync,
        Func<CancellationToken, ValueTask<bool>> refreshTokensAsync)
        : this(
            getAccessTokenAsync,
            refreshTokenProvider: null,
            refreshTokensAsync is not null
                ? (_, ct) => refreshTokensAsync(ct)
                : throw new ArgumentNullException(nameof(refreshTokensAsync)),
            refreshTimeout: null,
            maxConcurrentWaiters: DefaultMaxConcurrentWaiters,
            maxBufferedContentBytes: DefaultMaxBufferedContentBytes)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="ConcurrentTokenRefreshHttpHandler"/> class with an explicit refresh token provider
    /// decoupled from the expired access token, plus configurable refresh timeout and waiter bounds.
    /// </summary>
    /// <param name="getAccessTokenAsync">Delegate returning the current cached bearer access token.</param>
    /// <param name="refreshTokenProvider">Optional delegate returning the latest persisted refresh token for rotation.</param>
    /// <param name="refreshWithTokenAsync">Delegate performing the token rotation using the resolved refresh token and returning <see langword="true"/> when refreshed.</param>
    /// <param name="refreshTimeout">Optional maximum duration for a single refresh operation (defaults to 30 seconds).</param>
    /// <param name="maxConcurrentWaiters">Maximum concurrent callers permitted to await an in-flight refresh.</param>
    /// <param name="maxBufferedContentBytes">Maximum request body size in bytes buffered for <c>401</c> retry replay.</param>
    /// <exception cref="ArgumentNullException"><paramref name="getAccessTokenAsync"/> or <paramref name="refreshWithTokenAsync"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="refreshTimeout"/>, <paramref name="maxConcurrentWaiters"/>, or <paramref name="maxBufferedContentBytes"/> is invalid.</exception>
    public ConcurrentTokenRefreshHttpHandler(
        Func<CancellationToken, ValueTask<string?>> getAccessTokenAsync,
        Func<CancellationToken, ValueTask<string?>>? refreshTokenProvider,
        Func<string?, CancellationToken, ValueTask<bool>> refreshWithTokenAsync,
        TimeSpan? refreshTimeout = null,
        int maxConcurrentWaiters = DefaultMaxConcurrentWaiters,
        int maxBufferedContentBytes = DefaultMaxBufferedContentBytes)
    {
        _getAccessTokenAsync = getAccessTokenAsync ?? throw new ArgumentNullException(nameof(getAccessTokenAsync));
        _getRefreshTokenAsync = refreshTokenProvider;
        _refreshWithTokenAsync = refreshWithTokenAsync ?? throw new ArgumentNullException(nameof(refreshWithTokenAsync));

        var resolvedTimeout = refreshTimeout ?? DefaultRefreshTimeout;
        if (resolvedTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(refreshTimeout), resolvedTimeout, "Refresh timeout must be greater than zero.");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxConcurrentWaiters);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBufferedContentBytes);

        _refreshTimeout = resolvedTimeout;
        _maxConcurrentWaiters = maxConcurrentWaiters;
        _maxBufferedContentBytes = maxBufferedContentBytes;
    }

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(request);

        var bufferedContent = await CaptureReplayableContentAsync(request, cancellationToken).ConfigureAwait(false);
        if (!bufferedContent.CanReplay)
        {
            // Content exceeds buffer cap or cannot be replayed; execute single pass without retry buffering.
            var singlePassToken = await _getAccessTokenAsync(cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(singlePassToken))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", singlePassToken);
            }

            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        var initialToken = await _getAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(initialToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", initialToken);
        }

        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }

        // Fast-path check before joining single-flight refresh if another request already rotated the access token.
        var preCheckToken = await _getAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(preCheckToken) && !string.Equals(preCheckToken, initialToken, StringComparison.Ordinal))
        {
            response.Dispose();
            using var retryAlreadyRefreshed = CloneHttpRequest(request, bufferedContent, preCheckToken);
            return await base.SendAsync(retryAlreadyRefreshed, cancellationToken).ConfigureAwait(false);
        }

        if (Interlocked.Increment(ref _activeWaiters) > _maxConcurrentWaiters)
        {
            Interlocked.Decrement(ref _activeWaiters);
            return response;
        }

        Task<bool> flight;
        try
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                if (_inFlightRefreshTask is null)
                {
                    var created = ExecuteSingleFlightRefreshAsync(initialToken);
                    if (!created.IsCompleted)
                    {
                        _inFlightRefreshTask = created;
                    }

                    flight = created;
                }
                else
                {
                    flight = _inFlightRefreshTask;
                }
            }

            bool refreshed;
            try
            {
                refreshed = await flight.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                response.Dispose();
                throw;
            }

            if (refreshed)
            {
                var refreshedToken = await _getAccessTokenAsync(cancellationToken).ConfigureAwait(false);
                response.Dispose();
                using var retryRequest = CloneHttpRequest(request, bufferedContent, refreshedToken);
                return await base.SendAsync(retryRequest, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            Interlocked.Decrement(ref _activeWaiters);
        }

        return response;
    }

    /// <summary>
    /// Cancels and disposes the internal disposal <see cref="CancellationTokenSource"/> when <paramref name="disposing"/> is <see langword="true"/>
    /// and delegates to <see cref="DelegatingHandler.Dispose(bool)"/>.
    /// </summary>
    /// <param name="disposing"><see langword="true"/> to release both managed and unmanaged resources; <see langword="false"/> to release only unmanaged resources.</param>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            try
            {
                _disposeCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            _disposeCts.Dispose();
        }

        base.Dispose(disposing);
    }

    private async Task<bool> ExecuteSingleFlightRefreshAsync(string? failedAccessToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
        timeoutCts.CancelAfter(_refreshTimeout);
        var refreshCt = timeoutCts.Token;

        try
        {
            var latestToken = await _getAccessTokenAsync(refreshCt).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(latestToken) && !string.Equals(latestToken, failedAccessToken, StringComparison.Ordinal))
            {
                return true;
            }

            string? refreshToken = _getRefreshTokenAsync is not null
                ? await _getRefreshTokenAsync(refreshCt).ConfigureAwait(false)
                : null;

            return await _refreshWithTokenAsync(refreshToken, refreshCt).ConfigureAwait(false);
        }
        finally
        {
            lock (_sync)
            {
                _inFlightRefreshTask = null;
            }
        }
    }

    private async ValueTask<BufferedRequestBody> CaptureReplayableContentAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        if (request.Content is null)
        {
            return BufferedRequestBody.EmptyReplayable;
        }

        if (_maxBufferedContentBytes == 0)
        {
            return BufferedRequestBody.NonReplayable;
        }

        long? declaredLength = request.Content.Headers.ContentLength;
        if (declaredLength.HasValue && declaredLength.Value > _maxBufferedContentBytes)
        {
            return BufferedRequestBody.NonReplayable;
        }

        var headers = CopyContentHeaders(request.Content.Headers);
        var originalContent = request.Content;
        var stream = await originalContent.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream(declaredLength.HasValue ? (int)declaredLength.Value : 256);

        byte[] chunk = new byte[8192];
        int totalRead = 0;
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > _maxBufferedContentBytes)
                {
                    if (stream.CanSeek)
                    {
                        stream.Position = 0;
                        var restoredStreamContent = new StreamContent(stream);
                        ApplyContentHeaders(restoredStreamContent.Headers, headers);
                        request.Content = restoredStreamContent;
                    }
                    else
                    {
                        buffer.Write(chunk, 0, read);
                        var passthroughBytes = buffer.ToArray();
                        var prefixStream = new MemoryStream(passthroughBytes, writable: false);
                        var combined = new CombinedReadStream(prefixStream, stream, originalContent);
                        var passthroughContent = new StreamContent(combined);
                        ApplyContentHeaders(passthroughContent.Headers, headers);
                        request.Content = passthroughContent;
                    }

                    return BufferedRequestBody.NonReplayable;
                }

                buffer.Write(chunk, 0, read);
            }
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            originalContent.Dispose();
            throw;
        }

        await stream.DisposeAsync().ConfigureAwait(false);
        originalContent.Dispose();

        byte[] bodyBytes = buffer.ToArray();
        var initialClone = new ByteArrayContent(bodyBytes);
        ApplyContentHeaders(initialClone.Headers, headers);
        request.Content = initialClone;

        return new BufferedRequestBody(CanReplay: true, Bytes: bodyBytes, Headers: headers);
    }

    private static HttpRequestMessage CloneHttpRequest(
        HttpRequestMessage original,
        BufferedRequestBody bufferedContent,
        string? newBearerToken)
    {
        var clone = new HttpRequestMessage(original.Method, original.RequestUri)
        {
            Version = original.Version,
            VersionPolicy = original.VersionPolicy
        };

        foreach (var header in original.Headers)
        {
            if (string.Equals(header.Key, "Authorization", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        foreach (KeyValuePair<string, object?> option in original.Options)
        {
            clone.Options.Set(new HttpRequestOptionsKey<object?>(option.Key), option.Value);
        }

        if (!string.IsNullOrEmpty(newBearerToken))
        {
            clone.Headers.Authorization = new AuthenticationHeaderValue("Bearer", newBearerToken);
        }

        if (bufferedContent.Bytes is not null)
        {
            var contentClone = new ByteArrayContent(bufferedContent.Bytes);
            if (bufferedContent.Headers is not null)
            {
                ApplyContentHeaders(contentClone.Headers, bufferedContent.Headers);
            }

            clone.Content = contentClone;
        }

        return clone;
    }

    private static List<KeyValuePair<string, IEnumerable<string>>> CopyContentHeaders(HttpContentHeaders source)
    {
        var list = new List<KeyValuePair<string, IEnumerable<string>>>();
        foreach (var header in source)
        {
            list.Add(new KeyValuePair<string, IEnumerable<string>>(header.Key, new List<string>(header.Value)));
        }

        return list;
    }

    private static void ApplyContentHeaders(
        HttpContentHeaders destination,
        List<KeyValuePair<string, IEnumerable<string>>> headers)
    {
        foreach (var header in headers)
        {
            destination.TryAddWithoutValidation(header.Key, header.Value);
        }
    }

    private readonly record struct BufferedRequestBody(
        bool CanReplay,
        byte[]? Bytes,
        List<KeyValuePair<string, IEnumerable<string>>>? Headers)
    {
        public static BufferedRequestBody EmptyReplayable => new(true, null, null);

        public static BufferedRequestBody NonReplayable => new(false, null, null);
    }

    private sealed class CombinedReadStream : Stream
    {
        private readonly Stream _first;
        private readonly Stream _second;
        private readonly IDisposable? _owner;
        private bool _firstExhausted;

        public CombinedReadStream(Stream first, Stream second, IDisposable? owner = null)
        {
            _first = first;
            _second = second;
            _owner = owner;
        }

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
            if (!_firstExhausted)
            {
                int read = _first.Read(buffer, offset, count);
                if (read > 0)
                {
                    return read;
                }

                _firstExhausted = true;
            }

            return _second.Read(buffer, offset, count);
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_firstExhausted)
            {
                int read = await _first.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read > 0)
                {
                    return read;
                }

                _firstExhausted = true;
            }

            return await _second.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _first.Dispose();
                _second.Dispose();
                _owner?.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
