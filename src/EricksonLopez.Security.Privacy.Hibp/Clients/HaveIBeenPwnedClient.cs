// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Privacy.Hibp.Clients;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Privacy.Hibp.Abstractions;
using EricksonLopez.Security.Privacy.Hibp.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Provides a Have I Been Pwned API client enforcing privacy-preserving k-Anonymity, mandatory HTTPS transport,
/// mandatory <c>Add-Padding: true</c> anti-traffic-analysis padding, and fail-closed stream bounds.
/// </summary>
public sealed class HaveIBeenPwnedClient : IHaveIBeenPwnedClient
{
    /// <summary>
    /// Maximum allowed password length in UTF-16 characters before rejecting to prevent memory-exhaustion DoS.
    /// </summary>
    public const int MaxPasswordLength = 1024;

    /// <summary>
    /// Maximum allowed byte length for an HIBP k-Anonymity range response stream (256 KiB).
    /// </summary>
    public const int MaxRangeStreamBytes = 256 * 1024;

    private const int MaxRawRangeLines = 10_000;
    private static readonly byte[] UpperHexAlphabet = "0123456789ABCDEF"u8.ToArray();

    private readonly HttpClient _httpClient;
    private readonly HibpOptions _options;
    private readonly Uri _validatedBaseUri;
    private readonly ILogger<HaveIBeenPwnedClient> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="HaveIBeenPwnedClient"/> class.
    /// </summary>
    /// <param name="httpClient">The HTTP client for communicating with the Have I Been Pwned range API.</param>
    /// <param name="options">The configured HIBP integration options accessor.</param>
    /// <param name="logger">Optional logger instance for diagnostic events.</param>
    /// <exception cref="ArgumentNullException"><paramref name="httpClient"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The configured <c>BaseUrl</c> or <see cref="HttpClient.BaseAddress"/> does not use <c>https://</c>.</exception>
    public HaveIBeenPwnedClient(
        HttpClient httpClient,
        IOptions<HibpOptions> options,
        ILogger<HaveIBeenPwnedClient>? logger = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? NullLogger<HaveIBeenPwnedClient>.Instance;

        _validatedBaseUri = HibpOptions.ValidateHttpsBaseUrl(_options.BaseUrl, nameof(options));
        if (_httpClient.BaseAddress is not null &&
            !string.Equals(_httpClient.BaseAddress.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("HttpClient.BaseAddress for HaveIBeenPwnedClient must use the 'https://' scheme.", nameof(httpClient));
        }
    }

    /// <inheritdoc />
    public async Task<Result<PwnedPasswordCheckResult>> CheckPasswordAsync(string password, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(password))
        {
            return Result<PwnedPasswordCheckResult>.Success(new PwnedPasswordCheckResult("00000", 0));
        }

        if (password.Length > MaxPasswordLength)
        {
            return Result<PwnedPasswordCheckResult>.Failure(
                SecurityError.PayloadTooLarge($"Password length exceeds the maximum allowed limit of {MaxPasswordLength} characters."));
        }

        var byteCount = Encoding.UTF8.GetByteCount(password);
        byte[]? rented = null;
        // Stryker disable once Conditional,Equality : Stack allocation optimization threshold
        Span<byte> utf8Bytes = byteCount <= 256
            ? stackalloc byte[256]
            : (rented = ArrayPool<byte>.Shared.Rent(byteCount));

        Span<byte> hashBytes = stackalloc byte[20];
        Span<char> prefixChars = stackalloc char[5];
        var suffixAscii = new byte[35];
        string prefix;

        try
        {
            var actualBytes = Encoding.UTF8.GetBytes(password.AsSpan(), utf8Bytes);
            // SHA-1 is mandated by the Have I Been Pwned k-Anonymity range API.
            using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1))
            {
                sha1.AppendData(utf8Bytes[..actualBytes]);
                _ = sha1.GetHashAndReset(hashBytes);
            }

            for (var i = 0; i < 20; i++)
            {
                var b = hashBytes[i];
                var hi = UpperHexAlphabet[b >> 4];
                var lo = UpperHexAlphabet[b & 0x0F];

                var hexIdx = i * 2;
                if (hexIdx <= 4)
                {
                    prefixChars[hexIdx] = (char)hi;
                }
                else
                {
                    suffixAscii[hexIdx - 5] = hi;
                }

                if (hexIdx + 1 < 5)
                {
                    prefixChars[hexIdx + 1] = (char)lo;
                }
                else
                {
                    suffixAscii[hexIdx + 1 - 5] = lo;
                }
            }

            prefix = new string(prefixChars);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8Bytes);
            CryptographicOperations.ZeroMemory(hashBytes);
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(prefixChars));
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        try
        {
            var rangeResult = await GetRangeAsync(prefix, cancellationToken).ConfigureAwait(false);
            if (rangeResult.IsFailure)
            {
                return Result<PwnedPasswordCheckResult>.Failure(rangeResult.Error);
            }

            long breachCount = 0;
            var found = false;
            Span<byte> candidateAscii = stackalloc byte[35];

            try
            {
                foreach (var entry in rangeResult.Value)
                {
                    if (entry.Suffix.Length != 35)
                    {
                        continue;
                    }

                    for (var i = 0; i < 35; i++)
                    {
                        candidateAscii[i] = (byte)char.ToUpperInvariant(entry.Suffix[i]);
                    }

                    var matches = CryptographicOperations.FixedTimeEquals(candidateAscii, suffixAscii);
                    if (matches && !found)
                    {
                        breachCount = entry.BreachCount;
                        found = true;
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(candidateAscii);
            }

            return Result<PwnedPasswordCheckResult>.Success(new PwnedPasswordCheckResult(prefix, breachCount));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(suffixAscii);
        }
    }

    /// <inheritdoc />
    public async Task<Result<IReadOnlyList<PwnedPasswordEntry>>> GetRangeAsync(string hashPrefix, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hashPrefix);

        if (hashPrefix.Length != 5)
        {
            return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                SecurityError.InvalidKey("HIBP range search requires an exact 5-character hexadecimal SHA-1 prefix."));
        }

        for (var i = 0; i < hashPrefix.Length; i++)
        {
            if (!Uri.IsHexDigit(hashPrefix[i]))
            {
                return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                    SecurityError.InvalidKey("HIBP range search requires an exact 5-character hexadecimal SHA-1 prefix."));
            }
        }

        var relativePath = $"range/{hashPrefix.ToUpperInvariant()}";
        var requestUri = _httpClient.BaseAddress is not null
            ? new Uri(relativePath, UriKind.Relative)
            : new Uri(_validatedBaseUri, relativePath);

        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);

        if (!string.IsNullOrWhiteSpace(_options.UserAgent) && _httpClient.DefaultRequestHeaders.UserAgent.Count == 0)
        {
            request.Headers.UserAgent.ParseAdd(_options.UserAgent);
        }

        // Always enforce Add-Padding: true to prevent response-size traffic analysis
        request.Headers.TryAddWithoutValidation("Add-Padding", "true");

        try
        {
            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("HIBP range query for prefix '{Prefix}' failed with status code {StatusCode}.", hashPrefix, response.StatusCode);
                return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                    Error.Failure("Security.ServiceUnavailable", $"HIBP API returned HTTP {(int)response.StatusCode}."));
            }

            if (response.Content.Headers.ContentLength is > MaxRangeStreamBytes)
            {
                _logger.LogWarning("HIBP response for prefix '{Prefix}' declared Content-Length exceeding {MaxBytes} bytes.", hashPrefix, MaxRangeStreamBytes);
                return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                    SecurityError.PayloadTooLarge($"HIBP range response exceeded the maximum permitted size of {MaxRangeStreamBytes} bytes."));
            }

            var contentStream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var boundedStream = new BoundedReadStream(contentStream, MaxRangeStreamBytes);
            using var reader = new StreamReader(boundedStream, Encoding.UTF8);

            var entries = new List<PwnedPasswordEntry>();
            var validRangeLinesSeen = 0;
            var rawLineCount = 0;

            string? line;
            while ((line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false)) is not null)
            {
                if (boundedStream.ExceededLimit)
                {
                    _logger.LogWarning("HIBP response stream for prefix '{Prefix}' exceeded {MaxBytes} bytes; failing closed.", hashPrefix, MaxRangeStreamBytes);
                    return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                        SecurityError.PayloadTooLarge($"HIBP range response exceeded the maximum permitted size of {MaxRangeStreamBytes} bytes."));
                }

                rawLineCount++;
                if (rawLineCount > MaxRawRangeLines)
                {
                    _logger.LogWarning("HIBP response for prefix '{Prefix}' exceeded maximum line limit ({MaxLines}); failing closed.", hashPrefix, MaxRawRangeLines);
                    return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                        SecurityError.PayloadTooLarge($"HIBP range response exceeded the maximum permitted line count ({MaxRawRangeLines})."));
                }

                var colonIndex = line.IndexOf(':', StringComparison.Ordinal);
                if (colonIndex < 0)
                {
                    continue;
                }

                var suffixSpan = line.AsSpan(0, colonIndex).Trim();
                var countSpan = line.AsSpan(colonIndex + 1).Trim();

                if (suffixSpan.IsEmpty || !IsHexSpan(suffixSpan))
                {
                    continue;
                }

                if (!long.TryParse(countSpan, NumberStyles.None, CultureInfo.InvariantCulture, out var count))
                {
                    continue;
                }

                validRangeLinesSeen++;

                // Filter out ':0' k-Anonymity padding decoy lines (count <= 0)
                if (count <= 0)
                {
                    continue;
                }

                entries.Add(new PwnedPasswordEntry(suffixSpan.ToString().ToUpperInvariant(), count));
            }

            if (boundedStream.ExceededLimit)
            {
                _logger.LogWarning("HIBP response stream for prefix '{Prefix}' exceeded {MaxBytes} bytes; failing closed.", hashPrefix, MaxRangeStreamBytes);
                return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                    SecurityError.PayloadTooLarge($"HIBP range response exceeded the maximum permitted size of {MaxRangeStreamBytes} bytes."));
            }

            if (validRangeLinesSeen <= 0)
            {
                _logger.LogWarning("HIBP response stream for prefix '{Prefix}' terminated anomalously with zero valid range lines; failing closed.", hashPrefix);
                return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                    Error.Failure("Security.ServiceUnavailable", "HIBP range response terminated anomalously without valid range entries."));
            }

            return Result<IReadOnlyList<PwnedPasswordEntry>>.Success(entries);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Exception while querying HIBP range API for prefix '{Prefix}'.", hashPrefix);
            return Result<IReadOnlyList<PwnedPasswordEntry>>.Failure(
                Error.Failure("Security.ServiceUnavailable", $"HIBP API communication failed ({ex.GetType().Name})."));
        }
    }

    private static bool IsHexSpan(ReadOnlySpan<char> span)
    {
        for (var i = 0; i < span.Length; i++)
        {
            if (!Uri.IsHexDigit(span[i]))
            {
                return false;
            }
        }

        return true;
    }

    private sealed class BoundedReadStream : Stream
    {
        private readonly Stream _innerStream;
        private readonly long _maxBytes;
        private long _bytesRead;

        public BoundedReadStream(Stream innerStream, long maxBytes)
        {
            _innerStream = innerStream;
            _maxBytes = maxBytes;
        }

        public bool ExceededLimit { get; private set; }

        public override bool CanRead => _innerStream.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => _innerStream.Length;

        public override long Position
        {
            get => _innerStream.Position;
            set => throw new NotSupportedException();
        }

        public override void Flush() => _innerStream.Flush();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (ExceededLimit || count <= 0)
            {
                return 0;
            }

            var allowedPlusProbe = Math.Max(0, (_maxBytes + 1) - _bytesRead);
            var toRead = (int)Math.Min(count, allowedPlusProbe);
            var read = _innerStream.Read(buffer, offset, toRead);
            _bytesRead += read;
            if (_bytesRead > _maxBytes)
            {
                ExceededLimit = true;
                return 0;
            }

            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (ExceededLimit || buffer.IsEmpty)
            {
                return 0;
            }

            var allowedPlusProbe = Math.Max(0, (_maxBytes + 1) - _bytesRead);
            var toRead = (int)Math.Min(buffer.Length, allowedPlusProbe);
            var read = await _innerStream.ReadAsync(buffer[..toRead], cancellationToken).ConfigureAwait(false);
            _bytesRead += read;
            if (_bytesRead > _maxBytes)
            {
                ExceededLimit = true;
                return 0;
            }

            return read;
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return await ReadAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _innerStream.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
