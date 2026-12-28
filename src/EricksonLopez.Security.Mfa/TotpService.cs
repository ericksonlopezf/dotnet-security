// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Mfa;

using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Provides RFC 6238 Time-Based One-Time Password (TOTP) generation and constant-time verification services.
/// </summary>
/// <remarks>
/// <para>
/// Multi-node deployment limitation (<c>SEC-001</c> replay protection):
/// when no <see cref="ITotpReplayStore"/> is injected, this implementation stores consumed TOTP codes in an
/// in-process <see cref="ConcurrentDictionary{TKey,TValue}"/>. For horizontally scaled multi-node deployments,
/// inject a distributed <see cref="ITotpReplayStore"/> backed by Redis or a shared transactional database.
/// </para>
/// </remarks>
public sealed class TotpService : ITotpService
{
    /// <summary>
    /// Minimum cryptographic TOTP secret length in bytes (128 bits per RFC 4226 Section 4 R6).
    /// </summary>
    public const int MinSecretLengthBytes = 16;

    /// <summary>
    /// Default cryptographic TOTP secret length in bytes (160 bits recommended by RFC 4226 Section 4 R6).
    /// </summary>
    public const int DefaultSecretLengthBytes = 20;

    /// <summary>
    /// Maximum supported TOTP secret length in bytes.
    /// </summary>
    public const int MaxSecretLengthBytes = 128;

    private const int DefaultMaxConsumedCodesCapacity = 50_000;

    private readonly TimeProvider _timeProvider;
    private readonly ITotpReplayStore? _replayStore;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _consumedCodes = new(StringComparer.Ordinal);
    private long _lastPruneTicks;

    internal ConcurrentDictionary<string, DateTimeOffset> ConsumedCodes => _consumedCodes;

    internal int ConsumedCodesCount => _consumedCodes.Count;

    internal int MaxConsumedCodesCapacity { get; set; } = DefaultMaxConsumedCodesCapacity;

    internal int RoutinePruneThreshold { get; set; } = 1000;

    internal const int MaxCapacity = DefaultMaxConsumedCodesCapacity;

    /// <summary>
    /// Initializes a new instance of the <see cref="TotpService"/> class.
    /// </summary>
    /// <param name="timeProvider">Optional time provider for testing time drift.</param>
    /// <param name="replayStore">Optional distributed or custom replay store for multi-node deployments.</param>
    public TotpService(TimeProvider? timeProvider = null, ITotpReplayStore? replayStore = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayStore = replayStore;
    }

    /// <inheritdoc />
    public byte[] GenerateSecretKey(int byteLength = DefaultSecretLengthBytes)
    {
        if (byteLength < MinSecretLengthBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(byteLength), "Secret key length must be at least 16 bytes (128 bits).");
        }

        if (byteLength > MaxSecretLengthBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(byteLength), "Secret key length must not exceed 128 bytes.");
        }

        var keyBytes = new byte[byteLength];
        RandomNumberGenerator.Fill(keyBytes);
        return keyBytes;
    }

    /// <inheritdoc />
    public TotpSetupInfo GenerateSetupInfo(
        string issuer,
        string accountName,
        string? secretKey = null,
        TotpOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(accountName);

        var opt = options ?? new TotpOptions();
        ValidateOptionsOrThrow(opt);

        string canonicalKey;
        if (secretKey is null)
        {
            var generated = GenerateSecretKey();
            try
            {
                canonicalKey = Base32Encoding.ToBase32String(generated);
            }
            finally
            // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
            {
                CryptographicOperations.ZeroMemory(generated);
            }
        }
        else
        {
            var decoded = Base32Encoding.FromBase32String(secretKey);
            try
            {
                if (decoded.Length < MinSecretLengthBytes)
                {
                    throw new ArgumentException("Secret key must be at least 16 bytes (128 bits).", nameof(secretKey));
                }

                canonicalKey = Base32Encoding.ToBase32String(decoded);
            }
            finally
            // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
            {
                CryptographicOperations.ZeroMemory(decoded);
            }
        }

        var sb = new StringBuilder();
        for (var i = 0; i < canonicalKey.Length; i++)
        {
            if (i > 0 && i % 4 == 0)
            {
                sb.Append(' ');
            }

            sb.Append(canonicalKey[i]);
        }

        var formattedKey = sb.ToString();
        var algorithmName = opt.Algorithm switch
        {
            TotpHashAlgorithm.Sha256 => "SHA256",
            TotpHashAlgorithm.Sha512 => "SHA512",
            _ => "SHA1"
        };

        var uri = $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(accountName)}" +
                  $"?secret={Uri.EscapeDataString(canonicalKey)}" +
                  $"&issuer={Uri.EscapeDataString(issuer)}" +
                  $"&algorithm={algorithmName}" +
                  $"&digits={opt.Digits}" +
                  $"&period={opt.PeriodSeconds}";

        return new TotpSetupInfo(canonicalKey, formattedKey, uri);
    }

    /// <inheritdoc />
    public string ComputeCode(string secretKey, DateTimeOffset timestamp, TotpOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(secretKey);

        var opt = options ?? new TotpOptions();
        ValidateOptionsOrThrow(opt);

        var keyBytes = Base32Encoding.FromBase32String(secretKey);
        try
        {
            if (keyBytes.Length == 0)
            {
                throw new ArgumentException("Secret key cannot be empty or zero bytes.", nameof(secretKey));
            }

            var timeStep = timestamp.ToUnixTimeSeconds() / opt.PeriodSeconds;
            return ComputeHotpCode(keyBytes, timeStep, opt.Digits, opt.Algorithm);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>
    /// Computes an RFC 4226 HMAC-Based One-Time Password (HOTP) code for a raw secret key and 64-bit counter.
    /// </summary>
    /// <param name="keyBytes">The raw secret key bytes (at least 16 bytes / 128 bits).</param>
    /// <param name="counter">The 8-byte counter value (or TOTP time-step index).</param>
    /// <param name="digits">The number of digits in the generated OTP (6 or 8, default 6).</param>
    /// <param name="algorithm">The HMAC hash algorithm (default <see cref="TotpHashAlgorithm.Sha1"/>).</param>
    /// <returns>The zero-padded numeric OTP string.</returns>
    /// <exception cref="ArgumentException"><paramref name="keyBytes"/> is shorter than 16 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="digits"/> is neither 6 nor 8, or <paramref name="algorithm"/> is undefined.</exception>
    public static string ComputeHotpCode(
        ReadOnlySpan<byte> keyBytes,
        long counter,
        int digits = 6,
        TotpHashAlgorithm algorithm = TotpHashAlgorithm.Sha1)
    {
        if (keyBytes.Length < MinSecretLengthBytes)
        {
            throw new ArgumentException("Secret key must be at least 16 bytes (128 bits).", nameof(keyBytes));
        }

        if (digits is not (6 or 8))
        {
            throw new ArgumentOutOfRangeException(nameof(digits), "Digits must be either 6 or 8.");
        }

        if (!Enum.IsDefined(algorithm))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), "Specified TOTP hash algorithm is not supported.");
        }

        var codeNumber = ComputeTruncatedHotpNumber(keyBytes, counter, digits, algorithm);
        return codeNumber.ToString(digits == 8 ? "D8" : "D6", CultureInfo.InvariantCulture);
    }

    /// <inheritdoc />
    public bool VerifyCode(
        string secretKey,
        string code,
        DateTimeOffset? timestamp = null,
        TotpOptions? options = null)
    {
        if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        if (!Base32Encoding.TryDecode(secretKey, out var secretBytes, ignorePaddingBits: false))
        {
            return false;
        }

        try
        {
            if (secretBytes.Length < MinSecretLengthBytes)
            {
                return false;
            }

            var opt = options ?? new TotpOptions();
            if (!IsValidOptions(opt))
            {
                return false;
            }

            var checkTime = timestamp ?? _timeProvider.GetUtcNow();
            if (!TryEvaluateDriftWindowConstantTime(secretBytes, code, checkTime, opt, out var matchedStepIndex))
            {
                return false;
            }

            if (!opt.PreventReplay)
            {
                return true;
            }

            var replayKey = BuildReplayKey(secretBytes, matchedStepIndex);
            var expiry = checkTime.AddSeconds((opt.AllowedDriftSteps + 2) * opt.PeriodSeconds);

            if (_replayStore is not null)
            {
                try
                {
                    return _replayStore.TryAdd(replayKey, expiry);
                }
                catch (Exception)
                {
                    return false;
                }
            }

            return TryConsumeInProcess(replayKey, expiry, checkTime);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }
    }

    /// <summary>
    /// Asynchronously determines whether the provided code matches the secret key within the allowable time drift window,
    /// evaluating all candidate drift steps in constant time before recording single-step consumption in the replay store.
    /// </summary>
    /// <param name="secretKey">The Base32 encoded secret key.</param>
    /// <param name="code">The code entered by the user.</param>
    /// <param name="timestamp">Optional timestamp to verify against (default is current time).</param>
    /// <param name="options">Optional TOTP options.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) verification operation.
    /// The result is <see langword="true"/> if the code is valid and not replayed; otherwise, <see langword="false"/>.
    /// </returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    public async ValueTask<bool> VerifyCodeAsync(
        string secretKey,
        string code,
        DateTimeOffset? timestamp = null,
        TotpOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

        if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        if (!Base32Encoding.TryDecode(secretKey, out var secretBytes, ignorePaddingBits: false))
        {
            return false;
        }

        string? replayKey = null;
        DateTimeOffset checkTime;
        DateTimeOffset expiry = default;
        var opt = options ?? new TotpOptions();

        try
        {
            if (secretBytes.Length < MinSecretLengthBytes || !IsValidOptions(opt))
            {
                return false;
            }

            checkTime = timestamp ?? _timeProvider.GetUtcNow();
            if (!TryEvaluateDriftWindowConstantTime(secretBytes, code, checkTime, opt, out var matchedStepIndex))
            {
                return false;
            }

            if (!opt.PreventReplay)
            {
                return true;
            }

            replayKey = BuildReplayKey(secretBytes, matchedStepIndex);
            expiry = checkTime.AddSeconds((opt.AllowedDriftSteps + 2) * opt.PeriodSeconds);
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral secret before async suspension
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }

        if (_replayStore is not null)
        {
            try
            {
                return await _replayStore.TryAddAsync(replayKey, expiry, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return false;
            }
        }

        return TryConsumeInProcess(replayKey, expiry, checkTime);
    }

    private static bool TryEvaluateDriftWindowConstantTime(
        ReadOnlySpan<byte> secretBytes,
        string code,
        DateTimeOffset checkTime,
        TotpOptions opt,
        out long matchedStepIndex)
    {
        matchedStepIndex = 0;

        var cleanCode = code.AsSpan().Trim();
        if (cleanCode.Length != opt.Digits)
        {
            return false;
        }

        for (var i = 0; i < cleanCode.Length; i++)
        {
            if (!char.IsAsciiDigit(cleanCode[i]))
            {
                return false;
            }
        }

        Span<byte> codeBytes = stackalloc byte[opt.Digits];
        for (var i = 0; i < cleanCode.Length; i++)
        {
            codeBytes[i] = (byte)cleanCode[i];
        }

        Span<byte> expectedBytes = stackalloc byte[opt.Digits];
        var baseStep = checkTime.ToUnixTimeSeconds() / opt.PeriodSeconds;
        var matchedMask = 0;
        long selectedStep = 0;

        try
        {
            for (var step = -opt.AllowedDriftSteps; step <= opt.AllowedDriftSteps; step++)
            {
                var candidateStep = baseStep + step;
                var codeNumber = ComputeTruncatedHotpNumber(secretBytes, candidateStep, opt.Digits, opt.Algorithm);
                WriteZeroPaddedAsciiDigits(codeNumber, expectedBytes);

                var isStepMatch = CryptographicOperations.FixedTimeEquals(codeBytes, expectedBytes);
                var selectBit = (isStepMatch ? 1 : 0) & (matchedMask ^ 1);
                long selectMask = -selectBit;
                selectedStep = (selectedStep & ~selectMask) | (candidateStep & selectMask);
                matchedMask |= isStepMatch ? 1 : 0;
            }
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(codeBytes);
            CryptographicOperations.ZeroMemory(expectedBytes);
        }

        matchedStepIndex = selectedStep;
        return matchedMask != 0;
    }

    private static int ComputeTruncatedHotpNumber(
        ReadOnlySpan<byte> keyBytes,
        long counter,
        int digits,
        TotpHashAlgorithm algorithm)
    {
        Span<byte> timeStepBytes = stackalloc byte[8];
        Span<byte> hash = stackalloc byte[64];

        try
        {
            BinaryPrimitives.WriteInt64BigEndian(timeStepBytes, counter);

            int hashLength;
            switch (algorithm)
            {
                case TotpHashAlgorithm.Sha256:
                    hashLength = HMACSHA256.HashData(keyBytes, timeStepBytes, hash);
                    break;
                case TotpHashAlgorithm.Sha512:
                    hashLength = HMACSHA512.HashData(keyBytes, timeStepBytes, hash);
                    break;
                default:
                    // HMAC-SHA1 is mandated by RFC 4226 and RFC 6238 for standard HOTP/TOTP interoperability.
                    using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, keyBytes))
                    {
                        hmac.AppendData(timeStepBytes);
                        if (!hmac.TryGetHashAndReset(hash, out hashLength))
                        {
                            throw new CryptographicException("Failed to compute HMAC-SHA1 digest.");
                        }
                    }

                    break;
            }

            var hashSpan = hash[..hashLength];
            var offset = hashSpan[^1] & 0x0F;
            var binaryCode =
                ((hashSpan[offset] & 0x7F) << 24) |
                ((hashSpan[offset + 1] & 0xFF) << 16) |
                ((hashSpan[offset + 2] & 0xFF) << 8) |
                (hashSpan[offset + 3] & 0xFF);

            var modulo = digits == 8 ? 100_000_000 : 1_000_000;
            return binaryCode % modulo;
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(timeStepBytes);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static void WriteZeroPaddedAsciiDigits(int value, Span<byte> destination)
    {
        var remaining = value;
        for (var i = destination.Length - 1; i >= 0; i--)
        {
            destination[i] = (byte)('0' + (remaining % 10));
            remaining /= 10;
        }
    }

    private static string BuildReplayKey(ReadOnlySpan<byte> secretBytes, long stepIndex)
    {
        Span<byte> digest = stackalloc byte[32];
        try
        {
            SHA256.HashData(secretBytes, digest);
            return $"{Convert.ToHexString(digest)}:{stepIndex}";
        }
        finally
        // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private static bool IsValidOptions(TotpOptions opt) =>
        opt.PeriodSeconds is >= TotpOptions.MinPeriodSeconds and <= TotpOptions.MaxPeriodSeconds &&
        opt.Digits is 6 or 8 &&
        opt.AllowedDriftSteps is >= 0 and <= TotpOptions.MaxAllowedDriftSteps &&
        Enum.IsDefined(opt.Algorithm);

    private static void ValidateOptionsOrThrow(TotpOptions opt)
    {
        if (opt.PeriodSeconds is < TotpOptions.MinPeriodSeconds or > TotpOptions.MaxPeriodSeconds)
        {
            throw new ArgumentOutOfRangeException(nameof(opt), "PeriodSeconds must be between 15 and 300 seconds.");
        }

        if (opt.Digits is not (6 or 8))
        {
            throw new ArgumentOutOfRangeException(nameof(opt), "Digits must be either 6 or 8.");
        }

        if (opt.AllowedDriftSteps is < 0 or > TotpOptions.MaxAllowedDriftSteps)
        {
            throw new ArgumentOutOfRangeException(nameof(opt), "AllowedDriftSteps must be between 0 and 10.");
        }

        if (!Enum.IsDefined(opt.Algorithm))
        {
            throw new ArgumentOutOfRangeException(nameof(opt), "Specified TOTP hash algorithm is not supported.");
        }
    }

    private bool TryConsumeInProcess(string replayKey, DateTimeOffset expiry, DateTimeOffset checkTime)
    {
        if (_consumedCodes.Count >= MaxConsumedCodesCapacity)
        {
            PruneExpiredCodes(checkTime);
            if (_consumedCodes.Count >= MaxConsumedCodesCapacity)
            {
                return false;
            }
        }

        if (!_consumedCodes.TryAdd(replayKey, expiry))
        {
            return false;
        }

        if (_consumedCodes.Count > RoutinePruneThreshold)
        {
            PruneExpiredCodes(checkTime);
        }

        return true;
    }

    private void PruneExpiredCodes(DateTimeOffset now)
    {
        var nowTicks = now.UtcTicks;
        var lastTicks = Volatile.Read(ref _lastPruneTicks);

        if (nowTicks - lastTicks < TimeSpan.FromSeconds(1).Ticks && _consumedCodes.Count < MaxConsumedCodesCapacity)
        {
            return;
        }

        // Stryker disable once Block,Statement : Concurrency optimization where losing race thread safely exits early
        if (Interlocked.CompareExchange(ref _lastPruneTicks, nowTicks, lastTicks) != lastTicks)
        {
            return;
        }

        foreach (var kvp in _consumedCodes)
        {
            if (kvp.Value < now)
            {
                _consumedCodes.TryRemove(kvp.Key, out _);
            }
        }
    }
}
