// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Passwords;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using EricksonLopez.Security.Abstractions.Passwords;
using EricksonLopez.Security.Abstractions.Randomness;
using EricksonLopez.Security.Cryptography.Randomness;
using Konscious.Security.Cryptography;

/// <summary>
/// Provides canonical Argon2id password hashing per RFC 9106 using unpadded Base64 PHC output,
/// legacy padded Base64 verification migration, strict parameter upper bounds, and admission throttling.
/// </summary>
public sealed class Argon2idPasswordHasher : IPasswordHasher, IDisposable
{
    private const string ModularCryptPrefix = "$argon2id$";
    private const int DefaultDerivedHashBytes = 32;
    private const int MaxInputPasswordLengthChars = 256;
    private const int MaxEncodedHashLengthChars = 512;

    /// <summary>Specifies the minimum time-cost iterations parameter accepted in configuration and verification.</summary>
    public const int MinAllowedTimeCost = 1;

    /// <summary>Specifies the maximum time-cost iterations parameter accepted in configuration and verification.</summary>
    public const int MaxAllowedTimeCost = 10;

    /// <summary>Specifies the maximum iterations alias for PHC verification bounds.</summary>
    public const int MaxIterations = MaxAllowedTimeCost;

    /// <summary>Specifies the minimum memory-cost parameter (in KiB) accepted in configuration and verification (1 MiB).</summary>
    public const int MinAllowedMemoryCost = 1024;

    /// <summary>Specifies the default maximum memory-cost parameter (in KiB) accepted in verification (64 MiB).</summary>
    public const int DefaultMaxAllowedMemoryCost = 65536;

    /// <summary>Specifies the hard ceiling for the memory-cost parameter (in KiB) accepted in configuration or verification (256 MiB).</summary>
    public const int MaxMemorySizeKb = 262144;

    /// <summary>Specifies the minimum degree of parallelism accepted in configuration and verification.</summary>
    public const int MinAllowedParallelism = 1;

    /// <summary>Specifies the maximum degree of parallelism accepted in configuration and verification.</summary>
    public const int MaxAllowedParallelism = 16;

    /// <summary>Specifies the maximum parallelism alias for PHC verification bounds.</summary>
    public const int MaxParallelism = MaxAllowedParallelism;

    /// <summary>Specifies the minimum salt size in bytes accepted in configuration and verification.</summary>
    public const int MinSaltBytes = 8;

    /// <summary>Specifies the maximum salt size in bytes accepted in configuration and verification.</summary>
    public const int MaxSaltBytes = 64;

    /// <summary>Specifies the minimum derived hash tag size in bytes accepted in verification.</summary>
    public const int MinHashBytes = 16;

    /// <summary>Specifies the maximum derived hash tag size in bytes accepted in verification.</summary>
    public const int MaxHashBytes = 64;

    private static readonly SemaphoreSlim SharedThrottle = new(
        Math.Max(2, Environment.ProcessorCount * 2),
        Math.Max(2, Environment.ProcessorCount * 2));

    private readonly SemaphoreSlim? _throttle;
    private readonly bool _ownsThrottle;
    private readonly int _memorySizeKb;
    private readonly int _iterations;
    private readonly int _parallelism;
    private readonly int _saltSizeBytes;
    private readonly int _maxAllowedMemoryCost;
    private readonly IConstantTimeComparer _comparer;
    private readonly ICryptographicRandomNumberGenerator _random;
    private int _disposed;

    /// <summary>
    /// Gets the default singleton instance configured with 64 MiB memory, 3 time-cost iterations, and 4 parallelism lanes.
    /// </summary>
    public static readonly Argon2idPasswordHasher Default = new();

    /// <inheritdoc />
    public PasswordHashAlgorithm Algorithm => PasswordHashAlgorithm.Argon2id;

    /// <summary>
    /// Gets a value indicating whether the underlying key derivation function is memory-hard.
    /// </summary>
    public static bool IsMemoryHard => true;

    /// <summary>
    /// Gets the cryptographic substrate name backing this hasher.
    /// </summary>
    public static string SubstrateDescription => "Argon2id (RFC 9106)";

    /// <summary>
    /// Initializes a new instance of the <see cref="Argon2idPasswordHasher"/> class with the specified cost parameters.
    /// </summary>
    /// <param name="memorySizeKb">The memory cost in kibibytes (KiB). Must be between <see cref="MinAllowedMemoryCost"/> and <paramref name="maxAllowedMemoryCost"/>.</param>
    /// <param name="iterations">The time cost in iterations. Must be between <see cref="MinAllowedTimeCost"/> and <see cref="MaxAllowedTimeCost"/>.</param>
    /// <param name="parallelism">The degree of parallelism. Must be between <see cref="MinAllowedParallelism"/> and <see cref="MaxAllowedParallelism"/>.</param>
    /// <param name="saltSizeBytes">The size of the random salt in bytes. Must be between <see cref="MinSaltBytes"/> and <see cref="MaxSaltBytes"/>.</param>
    /// <param name="maxAllowedMemoryCost">The maximum memory cost (in KiB) accepted during verification (up to <see cref="MaxMemorySizeKb"/>).</param>
    /// <param name="maxConcurrency">The maximum concurrent Argon2id executions allowed (0 for shared process pool).</param>
    /// <param name="comparer">Optional constant-time comparer.</param>
    /// <param name="random">Optional cryptographic random number generator.</param>
    /// <exception cref="ArgumentOutOfRangeException">Any parameter is outside its permitted range.</exception>
    public Argon2idPasswordHasher(
        int memorySizeKb = 65536,
        int iterations = 3,
        int parallelism = 4,
        int saltSizeBytes = 16,
        int maxAllowedMemoryCost = DefaultMaxAllowedMemoryCost,
        int maxConcurrency = 0,
        IConstantTimeComparer? comparer = null,
        ICryptographicRandomNumberGenerator? random = null)
        : this(
            memorySizeKb,
            iterations,
            parallelism,
            saltSizeBytes,
            maxAllowedMemoryCost,
            maxConcurrency,
            comparer,
            random,
            useInternalThrottle: true)
    {
    }

    internal Argon2idPasswordHasher(
        int memorySizeKb,
        int iterations,
        int parallelism,
        int saltSizeBytes,
        int maxAllowedMemoryCost,
        int maxConcurrency,
        IConstantTimeComparer? comparer,
        ICryptographicRandomNumberGenerator? random,
        bool useInternalThrottle)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, MinAllowedTimeCost);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(iterations, MaxAllowedTimeCost);

        int effectiveMaxAllowedMemory = maxAllowedMemoryCost > 0 ? maxAllowedMemoryCost : DefaultMaxAllowedMemoryCost;
        ArgumentOutOfRangeException.ThrowIfLessThan(effectiveMaxAllowedMemory, MinAllowedMemoryCost, nameof(maxAllowedMemoryCost));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(effectiveMaxAllowedMemory, MaxMemorySizeKb, nameof(maxAllowedMemoryCost));

        ArgumentOutOfRangeException.ThrowIfLessThan(memorySizeKb, MinAllowedMemoryCost);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(memorySizeKb, effectiveMaxAllowedMemory);

        ArgumentOutOfRangeException.ThrowIfLessThan(parallelism, MinAllowedParallelism);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(parallelism, MaxAllowedParallelism);

        ArgumentOutOfRangeException.ThrowIfLessThan(saltSizeBytes, MinSaltBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(saltSizeBytes, MaxSaltBytes);
        ArgumentOutOfRangeException.ThrowIfNegative(maxConcurrency);

        _memorySizeKb = memorySizeKb;
        _iterations = iterations;
        _parallelism = parallelism;
        _saltSizeBytes = saltSizeBytes;
        _maxAllowedMemoryCost = effectiveMaxAllowedMemory;
        _comparer = comparer ?? ConstantTimeComparer.Shared;
        _random = random ?? new CryptographicRandomNumberGenerator();

        if (!useInternalThrottle)
        {
            _throttle = null;
            _ownsThrottle = false;
        }
        else if (maxConcurrency > 0)
        {
            _throttle = new SemaphoreSlim(maxConcurrency, maxConcurrency);
            _ownsThrottle = true;
        }
        else
        {
            _throttle = SharedThrottle;
            _ownsThrottle = false;
        }
    }

    /// <summary>
    /// Computes a cryptographically salted Argon2id PHC password hash for the specified password.
    /// </summary>
    /// <param name="password">The plaintext password character span. Must not exceed 256 characters.</param>
    /// <returns>An unpadded Base64 Argon2id PHC string.</returns>
    /// <exception cref="ObjectDisposedException">This hasher instance has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="password"/> length exceeds 256 characters.</exception>
    /// <exception cref="ArgumentException"><paramref name="password"/> contains invalid Unicode characters or embedded NUL characters.</exception>
    public string HashPassword(ReadOnlySpan<char> password)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (password.Length > MaxInputPasswordLengthChars)
        {
            throw new ArgumentOutOfRangeException(nameof(password), "Password length cannot exceed 256 characters.");
        }

        if (!PasswordNormalization.TryNormalizeToFormC(password, out string? normalizedPassword))
        {
            throw new ArgumentException("Password contains invalid Unicode characters.", nameof(password));
        }

        byte[] salt = new byte[_saltSizeBytes];
        int byteCount = Encoding.UTF8.GetByteCount(normalizedPassword);
        byte[] passwordBytes = new byte[byteCount];
        Encoding.UTF8.GetBytes(normalizedPassword, passwordBytes);

        _throttle?.Wait();
        try
        {
            _random.Fill(salt);

            using var argon2 = new Argon2id(passwordBytes)
            {
                Salt = salt,
                DegreeOfParallelism = _parallelism,
                Iterations = _iterations,
                MemorySize = _memorySizeKb
            };

            byte[] derivedKey = argon2.GetBytes(DefaultDerivedHashBytes);
            string hashBase64;
            try
            {
                hashBase64 = EncodeUnpaddedBase64(derivedKey);
            }
            finally
            // Stryker disable once Block,Statement : Defense-in-depth wiping of ephemeral local buffer
            {
                CryptographicOperations.ZeroMemory(derivedKey);
            }

            string saltBase64 = EncodeUnpaddedBase64(salt);
            return $"{ModularCryptPrefix}v=19$m={_memorySizeKb},t={_iterations},p={_parallelism}${saltBase64}${hashBase64}";
        }
        finally
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(passwordBytes);
            _throttle?.Release();
        }
    }

    /// <summary>
    /// Verifies a plaintext password against a stored Argon2id PHC hash string using constant-time evaluation.
    /// </summary>
    /// <param name="password">The candidate password character span to verify.</param>
    /// <param name="hashedPassword">The stored Argon2id PHC hash string to evaluate.</param>
    /// <returns>A <see cref="PasswordVerificationResult"/> indicating success, success with rehash required, or failure.</returns>
    /// <exception cref="ObjectDisposedException">This hasher instance has been disposed.</exception>
    public PasswordVerificationResult VerifyPassword(ReadOnlySpan<char> password, string hashedPassword)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(hashedPassword) ||
            password.Length > MaxInputPasswordLengthChars ||
            hashedPassword.Length > MaxEncodedHashLengthChars ||
            !hashedPassword.StartsWith(ModularCryptPrefix, StringComparison.Ordinal))
        {
            return PasswordVerificationResult.Failed;
        }

        // Strict PHC string grammar: $argon2id$v=19$m=<int>,t=<int>,p=<int>$<salt>$<hash>
        string[] parts = hashedPassword.Split('$');
        if (parts.Length != 6 ||
            parts[0].Length != 0 ||
            !string.Equals(parts[1], "argon2id", StringComparison.Ordinal) ||
            !string.Equals(parts[2], "v=19", StringComparison.Ordinal))
        {
            return PasswordVerificationResult.Failed;
        }

        if (!TryParseCanonicalParameters(parts[3], out int storedMemory, out int storedIterations, out int storedParallelism))
        {
            return PasswordVerificationResult.Failed;
        }

        // Enforce strict cost bounds BEFORE allocating buffers or invoking Argon2id (SEC-036..038)
        if (storedIterations < MinAllowedTimeCost || storedIterations > MaxAllowedTimeCost ||
            storedMemory < MinAllowedMemoryCost || storedMemory > _maxAllowedMemoryCost ||
            storedParallelism < MinAllowedParallelism || storedParallelism > MaxAllowedParallelism)
        {
            return PasswordVerificationResult.Failed;
        }

        Span<byte> saltBuffer = stackalloc byte[MaxSaltBytes];
        Span<byte> expectedHashBuffer = stackalloc byte[MaxHashBytes];
        if (!TryDecodePhcBase64(parts[4].AsSpan(), saltBuffer, MinSaltBytes, MaxSaltBytes, out int saltLength, out bool saltHadPadding) ||
            !TryDecodePhcBase64(parts[5].AsSpan(), expectedHashBuffer, MinHashBytes, MaxHashBytes, out int hashLength, out bool hashHadPadding))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(saltBuffer);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(expectedHashBuffer);
            return PasswordVerificationResult.Failed;
        }

        if (!PasswordNormalization.TryNormalizeToFormC(password, out string? normalizedPassword))
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(saltBuffer);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(expectedHashBuffer);
            Span<byte> dummy1 = stackalloc byte[32];
            Span<byte> dummy2 = stackalloc byte[32];
            _comparer.FixedTimeEquals(dummy1, dummy2);
            return PasswordVerificationResult.Failed;
        }

        byte[] salt = saltBuffer[..saltLength].ToArray();
        // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
        CryptographicOperations.ZeroMemory(saltBuffer);

        int byteCount = Encoding.UTF8.GetByteCount(normalizedPassword);
        byte[] passwordBytes = new byte[byteCount];
        Encoding.UTF8.GetBytes(normalizedPassword, passwordBytes);

        _throttle?.Wait();
        try
        {
            using var argon2 = new Argon2id(passwordBytes)
            {
                Salt = salt,
                DegreeOfParallelism = storedParallelism,
                Iterations = storedIterations,
                MemorySize = storedMemory
            };

            byte[] computedHash = argon2.GetBytes(hashLength);
            try
            {
                bool matches = _comparer.FixedTimeEquals(computedHash, expectedHashBuffer[..hashLength]);
                if (!matches)
                {
                    return PasswordVerificationResult.Failed;
                }

                bool rehashNeeded =
                    saltHadPadding ||
                    hashHadPadding ||
                    storedIterations != _iterations ||
                    storedMemory != _memorySizeKb ||
                    storedParallelism != _parallelism;

                return rehashNeeded
                    ? PasswordVerificationResult.SuccessRehashNeeded
                    : PasswordVerificationResult.Success;
            }
            finally
            {
                // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(computedHash);
            }
        }
        finally
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(salt);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(expectedHashBuffer);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(passwordBytes);
            _throttle?.Release();
        }
    }

    /// <summary>
    /// Determines whether the given stored password hash requires rehashing due to parameter updates, legacy padding, or invalid format.
    /// </summary>
    /// <param name="hashedPassword">The stored hash string to evaluate.</param>
    /// <returns><see langword="true"/> if the hash should be regenerated with current parameters; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ObjectDisposedException">This hasher instance has been disposed.</exception>
    public bool NeedsRehash(string hashedPassword)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(hashedPassword) || hashedPassword.Length > MaxEncodedHashLengthChars)
        {
            return true;
        }

        string[] parts = hashedPassword.Split('$');
        if (parts.Length != 6 ||
            parts[0].Length != 0 ||
            !string.Equals(parts[1], "argon2id", StringComparison.Ordinal) ||
            !string.Equals(parts[2], "v=19", StringComparison.Ordinal))
        {
            return true;
        }

        if (!TryParseCanonicalParameters(parts[3], out int storedMemory, out int storedIterations, out int storedParallelism))
        {
            return true;
        }

        Span<byte> saltBuffer = stackalloc byte[MaxSaltBytes];
        Span<byte> hashBuffer = stackalloc byte[MaxHashBytes];
        try
        {
            if (!TryDecodePhcBase64(parts[4].AsSpan(), saltBuffer, MinSaltBytes, MaxSaltBytes, out _, out bool saltHadPadding) ||
                !TryDecodePhcBase64(parts[5].AsSpan(), hashBuffer, MinHashBytes, MaxHashBytes, out _, out bool hashHadPadding))
            {
                return true;
            }

            if (saltHadPadding || hashHadPadding)
            {
                return true;
            }

            return storedIterations != _iterations ||
                   storedMemory != _memorySizeKb ||
                   storedParallelism != _parallelism;
        }
        finally
        {
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(saltBuffer);
            // Stryker disable once Statement : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(hashBuffer);
        }
    }

    /// <summary>
    /// Disposes the underlying throttle semaphore if exclusively owned by this instance.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent; subsequent calls return immediately without effect.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _ownsThrottle)
        {
            _throttle?.Dispose();
        }
    }

    private static string EncodeUnpaddedBase64(ReadOnlySpan<byte> bytes)
    {
        Span<char> buffer = stackalloc char[128];
        if (!Convert.TryToBase64Chars(bytes, buffer, out int charsWritten))
        {
            return Convert.ToBase64String(bytes).TrimEnd('=');
        }

        while (charsWritten > 0 && buffer[charsWritten - 1] == '=')
        {
            charsWritten--;
        }

        return new string(buffer[..charsWritten]);
    }

    private static bool TryParseCanonicalParameters(
        string parameterSegment,
        out int memorySizeKb,
        out int iterations,
        out int parallelism)
    {
        memorySizeKb = 0;
        iterations = 0;
        parallelism = 0;

        if (string.IsNullOrEmpty(parameterSegment))
        {
            return false;
        }

        string[] pairs = parameterSegment.Split(',');
        if (pairs.Length != 3)
        {
            return false;
        }

        return pairs[0].StartsWith("m=", StringComparison.Ordinal) &&
               TryParseStrictPositiveDecimal(pairs[0].AsSpan(2), out memorySizeKb) &&
               pairs[1].StartsWith("t=", StringComparison.Ordinal) &&
               TryParseStrictPositiveDecimal(pairs[1].AsSpan(2), out iterations) &&
               pairs[2].StartsWith("p=", StringComparison.Ordinal) &&
               TryParseStrictPositiveDecimal(pairs[2].AsSpan(2), out parallelism);
    }

    private static bool TryParseStrictPositiveDecimal(ReadOnlySpan<char> digits, out int value)
    {
        value = 0;
        if (digits.IsEmpty || digits.Length > 10 || digits[0] == '0')
        {
            return false;
        }

        for (int i = 0; i < digits.Length; i++)
        {
            if ((uint)(digits[i] - '0') > 9u)
            {
                return false;
            }
        }

        return int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value > 0;
    }

    private static bool TryDecodePhcBase64(
        ReadOnlySpan<char> encoded,
        Span<byte> destination,
        int minBytes,
        int maxBytes,
        out int bytesWritten,
        out bool hadLegacyPadding)
    {
        bytesWritten = 0;
        hadLegacyPadding = false;

        if (encoded.Length < 8 || encoded.Length > 128)
        {
            return false;
        }

        int padCount = 0;
        while (padCount < encoded.Length && encoded[encoded.Length - 1 - padCount] == '=')
        {
            padCount++;
        }

        if (padCount > 2)
        {
            return false;
        }

        if (padCount > 0)
        {
            if ((encoded.Length & 3) != 0)
            {
                return false;
            }

            hadLegacyPadding = true;
        }

        ReadOnlySpan<char> payload = encoded[..(encoded.Length - padCount)];
        int remainder = payload.Length & 3;
        if (remainder == 1)
        {
            return false;
        }

        for (int i = 0; i < payload.Length; i++)
        {
            if (DecodeBase64Sextet(payload[i]) < 0)
            {
                return false;
            }
        }

        // Enforce canonical zero padding bits per RFC 4648 Section 3.5 / RFC 9106
        if (remainder == 2)
        {
            int lastSextet = DecodeBase64Sextet(payload[^1]);
            if ((lastSextet & 0x0F) != 0)
            {
                return false;
            }
        }
        else if (remainder == 3)
        {
            int lastSextet = DecodeBase64Sextet(payload[^1]);
            if ((lastSextet & 0x03) != 0)
            {
                return false;
            }
        }

        int neededPad = remainder == 0 ? 0 : 4 - remainder;
        Span<char> paddedChars = stackalloc char[payload.Length + neededPad];
        payload.CopyTo(paddedChars);
        for (int i = 0; i < neededPad; i++)
        {
            paddedChars[payload.Length + i] = '=';
        }

        int maxDecodedBytes = (paddedChars.Length / 4) * 3 - neededPad;
        if (maxDecodedBytes < minBytes || maxDecodedBytes > maxBytes || maxDecodedBytes > destination.Length)
        {
            return false;
        }

        if (!Convert.TryFromBase64Chars(paddedChars, destination, out bytesWritten))
        {
            return false;
        }

        return bytesWritten >= minBytes && bytesWritten <= maxBytes;
    }

    private static int DecodeBase64Sextet(char c)
    {
        if (c is >= 'A' and <= 'Z')
        {
            return c - 'A';
        }

        if (c is >= 'a' and <= 'z')
        {
            return c - 'a' + 26;
        }

        if (c is >= '0' and <= '9')
        {
            return c - '0' + 52;
        }

        if (c == '+')
        {
            return 62;
        }

        if (c == '/')
        {
            return 63;
        }

        return -1;
    }
}
