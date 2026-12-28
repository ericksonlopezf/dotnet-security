// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using EricksonLopez.Security.Abstractions.KeyManagement;

/// <summary>
/// Provides a thread-safe, pure in-memory multi-<c>kid</c> RSA key ring for asymmetric signing (RS256/PS256),
/// zero-downtime key rotation with bounded overlap verification windows, JWKS Base64Url public parameter export,
/// modulus upper-bound DoS protection, and deterministic <c>ZeroMemory</c> wiping of superseded private parameters.
/// </summary>
public sealed class RsaKeyRing : IRsaKeyRing
{
    private const int MinimumRsaKeySizeBits = 2048;
    private const int MaximumRsaKeySizeBits = 8192;
    private const int DefaultOverlapHours = 24;

    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, RsaPublicKeyDescriptor> _publicValidationRing = new(StringComparer.Ordinal);

    private string _activeKeyId;
    private RSAParameters _activeParameters;
    private RsaPublicKeyDescriptor _activePublicDescriptor;
    private volatile bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="RsaKeyRing"/> class from an in-memory PEM-encoded RSA private key.
    /// </summary>
    /// <param name="activeKeyId">The non-empty <c>kid</c> identifying the active signing key.</param>
    /// <param name="privateKeyPem">The in-memory PEM-encoded RSA private key (<c>RSA PRIVATE KEY</c> or <c>PRIVATE KEY</c>).</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentException"><paramref name="activeKeyId"/> or <paramref name="privateKeyPem"/> is empty, malformed, or outside 2048..8192 bits.</exception>
    public RsaKeyRing(string activeKeyId, ReadOnlySpan<char> privateKeyPem, TimeProvider? timeProvider = null)
    {
        if (string.IsNullOrWhiteSpace(activeKeyId))
        {
            throw new ArgumentException("Active key identifier cannot be null or whitespace.", nameof(activeKeyId));
        }

        if (privateKeyPem.Trim().IsEmpty)
        {
            throw new ArgumentException("RSA private key PEM material cannot be empty.", nameof(privateKeyPem));
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _activeKeyId = activeKeyId.Trim();

        using var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(privateKeyPem);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Provided PEM does not contain a valid RSA private key.", nameof(privateKeyPem), ex);
        }

        if (rsa.KeySize is < MinimumRsaKeySizeBits or > MaximumRsaKeySizeBits)
        {
            throw new ArgumentException(
                $"RSA signing keys must be between {MinimumRsaKeySizeBits} and {MaximumRsaKeySizeBits} bits. Received {rsa.KeySize} bits.",
                nameof(privateKeyPem));
        }

        RSAParameters fullParams;
        try
        {
            fullParams = rsa.ExportParameters(includePrivateParameters: true);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("Provided PEM does not include private RSA signing parameters.", nameof(privateKeyPem), ex);
        }

        _activeParameters = fullParams;
        _activePublicDescriptor = BuildPublicDescriptor(_activeKeyId, fullParams.Modulus!, fullParams.Exponent!, _timeProvider.GetUtcNow(), null);
        _publicValidationRing[_activeKeyId] = _activePublicDescriptor;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RsaKeyRing"/> class from in-memory <see cref="RSAParameters"/>.
    /// </summary>
    /// <param name="activeKeyId">The non-empty <c>kid</c> identifying the active signing key.</param>
    /// <param name="activeParameters">The private and public RSA parameters (2048..8192-bit modulus).</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <exception cref="ArgumentException">Key identifier is empty, private parameters are missing, or modulus is outside 2048..8192 bits.</exception>
    public RsaKeyRing(string activeKeyId, RSAParameters activeParameters, TimeProvider? timeProvider = null)
    {
        if (string.IsNullOrWhiteSpace(activeKeyId))
        {
            throw new ArgumentException("Active key identifier cannot be null or whitespace.", nameof(activeKeyId));
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _activeKeyId = activeKeyId.Trim();

        var cloned = ValidateAndClonePrivateParameters(activeParameters);
        _activeParameters = cloned;
        _activePublicDescriptor = BuildPublicDescriptor(_activeKeyId, cloned.Modulus!, cloned.Exponent!, _timeProvider.GetUtcNow(), null);
        _publicValidationRing[_activeKeyId] = _activePublicDescriptor;
    }

    /// <summary>
    /// Generates a new pure in-memory CSPRNG RSA key ring without reading or writing PEM files on disk.
    /// </summary>
    /// <param name="activeKeyId">The non-empty <c>kid</c> for the generated key.</param>
    /// <param name="keySizeInBits">The RSA modulus size in bits (2048..8192, default 2048).</param>
    /// <param name="timeProvider">Optional time provider (defaults to <see cref="TimeProvider.System"/>).</param>
    /// <returns>A newly initialized <see cref="RsaKeyRing"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="activeKeyId"/> is null or whitespace.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="keySizeInBits"/> is outside <c>[2048..8192]</c>.</exception>
    public static RsaKeyRing CreateEphemeral(
        string activeKeyId = "rsa-ephemeral-v1",
        int keySizeInBits = MinimumRsaKeySizeBits,
        TimeProvider? timeProvider = null)
    {
        if (string.IsNullOrWhiteSpace(activeKeyId))
        {
            throw new ArgumentException("Active key identifier cannot be null or whitespace.", nameof(activeKeyId));
        }

        if (keySizeInBits is < MinimumRsaKeySizeBits or > MaximumRsaKeySizeBits)
        {
            throw new ArgumentOutOfRangeException(
                nameof(keySizeInBits),
                keySizeInBits,
                $"RSA key size must be between {MinimumRsaKeySizeBits} and {MaximumRsaKeySizeBits} bits.");
        }

        using var rsa = RSA.Create(keySizeInBits);
        var exported = rsa.ExportParameters(includePrivateParameters: true);
        try
        {
            return new RsaKeyRing(activeKeyId, exported, timeProvider);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(exported.D);
            CryptographicOperations.ZeroMemory(exported.P);
            CryptographicOperations.ZeroMemory(exported.Q);
            CryptographicOperations.ZeroMemory(exported.DP);
            CryptographicOperations.ZeroMemory(exported.DQ);
            CryptographicOperations.ZeroMemory(exported.InverseQ);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public string ActiveKeyId
    {
        get
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _activeKeyId;
            }
        }
    }

    /// <summary>
    /// Gets a value indicating whether this instance has been disposed.
    /// </summary>
    public bool IsDisposed => _disposed;

    internal int ValidationKeyCount => _publicValidationRing.Count;

    /// <inheritdoc />
    public (string KeyId, RSAParameters Parameters) ExportActiveSigningParameters()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return (_activeKeyId, CloneFullParameters(_activeParameters));
        }
    }

    /// <inheritdoc />
    public RsaPublicKeyDescriptor ExportActivePublicKey()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _activePublicDescriptor;
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<RsaPublicKeyDescriptor> GetValidationKeys()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var now = _timeProvider.GetUtcNow();
        PruneExpiredValidationKeys(now);

        return _publicValidationRing.Values
            .Where(d => !d.ExpiresAtUtc.HasValue || d.ExpiresAtUtc.Value > now)
            .OrderByDescending(d => d.RegisteredAtUtc)
            .ToArray();
    }

    /// <inheritdoc />
    public byte[] SignDataSha256(ReadOnlySpan<byte> data, RSASignaturePadding? padding = null)
    {
        RSAParameters snapshot;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            snapshot = CloneFullParameters(_activeParameters);
        }

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(snapshot);
            return rsa.SignData(data, HashAlgorithmName.SHA256, padding ?? RSASignaturePadding.Pkcs1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(snapshot.D);
            CryptographicOperations.ZeroMemory(snapshot.P);
            CryptographicOperations.ZeroMemory(snapshot.Q);
            CryptographicOperations.ZeroMemory(snapshot.DP);
            CryptographicOperations.ZeroMemory(snapshot.DQ);
            CryptographicOperations.ZeroMemory(snapshot.InverseQ);
        }
    }

    /// <inheritdoc />
    public bool VerifyDataSha256(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        string? keyId = null,
        RSASignaturePadding? padding = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (signature.IsEmpty)
        {
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        var effectivePadding = padding ?? RSASignaturePadding.Pkcs1;

        if (!string.IsNullOrWhiteSpace(keyId))
        {
            var trimmedKid = keyId.Trim();
            if (!_publicValidationRing.TryGetValue(trimmedKid, out var descriptor) ||
                (descriptor.ExpiresAtUtc.HasValue && descriptor.ExpiresAtUtc.Value <= now))
            {
                return false;
            }

            using var rsa = RSA.Create();
            rsa.ImportParameters(descriptor.ToRsaParameters());
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, effectivePadding);
        }

        foreach (var descriptor in GetValidationKeys())
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(descriptor.ToRsaParameters());
            if (rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, effectivePadding))
            {
                return true;
            }
        }

        return false;
    }

    /// <inheritdoc />
    public RsaPublicKeyDescriptor GenerateAndActivateKey(
        string newKeyId,
        int keySizeInBits = MinimumRsaKeySizeBits,
        TimeSpan? previousKeyOverlapWindow = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(newKeyId))
        {
            throw new ArgumentException("New key identifier cannot be null or whitespace.", nameof(newKeyId));
        }

        if (keySizeInBits is < MinimumRsaKeySizeBits or > MaximumRsaKeySizeBits)
        {
            throw new ArgumentOutOfRangeException(
                nameof(keySizeInBits),
                keySizeInBits,
                $"RSA key size must be between {MinimumRsaKeySizeBits} and {MaximumRsaKeySizeBits} bits.");
        }

        using var rsa = RSA.Create(keySizeInBits);
        var exported = rsa.ExportParameters(includePrivateParameters: true);
        try
        {
            return RegisterRotatedKey(newKeyId, exported, previousKeyOverlapWindow);
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(exported.D);
            CryptographicOperations.ZeroMemory(exported.P);
            CryptographicOperations.ZeroMemory(exported.Q);
            CryptographicOperations.ZeroMemory(exported.DP);
            CryptographicOperations.ZeroMemory(exported.DQ);
            CryptographicOperations.ZeroMemory(exported.InverseQ);
        }
        // Stryker restore all
    }

    /// <inheritdoc />
    public RsaPublicKeyDescriptor RegisterRotatedKey(
        string newKeyId,
        RSAParameters fullParameters,
        TimeSpan? previousKeyOverlapWindow = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(newKeyId))
        {
            throw new ArgumentException("New key identifier cannot be null or whitespace.", nameof(newKeyId));
        }

        var trimmedKid = newKeyId.Trim();
        var clonedNew = ValidateAndClonePrivateParameters(fullParameters);
        var now = _timeProvider.GetUtcNow();
        var newDescriptor = BuildPublicDescriptor(trimmedKid, clonedNew.Modulus!, clonedNew.Exponent!, now, null);
        var overlap = previousKeyOverlapWindow ?? TimeSpan.FromHours(DefaultOverlapHours);

        lock (_sync)
        {
            if (_disposed)
            {
                // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
                CryptographicOperations.ZeroMemory(clonedNew.D);
                CryptographicOperations.ZeroMemory(clonedNew.P);
                CryptographicOperations.ZeroMemory(clonedNew.Q);
                CryptographicOperations.ZeroMemory(clonedNew.DP);
                CryptographicOperations.ZeroMemory(clonedNew.DQ);
                CryptographicOperations.ZeroMemory(clonedNew.InverseQ);
                // Stryker restore all
                throw new ObjectDisposedException(nameof(RsaKeyRing));
            }

            var previousKid = _activeKeyId;
            var previousDescriptor = _activePublicDescriptor;
            var oldPrivate = _activeParameters;

            if (!string.Equals(previousKid, trimmedKid, StringComparison.Ordinal))
            {
                if (overlap <= TimeSpan.Zero)
                {
                    _publicValidationRing.TryRemove(previousKid, out _);
                }
                else
                {
                    _publicValidationRing[previousKid] = previousDescriptor with { ExpiresAtUtc = now.Add(overlap) };
                }
            }

            _publicValidationRing[trimmedKid] = newDescriptor;
            _activePublicDescriptor = newDescriptor;
            _activeParameters = clonedNew;
            _activeKeyId = trimmedKid;

            CryptographicOperations.ZeroMemory(oldPrivate.D);
            CryptographicOperations.ZeroMemory(oldPrivate.P);
            CryptographicOperations.ZeroMemory(oldPrivate.Q);
            CryptographicOperations.ZeroMemory(oldPrivate.DP);
            CryptographicOperations.ZeroMemory(oldPrivate.DQ);
            CryptographicOperations.ZeroMemory(oldPrivate.InverseQ);
        }

        return newDescriptor;
    }

    /// <inheritdoc />
    public RsaPublicKeyDescriptor RegisterPublicValidationKeyPem(
        string keyId,
        ReadOnlySpan<char> publicKeyPem,
        DateTimeOffset? expiresAtUtc = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(keyId))
        {
            throw new ArgumentException("Validation key identifier cannot be null or whitespace.", nameof(keyId));
        }

        if (publicKeyPem.Trim().IsEmpty)
        {
            throw new ArgumentException("Public key PEM cannot be empty.", nameof(publicKeyPem));
        }

        var trimmedKid = keyId.Trim();
        lock (_sync)
        {
            if (string.Equals(trimmedKid, _activeKeyId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Cannot overwrite active signing key '{trimmedKid}' with a public-only key.");
            }
        }

        using var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(publicKeyPem);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Provided PEM does not contain a valid RSA public key.", nameof(publicKeyPem), ex);
        }

        if (rsa.KeySize is < MinimumRsaKeySizeBits or > MaximumRsaKeySizeBits)
        {
            throw new ArgumentException(
                $"RSA validation keys must be between {MinimumRsaKeySizeBits} and {MaximumRsaKeySizeBits} bits. Received {rsa.KeySize} bits.",
                nameof(publicKeyPem));
        }

        var pubParams = rsa.ExportParameters(includePrivateParameters: false);
        var descriptor = BuildPublicDescriptor(trimmedKid, pubParams.Modulus!, pubParams.Exponent!, _timeProvider.GetUtcNow(), expiresAtUtc);
        _publicValidationRing[trimmedKid] = descriptor;
        return descriptor;
    }

    /// <inheritdoc />
    public bool RemoveValidationKey(string keyId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(keyId))
        {
            return false;
        }

        var trimmed = keyId.Trim();
        lock (_sync)
        {
            if (string.Equals(trimmed, _activeKeyId, StringComparison.Ordinal))
            {
                return false;
            }

            return _publicValidationRing.TryRemove(trimmed, out _);
        }
    }

    /// <summary>
    /// Scrubs all active private RSA key parameters (<c>D</c>, <c>P</c>, <c>Q</c>, <c>DP</c>, <c>DQ</c>, <c>InverseQ</c>)
    /// from memory, clears the public validation key ring, and marks this key ring as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent. Subsequent signing, verification, or rotation calls
    /// throw <see cref="ObjectDisposedException"/>.
    /// </remarks>
    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            CryptographicOperations.ZeroMemory(_activeParameters.D);
            CryptographicOperations.ZeroMemory(_activeParameters.P);
            CryptographicOperations.ZeroMemory(_activeParameters.Q);
            CryptographicOperations.ZeroMemory(_activeParameters.DP);
            CryptographicOperations.ZeroMemory(_activeParameters.DQ);
            CryptographicOperations.ZeroMemory(_activeParameters.InverseQ);
            _publicValidationRing.Clear();
        }
    }

    private void PruneExpiredValidationKeys(DateTimeOffset now)
    {
        string currentActive;
        lock (_sync)
        {
            currentActive = _activeKeyId;
        }

        foreach (var kvp in _publicValidationRing)
        {
            if (!string.Equals(kvp.Key, currentActive, StringComparison.Ordinal) &&
                kvp.Value.ExpiresAtUtc.HasValue &&
                kvp.Value.ExpiresAtUtc.Value <= now)
            {
                _publicValidationRing.TryRemove(kvp.Key, out _);
            }
        }
    }

    private static RSAParameters ValidateAndClonePrivateParameters(RSAParameters source)
    {
        if (source.D is null || source.Modulus is null || source.Exponent is null)
        {
            throw new ArgumentException("RSAParameters must contain private signing material (Modulus, Exponent, and D).", nameof(source));
        }

        var cloned = CloneFullParameters(source);
        using var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(cloned);
        }
        catch (CryptographicException ex)
        {
            // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(cloned.D);
            CryptographicOperations.ZeroMemory(cloned.P);
            CryptographicOperations.ZeroMemory(cloned.Q);
            CryptographicOperations.ZeroMemory(cloned.DP);
            CryptographicOperations.ZeroMemory(cloned.DQ);
            CryptographicOperations.ZeroMemory(cloned.InverseQ);
            // Stryker restore all
            throw new ArgumentException("Provided RSAParameters are cryptographically invalid.", nameof(source), ex);
        }

        if (rsa.KeySize is < MinimumRsaKeySizeBits or > MaximumRsaKeySizeBits)
        {
            // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
            CryptographicOperations.ZeroMemory(cloned.D);
            CryptographicOperations.ZeroMemory(cloned.P);
            CryptographicOperations.ZeroMemory(cloned.Q);
            CryptographicOperations.ZeroMemory(cloned.DP);
            CryptographicOperations.ZeroMemory(cloned.DQ);
            CryptographicOperations.ZeroMemory(cloned.InverseQ);
            // Stryker restore all
            throw new ArgumentException(
                $"RSA signing keys must be between {MinimumRsaKeySizeBits} and {MaximumRsaKeySizeBits} bits. Received {rsa.KeySize} bits.",
                nameof(source));
        }

        return cloned;
    }

    private static RSAParameters CloneFullParameters(RSAParameters src) => new()
    {
        Modulus = CloneBuffer(src.Modulus),
        Exponent = CloneBuffer(src.Exponent),
        D = CloneBuffer(src.D),
        P = CloneBuffer(src.P),
        Q = CloneBuffer(src.Q),
        DP = CloneBuffer(src.DP),
        DQ = CloneBuffer(src.DQ),
        InverseQ = CloneBuffer(src.InverseQ)
    };

    private static byte[]? CloneBuffer(byte[]? buffer) =>
        buffer is null ? null : (byte[])buffer.Clone();

    private static RsaPublicKeyDescriptor BuildPublicDescriptor(
        string keyId,
        byte[] modulus,
        byte[] exponent,
        DateTimeOffset registeredAtUtc,
        DateTimeOffset? expiresAtUtc)
    {
        var modCopy = (byte[])modulus.Clone();
        var expCopy = (byte[])exponent.Clone();
        return new RsaPublicKeyDescriptor(
            keyId: keyId,
            modulus: modCopy,
            exponent: expCopy,
            modulusBase64Url: Base64UrlEncode(modCopy),
            exponentBase64Url: Base64UrlEncode(expCopy),
            registeredAtUtc: registeredAtUtc,
            expiresAtUtc: expiresAtUtc);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
