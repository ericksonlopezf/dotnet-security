// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.KeyManagement;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using EricksonLopez.Security.Abstractions.KeyManagement;

/// <summary>
/// Provides a thread-safe asymmetric RSA signing key ring provider managing reference-counted <see cref="RSA"/> signing handles per <c>kid</c>,
/// zero-downtime key rotation without native handle leaks or mid-flight use-after-dispose races, public JWKS descriptor export,
/// and deterministic <c>ZeroMemory</c> disposal.
/// </summary>
public sealed class RsaKeyRingProvider : IDisposable
{
    private readonly RsaKeyRing _keyRing;
    private readonly Lock _sync = new();
    private readonly Dictionary<string, LeasedRsaHandle> _signingHandlesByKid = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="RsaKeyRingProvider"/> class wrapping an existing <see cref="RsaKeyRing"/>.
    /// </summary>
    /// <param name="keyRing">The underlying multi-<c>kid</c> RSA key ring.</param>
    /// <exception cref="ArgumentNullException"><paramref name="keyRing"/> is <see langword="null"/>.</exception>
    public RsaKeyRingProvider(RsaKeyRing keyRing)
    {
        _keyRing = keyRing ?? throw new ArgumentNullException(nameof(keyRing));
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RsaKeyRingProvider"/> class from PEM-encoded RSA private key material.
    /// </summary>
    /// <param name="activeKeyId">The active signing key identifier (<c>kid</c>).</param>
    /// <param name="privateKeyPem">The PEM-encoded RSA private key (2048..8192 bits).</param>
    /// <param name="timeProvider">Optional time provider.</param>
    /// <exception cref="ArgumentException"><paramref name="activeKeyId"/> or <paramref name="privateKeyPem"/> is empty, malformed, or outside 2048..8192 bits.</exception>
    public RsaKeyRingProvider(string activeKeyId, ReadOnlySpan<char> privateKeyPem, TimeProvider? timeProvider = null)
        : this(new RsaKeyRing(activeKeyId, privateKeyPem, timeProvider))
    {
    }

    /// <summary>
    /// Gets the active signing key identifier (<c>kid</c>).
    /// </summary>
    public string ActiveKeyId => _keyRing.ActiveKeyId;

    /// <summary>
    /// Gets the underlying <see cref="IRsaKeyRing"/>.
    /// </summary>
    public IRsaKeyRing KeyRing => _keyRing;

    internal int CachedSigningHandleCount => _signingHandlesByKid.Count;

    /// <summary>
    /// Obtains the cached <see cref="RSA"/> signing instance and <c>kid</c> for the active key without allocating duplicate native handles per token.
    /// For concurrent signing under rotation, prefer <see cref="SignDataSha256"/> or <see cref="SignDataWithActiveKeySha256"/>.
    /// </summary>
    /// <returns>A tuple of active <c>KeyId</c> and reusable <see cref="RSA"/> handle owned by this provider.</returns>
    /// <exception cref="ObjectDisposedException">This provider has been disposed.</exception>
    public (string KeyId, RSA Rsa) GetActiveSigningKey()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var (kid, lease) = GetOrCreateActiveHandleUnderLock();
            return (kid, lease.Handle);
        }
    }

    /// <summary>
    /// Returns all currently valid public RSA verification key descriptors (active + non-expired overlap keys).
    /// </summary>
    /// <returns>A read-only list of <see cref="RsaPublicKeyDescriptor"/> entries.</returns>
    /// <exception cref="ObjectDisposedException">The underlying key ring has been disposed.</exception>
    public IReadOnlyList<RsaPublicKeyDescriptor> GetValidationKeys() => _keyRing.GetValidationKeys();

    /// <summary>
    /// Signs <paramref name="data"/> using RSASSA-PKCS1-v1_5 SHA-256 while holding a reference-counted lease on the active native <see cref="RSA"/> handle.
    /// </summary>
    /// <param name="data">The payload bytes to sign.</param>
    /// <returns>The RSA-SHA256 signature bytes.</returns>
    /// <exception cref="ObjectDisposedException">This provider has been disposed.</exception>
    public byte[] SignDataSha256(ReadOnlySpan<byte> data) =>
        SignDataWithActiveKeySha256(data).Signature;

    /// <summary>
    /// Signs <paramref name="data"/> with SHA-256 while holding a reference-counted lease on the active <see cref="RSA"/> handle,
    /// returning both the signing <c>KeyId</c> and signature atomically so concurrent rotations cannot dispose the handle mid-operation.
    /// </summary>
    /// <param name="data">The payload bytes to sign.</param>
    /// <param name="padding">Optional RSA signature padding (defaults to <see cref="RSASignaturePadding.Pkcs1"/>).</param>
    /// <returns>The active <c>KeyId</c> that produced the signature and the resulting signature bytes.</returns>
    /// <exception cref="ObjectDisposedException">This provider has been disposed.</exception>
    public (string KeyId, byte[] Signature) SignDataWithActiveKeySha256(
        ReadOnlySpan<byte> data,
        RSASignaturePadding? padding = null)
    {
        string kid;
        LeasedRsaHandle lease;

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            (kid, lease) = GetOrCreateActiveHandleUnderLock();
            lease.AcquireLeaseUnderLock();
        }

        try
        {
            byte[] sig = lease.Handle.SignData(data, HashAlgorithmName.SHA256, padding ?? RSASignaturePadding.Pkcs1);
            return (kid, sig);
        }
        finally
        {
            ReleaseHandleLease(lease);
        }
    }

    /// <summary>
    /// Rotates the active signing key to <paramref name="newKeyId"/>, retires and deterministically disposes the superseded private
    /// <see cref="RSA"/> signing handle once any in-flight signers complete, and retains the previous public key for <paramref name="previousKeyOverlapWindow"/>.
    /// </summary>
    /// <param name="newKeyId">The new active <c>kid</c>.</param>
    /// <param name="fullParameters">The full 2048..8192-bit RSA parameters.</param>
    /// <param name="previousKeyOverlapWindow">Optional overlap verification window (defaults to 24 hours).</param>
    /// <returns>The public key descriptor of the newly activated key.</returns>
    /// <exception cref="ObjectDisposedException">This provider has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="newKeyId"/> is null or whitespace, or <paramref name="fullParameters"/> is invalid or outside 2048..8192 bits.</exception>
    public RsaPublicKeyDescriptor RotateSigningKey(
        string newKeyId,
        RSAParameters fullParameters,
        TimeSpan? previousKeyOverlapWindow = null)
    {
        LeasedRsaHandle? retiringPrevious = null;

        RsaPublicKeyDescriptor descriptor;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            string previousKid = _keyRing.ActiveKeyId;
            descriptor = _keyRing.RegisterRotatedKey(newKeyId, fullParameters, previousKeyOverlapWindow);

            if (_signingHandlesByKid.Remove(previousKid, out retiringPrevious))
            {
                retiringPrevious.MarkRetiredUnderLock(out bool disposeNow);
                if (!disposeNow)
                {
                    retiringPrevious = null;
                }
            }
        }

        retiringPrevious?.Dispose();
        return descriptor;
    }

    /// <summary>
    /// Retires all cached <see cref="RSA"/> signing handles (disposing unleased handles immediately and deferring
    /// active leased handles until in-flight operations complete) and disposes the underlying <see cref="RsaKeyRing"/>.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        List<LeasedRsaHandle>? readyToDispose = null;

        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            readyToDispose = new List<LeasedRsaHandle>(_signingHandlesByKid.Count);
            foreach (var lease in _signingHandlesByKid.Values)
            {
                lease.MarkRetiredUnderLock(out bool disposeNow);
                if (disposeNow)
                {
                    readyToDispose.Add(lease);
                }
            }

            _signingHandlesByKid.Clear();
            _keyRing.Dispose();
        }

        for (int i = 0; i < readyToDispose.Count; i++)
        {
            readyToDispose[i].Dispose();
        }
    }

    private (string Kid, LeasedRsaHandle Lease) GetOrCreateActiveHandleUnderLock()
    {
        var currentKid = _keyRing.ActiveKeyId;
        if (_signingHandlesByKid.TryGetValue(currentKid, out var cachedLease))
        {
            return (currentKid, cachedLease);
        }

        var (kid, parameters) = _keyRing.ExportActiveSigningParameters();
        var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(parameters);
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
        // Stryker disable all : Defense-in-depth wiping of ephemeral local buffer
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
            CryptographicOperations.ZeroMemory(parameters.P);
            CryptographicOperations.ZeroMemory(parameters.Q);
            CryptographicOperations.ZeroMemory(parameters.DP);
            CryptographicOperations.ZeroMemory(parameters.DQ);
            CryptographicOperations.ZeroMemory(parameters.InverseQ);
        }
        // Stryker restore all

        var created = new LeasedRsaHandle(rsa);
        _signingHandlesByKid[kid] = created;
        return (kid, created);
    }

    private void ReleaseHandleLease(LeasedRsaHandle lease)
    {
        bool shouldDispose;
        lock (_sync)
        {
            lease.ReleaseLeaseUnderLock(out shouldDispose);
        }

        if (shouldDispose)
        {
            lease.Dispose();
        }
    }

    private sealed class LeasedRsaHandle : IDisposable
    {
        public RSA Handle { get; }
        private int _activeLeases;
        private bool _retired;

        public LeasedRsaHandle(RSA handle)
        {
            Handle = handle;
        }

        public void AcquireLeaseUnderLock()
        {
            _activeLeases++;
        }

        public void ReleaseLeaseUnderLock(out bool disposeNow)
        {
            _activeLeases--;
            disposeNow = _retired && _activeLeases == 0;
        }

        public void MarkRetiredUnderLock(out bool disposeNow)
        {
            _retired = true;
            disposeNow = _activeLeases == 0;
        }

        public void Dispose()
        {
            Handle.Dispose();
        }
    }
}
