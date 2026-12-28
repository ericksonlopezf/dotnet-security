// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Memory;

using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Cryptography;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;

/// <summary>
/// Encapsulates an encrypted secret payload held in memory at rest, supporting deferred,
/// on-demand unprotection via an injected or provided <see cref="ISecretProtector"/>
/// and deterministic zeroization of its ciphertext buffer upon disposal.
/// </summary>
[DebuggerDisplay("[PROTECTED SECRET: {KeyId}:{KeyVersion}]")]
public sealed class ProtectedSecret : IDisposable
{
    private readonly byte[] _encryptedPayload;
    private int _disposed;

    /// <summary>
    /// Gets the key identifier that encrypted this secret.
    /// </summary>
    public KeyIdentifier KeyId { get; }

    /// <summary>
    /// Gets the version of the key that encrypted this secret.
    /// </summary>
    public KeyVersion KeyVersion { get; }

    /// <summary>
    /// Gets a value indicating whether this instance has been disposed.
    /// </summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>
    /// Gets the encrypted envelope payload bytes.
    /// </summary>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    public ReadOnlyMemory<byte> ProtectedBytes
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _encryptedPayload;
        }
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="ProtectedSecret"/> class, cloning the encrypted payload into an owned buffer.
    /// </summary>
    /// <param name="keyId">The key identifier.</param>
    /// <param name="keyVersion">The key version.</param>
    /// <param name="protectedBytes">The encrypted envelope payload bytes.</param>
    public ProtectedSecret(KeyIdentifier keyId, KeyVersion keyVersion, ReadOnlyMemory<byte> protectedBytes)
    {
        KeyId = keyId;
        KeyVersion = keyVersion;
        _encryptedPayload = protectedBytes.ToArray();
    }

    /// <summary>
    /// Asynchronously unprotects and decrypts this secret using the specified secret protector.
    /// </summary>
    /// <param name="protector">The secret protector service.</param>
    /// <param name="expectedAssociatedData">The optional authenticated associated data.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{T}"/> with the decrypted plaintext byte array on success,
    /// or a typed security <see cref="Error"/> on failure.
    /// </returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="protector"/> is <see langword="null"/>.</exception>
    public ValueTask<Result<byte[]>> UnprotectAsync(
        ISecretProtector protector,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(protector);
        return protector.UnprotectAsync(_encryptedPayload, expectedAssociatedData, cancellationToken);
    }

    /// <summary>
    /// Asynchronously unprotects and decrypts this secret directly into a scrubbed <see cref="ISecretBuffer"/>.
    /// </summary>
    /// <param name="protector">The secret protector service.</param>
    /// <param name="expectedAssociatedData">The optional authenticated associated data.</param>
    /// <param name="cancellationToken">A token that can be used to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{T}"/> with the decrypted <see cref="ISecretBuffer"/> on success,
    /// or a typed security <see cref="Error"/> on failure.
    /// </returns>
    /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="protector"/> is <see langword="null"/>.</exception>
    public ValueTask<Result<ISecretBuffer>> UnprotectToSecretBufferAsync(
        ISecretProtector protector,
        AuthenticatedContext expectedAssociatedData = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(protector);
        return protector.UnprotectToSecretBufferAsync(_encryptedPayload, expectedAssociatedData, cancellationToken);
    }

    /// <summary>
    /// Scrubs the in-memory encrypted payload buffer and marks this instance as disposed.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_encryptedPayload);
    }

    /// <inheritdoc />
    public override string ToString() => "[REDACTED PROTECTED SECRET]";
}
