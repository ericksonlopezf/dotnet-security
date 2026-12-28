// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.KeyManagement;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Defines a provider for envelope Key Encryption Key (KEK) wrapping and unwrapping operations
/// backed by a Cloud KMS, HSM, or local AEAD root key with optional Authenticated Associated Data (AAD) binding.
/// </summary>
public interface IKmsKeyWrappingProvider
{
    /// <summary>
    /// Encrypts (wraps) raw Data Encryption Key (DEK) or PKCS#8 asymmetric private key material under the configured KEK.
    /// </summary>
    /// <param name="plaintextKey">The raw key material to wrap. Must not be empty.</param>
    /// <param name="associatedData">Optional authenticated associated data (for example, key identifier or tenant binding) bound to the wrapped key.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{T}"/> with the opaque wrapped key ciphertext bytes on success, or a typed security error.
    /// </returns>
    ValueTask<Result<byte[]>> WrapKeyAsync(
        ReadOnlyMemory<byte> plaintextKey,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts (unwraps) previously wrapped key material into a deterministic memory-scrubbing <see cref="ISecretBuffer"/>.
    /// </summary>
    /// <param name="wrappedKey">The wrapped key ciphertext bytes produced by <see cref="WrapKeyAsync"/>.</param>
    /// <param name="associatedData">Optional authenticated associated data that must match the AAD used when wrapping.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains a <see cref="Result{T}"/> with a disposable <see cref="ISecretBuffer"/> whose memory is zeroed on disposal, or a typed security error.
    /// </returns>
    ValueTask<Result<ISecretBuffer>> UnwrapKeyAsync(
        ReadOnlyMemory<byte> wrappedKey,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default);
}
