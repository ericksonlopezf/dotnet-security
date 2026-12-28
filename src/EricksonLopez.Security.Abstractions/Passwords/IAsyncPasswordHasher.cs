// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Passwords;

using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Defines asynchronous password hashing and constant-time verification operations for concurrency-bounded memory-hard KDF engines.
/// </summary>
public interface IAsyncPasswordHasher : IPasswordHasher
{
    /// <summary>
    /// Asynchronously computes a cryptographically salted password hash while respecting bounded concurrency gates.
    /// </summary>
    /// <param name="password">The plaintext password to hash.</param>
    /// <param name="ct">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the encoded password hash string.
    /// </returns>
    ValueTask<string> HashPasswordAsync(string password, CancellationToken ct = default);

    /// <summary>
    /// Asynchronously verifies a plaintext password against a stored password hash while respecting bounded concurrency gates.
    /// </summary>
    /// <param name="password">The candidate plaintext password.</param>
    /// <param name="hashedPassword">The stored password hash string.</param>
    /// <param name="ct">A token to monitor for cancellation requests.</param>
    /// <returns>
    /// A <see cref="ValueTask{TResult}"/> representing the asynchronous (or synchronously completed) operation.
    /// The result contains the <see cref="PasswordVerificationResult"/>.
    /// </returns>
    ValueTask<PasswordVerificationResult> VerifyPasswordAsync(
        string password,
        string hashedPassword,
        CancellationToken ct = default);
}
