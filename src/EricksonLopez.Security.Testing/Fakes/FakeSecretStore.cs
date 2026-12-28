// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Testing.Fakes;

using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;

/// <summary>
/// Provides an in-memory test double implementation of <see cref="ISecretStore"/> with inspectable state and simulated failure injection.
/// </summary>
/// <remarks>
/// <c>WARNING — TEST DOUBLE ONLY (INV-24):</c> Stores plaintext secrets in unencrypted memory for unit testing only.
/// Never register <see cref="FakeSecretStore"/> in production environments.
/// </remarks>
public sealed class FakeSecretStore : ISecretStore
{
    private readonly ConcurrentDictionary<string, string> _secrets = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets or sets an optional simulated error to return on all operations.
    /// </summary>
    public Error? InjectedError { get; set; }

    /// <summary>
    /// Gets the number of secrets currently stored.
    /// </summary>
    public int Count => _secrets.Count;

    /// <inheritdoc />
    public ValueTask<Result<Redacted<string>>> GetSecretAsync(string secretName, CancellationToken cancellationToken = default)
    {
        if (InjectedError is not null)
        {
            return ValueTask.FromResult<Result<Redacted<string>>>(InjectedError);
        }

        if (string.IsNullOrWhiteSpace(secretName))
        {
            return ValueTask.FromResult<Result<Redacted<string>>>(SecurityError.SecretNotFound("Empty secret name."));
        }

        if (_secrets.TryGetValue(secretName, out var val))
        {
            return ValueTask.FromResult<Result<Redacted<string>>>(new Redacted<string>(val));
        }

        return ValueTask.FromResult<Result<Redacted<string>>>(SecurityError.SecretNotFound(secretName));
    }

    /// <inheritdoc />
    public ValueTask<Result> SetSecretAsync(string secretName, string secretValue, CancellationToken cancellationToken = default)
    {
        if (InjectedError is not null)
        {
            return ValueTask.FromResult<Result>(InjectedError);
        }

        if (string.IsNullOrWhiteSpace(secretName))
        {
            return ValueTask.FromResult<Result>(SecurityError.SecretNotFound("Empty secret name."));
        }

        ArgumentNullException.ThrowIfNull(secretValue);

        _secrets[secretName] = secretValue;
        return ValueTask.FromResult(Result.Success());
    }

    /// <summary>
    /// Resets all stored secrets and clears injected errors.
    /// </summary>
    public void Reset()
    {
        _secrets.Clear();
        InjectedError = null;
    }
}
