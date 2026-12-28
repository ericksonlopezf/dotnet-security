// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Secrets;

using System;
using System.Threading;
using System.Threading.Tasks;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;
using EricksonLopez.Security.Abstractions.Secrets;

/// <summary>
/// Resolves secrets across multiple backend providers based on URI scheme prefixes,
/// enforcing fail-closed rejection of inline <c>raw:</c> secrets unless explicitly opted-in.
/// </summary>
/// <remarks>
/// Supports the following URI scheme prefixes:
/// <list type="bullet">
///   <item><c>env:VARIABLE_NAME</c> (retrieves from environment variables)</item>
///   <item><c>store:SECRET_NAME</c> (retrieves from registered <see cref="ISecretStore"/>)</item>
///   <item><c>raw:PLAINTEXT_VALUE</c> (returns raw value directly ONLY when <see cref="AllowRawSecrets"/> is <see langword="true"/>)</item>
/// </list>
/// </remarks>
public sealed class CompositeSecretResolver : ISecretResolver
{
    private readonly ISecretStore _secretStore;
    private readonly EnvironmentSecretStore _envStore;
    private readonly bool _allowRawSecrets;

    /// <summary>
    /// Gets a value indicating whether inline <c>raw:</c> secret references are permitted.
    /// Defaults to <see langword="false"/> (fail-closed in production).
    /// </summary>
    public bool AllowRawSecrets => _allowRawSecrets;

    /// <summary>
    /// Initializes a new instance of the <see cref="CompositeSecretResolver"/> class.
    /// </summary>
    /// <param name="secretStore">The default secret store.</param>
    /// <param name="envStore">The optional environment secret store.</param>
    /// <param name="allowRawSecrets">
    /// When <see langword="true"/>, permits <c>raw:</c> inline secret references for local development/testing.
    /// Defaults to <see langword="false"/> (fail-closed).
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="secretStore"/> is <see langword="null"/>.</exception>
    public CompositeSecretResolver(
        ISecretStore secretStore,
        EnvironmentSecretStore? envStore = null,
        bool allowRawSecrets = false)
    {
        _secretStore = secretStore ?? throw new ArgumentNullException(nameof(secretStore));
        _envStore = envStore ?? new EnvironmentSecretStore();
        _allowRawSecrets = allowRawSecrets;
    }

    /// <inheritdoc />
    public async ValueTask<Result<Redacted<string>>> ResolveAsync(string secretReference, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(secretReference))
        {
            return SecurityError.SecretNotFound("Empty secret reference.");
        }

        ReadOnlySpan<char> leadingTrimmed = secretReference.AsSpan().TrimStart();

        // Scheme 1: raw:value (preserve any intentional trailing characters in raw secret payload)
        if (leadingTrimmed.StartsWith("raw:", StringComparison.OrdinalIgnoreCase))
        {
            if (!_allowRawSecrets)
            {
                return SecurityError.SecurityPolicyViolation(
                    "SecretResolver.RawSecretsDisabled",
                    "Inline 'raw:' secret references are disabled by security policy.");
            }

            return new Redacted<string>(leadingTrimmed[4..].ToString());
        }

        var trimmed = secretReference.Trim();

        // Scheme 2: env:VAR_NAME
        if (trimmed.StartsWith("env:", StringComparison.OrdinalIgnoreCase))
        {
            return await _envStore.GetSecretAsync(trimmed[4..], cancellationToken).ConfigureAwait(false);
        }

        // Scheme 3: store:SECRET_NAME
        if (trimmed.StartsWith("store:", StringComparison.OrdinalIgnoreCase))
        {
            return await _secretStore.GetSecretAsync(trimmed[6..], cancellationToken).ConfigureAwait(false);
        }

        // Reject unrecognized <scheme>: prefixes without echoing any potentially sensitive payload after ':'
        int colonIndex = trimmed.IndexOf(':');
        if (colonIndex >= 0)
        {
            string scheme = colonIndex == 0 ? "<empty>" : trimmed[..colonIndex];
            return SecurityError.SecurityPolicyViolation(
                "SecretResolver.UnsupportedScheme",
                $"Unsupported secret reference scheme '{scheme}'. Use 'store:' or 'env:'.");
        }

        // Default fallback to registered secret store for plain secret names
        return await _secretStore.GetSecretAsync(trimmed, cancellationToken).ConfigureAwait(false);
    }
}
