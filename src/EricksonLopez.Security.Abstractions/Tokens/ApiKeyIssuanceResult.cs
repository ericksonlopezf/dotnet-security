// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System.Diagnostics;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Represents the result of issuing a new API key.
/// </summary>
/// <remarks>
/// Contains the persisted <see cref="ApiKey"/> descriptor (with hashed secret)
/// and the single-use plaintext secret string that must be returned once to the caller.
/// </remarks>
/// <param name="Key">The persisted API key entity.</param>
/// <param name="PlaintextApiKey">The full plaintext API key string (e.g., "ek_live_9f8a...").</param>
[DebuggerDisplay("ApiKeyIssuanceResult {{ KeyId = {Key.Id}, PlaintextApiKey = [REDACTED] }}")]
public sealed record ApiKeyIssuanceResult(ApiKey Key, string PlaintextApiKey)
{
    /// <summary>
    /// Returns a redacted diagnostic representation that never exposes <see cref="PlaintextApiKey"/>.
    /// </summary>
    /// <returns>A redacted string representation.</returns>
    public override string ToString() =>
        $"ApiKeyIssuanceResult {{ KeyId = {Key?.Id}, PlaintextApiKey = [REDACTED] }}";
}
