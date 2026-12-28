// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System;

/// <summary>
/// Represents the exception thrown when the distributed token revocation store is unreachable, signaling authentication
/// and authorization middleware to enforce a strict fail-closed HTTP <c>503 Service Unavailable</c> response.
/// </summary>
public sealed class TokenRevocationStoreUnavailableException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TokenRevocationStoreUnavailableException"/> class.
    /// </summary>
    public TokenRevocationStoreUnavailableException()
        : base("The distributed token revocation store is temporarily unavailable (fail-closed security posture enforced).")
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenRevocationStoreUnavailableException"/> class with a custom message.
    /// </summary>
    /// <param name="message">The error message describing the outage.</param>
    public TokenRevocationStoreUnavailableException(string message)
        : base(message)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenRevocationStoreUnavailableException"/> class with a custom message and inner exception.
    /// </summary>
    /// <param name="message">The error message describing the outage.</param>
    /// <param name="innerException">The underlying storage connectivity exception.</param>
    public TokenRevocationStoreUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
