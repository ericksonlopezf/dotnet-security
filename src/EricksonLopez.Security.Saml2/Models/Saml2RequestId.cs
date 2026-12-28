// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Models;

using System;
using System.Security.Cryptography;

/// <summary>
/// Represents a strongly typed SAML 2.0 request identifier conforming to the XML <c>NCName</c> specification.
/// </summary>
/// <remarks>
/// Because this is a value type, <see langword="default"/>(<see cref="Saml2RequestId"/>) has a <see langword="null"/>
/// <see cref="Value"/> property. Always construct valid instances using <see cref="Saml2RequestId(string)"/> or <see cref="Create"/>.
/// </remarks>
public readonly record struct Saml2RequestId
{
    /// <summary>
    /// Gets the string representation of the request ID.
    /// </summary>
    public string Value { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="Saml2RequestId"/> struct.
    /// </summary>
    /// <param name="value">The SAML 2.0 request ID string (must be a valid XML <c>NCName</c>).</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="value"/> is null, whitespace, or not a valid XML <c>NCName</c>.</exception>
    public Saml2RequestId(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (!IsValidXmlNcName(value))
        {
            throw new ArgumentException("SAML 2.0 request ID must be a valid XML NCName starting with a letter or underscore.", nameof(value));
        }

        Value = value;
    }

    /// <summary>
    /// Generates a new cryptographically random 128-bit SAML 2.0 request identifier prefixed with <c>_</c>.
    /// </summary>
    /// <returns>A new <see cref="Saml2RequestId"/> instance backed by <see cref="RandomNumberGenerator"/>.</returns>
    public static Saml2RequestId Create()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        return new Saml2RequestId("_" + Convert.ToHexString(bytes).ToLowerInvariant());
    }

    /// <summary>
    /// Converts a <see cref="Saml2RequestId"/> to its underlying string value.
    /// </summary>
    /// <param name="id">The request identifier to convert.</param>
    /// <returns>The underlying <c>NCName</c> string value of <paramref name="id"/>.</returns>
    public static implicit operator string(Saml2RequestId id) => id.Value;

    /// <summary>
    /// Converts a string to a validated <see cref="Saml2RequestId"/>.
    /// </summary>
    /// <param name="value">The string representation of the request identifier (must be a valid XML <c>NCName</c>).</param>
    /// <returns>A validated <see cref="Saml2RequestId"/> wrapping <paramref name="value"/>.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="value"/> is <see langword="null"/>, empty, whitespace, or not a valid XML <c>NCName</c>.
    /// </exception>
    public static implicit operator Saml2RequestId(string value) => new(value);

    /// <inheritdoc />
    public override string ToString() => Value;

    internal static bool IsValidXmlNcName(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 256)
        {
            return false;
        }

        char first = value[0];
        if (!char.IsLetter(first) && first != '_')
        {
            return false;
        }

        for (int i = 1; i < value.Length; i++)
        {
            char c = value[i];
            if (!char.IsLetterOrDigit(c) && c != '.' && c != '-' && c != '_')
            {
                return false;
            }
        }

        return true;
    }
}
