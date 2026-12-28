// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Cryptography;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Provides a strongly-typed cryptographic context used as Authenticated Associated Data (AAD)
/// in Authenticated Encryption with Associated Data (AEAD) schemes.
/// </summary>
/// <remarks>
/// <c>default(AuthenticatedContext)</c> represents an empty context identical to <see cref="Empty"/>,
/// with <see cref="IsEmpty"/> returning <see langword="true"/> and <see cref="Span"/> returning <see cref="ReadOnlySpan{T}.Empty"/>.
/// </remarks>
public readonly struct AuthenticatedContext : IEquatable<AuthenticatedContext>
{
    private readonly byte[]? _bytes;

    private AuthenticatedContext(byte[] bytes)
    {
        _bytes = bytes;
    }

    /// <summary>
    /// Gets an empty authenticated context.
    /// </summary>
    public static AuthenticatedContext Empty => default;

    /// <summary>
    /// Creates an authenticated context bound to a specific tenant identifier.
    /// </summary>
    /// <param name="tenantId">The unique identifier of the tenant.</param>
    /// <returns>A strongly-typed authenticated context.</returns>
    /// <exception cref="ArgumentException"><paramref name="tenantId"/> is <see langword="null"/>, whitespace, or contains forbidden delimiter/control characters.</exception>
    public static AuthenticatedContext ForTenant(string tenantId)
    {
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException("Tenant ID cannot be null or whitespace.", nameof(tenantId));
        }

        var trimmed = tenantId.Trim();
        ValidateSegmentToken(trimmed, forbidColon: false, nameof(tenantId));

        return new AuthenticatedContext(Encoding.UTF8.GetBytes($"tenant:{trimmed}"));
    }

    /// <summary>
    /// Creates an authenticated context from a raw byte span.
    /// </summary>
    /// <param name="contextBytes">The raw bytes comprising the context.</param>
    /// <returns>A strongly-typed authenticated context.</returns>
    public static AuthenticatedContext FromBytes(ReadOnlySpan<byte> contextBytes) =>
        new(contextBytes.ToArray());

    /// <summary>
    /// Creates a collision-free binary length-prefixed authenticated context over arbitrary string segments
    /// (<c>[segmentCount:int32LE][byteLen0:int32LE][utf8Bytes0]...</c>).
    /// </summary>
    /// <param name="segments">Ordered context segments to bind ambiguously without delimiter restrictions.</param>
    /// <returns>A strongly-typed <see cref="AuthenticatedContext"/>.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="segments"/> is empty, contains a <see langword="null"/> element, or exceeds 65,536 bytes when framed.
    /// </exception>
    public static AuthenticatedContext FromSegments(params ReadOnlySpan<string> segments)
    {
        if (segments.IsEmpty)
        {
            throw new ArgumentException("At least one context segment must be provided.", nameof(segments));
        }

        long totalBytes = sizeof(int);
        for (int i = 0; i < segments.Length; i++)
        {
            if (segments[i] is null)
            {
                throw new ArgumentException("Context segments cannot contain null values.", nameof(segments));
            }

            totalBytes += sizeof(int) + Encoding.UTF8.GetByteCount(segments[i]);
            if (totalBytes > 65536)
            {
                throw new ArgumentException("Total authenticated context size cannot exceed 65,536 bytes.", nameof(segments));
            }
        }

        var buffer = new byte[(int)totalBytes];
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(0, sizeof(int)), segments.Length);
        int offset = sizeof(int);

        for (int i = 0; i < segments.Length; i++)
        {
            int byteLen = Encoding.UTF8.GetBytes(segments[i], buffer.AsSpan(offset + sizeof(int)));
            BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(offset, sizeof(int)), byteLen);
            offset += sizeof(int) + byteLen;
        }

        return new AuthenticatedContext(buffer);
    }

    /// <summary>
    /// Creates a canonical UTF-8 authenticated context bound to an application domain, cryptographic purpose,
    /// and ordered key-value context bindings (<c>{domain}|v1|purpose:{purpose}|{key}:{value}...</c>).
    /// </summary>
    /// <param name="domain">The application or platform domain namespace (for example, <c>"platform"</c>).</param>
    /// <param name="purpose">The cryptographic purpose identifier (for example, <c>"TOTP_SECRET"</c>).</param>
    /// <param name="bindings">Ordered key-value bindings identifying the owning security scope.</param>
    /// <returns>A strongly-typed <see cref="AuthenticatedContext"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="domain"/>, <paramref name="purpose"/>, or any binding key/value is null, whitespace, or contains forbidden framing delimiters.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="bindings"/> is <see langword="null"/>.</exception>
    public static AuthenticatedContext ForPurpose(
        string domain,
        string purpose,
        params (string Key, string Value)[] bindings)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            throw new ArgumentException("Domain cannot be null or whitespace.", nameof(domain));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Purpose cannot be null or whitespace.", nameof(purpose));
        }

        ArgumentNullException.ThrowIfNull(bindings);

        var trimmedDomain = domain.Trim();
        var trimmedPurpose = purpose.Trim();
        ValidateSegmentToken(trimmedDomain, forbidColon: true, nameof(domain));
        ValidateSegmentToken(trimmedPurpose, forbidColon: true, nameof(purpose));

        var sb = new StringBuilder(64);
        sb.Append(trimmedDomain)
          .Append("|v1|purpose:")
          .Append(trimmedPurpose);

        for (int i = 0; i < bindings.Length; i++)
        {
            var (key, value) = bindings[i];
            if (string.IsNullOrWhiteSpace(key))
            {
                throw new ArgumentException("Binding key cannot be null or whitespace.", nameof(bindings));
            }

            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException("Binding value cannot be null or whitespace.", nameof(bindings));
            }

            var trimmedKey = key.Trim();
            var trimmedValue = value.Trim();
            ValidateSegmentToken(trimmedKey, forbidColon: true, nameof(bindings));
            ValidateSegmentToken(trimmedValue, forbidColon: false, nameof(bindings));

            sb.Append('|')
              .Append(trimmedKey)
              .Append(':')
              .Append(trimmedValue);
        }

        return new AuthenticatedContext(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    private static void ValidateSegmentToken(string token, bool forbidColon, string paramName)
    {
        for (int i = 0; i < token.Length; i++)
        {
            char c = token[i];
            if (c == '|' || (forbidColon && c == ':') || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException("Authenticated context token contains forbidden delimiter or control characters.", paramName);
            }
        }
    }

    /// <summary>
    /// Creates a canonical UTF-8 authenticated context bound to a specific user secret (<c>{domain}|v1|purpose:{purpose}|user:{userId}</c>).
    /// </summary>
    /// <param name="domain">The application or platform domain namespace.</param>
    /// <param name="purpose">The cryptographic secret purpose.</param>
    /// <param name="userId">The non-empty user identifier.</param>
    /// <returns>A strongly-typed <see cref="AuthenticatedContext"/>.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="domain"/>, <paramref name="purpose"/>, or <paramref name="userId"/> is <see langword="null"/>, whitespace,
    /// or contains forbidden framing delimiters (<c>|</c>, <c>:</c> where disallowed, or control characters).
    /// </exception>
    public static AuthenticatedContext ForUserSecret(string domain, string purpose, string userId)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            throw new ArgumentException("User ID cannot be null or whitespace.", nameof(userId));
        }

        return ForPurpose(domain, purpose, ("user", userId));
    }

    /// <summary>
    /// Creates a canonical UTF-8 authenticated context bound to a tenant and company scope
    /// (<c>{domain}|v1|purpose:{purpose}|tenant:{tenantId}|company:{companyId}</c>).
    /// </summary>
    /// <param name="domain">The application or platform domain namespace.</param>
    /// <param name="purpose">The cryptographic secret purpose.</param>
    /// <param name="tenantId">The non-empty tenant identifier.</param>
    /// <param name="companyId">The non-empty company or organization unit identifier.</param>
    /// <returns>A strongly-typed <see cref="AuthenticatedContext"/>.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="domain"/>, <paramref name="purpose"/>, <paramref name="tenantId"/>, or <paramref name="companyId"/>
    /// is <see langword="null"/>, whitespace, or contains forbidden framing delimiters (<c>|</c>, <c>:</c> where disallowed, or control characters).
    /// </exception>
    public static AuthenticatedContext ForTenantSecret(string domain, string purpose, string tenantId, string companyId)
    {
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException("Tenant ID cannot be null or whitespace.", nameof(tenantId));
        }

        if (string.IsNullOrWhiteSpace(companyId))
        {
            throw new ArgumentException("Company ID cannot be null or whitespace.", nameof(companyId));
        }

        return ForPurpose(domain, purpose, ("tenant", tenantId), ("company", companyId));
    }

    /// <summary>
    /// Gets the read-only span representation of the authenticated context bytes.
    /// </summary>
    public ReadOnlySpan<byte> Span => _bytes ?? ReadOnlySpan<byte>.Empty;

    /// <summary>
    /// Gets a value indicating whether the authenticated context is empty.
    /// </summary>
    public bool IsEmpty => _bytes == null || _bytes.Length == 0;

    /// <inheritdoc/>
    public bool Equals(AuthenticatedContext other)
    {
        if (IsEmpty && other.IsEmpty)
        {
            return true;
        }

        return CryptographicOperations.FixedTimeEquals(Span, other.Span);
    }

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is AuthenticatedContext other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        if (IsEmpty)
        {
            return 0;
        }

        var hash = new HashCode();
        hash.AddBytes(Span);
        return hash.ToHashCode();
    }

    /// <summary>
    /// Determines whether two <see cref="AuthenticatedContext"/> instances are equal.
    /// </summary>
    /// <param name="left">The first context to compare.</param>
    /// <param name="right">The second context to compare.</param>
    /// <returns><see langword="true"/> if both instances are equal; otherwise, <see langword="false"/>.</returns>
    public static bool operator ==(AuthenticatedContext left, AuthenticatedContext right) => left.Equals(right);

    /// <summary>
    /// Determines whether two <see cref="AuthenticatedContext"/> instances are not equal.
    /// </summary>
    /// <param name="left">The first context to compare.</param>
    /// <param name="right">The second context to compare.</param>
    /// <returns><see langword="true"/> if instances are not equal; otherwise, <see langword="false"/>.</returns>
    public static bool operator !=(AuthenticatedContext left, AuthenticatedContext right) => !(left == right);
}
