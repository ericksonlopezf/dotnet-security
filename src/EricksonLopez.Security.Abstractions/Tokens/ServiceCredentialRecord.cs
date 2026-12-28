// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Tokens;

using System;
using System.Collections.Generic;
using System.Diagnostics;

/// <summary>
/// Represents persisted metadata for a machine-to-machine (M2M) service credential evaluated during authentication,
/// supporting versioned HMAC peppers, rotation grace windows (<paramref name="GraceUntilUtc"/>), and CIDR network allowlists.
/// </summary>
/// <param name="CredentialId">Unique identifier of the service credential.</param>
/// <param name="PrincipalId">Unique identifier of the owning service principal.</param>
/// <param name="KeyPrefix">Indexed public credential prefix (<c>{prefixTag}_{randomId8}</c>).</param>
/// <param name="SecretHmacHex">Stored 64-character hexadecimal HMAC-SHA256 digest of the credential.</param>
/// <param name="PepperVersion">Server HMAC pepper version used when computing <paramref name="SecretHmacHex"/>.</param>
/// <param name="ExpiresAtUtc">Absolute UTC expiration timestamp of the credential.</param>
/// <param name="GraceUntilUtc">Optional UTC grace-window deadline applied to rotated credentials.</param>
/// <param name="IsRevoked">Indicates whether the credential or its owning principal has been revoked or suspended.</param>
/// <param name="AllowedCidrs">Optional list of CIDR blocks allowed to present this credential.</param>
/// <param name="TenantId">Optional tenant scope bound to the service principal.</param>
/// <param name="CompanyId">Optional company or organization unit scope bound to the service principal.</param>
/// <param name="Scopes">Optional permission or scope codes granted to the service principal.</param>
[DebuggerDisplay("ServiceCredentialRecord {{ CredentialId = {CredentialId}, PrincipalId = {PrincipalId}, KeyPrefix = {KeyPrefix}, IsRevoked = {IsRevoked} }}")]
public sealed record ServiceCredentialRecord(
    string CredentialId,
    string PrincipalId,
    string KeyPrefix,
    string SecretHmacHex,
    int PepperVersion,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? GraceUntilUtc = null,
    bool IsRevoked = false,
    IReadOnlyList<string>? AllowedCidrs = null,
    string? TenantId = null,
    string? CompanyId = null,
    IReadOnlyList<string>? Scopes = null)
{
    /// <summary>
    /// Returns a redacted diagnostic representation that omits <see cref="SecretHmacHex"/>.
    /// </summary>
    /// <returns>A redacted string representation.</returns>
    public override string ToString() =>
        $"ServiceCredentialRecord {{ CredentialId = {CredentialId}, PrincipalId = {PrincipalId}, KeyPrefix = {KeyPrefix}, SecretHmacHex = [REDACTED], IsRevoked = {IsRevoked} }}";
}
