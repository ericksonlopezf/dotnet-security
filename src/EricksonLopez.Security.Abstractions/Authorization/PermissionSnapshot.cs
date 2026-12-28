// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Authorization;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Represents an immutable, effective authorization snapshot for a principal within a specific security plane and scope,
/// supporting deterministic permission hashing and fail-closed default denial.
/// </summary>
/// <param name="IsPrincipalActive">Indicates whether the underlying human or service principal account is active and non-deleted.</param>
/// <param name="IsContextActive">Indicates whether the active tenant, organization unit, or delegation session is active.</param>
/// <param name="RoleCodes">Ordered list of active role codes assigned in the evaluated scope.</param>
/// <param name="Permissions">Case-insensitive immutable set of effective granted permission codes.</param>
/// <param name="StepUpPermissions">Case-insensitive immutable subset of <paramref name="Permissions"/> requiring step-up MFA assurance (<c>AAL2+</c>).</param>
/// <param name="PermissionsHash">Deterministic 64-character lowercase SHA-256 hex digest of the canonical sorted effective permission codes.</param>
public sealed record PermissionSnapshot(
    bool IsPrincipalActive,
    bool IsContextActive,
    IReadOnlyList<string> RoleCodes,
    IReadOnlySet<string> Permissions,
    IReadOnlySet<string> StepUpPermissions,
    string PermissionsHash)
{
    private static readonly FrozenSet<string> EmptyPermissionSet = Array.Empty<string>().ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    private static readonly ReadOnlyCollection<string> EmptyRoles = Array.AsReadOnly(Array.Empty<string>());
    private static readonly string EmptyPermissionsHash = ComputePermissionsHash(Array.Empty<string>());

    /// <summary>
    /// Gets a canonical fail-closed snapshot denying all access (<c>IsPrincipalActive = false</c>, <c>IsContextActive = false</c>, empty permissions).
    /// </summary>
    public static PermissionSnapshot Deny { get; } = new(
        IsPrincipalActive: false,
        IsContextActive: false,
        RoleCodes: EmptyRoles,
        Permissions: EmptyPermissionSet,
        StepUpPermissions: EmptyPermissionSet,
        PermissionsHash: EmptyPermissionsHash);

    /// <summary>
    /// Builds a normalized <see cref="PermissionSnapshot"/>, stripping all permissions when either principal or context is inactive,
    /// optionally stripping delegation-forbidden permissions, and computing the canonical sorted SHA-256 <see cref="PermissionsHash"/>.
    /// </summary>
    /// <param name="isPrincipalActive">Whether the principal account is active.</param>
    /// <param name="isContextActive">Whether the tenant/company/delegation context is active.</param>
    /// <param name="roleCodes">Optional role codes granted in the scope.</param>
    /// <param name="permissions">Optional granted permission codes.</param>
    /// <param name="stepUpPermissions">Optional permission codes requiring elevated MFA assurance.</param>
    /// <param name="forbiddenPermissionsToStrip">Optional set of permissions to strip (for example, during support delegation/impersonation).</param>
    /// <returns>A normalized <see cref="PermissionSnapshot"/>.</returns>
    public static PermissionSnapshot Create(
        bool isPrincipalActive,
        bool isContextActive,
        IReadOnlyList<string>? roleCodes = null,
        IEnumerable<string>? permissions = null,
        IEnumerable<string>? stepUpPermissions = null,
        IEnumerable<string>? forbiddenPermissionsToStrip = null)
    {
        if (!isPrincipalActive || !isContextActive)
        {
            return new PermissionSnapshot(
                IsPrincipalActive: isPrincipalActive,
                IsContextActive: isContextActive,
                RoleCodes: EmptyRoles,
                Permissions: EmptyPermissionSet,
                StepUpPermissions: EmptyPermissionSet,
                PermissionsHash: EmptyPermissionsHash);
        }

        var normalizedPermissions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var permissionsLookup = normalizedPermissions.GetAlternateLookup<ReadOnlySpan<char>>();
        if (permissions is not null)
        {
            foreach (var perm in permissions)
            {
                if (!string.IsNullOrWhiteSpace(perm))
                {
                    permissionsLookup.Add(perm.AsSpan().Trim());
                }
            }
        }

        var normalizedStepUp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stepUpLookup = normalizedStepUp.GetAlternateLookup<ReadOnlySpan<char>>();
        if (stepUpPermissions is not null)
        {
            foreach (var perm in stepUpPermissions)
            {
                if (!string.IsNullOrWhiteSpace(perm))
                {
                    ReadOnlySpan<char> trimmed = perm.AsSpan().Trim();
                    if (permissionsLookup.Contains(trimmed))
                    {
                        stepUpLookup.Add(trimmed);
                    }
                }
            }
        }

        if (forbiddenPermissionsToStrip is not null)
        {
            foreach (var forbidden in forbiddenPermissionsToStrip)
            {
                if (!string.IsNullOrWhiteSpace(forbidden))
                {
                    ReadOnlySpan<char> trimmed = forbidden.AsSpan().Trim();
                    permissionsLookup.Remove(trimmed);
                    stepUpLookup.Remove(trimmed);
                }
            }
        }

        IReadOnlyList<string> normalizedRoles = roleCodes is null or { Count: 0 }
            ? EmptyRoles
            : Array.AsReadOnly(
                roleCodes
                    .Where(static r => !string.IsNullOrWhiteSpace(r))
                    .Select(static r => r.Trim())
                    .Distinct(StringComparer.Ordinal)
                    .ToArray());

        var frozenPermissions = normalizedPermissions.Count == 0
            ? EmptyPermissionSet
            : normalizedPermissions.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
        var frozenStepUp = normalizedStepUp.Count == 0
            ? EmptyPermissionSet
            : normalizedStepUp.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

        return new PermissionSnapshot(
            IsPrincipalActive: true,
            IsContextActive: true,
            RoleCodes: normalizedRoles,
            Permissions: frozenPermissions,
            StepUpPermissions: frozenStepUp,
            PermissionsHash: ComputePermissionsHash(frozenPermissions));
    }

    /// <summary>
    /// Computes the canonical 64-character lowercase hexadecimal SHA-256 digest of a permission set
    /// using lowercase-normalized, length-prefixed framing immune to case divergence and delimiter injection.
    /// </summary>
    /// <param name="permissions">The permission strings to hash.</param>
    /// <returns>The 64-character lowercase hexadecimal SHA-256 digest.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="permissions"/> is <see langword="null"/>.</exception>
    public static string ComputePermissionsHash(IEnumerable<string> permissions)
    {
        ArgumentNullException.ThrowIfNull(permissions);

        var canonical = permissions
            .Where(static p => !string.IsNullOrWhiteSpace(p))
            .Select(static p => p.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .OrderBy(static p => p, StringComparer.Ordinal)
            .ToArray();

        var sb = new StringBuilder(canonical.Length * 24);
        for (int i = 0; i < canonical.Length; i++)
        {
            var entry = canonical[i];
            int byteLen = Encoding.UTF8.GetByteCount(entry);
            sb.Append(byteLen.ToString(CultureInfo.InvariantCulture))
              .Append(':')
              .Append(entry)
              .Append('\n');
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexStringLower(hash);
    }
}
