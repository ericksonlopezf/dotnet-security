// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.HashiCorpVault.Internal;

using System;
using System.Linq;
using System.Text.RegularExpressions;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Enforces path sanitization, traversal defense, and segment encoding invariants for HashiCorp Vault endpoints.
/// </summary>
internal static partial class VaultPathValidator
{
    [GeneratedRegex("^[a-zA-Z0-9_\\-\\.]+$", RegexOptions.CultureInvariant)]
    private static partial Regex GetValidSegmentRegex();

    [GeneratedRegex("^[a-zA-Z0-9_\\-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex GetValidMountRegex();

    /// <summary>
    /// Validates a secret name according to strict security invariants:
    /// no traversal tokens (<c>..</c>), no leading/trailing slashes, no consecutive slashes, no control characters,
    /// no query/fragment/backslash/percent tokens, and all segments match allowable characters.
    /// </summary>
    /// <param name="secretName">The secret name path to validate.</param>
    /// <returns>A <see cref="Result"/> indicating validation success or security policy violation.</returns>
    public static Result ValidateSecretName(string secretName)
    {
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return SecurityError.SecretNotFound("Empty secret name.");
        }

        // Reject backslash, query, fragment, percent, null bytes, and control characters
        if (secretName.IndexOfAny(['\\', '?', '#', '%', '\0']) >= 0 || secretName.Any(char.IsControl))
        {
            return SecurityError.SecurityPolicyViolation(
                "VaultPathSanitization",
                "Secret name contains prohibited characters (backslash, query, fragment, percent, control).");
        }

        if (secretName.StartsWith('/') || secretName.EndsWith('/'))
        {
            return SecurityError.SecurityPolicyViolation(
                "VaultPathSanitization",
                "Secret name cannot start or end with a forward slash.");
        }

        var validSegmentRegex = GetValidSegmentRegex();
        var segments = secretName.Split('/');
        foreach (var segment in segments)
        {
            if (string.IsNullOrEmpty(segment))
            {
                return SecurityError.SecurityPolicyViolation(
                    "VaultPathSanitization",
                    "Consecutive slashes are not permitted.");
            }

            if (segment == "." || segment == "..")
            {
                return SecurityError.SecurityPolicyViolation(
                    "VaultPathSanitization",
                    "Directory traversal tokens ('.' or '..') are strictly prohibited.");
            }

            if (segment.StartsWith('.'))
            {
                return SecurityError.SecurityPolicyViolation(
                    "VaultPathSanitization",
                    "Path segment cannot start with a dot.");
            }

            if (!validSegmentRegex.IsMatch(segment))
            {
                return SecurityError.SecurityPolicyViolation(
                    "VaultPathSanitization",
                    $"Segment '{segment}' contains invalid characters.");
            }
        }

        return Result.Success();
    }

    /// <summary>
    /// Validates a cryptographic key identifier ensuring it contains only valid segment characters and no traversal tokens.
    /// </summary>
    /// <param name="keyId">The cryptographic key identifier to validate.</param>
    /// <returns>A <see cref="Result"/> indicating validation success or security policy violation.</returns>
    public static Result ValidateKeyIdentifier(KeyIdentifier keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId.Value))
        {
            return SecurityError.KeyNotFound("Key identifier is empty.");
        }

        var val = keyId.Value;
        if (val.IndexOfAny(['\\', '?', '#', '%', '/', '\0']) >= 0 || val.Any(char.IsControl) || val == "." || val == "..")
        {
            return SecurityError.SecurityPolicyViolation(
                "VaultPathSanitization",
                $"Key identifier '{keyId.Value}' contains prohibited characters or traversal tokens.");
        }

        if (val.StartsWith('.'))
        {
            return SecurityError.SecurityPolicyViolation(
                "VaultPathSanitization",
                $"Key identifier '{keyId.Value}' cannot start with a dot.");
        }

        if (!GetValidSegmentRegex().IsMatch(val))
        {
            return SecurityError.SecurityPolicyViolation(
                "VaultPathSanitization",
                $"Key identifier '{keyId.Value}' contains invalid characters.");
        }

        return Result.Success();
    }

    /// <summary>
    /// Escapes each path segment using <see cref="Uri.EscapeDataString(string)"/> while preserving forward slash segment separators.
    /// </summary>
    /// <param name="path">The unescaped path string.</param>
    /// <returns>The path with each individual segment URI-escaped.</returns>
    public static string EscapePath(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return string.Empty;
        }

        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < segments.Length; i++)
        {
            segments[i] = Uri.EscapeDataString(segments[i]);
        }

        return string.Join('/', segments);
    }

    /// <summary>
    /// Validates a mount path or Transit key name ensuring only alphanumeric, hyphen, and underscore characters are present.
    /// </summary>
    /// <param name="mountPath">The mount path string to validate.</param>
    /// <param name="paramName">The parameter name for error reporting.</param>
    /// <exception cref="ArgumentException"><paramref name="mountPath"/> is null, empty, whitespace, or contains invalid characters.</exception>
    public static void ValidateMountPath(string mountPath, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPath, paramName);
        if (!GetValidMountRegex().IsMatch(mountPath))
        {
            throw new ArgumentException(
                $"Mount or Transit key identifier '{mountPath}' contains invalid characters. Only alphanumeric, hyphen, and underscore allowed.",
                paramName);
        }
    }

    /// <summary>
    /// Validates an optional <see cref="HashiCorpVaultOptions.SecretPathPrefix"/> ensuring it cannot escape the KV mount.
    /// Permits an empty string or a valid relative sub-path (with an optional single trailing slash such as <c>"app-security/"</c>).
    /// </summary>
    /// <param name="prefix">The secret path prefix to validate.</param>
    /// <param name="paramName">The parameter name for error reporting.</param>
    /// <exception cref="ArgumentException"><paramref name="prefix"/> contains traversal tokens, leading slashes, or prohibited characters.</exception>
    public static void ValidateSecretPathPrefix(string? prefix, string paramName)
    {
        if (string.IsNullOrEmpty(prefix))
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(prefix))
        {
            throw new ArgumentException("SecretPathPrefix cannot consist solely of whitespace.", paramName);
        }

        var trimmedTrailingSlash = prefix.EndsWith('/') ? prefix[..^1] : prefix;
        if (trimmedTrailingSlash.Length == 0)
        {
            throw new ArgumentException("SecretPathPrefix cannot be a root forward slash.", paramName);
        }

        var result = ValidateSecretName(trimmedTrailingSlash);
        if (result.IsFailure)
        {
            throw new ArgumentException($"Invalid SecretPathPrefix: {result.Error.Description}", paramName);
        }
    }

    /// <summary>
    /// Validates an optional Vault Enterprise namespace string to prevent HTTP header injection or path anomalies.
    /// </summary>
    /// <param name="vaultNamespace">The namespace string to validate.</param>
    /// <param name="paramName">The parameter name for error reporting.</param>
    /// <exception cref="ArgumentException"><paramref name="vaultNamespace"/> contains control characters or invalid whitespace.</exception>
    public static void ValidateNamespace(string? vaultNamespace, string paramName)
    {
        if (string.IsNullOrEmpty(vaultNamespace))
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(vaultNamespace) ||
            vaultNamespace.Any(char.IsControl) ||
            vaultNamespace != vaultNamespace.Trim())
        {
            throw new ArgumentException("Vault Namespace contains prohibited control characters or leading/trailing whitespace.", paramName);
        }
    }
}
