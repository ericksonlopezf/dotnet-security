// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Analyzers;

using System;
using System.Collections.Generic;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

internal static class AnalyzerSemanticHelpers
{
    private static readonly string[] UnambiguousSensitiveFragments =
    [
        "token", "secret", "password", "passwd", "passphrase", "signature",
        "hmac", "nonce", "credential", "apikey", "api_key", "totp", "digest", "plaintext",
    ];

    private static readonly HashSet<string> BoundedSensitiveTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "key", "keys", "hash", "hashes", "mac", "tag", "salt",
        "otp", "code", "pin", "jkt", "ath", "pepper",
    };

    private static readonly string[] UnambiguousSecretTargetFragments =
    [
        "password", "passwd", "secret", "apikey", "api_key", "privatekey", "private_key",
        "passphrase", "encryptionkey", "encryption_key", "signingkey", "signing_key",
        "hmackey", "hmac_key", "connectionstring", "connection_string", "masterkey", "master_key",
        "accesstoken", "access_token", "refreshtoken", "refresh_token", "authtoken", "auth_token",
    ];

    private static readonly HashSet<string> BoundedSecretTargetTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "key", "pepper", "bearer", "pin", "token",
    };

    private static readonly string[] PasswordFragments =
    [
        "password", "passwd", "pwd", "passphrase",
    ];

    internal static IOperation UnwrapConversion(IOperation operation)
    {
        var current = operation;
        while (current is IConversionOperation conversion)
        {
            current = conversion.Operand;
        }

        return current;
    }

    internal static bool IsNullConstant(IOperation operation)
    {
        var unwrapped = UnwrapConversion(operation);
        return unwrapped.ConstantValue is { HasValue: true, Value: null };
    }

    internal static bool IsEricksonLopezSecurityNamespace(INamespaceSymbol? ns)
    {
        if (ns is null || ns.IsGlobalNamespace)
        {
            return false;
        }

        var display = ns.ToDisplayString();
        return display == "EricksonLopez.Security" ||
               display.StartsWith("EricksonLopez.Security.", StringComparison.Ordinal);
    }

    internal static bool IsDisposableSecretType(ITypeSymbol? type)
    {
        if (type is null)
        {
            return false;
        }

        if (IsDisposableSecretSymbol(type))
        {
            return true;
        }

        foreach (var iface in type.AllInterfaces)
        {
            if (IsDisposableSecretSymbol(iface))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDisposableSecretSymbol(ITypeSymbol symbol)
    {
        if (!IsEricksonLopezSecurityNamespace(symbol.ContainingNamespace))
        {
            return false;
        }

        return symbol.Name is "SecretBuffer" or "ISecretBuffer" or "CryptographicKey" or "ISecret" or "ProtectedSecret" &&
               ImplementsIDisposable(symbol);
    }

    internal static bool ImplementsIDisposable(ITypeSymbol type)
    {
        if (type.SpecialType == SpecialType.System_IDisposable ||
            (type.Name is "IDisposable" or "IAsyncDisposable" && type.ContainingNamespace?.ToDisplayString() == "System"))
        {
            return true;
        }

        foreach (var iface in type.AllInterfaces)
        {
            if (iface.SpecialType == SpecialType.System_IDisposable ||
                (iface.Name is "IDisposable" or "IAsyncDisposable" && iface.ContainingNamespace?.ToDisplayString() == "System"))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsSemanticSecretType(ITypeSymbol? type)
    {
        if (type is null)
        {
            return false;
        }

        if (IsDisposableSecretType(type))
        {
            return true;
        }

        return IsEricksonLopezSecurityNamespace(type.ContainingNamespace) &&
               type.Name is "Secret" or "OpaqueToken" or "ApiKey" or "ApiKeyIssuanceResult" or "PasswordHash";
    }

    internal static bool IsSensitiveComparisonOrLogName(string? identifier) =>
        MatchesIdentifier(identifier, UnambiguousSensitiveFragments, BoundedSensitiveTokens);

    internal static bool IsSensitiveSecretTargetName(string? identifier) =>
        MatchesIdentifier(identifier, UnambiguousSecretTargetFragments, BoundedSecretTargetTokens);

    internal static bool IsPasswordName(string? identifier)
    {
        if (string.IsNullOrEmpty(identifier))
        {
            return false;
        }

        var nonNull = identifier!;
        for (var i = 0; i < PasswordFragments.Length; i++)
        {
            if (nonNull.IndexOf(PasswordFragments[i], StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesIdentifier(
        string? identifier,
        string[] unambiguousFragments,
        HashSet<string> boundedTokens)
    {
        if (string.IsNullOrEmpty(identifier))
        {
            return false;
        }

        var text = identifier!;
        for (var i = 0; i < unambiguousFragments.Length; i++)
        {
            if (text.IndexOf(unambiguousFragments[i], StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
        }

        return HasMatchingWordToken(text, boundedTokens);
    }

    private static bool HasMatchingWordToken(string identifier, HashSet<string> boundedTokens)
    {
        var index = 0;
        while (index < identifier.Length)
        {
            while (index < identifier.Length && !char.IsLetter(identifier[index]))
            {
                index++;
            }

            if (index >= identifier.Length)
            {
                break;
            }

            var start = index;
            index++;

            if (index < identifier.Length && char.IsUpper(identifier[start]) && char.IsUpper(identifier[index]))
            {
                while (index < identifier.Length && char.IsUpper(identifier[index]))
                {
                    if (index + 1 < identifier.Length && char.IsLower(identifier[index + 1]))
                    {
                        break;
                    }

                    index++;
                }
            }
            else
            {
                while (index < identifier.Length && char.IsLower(identifier[index]))
                {
                    index++;
                }
            }

            var token = identifier.Substring(start, index - start);
            if (boundedTokens.Contains(token))
            {
                return true;
            }
        }

        return false;
    }

    internal static string? ExtractPrimarySymbolName(IOperation operation)
    {
        var current = UnwrapConversion(operation);
        return current switch
        {
            ILocalReferenceOperation local => local.Local.Name,
            IParameterReferenceOperation parameter => parameter.Parameter.Name,
            IFieldReferenceOperation field => field.Field.Name,
            IPropertyReferenceOperation property => property.Property.Name,
            IInvocationOperation invocation => invocation.TargetMethod.Name,
            IArrayElementReferenceOperation arrayElement => ExtractPrimarySymbolName(arrayElement.ArrayReference),
            _ => null,
        };
    }

    internal static bool InheritsFromOrEquals(ITypeSymbol? type, string expectedName, string expectedNamespace)
    {
        var current = type;
        while (current is not null)
        {
            if (current.Name == expectedName &&
                current.ContainingNamespace?.ToDisplayString() == expectedNamespace)
            {
                return true;
            }

            current = current.BaseType;
        }

        return false;
    }
}
