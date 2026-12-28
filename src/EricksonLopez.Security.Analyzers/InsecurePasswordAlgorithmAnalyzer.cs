// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Analyzers;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

/// <summary>
/// Represents a diagnostic analyzer that detects insecure cryptographic, symmetric cipher, PRNG, and password hashing algorithms.
/// </summary>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class InsecurePasswordAlgorithmAnalyzer : DiagnosticAnalyzer
{
    private const int MinOwaspPbkdf2Sha256Iterations = 600_000;
    private const int MinOwaspPbkdf2Sha512Iterations = 210_000;

    internal static readonly DiagnosticDescriptor Md5Sha1Rule = new(
        id: DiagnosticIds.InsecurePasswordAlgorithm,
        title: "Insecure cryptographic or password algorithm used",
        messageFormat: "'{0}' is cryptographically weak or unsafe. Use Argon2id/PBKDF2-SHA512 for passwords, AES-GCM/ChaCha20-Poly1305 for encryption, and RandomNumberGenerator for entropy.",
        category: "Security",
        defaultSeverity: DiagnosticSeverity.Error,
        isEnabledByDefault: true,
        description: "Weak hash functions (MD5, SHA-1, RIPEMD160), unkeyed fast hashes on passwords, under-iterated PBKDF2, " +
                     "broken or unauthenticated symmetric ciphers (DES, TripleDES, RC2, Rijndael, AES-ECB/CBC), and non-cryptographic " +
                     "random generators (System.Random, Guid.NewGuid for secrets) expose applications to cryptographic attacks.",
        helpLinkUri: "https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/analyzers.md#els0004");

    private static readonly HashSet<string> WeakAlgorithmTypeNames = new(StringComparer.Ordinal)
    {
        "MD5", "SHA1", "RIPEMD160", "HMACMD5", "HMACSHA1",
        "DES", "TripleDES", "RC2", "Rijndael",
    };

    private static readonly HashSet<string> WeakFactoryAlgorithmNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "MD5", "System.Security.Cryptography.MD5",
        "SHA", "SHA1", "SHA-1", "System.Security.Cryptography.SHA1",
        "RIPEMD160", "System.Security.Cryptography.RIPEMD160",
        "HMACMD5", "System.Security.Cryptography.HMACMD5",
        "HMACSHA1", "System.Security.Cryptography.HMACSHA1",
        "DES", "System.Security.Cryptography.DES",
        "3DES", "TripleDES", "Triple DES", "System.Security.Cryptography.TripleDES",
        "RC2", "System.Security.Cryptography.RC2",
        "Rijndael", "System.Security.Cryptography.Rijndael",
    };

    /// <summary>
    /// Gets a set of descriptors for the diagnostic rules that this analyzer is capable of producing.
    /// </summary>
    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics =>
        ImmutableArray.Create(Md5Sha1Rule);

    /// <inheritdoc/>
    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterOperationAction(AnalyzeInvocation, OperationKind.Invocation);
        context.RegisterOperationAction(AnalyzeObjectCreation, OperationKind.ObjectCreation);
        context.RegisterOperationAction(AnalyzeSimpleAssignment, OperationKind.SimpleAssignment);
        context.RegisterOperationAction(AnalyzePropertyReference, OperationKind.PropertyReference);
    }

    private static void AnalyzeInvocation(OperationAnalysisContext context)
    {
        var invocation = (IInvocationOperation)context.Operation;
        var targetMethod = invocation.TargetMethod;
        var containingType = targetMethod.ContainingType;
        var methodName = targetMethod.Name;

        if (TryGetWeakCryptoTypeName(containingType, out var weakContainingName))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                invocation.Syntax.GetLocation(),
                weakContainingName));
            return;
        }

        if (methodName is "Create" or "CreateFromName" &&
            invocation.Arguments.Length >= 1 &&
            invocation.Arguments[0].Value.ConstantValue is { HasValue: true, Value: string algString } &&
            WeakFactoryAlgorithmNames.Contains(algString.Trim()))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                invocation.Syntax.GetLocation(),
                algString.Trim()));
            return;
        }

        if (methodName is "EncryptEcb" or "DecryptEcb" or "EncryptCbc" or "DecryptCbc" &&
            AnalyzerSemanticHelpers.InheritsFromOrEquals(containingType, "SymmetricAlgorithm", "System.Security.Cryptography"))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                invocation.Syntax.GetLocation(),
                $"{containingType.Name}.{methodName}"));
            return;
        }

        if (methodName is "HashData" or "TryHashData" or "ComputeHash" or "TryComputeHash" &&
            IsFastUnkeyedHashType(containingType))
        {
            foreach (var arg in invocation.Arguments)
            {
                if (ContainsPasswordOperand(arg.Value))
                {
                    context.ReportDiagnostic(Diagnostic.Create(
                        Md5Sha1Rule,
                        invocation.Syntax.GetLocation(),
                        $"{containingType.Name}.{methodName}"));
                    return;
                }
            }
        }

        if (methodName == "Pbkdf2" &&
            containingType.Name == "Rfc2898DeriveBytes" &&
            containingType.ContainingNamespace?.ToDisplayString() == "System.Security.Cryptography")
        {
            AnalyzePbkdf2Arguments(context, invocation.Arguments, invocation.Syntax.GetLocation(), requireExplicitAlgorithm: true);
            return;
        }

        if (AnalyzerSemanticHelpers.InheritsFromOrEquals(containingType, "Random", "System"))
        {
            if (invocation.Instance is IObjectCreationOperation ||
                (invocation.Instance is IPropertyReferenceOperation { Property.Name: "Shared" } sharedProp &&
                 AnalyzerSemanticHelpers.InheritsFromOrEquals(sharedProp.Property.ContainingType, "Random", "System")))
            {
                return;
            }

            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                invocation.Syntax.GetLocation(),
                $"Random.{methodName}"));
            return;
        }

        if (methodName == "NewGuid" &&
            containingType.Name == "Guid" &&
            containingType.ContainingNamespace?.ToDisplayString() == "System" &&
            IsInSecuritySecretContext(invocation))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                invocation.Syntax.GetLocation(),
                "Guid.NewGuid"));
        }
    }

    private static void AnalyzeObjectCreation(OperationAnalysisContext context)
    {
        var creation = (IObjectCreationOperation)context.Operation;
        var createdType = creation.Type;
        if (createdType is null)
        {
            return;
        }

        if (TryGetWeakCryptoTypeName(createdType, out var weakTypeName))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                creation.Syntax.GetLocation(),
                weakTypeName));
            return;
        }

        if (AnalyzerSemanticHelpers.InheritsFromOrEquals(createdType, "Random", "System"))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                creation.Syntax.GetLocation(),
                createdType.Name));
            return;
        }

        if (createdType.Name == "Rfc2898DeriveBytes" &&
            createdType.ContainingNamespace?.ToDisplayString() == "System.Security.Cryptography")
        {
            var hasHashAlgorithmParam = false;
            if (creation.Constructor is not null)
            {
                foreach (var param in creation.Constructor.Parameters)
                {
                    if (param.Type.Name == "HashAlgorithmName")
                    {
                        hasHashAlgorithmParam = true;
                        break;
                    }
                }
            }

            if (!hasHashAlgorithmParam)
            {
                context.ReportDiagnostic(Diagnostic.Create(
                    Md5Sha1Rule,
                    creation.Syntax.GetLocation(),
                    "Rfc2898DeriveBytes (SHA1)"));
                return;
            }

            AnalyzePbkdf2Arguments(context, creation.Arguments, creation.Syntax.GetLocation(), requireExplicitAlgorithm: true);
        }
    }

    private static void AnalyzeSimpleAssignment(OperationAnalysisContext context)
    {
        var assignment = (ISimpleAssignmentOperation)context.Operation;
        if (AnalyzerSemanticHelpers.UnwrapConversion(assignment.Target) is not IPropertyReferenceOperation propRef)
        {
            return;
        }

        if (propRef.Property.Name != "Mode" ||
            !AnalyzerSemanticHelpers.InheritsFromOrEquals(propRef.Property.ContainingType, "SymmetricAlgorithm", "System.Security.Cryptography"))
        {
            return;
        }

        var modeValue = AnalyzerSemanticHelpers.UnwrapConversion(assignment.Value);
        string? modeName = null;
        if (modeValue is IFieldReferenceOperation fieldRef && fieldRef.Field.ContainingType.Name == "CipherMode")
        {
            modeName = fieldRef.Field.Name;
        }
        else if (modeValue.ConstantValue is { HasValue: true, Value: int enumInt })
        {
            modeName = enumInt switch
            {
                1 => "CBC",
                2 => "ECB",
                3 => "OFB",
                4 => "CFB",
                5 => "CTS",
                _ => null,
            };
        }

        if (modeName is not null)
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                assignment.Syntax.GetLocation(),
                $"CipherMode.{modeName}"));
        }
    }

    private static void AnalyzePropertyReference(OperationAnalysisContext context)
    {
        var propRef = (IPropertyReferenceOperation)context.Operation;
        if (propRef.Property.Name == "Shared" &&
            AnalyzerSemanticHelpers.InheritsFromOrEquals(propRef.Property.ContainingType, "Random", "System"))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                propRef.Syntax.GetLocation(),
                "Random.Shared"));
        }
    }

    private static void AnalyzePbkdf2Arguments(
        OperationAnalysisContext context,
        ImmutableArray<IArgumentOperation> arguments,
        Location fallbackLocation,
        bool requireExplicitAlgorithm)
    {
        string? resolvedAlgorithm = null;
        Location? algorithmLocation = null;
        int? constantIterations = null;
        Location? iterationsLocation = null;

        foreach (var arg in arguments)
        {
            var param = arg.Parameter;
            if (param is null)
            {
                continue;
            }

            if (param.Type.Name == "HashAlgorithmName")
            {
                resolvedAlgorithm = ExtractHashAlgorithmName(arg.Value);
                algorithmLocation = arg.Syntax.GetLocation();
            }
            else if (param.Name == "iterations" &&
                     arg.Value.ConstantValue is { HasValue: true, Value: int iterVal })
            {
                constantIterations = iterVal;
                iterationsLocation = arg.Syntax.GetLocation();
            }
        }

        if (resolvedAlgorithm is "MD5" or "SHA1" or "SHA-1")
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Md5Sha1Rule,
                algorithmLocation ?? fallbackLocation,
                resolvedAlgorithm));
            return;
        }

        if (requireExplicitAlgorithm && constantIterations.HasValue)
        {
            var minRequired = string.Equals(resolvedAlgorithm, "SHA512", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(resolvedAlgorithm, "SHA384", StringComparison.OrdinalIgnoreCase)
                ? MinOwaspPbkdf2Sha512Iterations
                : MinOwaspPbkdf2Sha256Iterations;

            if (constantIterations.Value < minRequired)
            {
                context.ReportDiagnostic(Diagnostic.Create(
                    Md5Sha1Rule,
                    iterationsLocation ?? fallbackLocation,
                    $"PBKDF2 ({constantIterations.Value} iterations)"));
            }
        }
    }

    private static string? ExtractHashAlgorithmName(IOperation operation)
    {
        var current = AnalyzerSemanticHelpers.UnwrapConversion(operation);
        return current switch
        {
            IPropertyReferenceOperation propRef when propRef.Property.ContainingType.Name == "HashAlgorithmName" =>
                propRef.Property.Name,
            IObjectCreationOperation creation when creation.Type?.Name == "HashAlgorithmName" &&
                                                   creation.Arguments.Length >= 1 &&
                                                   creation.Arguments[0].Value.ConstantValue is { HasValue: true, Value: string name } =>
                name,
            _ => null,
        };
    }

    private static bool TryGetWeakCryptoTypeName(ITypeSymbol? type, out string matchedName)
    {
        var current = type;
        while (current is not null)
        {
            if (WeakAlgorithmTypeNames.Contains(current.Name))
            {
                var ns = current.ContainingNamespace?.ToDisplayString();
                if (ns == "System.Security.Cryptography" || current.Name == "RIPEMD160")
                {
                    matchedName = current.Name;
                    return true;
                }
            }

            current = current.BaseType;
        }

        matchedName = string.Empty;
        return false;
    }

    private static bool IsFastUnkeyedHashType(INamedTypeSymbol type)
    {
        if (type.ContainingNamespace?.ToDisplayString() != "System.Security.Cryptography")
        {
            return false;
        }

        if (AnalyzerSemanticHelpers.InheritsFromOrEquals(type, "KeyedHashAlgorithm", "System.Security.Cryptography"))
        {
            return false;
        }

        return AnalyzerSemanticHelpers.InheritsFromOrEquals(type, "HashAlgorithm", "System.Security.Cryptography");
    }

    private static bool ContainsPasswordOperand(IOperation operation)
    {
        foreach (var child in operation.DescendantsAndSelf())
        {
            var name = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(child);
            if (AnalyzerSemanticHelpers.IsPasswordName(name))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsInSecuritySecretContext(IOperation operation)
    {
        var parent = operation.Parent;
        while (parent is not null)
        {
            switch (parent)
            {
                case IVariableDeclaratorOperation declarator:
                    return AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(declarator.Symbol.Name);
                case ISimpleAssignmentOperation assignment:
                    var targetName = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(assignment.Target);
                    return AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(targetName);
                case IFieldInitializerOperation fieldInit:
                    foreach (var field in fieldInit.InitializedFields)
                    {
                        if (AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(field.Name))
                        {
                            return true;
                        }
                    }

                    return false;
                case IPropertyInitializerOperation propInit:
                    foreach (var prop in propInit.InitializedProperties)
                    {
                        if (AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(prop.Name))
                        {
                            return true;
                        }
                    }

                    return false;
                case IArgumentOperation argument when argument.Parameter is not null:
                    if (AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(argument.Parameter.Name))
                    {
                        return true;
                    }

                    break;
                case IReturnOperation:
                    return IsEnclosingMethodSecurityNamed(parent);
            }

            parent = parent.Parent;
        }

        return false;
    }

    private static bool IsEnclosingMethodSecurityNamed(IOperation operation)
    {
        var syntax = operation.Syntax.Parent;
        while (syntax is not null)
        {
            if (operation.SemanticModel?.GetDeclaredSymbol(syntax) is IMethodSymbol methodSymbol)
            {
                return AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(methodSymbol.Name);
            }

            syntax = syntax.Parent;
        }

        return false;
    }
}
