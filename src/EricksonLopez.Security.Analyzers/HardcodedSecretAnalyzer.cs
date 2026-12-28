// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Analyzers;

using System;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

/// <summary>
/// Represents a diagnostic analyzer that detects hardcoded secrets, cryptographic keys, and constant credentials in source code.
/// </summary>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class HardcodedSecretAnalyzer : DiagnosticAnalyzer
{
    private const int MinimumSecretLiteralLength = 4;

    internal static readonly DiagnosticDescriptor Rule = new(
        id: DiagnosticIds.HardcodedSecret,
        title: "Hardcoded secret or key detected",
        messageFormat: "'{0}' appears to be a hardcoded secret or cryptographic key. " +
                       "Secrets should be loaded from configuration, environment variables, or a secrets manager (e.g. HashiCorp Vault, Azure Key Vault).",
        category: "Security",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        description: "Hardcoded secrets and cryptographic keys in source code are committed to version control, " +
                     "embedded in compiled binaries, and cannot be rotated without code changes. " +
                     "Load secrets at runtime via ISecretStore, ISecretResolver, IKeyStore, or environment configuration.",
        helpLinkUri: "https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/analyzers.md#els0003");

    /// <summary>
    /// Gets a set of descriptors for the diagnostic rules that this analyzer is capable of producing.
    /// </summary>
    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics =>
        ImmutableArray.Create(Rule);

    /// <inheritdoc/>
    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterOperationAction(AnalyzeVariableDeclarator, OperationKind.VariableDeclarator);
        context.RegisterOperationAction(AnalyzeFieldInitializer, OperationKind.FieldInitializer);
        context.RegisterOperationAction(AnalyzePropertyInitializer, OperationKind.PropertyInitializer);
        context.RegisterOperationAction(AnalyzeSimpleAssignment, OperationKind.SimpleAssignment);
        context.RegisterOperationAction(AnalyzeArgument, OperationKind.Argument);
    }

    private static void AnalyzeVariableDeclarator(OperationAnalysisContext context)
    {
        var declarator = (IVariableDeclaratorOperation)context.Operation;
        var initializer = declarator.Initializer ?? (declarator.Parent as IVariableDeclarationOperation)?.Initializer;
        if (initializer?.Value is null)
        {
            return;
        }

        var name = declarator.Symbol.Name;
        if (AnalyzerSemanticHelpers.IsSensitiveSecretTargetName(name) &&
            IsHardcodedSecretValue(initializer.Value, includeZeroFilledByteAllocation: false))
        {
            context.ReportDiagnostic(Diagnostic.Create(Rule, declarator.Syntax.GetLocation(), name));
        }
    }

    private static void AnalyzeFieldInitializer(OperationAnalysisContext context)
    {
        var fieldInit = (IFieldInitializerOperation)context.Operation;
        if (!IsHardcodedSecretValue(fieldInit.Value, includeZeroFilledByteAllocation: false))
        {
            return;
        }

        foreach (var field in fieldInit.InitializedFields)
        {
            if (AnalyzerSemanticHelpers.IsSensitiveSecretTargetName(field.Name))
            {
                var location = field.Locations.Length > 0 ? field.Locations[0] : fieldInit.Syntax.GetLocation();
                context.ReportDiagnostic(Diagnostic.Create(Rule, location, field.Name));
            }
        }
    }

    private static void AnalyzePropertyInitializer(OperationAnalysisContext context)
    {
        var propInit = (IPropertyInitializerOperation)context.Operation;
        if (!IsHardcodedSecretValue(propInit.Value, includeZeroFilledByteAllocation: false))
        {
            return;
        }

        foreach (var property in propInit.InitializedProperties)
        {
            if (AnalyzerSemanticHelpers.IsSensitiveSecretTargetName(property.Name))
            {
                var location = property.Locations.Length > 0 ? property.Locations[0] : propInit.Syntax.GetLocation();
                context.ReportDiagnostic(Diagnostic.Create(Rule, location, property.Name));
            }
        }
    }

    private static void AnalyzeSimpleAssignment(OperationAnalysisContext context)
    {
        var assignment = (ISimpleAssignmentOperation)context.Operation;
        var unwrappedTarget = AnalyzerSemanticHelpers.UnwrapConversion(assignment.Target);
        if (unwrappedTarget is IArrayElementReferenceOperation)
        {
            return;
        }

        var targetName = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(unwrappedTarget);
        if (AnalyzerSemanticHelpers.IsSensitiveSecretTargetName(targetName) &&
            IsHardcodedSecretValue(assignment.Value, includeZeroFilledByteAllocation: false))
        {
            context.ReportDiagnostic(Diagnostic.Create(Rule, assignment.Syntax.GetLocation(), targetName));
        }
    }

    private static void AnalyzeArgument(OperationAnalysisContext context)
    {
        var argument = (IArgumentOperation)context.Operation;
        var parameter = argument.Parameter;
        if (parameter is null)
        {
            return;
        }

        var containingCallable = parameter.ContainingSymbol;
        var containingType = containingCallable?.ContainingType;
        if (IsEncodingOrConvertHelper(containingType))
        {
            return;
        }

        var isSecretBufferFactory = containingType?.Name == "SecretBuffer" &&
                                    containingCallable?.Name is "FromSpan" or "FromUtf8";
        var isSensitiveParam = isSecretBufferFactory ||
                               AnalyzerSemanticHelpers.IsSensitiveSecretTargetName(parameter.Name);

        if (!isSensitiveParam)
        {
            return;
        }

        var allowZeroByteArray = IsCryptographicKeyConsumer(containingType, parameter.Name);
        if (IsHardcodedSecretValue(argument.Value, allowZeroByteArray))
        {
            context.ReportDiagnostic(Diagnostic.Create(Rule, argument.Syntax.GetLocation(), parameter.Name));
        }
    }

    private static bool IsEncodingOrConvertHelper(INamedTypeSymbol? type)
    {
        if (type is null)
        {
            return false;
        }

        return (type.Name == "Convert" && type.ContainingNamespace?.ToDisplayString() == "System") ||
               AnalyzerSemanticHelpers.InheritsFromOrEquals(type, "Encoding", "System.Text");
    }

    private static bool IsCryptographicKeyConsumer(INamedTypeSymbol? type, string parameterName)
    {
        if (type is null)
        {
            return false;
        }

        if (parameterName.IndexOf("key", StringComparison.OrdinalIgnoreCase) < 0 &&
            parameterName.IndexOf("secret", StringComparison.OrdinalIgnoreCase) < 0 &&
            parameterName.IndexOf("pepper", StringComparison.OrdinalIgnoreCase) < 0)
        {
            return false;
        }

        var ns = type.ContainingNamespace?.ToDisplayString() ?? string.Empty;
        return ns.StartsWith("System.Security.Cryptography", StringComparison.Ordinal) ||
               AnalyzerSemanticHelpers.IsEricksonLopezSecurityNamespace(type.ContainingNamespace);
    }

    private static bool IsHardcodedSecretValue(IOperation operation, bool includeZeroFilledByteAllocation)
    {
        var current = AnalyzerSemanticHelpers.UnwrapConversion(operation);

        if (current.ConstantValue is { HasValue: true, Value: string constantStr })
        {
            return !string.IsNullOrWhiteSpace(constantStr) && constantStr.Length >= MinimumSecretLiteralLength;
        }

        if (current is IUtf8StringOperation utf8Op)
        {
            return !string.IsNullOrWhiteSpace(utf8Op.Value) && utf8Op.Value.Length >= MinimumSecretLiteralLength;
        }

        return current switch
        {
            IArrayCreationOperation arrayCreation => IsHardcodedByteArray(arrayCreation, includeZeroFilledByteAllocation),
            ICollectionExpressionOperation collectionExpr => IsHardcodedByteCollection(collectionExpr),
            IInvocationOperation invocation => IsHardcodedByteConversionInvocation(invocation),
            _ => false,
        };
    }

    private static bool IsHardcodedByteArray(IArrayCreationOperation arrayCreation, bool includeZeroFilledByteAllocation)
    {
        if (arrayCreation.Type is not IArrayTypeSymbol { ElementType.SpecialType: SpecialType.System_Byte })
        {
            return false;
        }

        if (arrayCreation.Initializer is { ElementValues: var elements })
        {
            if (elements.Length < MinimumSecretLiteralLength)
            {
                return false;
            }

            foreach (var element in elements)
            {
                if (!AnalyzerSemanticHelpers.UnwrapConversion(element).ConstantValue.HasValue)
                {
                    return false;
                }
            }

            return true;
        }

        if (includeZeroFilledByteAllocation &&
            arrayCreation.DimensionSizes.Length == 1 &&
            arrayCreation.DimensionSizes[0].ConstantValue is { HasValue: true, Value: int length } &&
            length >= MinimumSecretLiteralLength)
        {
            return true;
        }

        return false;
    }

    private static bool IsHardcodedByteCollection(ICollectionExpressionOperation collectionExpr)
    {
        if (!IsByteCollectionTargetType(collectionExpr.Type) ||
            collectionExpr.Elements.Length < MinimumSecretLiteralLength)
        {
            return false;
        }

        foreach (var element in collectionExpr.Elements)
        {
            if (element is ISpreadOperation ||
                !AnalyzerSemanticHelpers.UnwrapConversion(element).ConstantValue.HasValue)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsByteCollectionTargetType(ITypeSymbol? type)
    {
        if (type is IArrayTypeSymbol { ElementType.SpecialType: SpecialType.System_Byte })
        {
            return true;
        }

        return type is INamedTypeSymbol { TypeArguments.Length: 1 } named &&
               named.TypeArguments[0].SpecialType == SpecialType.System_Byte;
    }

    private static bool IsHardcodedByteConversionInvocation(IInvocationOperation invocation)
    {
        var method = invocation.TargetMethod;
        var containingType = method.ContainingType;

        if (method.Name is "FromBase64String" or "FromHexString" &&
            containingType.Name == "Convert" &&
            containingType.ContainingNamespace?.ToDisplayString() == "System" &&
            invocation.Arguments.Length >= 1)
        {
            return IsHardcodedSecretValue(invocation.Arguments[0].Value, includeZeroFilledByteAllocation: false);
        }

        if (method.Name == "GetBytes" &&
            AnalyzerSemanticHelpers.InheritsFromOrEquals(containingType, "Encoding", "System.Text") &&
            invocation.Arguments.Length >= 1)
        {
            return IsHardcodedSecretValue(invocation.Arguments[0].Value, includeZeroFilledByteAllocation: false);
        }

        if (method.Name == "ToArray")
        {
            if (invocation.Instance is not null)
            {
                return IsHardcodedSecretValue(invocation.Instance, includeZeroFilledByteAllocation: false);
            }

            if (invocation.Arguments.Length >= 1)
            {
                return IsHardcodedSecretValue(invocation.Arguments[0].Value, includeZeroFilledByteAllocation: false);
            }
        }

        return false;
    }
}
