// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Analyzers;

using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

/// <summary>
/// Represents a diagnostic analyzer that detects non-constant-time equality comparisons on security-sensitive values.
/// </summary>
/// <remarks>
/// Identifies semantic equality, comparison, pattern-matching, and sequence-equality operations on operands whose symbols
/// or types indicate cryptographic tokens, keys, MAC tags, hashes, or passwords, recommending constant-time alternatives
/// to mitigate side-channel timing attacks.
/// </remarks>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class NonConstantTimeComparisonAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        id: DiagnosticIds.NonConstantTimeComparison,
        title: "Use constant-time comparison for security-sensitive values",
        messageFormat: "Comparing '{0}' with '{1}' using '{2}' may be vulnerable to timing side-channel attacks. " +
                       "Use CryptographicOperations.FixedTimeEquals() for byte sequences, or ConstantTimeComparer.Shared.FixedTimeEquals() for strings.",
        category: "Security",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        description: "Short-circuiting equality and comparison operations (==, !=, Equals, SequenceEqual, Compare, and constant pattern matching) " +
                     "on byte sequences and security-sensitive strings are vulnerable to timing side-channel attacks because they abort on the first " +
                     "non-equal byte or character.",
        helpLinkUri: "https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/analyzers.md#els0001");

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
        context.RegisterOperationAction(AnalyzeBinaryOperation, OperationKind.Binary);
        context.RegisterOperationAction(AnalyzeInvocationOperation, OperationKind.Invocation);
        context.RegisterOperationAction(AnalyzeIsPatternOperation, OperationKind.IsPattern);
        context.RegisterOperationAction(AnalyzeSwitchOperation, OperationKind.Switch);
        context.RegisterOperationAction(AnalyzeSwitchExpressionOperation, OperationKind.SwitchExpression);
    }

    private static void AnalyzeBinaryOperation(OperationAnalysisContext context)
    {
        var binary = (IBinaryOperation)context.Operation;
        if (binary.OperatorKind is not (BinaryOperatorKind.Equals or BinaryOperatorKind.NotEquals))
        {
            return;
        }

        if (AnalyzerSemanticHelpers.IsNullConstant(binary.LeftOperand) ||
            AnalyzerSemanticHelpers.IsNullConstant(binary.RightOperand))
        {
            return;
        }

        var left = AnalyzerSemanticHelpers.UnwrapConversion(binary.LeftOperand);
        var right = AnalyzerSemanticHelpers.UnwrapConversion(binary.RightOperand);

        if (!IsDirectEqualityTargetType(left.Type) && !IsDirectEqualityTargetType(right.Type))
        {
            return;
        }

        var leftId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(left);
        var rightId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(right);

        if (!IsSensitiveOperand(left, leftId) && !IsSensitiveOperand(right, rightId))
        {
            return;
        }

        var operatorText = binary.OperatorKind == BinaryOperatorKind.Equals ? "==" : "!=";
        context.ReportDiagnostic(Diagnostic.Create(
            Rule,
            binary.Syntax.GetLocation(),
            leftId ?? left.Syntax.ToString(),
            rightId ?? right.Syntax.ToString(),
            operatorText));
    }

    private static void AnalyzeInvocationOperation(OperationAnalysisContext context)
    {
        var invocation = (IInvocationOperation)context.Operation;
        var method = invocation.TargetMethod;
        var methodName = method.Name;

        if (methodName is not ("Equals" or "SequenceEqual" or "Compare" or "CompareOrdinal" or "CompareTo"))
        {
            return;
        }

        IOperation first;
        IOperation second;

        if (invocation.Instance is not null &&
            IsInvocationComparableSecretType(invocation.Instance.Type) &&
            invocation.Arguments.Length >= 1)
        {
            first = invocation.Instance;
            second = invocation.Arguments[0].Value;
        }
        else if (invocation.Arguments.Length >= 2)
        {
            first = invocation.Arguments[0].Value;
            second = invocation.Arguments[1].Value;
        }
        else
        {
            return;
        }

        if (AnalyzerSemanticHelpers.IsNullConstant(first) ||
            AnalyzerSemanticHelpers.IsNullConstant(second))
        {
            return;
        }

        var unwrappedFirst = AnalyzerSemanticHelpers.UnwrapConversion(first);
        var unwrappedSecond = AnalyzerSemanticHelpers.UnwrapConversion(second);

        if (!IsInvocationComparableSecretType(unwrappedFirst.Type) &&
            !IsInvocationComparableSecretType(unwrappedSecond.Type))
        {
            return;
        }

        var firstId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(unwrappedFirst);
        var secondId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(unwrappedSecond);

        if (!IsSensitiveOperand(unwrappedFirst, firstId) &&
            !IsSensitiveOperand(unwrappedSecond, secondId))
        {
            return;
        }

        context.ReportDiagnostic(Diagnostic.Create(
            Rule,
            invocation.Syntax.GetLocation(),
            firstId ?? unwrappedFirst.Syntax.ToString(),
            secondId ?? unwrappedSecond.Syntax.ToString(),
            methodName));
    }

    private static void AnalyzeIsPatternOperation(OperationAnalysisContext context)
    {
        var isPattern = (IIsPatternOperation)context.Operation;
        var target = AnalyzerSemanticHelpers.UnwrapConversion(isPattern.Value);

        if (target.Type?.SpecialType != SpecialType.System_String)
        {
            return;
        }

        var targetId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(target);
        if (!IsSensitiveOperand(target, targetId))
        {
            return;
        }

        var matchedConstant = FindNonNullStringPatternConstant(isPattern.Pattern);
        if (matchedConstant is null)
        {
            return;
        }

        var patternId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(matchedConstant) ?? matchedConstant.Syntax.ToString();
        context.ReportDiagnostic(Diagnostic.Create(
            Rule,
            isPattern.Syntax.GetLocation(),
            targetId ?? target.Syntax.ToString(),
            patternId,
            "is"));
    }

    private static void AnalyzeSwitchOperation(OperationAnalysisContext context)
    {
        var switchOp = (ISwitchOperation)context.Operation;
        var target = AnalyzerSemanticHelpers.UnwrapConversion(switchOp.Value);
        if (target.Type?.SpecialType != SpecialType.System_String)
        {
            return;
        }

        var targetId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(target);
        if (!IsSensitiveOperand(target, targetId))
        {
            return;
        }

        foreach (var switchCase in switchOp.Cases)
        {
            foreach (var clause in switchCase.Clauses)
            {
                if (clause is ISingleValueCaseClauseOperation { Value: var caseVal } &&
                    !AnalyzerSemanticHelpers.IsNullConstant(caseVal))
                {
                    context.ReportDiagnostic(Diagnostic.Create(
                        Rule,
                        switchOp.Value.Syntax.GetLocation(),
                        targetId ?? target.Syntax.ToString(),
                        caseVal.Syntax.ToString(),
                        "switch"));
                    return;
                }

                if (clause is IPatternCaseClauseOperation { Pattern: var pattern } &&
                    FindNonNullStringPatternConstant(pattern) is { } matched)
                {
                    context.ReportDiagnostic(Diagnostic.Create(
                        Rule,
                        switchOp.Value.Syntax.GetLocation(),
                        targetId ?? target.Syntax.ToString(),
                        matched.Syntax.ToString(),
                        "switch"));
                    return;
                }
            }
        }
    }

    private static void AnalyzeSwitchExpressionOperation(OperationAnalysisContext context)
    {
        var switchExpr = (ISwitchExpressionOperation)context.Operation;
        var target = AnalyzerSemanticHelpers.UnwrapConversion(switchExpr.Value);
        if (target.Type?.SpecialType != SpecialType.System_String)
        {
            return;
        }

        var targetId = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(target);
        if (!IsSensitiveOperand(target, targetId))
        {
            return;
        }

        foreach (var arm in switchExpr.Arms)
        {
            if (FindNonNullStringPatternConstant(arm.Pattern) is { } matched)
            {
                context.ReportDiagnostic(Diagnostic.Create(
                    Rule,
                    switchExpr.Syntax.GetLocation(),
                    targetId ?? target.Syntax.ToString(),
                    matched.Syntax.ToString(),
                    "switch"));
                return;
            }
        }
    }

    private static IOperation? FindNonNullStringPatternConstant(IPatternOperation pattern)
    {
        switch (pattern)
        {
            case IConstantPatternOperation constant when
                constant.Value.ConstantValue is { HasValue: true, Value: string }:
                return constant.Value;
            case INegatedPatternOperation negated:
                return FindNonNullStringPatternConstant(negated.Pattern);
            case IBinaryPatternOperation binaryPattern:
                return FindNonNullStringPatternConstant(binaryPattern.LeftPattern) ??
                       FindNonNullStringPatternConstant(binaryPattern.RightPattern);
            default:
                return null;
        }
    }

    private static bool IsSensitiveOperand(IOperation operand, string? symbolName) =>
        AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(symbolName) ||
        AnalyzerSemanticHelpers.IsSemanticSecretType(operand.Type);

    private static bool IsDirectEqualityTargetType(ITypeSymbol? type)
    {
        if (type is null)
        {
            return false;
        }

        if (type.SpecialType == SpecialType.System_String)
        {
            return true;
        }

        return IsByteArrayOrSpan(type);
    }

    private static bool IsInvocationComparableSecretType(ITypeSymbol? type)
    {
        if (type is null)
        {
            return false;
        }

        if (IsDirectEqualityTargetType(type))
        {
            return true;
        }

        if (type is INamedTypeSymbol named)
        {
            if (named.Name is "ReadOnlySpan" or "Span" or "ReadOnlyMemory" or "Memory" or "ImmutableArray" or "IEnumerable" &&
                named.TypeArguments.Length == 1 &&
                named.TypeArguments[0].SpecialType is SpecialType.System_Byte or SpecialType.System_Char)
            {
                return true;
            }
        }

        foreach (var iface in type.AllInterfaces)
        {
            if (iface.Name == "IEnumerable" &&
                iface.TypeArguments.Length == 1 &&
                iface.TypeArguments[0].SpecialType == SpecialType.System_Byte)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsByteArrayOrSpan(ITypeSymbol type)
    {
        if (type is IArrayTypeSymbol arrayType)
        {
            return arrayType.ElementType.SpecialType == SpecialType.System_Byte;
        }

        return type is INamedTypeSymbol namedType &&
               namedType.Name is "ReadOnlySpan" or "Span" &&
               namedType.TypeArguments.Length == 1 &&
               namedType.TypeArguments[0].SpecialType == SpecialType.System_Byte;
    }
}
