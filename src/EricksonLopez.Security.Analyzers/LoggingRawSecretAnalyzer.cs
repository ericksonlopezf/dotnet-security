// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Analyzers;

using System.Collections.Generic;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

/// <summary>
/// Represents a diagnostic analyzer that detects when security-sensitive values are written to logging or telemetry sinks without redaction.
/// </summary>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class LoggingRawSecretAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        id: DiagnosticIds.LoggingRawSecret,
        title: "Security-sensitive value passed to logger without Redacted<T>",
        messageFormat: "'{0}' appears to be a security-sensitive value. Wrap it in Redacted<T> before logging to prevent secret leakage in log sinks.",
        category: "Security",
        defaultSeverity: DiagnosticSeverity.Error,
        isEnabledByDefault: true,
        description: "Passing secrets, tokens, keys, or passwords directly to logging, console, debug/trace, or telemetry span sinks " +
                     "writes them in plaintext, exposing credentials in log aggregation backends and observability dashboards. " +
                     "Wrap the value in Redacted<T> from EricksonLopez.Security so only '[REDACTED]' is emitted.",
        helpLinkUri: "https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/analyzers.md#els0005");

    private static readonly HashSet<string> LoggerMethodNames =
    [
        "LogTrace", "LogDebug", "LogInformation", "LogWarning", "LogError", "LogCritical",
        "Log", "BeginScope",
    ];

    private static readonly HashSet<string> ConsoleAndDebugMethodNames =
    [
        "Write", "WriteLine", "WriteIf", "WriteLineIf",
        "TraceInformation", "TraceWarning", "TraceError", "Fail",
    ];

    private static readonly HashSet<string> ActivityTagMethodNames =
    [
        "SetTag", "AddTag", "SetCustomProperty",
    ];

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
        context.RegisterOperationAction(AnalyzeInvocation, OperationKind.Invocation);
    }

    private static void AnalyzeInvocation(OperationAnalysisContext context)
    {
        var invocation = (IInvocationOperation)context.Operation;
        if (!IsLoggingOrTelemetrySink(invocation, out var isActivityTagSink))
        {
            return;
        }

        for (var i = 0; i < invocation.Arguments.Length; i++)
        {
            var arg = invocation.Arguments[i];
            if (isActivityTagSink && (i == 0 || arg.Parameter?.Name is "key" or "propertyName"))
            {
                continue;
            }

            if (arg.Parameter?.Type is { Name: "ILogger" })
            {
                continue;
            }

            InspectLoggedExpression(context, arg.Value);
        }
    }

    private static bool IsLoggingOrTelemetrySink(IInvocationOperation invocation, out bool isActivityTagSink)
    {
        isActivityTagSink = false;
        var method = invocation.TargetMethod;
        var methodName = method.Name;
        var containingType = method.ContainingType;
        var containingNs = containingType.ContainingNamespace?.ToDisplayString();

        if (LoggerMethodNames.Contains(methodName))
        {
            if (IsILoggerSymbol(containingType) ||
                (containingType.Name == "LoggerExtensions" && containingNs == "Microsoft.Extensions.Logging"))
            {
                return true;
            }
        }

        if (ConsoleAndDebugMethodNames.Contains(methodName))
        {
            if (containingType.Name == "Console" && containingNs == "System")
            {
                return true;
            }

            if (containingType.Name is "Debug" or "Trace" && containingNs == "System.Diagnostics")
            {
                return true;
            }

            if (AnalyzerSemanticHelpers.InheritsFromOrEquals(containingType, "TextWriter", "System.IO") &&
                invocation.Instance is IPropertyReferenceOperation { Property: { Name: "Out" or "Error", ContainingType.Name: "Console" } })
            {
                return true;
            }
        }

        if (ActivityTagMethodNames.Contains(methodName) &&
            containingType.Name == "Activity" &&
            containingNs == "System.Diagnostics")
        {
            isActivityTagSink = true;
            return true;
        }

        return false;
    }

    private static bool IsILoggerSymbol(ITypeSymbol? type)
    {
        if (type is null)
        {
            return false;
        }

        if (type.TypeKind == TypeKind.Interface && type.Name == "ILogger")
        {
            return true;
        }

        foreach (var iface in type.AllInterfaces)
        {
            if (iface.Name == "ILogger")
            {
                return true;
            }
        }

        return false;
    }

    private static void InspectLoggedExpression(OperationAnalysisContext context, IOperation operation)
    {
        var current = AnalyzerSemanticHelpers.UnwrapConversion(operation);

        if (current.ConstantValue.HasValue)
        {
            return;
        }

        if (IsSemanticallyRedacted(current))
        {
            return;
        }

        switch (current)
        {
            case IInterpolatedStringOperation interpolated:
                foreach (var part in interpolated.Parts)
                {
                    if (part is IInterpolationOperation interpolation)
                    {
                        InspectLoggedExpression(context, interpolation.Expression);
                    }
                }

                return;

            case IArrayCreationOperation { Initializer: { } arrayInit }:
                foreach (var element in arrayInit.ElementValues)
                {
                    InspectLoggedExpression(context, element);
                }

                return;

            case ICollectionExpressionOperation collectionExpr:
                foreach (var element in collectionExpr.Elements)
                {
                    if (element is ISpreadOperation spread)
                    {
                        InspectLoggedExpression(context, spread.Operand);
                    }
                    else
                    {
                        InspectLoggedExpression(context, element);
                    }
                }

                return;

            case IInvocationOperation innerInvocation:
                var calleeName = innerInvocation.TargetMethod.Name;
                if (AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(calleeName) ||
                    AnalyzerSemanticHelpers.IsSemanticSecretType(innerInvocation.Type))
                {
                    context.ReportDiagnostic(Diagnostic.Create(
                        Rule,
                        innerInvocation.Syntax.GetLocation(),
                        calleeName));
                    return;
                }

                foreach (var innerArg in innerInvocation.Arguments)
                {
                    InspectLoggedExpression(context, innerArg.Value);
                }

                return;

            case IPropertyReferenceOperation propRef:
                if (IsSecretUnmaskingProperty(propRef.Property))
                {
                    context.ReportDiagnostic(Diagnostic.Create(
                        Rule,
                        propRef.Syntax.GetLocation(),
                        propRef.Property.Name));
                    return;
                }

                break;
        }

        var symbolName = AnalyzerSemanticHelpers.ExtractPrimarySymbolName(current);
        if (AnalyzerSemanticHelpers.IsSensitiveComparisonOrLogName(symbolName) ||
            AnalyzerSemanticHelpers.IsSemanticSecretType(current.Type))
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Rule,
                current.Syntax.GetLocation(),
                symbolName ?? current.Syntax.ToString()));
        }
    }

    private static bool IsSemanticallyRedacted(IOperation operation)
    {
        if (operation is IPropertyReferenceOperation { Property.Name: "UnsafeValue" })
        {
            return false;
        }

        if (operation.Type?.Name == "Redacted")
        {
            return true;
        }

        if (operation is IInvocationOperation invocation &&
            invocation.TargetMethod.ContainingType.Name == "Redacted" &&
            invocation.TargetMethod.Name is "From" or "Create")
        {
            return true;
        }

        return false;
    }

    private static bool IsSecretUnmaskingProperty(IPropertySymbol property)
    {
        if (property.Name is "UnsafeValue" or "PlaintextApiKey")
        {
            return true;
        }

        return property.Name == "Value" &&
               AnalyzerSemanticHelpers.IsEricksonLopezSecurityNamespace(property.ContainingType.ContainingNamespace) &&
               property.ContainingType.Name is "Secret" or "OpaqueToken" or "PasswordHash";
    }
}
