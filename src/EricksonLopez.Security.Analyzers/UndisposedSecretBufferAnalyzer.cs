// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Analyzers;

using System.Collections.Generic;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

/// <summary>
/// Represents a diagnostic analyzer that detects secret buffers and cryptographic keys that are not properly disposed.
/// </summary>
/// <remarks>
/// Ensures that instances of <c>SecretBuffer</c>, <c>ISecretBuffer</c>, and <c>CryptographicKey</c> are scoped within
/// <c>using</c> statements, explicitly disposed, or transferred to caller/owner responsibility so sensitive memory is zeroed.
/// </remarks>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class UndisposedSecretBufferAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        id: DiagnosticIds.UndisposedSecretBuffer,
        title: "SecretBuffer must be disposed to zero sensitive memory",
        messageFormat: "'{0}' is a SecretBuffer that should be disposed with 'using' to ensure sensitive bytes are zeroed from memory when no longer needed",
        category: "Security",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        description: "SecretBuffer and CryptographicKey hold sensitive material in managed memory. If not disposed, " +
                     "deterministic ZeroMemory scrubbing in Dispose() is never invoked, leaving secret bytes " +
                     "accessible in memory beyond their intended lifetime.",
        helpLinkUri: "https://github.com/ericksonlopezf/dotnet-security/blob/main/docs/analyzers.md#els0002");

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
        context.RegisterOperationBlockAction(AnalyzeOperationBlock);
        context.RegisterSymbolAction(AnalyzeMemberSymbol, SymbolKind.Field, SymbolKind.Property);
    }

    private static void AnalyzeMemberSymbol(SymbolAnalysisContext context)
    {
        if (context.Symbol.IsStatic)
        {
            return;
        }

        ITypeSymbol? memberType = context.Symbol switch
        {
            IFieldSymbol field when !field.IsImplicitlyDeclared => field.Type,
            IPropertySymbol property when IsAutoProperty(property) => property.Type,
            _ => null,
        };

        if (!AnalyzerSemanticHelpers.IsDisposableSecretType(memberType))
        {
            return;
        }

        var containingType = context.Symbol.ContainingType;
        if (containingType is null || AnalyzerSemanticHelpers.ImplementsIDisposable(containingType))
        {
            return;
        }

        if (context.Symbol.Locations.Length > 0)
        {
            context.ReportDiagnostic(Diagnostic.Create(
                Rule,
                context.Symbol.Locations[0],
                context.Symbol.Name));
        }
    }

    private static bool IsAutoProperty(IPropertySymbol property)
    {
        foreach (var member in property.ContainingType.GetMembers())
        {
            if (member is IFieldSymbol field &&
                SymbolEqualityComparer.Default.Equals(field.AssociatedSymbol, property))
            {
                return true;
            }
        }

        return false;
    }

    private static void AnalyzeOperationBlock(OperationBlockAnalysisContext context)
    {
        var candidateDeclarators = new List<(ILocalSymbol Local, IVariableDeclaratorOperation Declarator)>();
        var escapedOrDisposedLocals = new HashSet<ISymbol>(SymbolEqualityComparer.Default);

        foreach (var root in context.OperationBlocks)
        {
            if (root is IFieldInitializerOperation or IPropertyInitializerOperation)
            {
                continue;
            }

            foreach (var operation in root.DescendantsAndSelf())
            {
                switch (operation)
                {
                    case IVariableDeclaratorOperation declarator:
                        InspectVariableDeclarator(declarator, candidateDeclarators);
                        break;

                    case IReturnOperation { ReturnedValue: { } returnedValue }:
                        MarkReferencedLocalsSafe(returnedValue, escapedOrDisposedLocals);
                        break;

                    case ISimpleAssignmentOperation assignment:
                        var unwrappedTarget = AnalyzerSemanticHelpers.UnwrapConversion(assignment.Target);
                        if (unwrappedTarget is IFieldReferenceOperation or IPropertyReferenceOperation)
                        {
                            MarkReferencedLocalsSafe(assignment.Value, escapedOrDisposedLocals);
                        }
                        else if (unwrappedTarget is IDiscardOperation &&
                                 IsOwnedSecretAllocation(assignment.Value, out var discardedOp))
                        {
                            context.ReportDiagnostic(Diagnostic.Create(
                                Rule,
                                discardedOp.Syntax.GetLocation(),
                                discardedOp.Syntax.ToString()));
                        }

                        break;

                    case IExpressionStatementOperation exprStmt:
                        if (IsOwnedSecretAllocation(exprStmt.Operation, out var standaloneOp))
                        {
                            context.ReportDiagnostic(Diagnostic.Create(
                                Rule,
                                standaloneOp.Syntax.GetLocation(),
                                standaloneOp.Syntax.ToString()));
                        }

                        break;

                    case IObjectCreationOperation objectCreation:
                        foreach (var arg in objectCreation.Arguments)
                        {
                            MarkReferencedLocalsSafe(arg.Value, escapedOrDisposedLocals);
                        }

                        break;

                    case IInvocationOperation invocation:
                        if (invocation.TargetMethod.Name is "Dispose" or "DisposeAsync" &&
                            invocation.Instance is not null)
                        {
                            MarkReferencedLocalsSafe(invocation.Instance, escapedOrDisposedLocals);
                        }

                        break;
                }
            }
        }

        foreach (var (local, declarator) in candidateDeclarators)
        {
            if (escapedOrDisposedLocals.Contains(local))
            {
                continue;
            }

            context.ReportDiagnostic(Diagnostic.Create(
                Rule,
                declarator.Syntax.GetLocation(),
                local.Name));
        }
    }

    private static void InspectVariableDeclarator(
        IVariableDeclaratorOperation declarator,
        List<(ILocalSymbol Local, IVariableDeclaratorOperation Declarator)> candidateDeclarators)
    {
        var local = declarator.Symbol;
        if (local.IsUsing)
        {
            return;
        }

        var initializer = declarator.Initializer ?? (declarator.Parent as IVariableDeclarationOperation)?.Initializer;
        if (initializer?.Value is null)
        {
            return;
        }

        var initValue = UnwrapAwaitAndConversion(initializer.Value);
        if (AnalyzerSemanticHelpers.IsNullConstant(initValue) ||
            initValue is IDefaultValueOperation ||
            IsEmptySingletonAccess(initValue))
        {
            return;
        }

        if (!AnalyzerSemanticHelpers.IsDisposableSecretType(local.Type) &&
            !AnalyzerSemanticHelpers.IsDisposableSecretType(initValue.Type))
        {
            return;
        }

        candidateDeclarators.Add((local, declarator));
    }

    private static bool IsOwnedSecretAllocation(IOperation operation, out IOperation allocationOp)
    {
        var unwrapped = UnwrapAwaitAndConversion(operation);
        if ((unwrapped is IObjectCreationOperation or IInvocationOperation) &&
            !IsEmptySingletonAccess(unwrapped) &&
            AnalyzerSemanticHelpers.IsDisposableSecretType(unwrapped.Type))
        {
            allocationOp = unwrapped;
            return true;
        }

        allocationOp = operation;
        return false;
    }

    private static bool IsEmptySingletonAccess(IOperation operation) =>
        operation switch
        {
            IPropertyReferenceOperation { Property.Name: "Empty" } => true,
            IFieldReferenceOperation { Field.Name: "Empty" } => true,
            _ => false,
        };

    private static IOperation UnwrapAwaitAndConversion(IOperation operation)
    {
        var current = operation;
        while (true)
        {
            if (current is IConversionOperation conversion)
            {
                current = conversion.Operand;
            }
            else if (current is IAwaitOperation awaitOp)
            {
                current = awaitOp.Operation;
            }
            else
            {
                return current;
            }
        }
    }

    private static void MarkReferencedLocalsSafe(IOperation operation, HashSet<ISymbol> safeLocals)
    {
        foreach (var child in operation.DescendantsAndSelf())
        {
            if (child is ILocalReferenceOperation localRef)
            {
                safeLocals.Add(localRef.Local);
            }
        }
    }
}
