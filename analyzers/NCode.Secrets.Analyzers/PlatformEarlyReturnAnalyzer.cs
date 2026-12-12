// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;

namespace NCode.Secrets.Analyzers;

/// <summary>
/// Reports a test that returns early where the platform lacks a capability, which the run would count as passed.
/// </summary>
// See ADR-1606.
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class PlatformEarlyReturnAnalyzer : DiagnosticAnalyzer
{
    /// <summary>
    /// The identifier of the diagnostic that reports a test returning early where the platform lacks a capability.
    /// </summary>
    public const string DiagnosticId = "NCS0007";

    /// <summary>
    /// The full name of xUnit's fact attribute, which the theory attribute derives from.
    /// </summary>
    private const string FactAttributeName = "Xunit.FactAttribute";

    /// <summary>
    /// The full name of the exception a platform throws for a capability it lacks.
    /// </summary>
    private const string PlatformNotSupportedName = "System.PlatformNotSupportedException";

    /// <summary>
    /// The descriptor of the diagnostic that reports a test returning early where the platform lacks a capability.
    /// </summary>
    private static DiagnosticDescriptor Rule { get; } =
        new(
            DiagnosticId,
            title: "Skip a test the platform can't run instead of returning from it",
            messageFormat: "Skip this test with Assert.SkipUnless, Assert.SkipWhen or Assert.Skip instead of returning, so the run reports it as skipped",
            category: "Design",
            defaultSeverity: DiagnosticSeverity.Error,
            isEnabledByDefault: true,
            description: "In a method with an xUnit [Fact] or [Theory] attribute, an if statement without an else whose condition reads a member named Is...Supported, such as MLDsa.IsSupported, and whose body is only a return statement, or a catch clause of PlatformNotSupportedException whose body is only a return statement, ends the test as passed where the platform lacks the capability. Assert.SkipUnless, Assert.SkipWhen or Assert.Skip reports it as skipped, with a reason. A return inside a lambda or a local function is not reported. Generated code is not analyzed.",
            helpLinkUri: "https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md"
        );

    /// <summary>
    /// Reports an if statement that returns from a test when a support check says so.
    /// </summary>
    /// <param name="context">The context of the if statement to analyze.</param>
    private static void AnalyzeIf(SyntaxNodeAnalysisContext context)
    {
        var statement = (IfStatementSyntax)context.Node;
        if (statement.Else is not null || !IsBareReturn(statement.Statement))
        {
            return;
        }

        if (!ReadsSupportCheck(statement.Condition))
        {
            return;
        }

        ReportInTest(context, statement);
    }

    /// <summary>
    /// Reports a catch clause of <see cref="PlatformNotSupportedException" /> that returns from a test.
    /// </summary>
    /// <param name="context">The context of the catch clause to analyze.</param>
    private static void AnalyzeCatch(SyntaxNodeAnalysisContext context)
    {
        var clause = (CatchClauseSyntax)context.Node;
        if (clause.Declaration is not { } declaration || !IsBareReturn(clause.Block))
        {
            return;
        }

        var semanticModel = context.SemanticModel;
        var typeInfo = semanticModel.GetTypeInfo(declaration.Type, context.CancellationToken);
        if (typeInfo.Type?.ToDisplayString() != PlatformNotSupportedName)
        {
            return;
        }

        ReportInTest(context, clause);
    }

    /// <summary>
    /// Reports a diagnostic on a node when the member that holds it, outside any lambda or local function, is a test
    /// method.
    /// </summary>
    /// <param name="context">The context of the node to report.</param>
    /// <param name="node">The node to report.</param>
    private static void ReportInTest(SyntaxNodeAnalysisContext context, SyntaxNode node)
    {
        var member = node.Ancestors()
            .FirstOrDefault(ancestor =>
                ancestor
                    is AnonymousFunctionExpressionSyntax
                        or LocalFunctionStatementSyntax
                        or BaseMethodDeclarationSyntax
            );
        if (member is not MethodDeclarationSyntax method)
        {
            return;
        }

        var symbol = context.SemanticModel.GetDeclaredSymbol(method, context.CancellationToken);
        if (symbol is null || !IsTest(symbol))
        {
            return;
        }

        var location = node.GetLocation();
        var diagnostic = Diagnostic.Create(Rule, location);
        context.ReportDiagnostic(diagnostic);
    }

    /// <summary>
    /// Determines whether a statement is only a <see langword="return" /> without a value, alone or in a block.
    /// </summary>
    /// <param name="statement">The statement to inspect.</param>
    /// <returns>
    /// <see langword="true" /> when the statement returns without a value and does nothing else; otherwise,
    /// <see langword="false" />.
    /// </returns>
    private static bool IsBareReturn(StatementSyntax statement)
    {
        if (statement is BlockSyntax block)
        {
            return block.Statements.Count == 1 && IsBareReturn(block.Statements[0]);
        }

        return statement is ReturnStatementSyntax { Expression: null };
    }

    /// <summary>
    /// Determines whether a condition reads a member whose name starts with <c>Is</c> and ends with
    /// <c>Supported</c>, such as <c>MLDsa.IsSupported</c> or <c>CompositeMLDsa.IsAlgorithmSupported</c>.
    /// </summary>
    /// <param name="condition">The condition to inspect.</param>
    /// <returns>
    /// <see langword="true" /> when the condition reads such a member; otherwise, <see langword="false" />.
    /// </returns>
    private static bool ReadsSupportCheck(ExpressionSyntax condition)
    {
        foreach (var name in condition.DescendantNodesAndSelf().OfType<SimpleNameSyntax>())
        {
            var text = name.Identifier.ValueText;
            if (
                text.StartsWith("Is", StringComparison.Ordinal)
                && text.EndsWith("Supported", StringComparison.Ordinal)
            )
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether a method carries xUnit's fact attribute or an attribute that derives from it, such as the
    /// theory attribute.
    /// </summary>
    /// <param name="method">The method to inspect.</param>
    /// <returns>
    /// <see langword="true" /> when the method is a test; otherwise, <see langword="false" />.
    /// </returns>
    private static bool IsTest(IMethodSymbol method)
    {
        foreach (var attribute in method.GetAttributes())
        {
            for (var type = attribute.AttributeClass; type is not null; type = type.BaseType)
            {
                if (type.ToDisplayString() == FactAttributeName)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <inheritdoc />
    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

    /// <inheritdoc />
    public override void Initialize(AnalysisContext context)
    {
        context.EnableConcurrentExecution();
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.RegisterSyntaxNodeAction(AnalyzeIf, SyntaxKind.IfStatement);
        context.RegisterSyntaxNodeAction(AnalyzeCatch, SyntaxKind.CatchClause);
    }
}
