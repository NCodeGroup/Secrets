// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.CodeAnalysis;
using Xunit;

namespace NCode.Secrets.Analyzers.Tests;

public class PlatformEarlyReturnAnalyzerTests
{
    private static string Wrap(string members) => $$"""
        using System;

        namespace Xunit
        {
            public class FactAttribute : Attribute { }

            public class TheoryAttribute : FactAttribute { }
        }

        namespace Sample
        {
            using Xunit;

            static class Platform
            {
                public static bool IsSupported => true;

                public static bool IsAlgorithmSupported(int id) => id > 0;

                public static bool IsReady => true;
            }

            class C
            {
                static void Run(Action action) => action();

        {{members}}
            }
        }
        """;

    private static async ValueTask AssertReportsAsync(
        string members,
        string expectedText,
        CancellationToken cancellationToken
    )
    {
        var source = Wrap(members);

        var diagnostics = await AnalyzerHarness.AnalyzeAsync(
            source,
            new PlatformEarlyReturnAnalyzer(),
            cancellationToken
        );

        var diagnostic = Assert.Single(diagnostics);
        Assert.Equal("NCS0007", diagnostic.Id);
        Assert.Equal(DiagnosticSeverity.Error, diagnostic.Severity);
        var span = diagnostic.Location.SourceSpan;
        var reportedText = source.Substring(span.Start, span.Length);
        Assert.Equal(expectedText, reportedText);
    }

    private static async ValueTask AssertReportsNothingAsync(
        string members,
        CancellationToken cancellationToken
    )
    {
        var source = Wrap(members);

        var diagnostics = await AnalyzerHarness.AnalyzeAsync(
            source,
            new PlatformEarlyReturnAnalyzer(),
            cancellationToken
        );

        Assert.Empty(diagnostics);
    }

    #region Initialize Tests

    [Fact]
    public async Task Initialize_FactThatReturnsWhereUnsupported_ReportsTheIfStatement()
    {
        await AssertReportsAsync(
            "[Fact] public void T() { if (!Platform.IsSupported) return; }",
            "if (!Platform.IsSupported) return;",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_TheoryThatReturnsFromABlockWhereSupported_ReportsTheIfStatement()
    {
        await AssertReportsAsync(
            "[Theory] public void T(int id) { if (Platform.IsSupported) { return; } }",
            "if (Platform.IsSupported) { return; }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_ConditionThatJoinsSupportChecks_ReportsTheIfStatement()
    {
        await AssertReportsAsync(
            "[Fact] public void T() { if (!Platform.IsSupported || !Platform.IsAlgorithmSupported(1)) return; }",
            "if (!Platform.IsSupported || !Platform.IsAlgorithmSupported(1)) return;",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_CatchOfPlatformNotSupportedThatReturns_ReportsTheCatchClause()
    {
        await AssertReportsAsync(
            "[Fact] public void T() { try { Run(() => { }); } catch (PlatformNotSupportedException) { return; } }",
            "catch (PlatformNotSupportedException) { return; }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_ReturnOutsideATest_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "public void T() { if (!Platform.IsSupported) return; }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_ReturnInALambdaOfATest_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public void T() { Run(() => { if (!Platform.IsSupported) return; }); }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_ConditionWithoutASupportCheck_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public void T() { if (!Platform.IsReady) return; }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_IfWithAnElse_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public void T() { if (!Platform.IsSupported) return; else Run(() => { }); }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_CatchOfAnotherExceptionThatReturns_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public void T() { try { Run(() => { }); } catch (InvalidOperationException) { return; } }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_SupportCheckBlockWithAnotherStatement_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public void T() { if (!Platform.IsSupported) { Run(() => { }); return; } }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_SupportCheckThatReturnsAValue_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public int T() { if (!Platform.IsSupported) return 0; return 1; }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_CatchOfPlatformNotSupportedWithAnotherStatement_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public void T() { try { Run(() => { }); } catch (PlatformNotSupportedException) { Run(() => { }); return; } }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_ReturnInALocalFunctionOfATest_ReportsNothing()
    {
        await AssertReportsNothingAsync(
            "[Fact] public void T() { void Check() { if (!Platform.IsSupported) return; } Check(); }",
            TestContext.Current.CancellationToken
        );
    }

    [Fact]
    public async Task Initialize_GeneratedCode_ReportsNothing()
    {
        var members = "[Fact] public void T() { if (!Platform.IsSupported) return; }";
        var source = "// <auto-generated/>\n" + Wrap(members);
        var analyzer = new PlatformEarlyReturnAnalyzer();

        var diagnostics = await AnalyzerHarness.AnalyzeAsync(
            source,
            analyzer,
            TestContext.Current.CancellationToken
        );

        Assert.Empty(diagnostics);
    }

    #endregion
}
