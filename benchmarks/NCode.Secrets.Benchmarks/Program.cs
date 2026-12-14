// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using BenchmarkDotNet.Running;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Runs the benchmarks that the command line selects.
/// </summary>
// See ADR-1668.
internal static class Program
{
    /// <summary>
    /// Runs the benchmarks that the arguments select, and every benchmark when they select none.
    /// </summary>
    /// <param name="args">The BenchmarkDotNet arguments, such as <c>--filter</c>.</param>
    /// <returns><c>0</c> when every benchmark ran and passed its validation; otherwise, <c>1</c>.</returns>
    private static int Main(string[] args)
    {
        var switcher = BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly);
        var summaries = args.Length == 0 ? switcher.RunAll() : switcher.Run(args);
        var failed = summaries.Any(summary =>
            summary.HasCriticalValidationErrors || summary.Reports.Any(report => !report.Success)
        );
        return failed ? 1 : 0;
    }
}
