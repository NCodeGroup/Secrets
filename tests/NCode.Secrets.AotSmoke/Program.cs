// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Hosting;

namespace NCode.Secrets.AotSmoke;

/// <summary>
/// Runs each check of the packages, printing one line for each and then the verdict (ADR-1654).
/// </summary>
internal static class Program
{
    /// <summary>
    /// Starts a host with the packages registered, then runs each check in turn, printing <c>&lt;name&gt;: ok</c> or
    /// <c>&lt;name&gt;: FAILED</c> for each, then <c>AOT smoke: PASSED</c> or <c>AOT smoke: FAILED</c>.
    /// </summary>
    /// <returns><c>0</c> when every check holds; otherwise, <c>1</c>.</returns>
    private static async Task<int> Main()
    {
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Services.AddSecretsLibrary();

        using var host = builder.Build();
        await host.StartAsync();
        var services = host.Services;

        var checks = new (string Name, Func<bool> Run)[]
        {
            ("generate", () => GeneratedKeyCheck.Run(services)),
            ("protect", () => ProtectorCheck.Run(services)),
        };

        var passed = true;
        foreach (var (name, run) in checks)
        {
            var holds = run();
            Console.WriteLine(holds ? $"{name}: ok" : $"{name}: FAILED");
            passed &= holds;
        }

        await host.StopAsync();
        Console.WriteLine(passed ? "AOT smoke: PASSED" : "AOT smoke: FAILED");
        return passed ? 0 : 1;
    }
}
