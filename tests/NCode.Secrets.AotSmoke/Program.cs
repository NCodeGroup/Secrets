// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using NCode.Secrets.AwsKms;
using NCode.Secrets.AzureKeyVault;
using NCode.Secrets.KeyRing;

namespace NCode.Secrets.AotSmoke;

/// <summary>
/// Runs each check of the packages, printing one line for each and then the verdict.
/// </summary>
// The checks prove that the packages are trim and AOT compatible when published with PublishAot (ADR-1654 decision 5).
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
        builder.Configuration.AddInMemoryCollection(ConfiguredKeyCheck.Settings);
        builder.Configuration.AddInMemoryCollection(RemoteProviderCheck.KeyRingSettings);
        builder
            .Services.AddSecretsLibrary()
            .AddConfiguredSecretKeys(builder.Configuration)
            .AddAwsKmsRemoteKeyProvider(builder.Configuration)
            .AddAzureKeyVaultRemoteKeyProvider(builder.Configuration)
            .AddKeyRingRemoteKeyProvider(builder.Configuration);

        using var host = builder.Build();
        await host.StartAsync();
        var services = host.Services;

        var checks = new (string Name, Func<bool> Run)[]
        {
            ("generate", () => GeneratedKeyCheck.Run(services)),
            ("protect", () => ProtectorCheck.Run(services)),
            ("configuration", () => ConfiguredKeyCheck.Run(services)),
            ("remote providers", () => RemoteProviderCheck.Run(services)),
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
