// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NCode.Buffers;
using NCode.Secrets.Collections;

namespace NCode.Secrets.Site;

// The sample of docs/site/guides/load-keys-from-configuration.mdx. The host reads appsettings.json from this
// folder, and the key file the configuration names from the application's base directory.
public class LoadKeysFromConfigurationSamples
{
    // This file's folder, found from the test's output folder: the repository root holds NCode.Secrets.slnx.
    private static string SiteFolder
    {
        get
        {
            var folder = new DirectoryInfo(AppContext.BaseDirectory);
            while (!HoldsSolution(folder))
                folder = folder.Parent
                    ?? throw new InvalidOperationException("The repository root was not found.");
            return Path.Combine(folder.FullName, "tests", "NCode.Secrets.Tests", "Site");
        }
    }

    private static bool HoldsSolution(DirectoryInfo folder)
    {
        var solutionPath = Path.Combine(folder.FullName, "NCode.Secrets.slnx");
        return File.Exists(solutionPath);
    }

    [Fact]
    public async Task SiteLoadConfiguredKeysSample_Runs()
    {
        var keyFolder = Path.Combine(AppContext.BaseDirectory, "keys");
        var keyFile = Path.Combine(keyFolder, "signing-2027.pem");
        Directory.CreateDirectory(keyFolder);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privateKeyPem = ecdsa.ExportPkcs8PrivateKeyPem();
        File.WriteAllText(keyFile, privateKeyPem, SecureEncoding.UTF8);
        try
        {
            var builder = Host.CreateApplicationBuilder(
                new HostApplicationBuilderSettings { ContentRootPath = SiteFolder }
            );

            // begin-snippet: SiteLoadConfiguredKeys
            builder.Services.AddSecretsLibrary().AddConfiguredSecretKeys(builder.Configuration);

            using var host = builder.Build();
            await host.StartAsync();

            var keys = host.Services.GetRequiredService<ISecretKeyCollectionProvider>().Collection;
            var found = keys.TryGetByKeyId("signing-2027", out var signingKey);
            // end-snippet

            Assert.True(found);
            Assert.NotNull(signingKey);
            Assert.Equal("ES256", signingKey.Metadata.Algorithm);
            await host.StopAsync();
        }
        finally
        {
            File.Delete(keyFile);
        }
    }
}
