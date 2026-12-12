// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NCode.Buffers;
using NCode.Secrets.Collections;

namespace NCode.Secrets.Tests.Site;

// The sample of docs/site/guides/load-keys-from-configuration.mdx. The test project copies Site/appsettings.json to its
// output folder, where the host reads it, and the key file the configuration names is read from the application's base
// directory.
public class LoadKeysFromConfigurationSamples
{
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
            var siteFolder = Path.Combine(AppContext.BaseDirectory, "Site");
            var builder = Host.CreateApplicationBuilder(
                new HostApplicationBuilderSettings { ContentRootPath = siteFolder }
            );

            // The sample shows application code, which starts its host without a test's token.
#pragma warning disable xUnit1051
            // begin-snippet: SiteLoadConfiguredKeys
            builder.Services.AddSecretsLibrary().AddConfiguredSecretKeys(builder.Configuration);

            using var host = builder.Build();
            await host.StartAsync();

            var keys = host.Services.GetRequiredService<ISecretKeyCollectionProvider>().Collection;
            var found = keys.TryGetByKeyId("signing-2027", out var signingKey);
            // end-snippet
#pragma warning restore xUnit1051

            Assert.True(found);
            Assert.NotNull(signingKey);
            Assert.Equal("ES256", signingKey.Metadata.Algorithm);
            await host.StopAsync(TestContext.Current.CancellationToken);
        }
        finally
        {
            File.Delete(keyFile);
        }
    }
}
