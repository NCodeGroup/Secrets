// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests.Site;

// The sample of docs/site/guides/use-google-cloud-kms.mdx.
public class UseGoogleCloudKmsSamples
{
    [Fact]
    public async Task SiteUseGoogleCloudKmsSample_Runs()
    {
        // begin-snippet: SiteUseGoogleCloudKms
        // begin-snippet: SiteConfigureGoogleCloudKms
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing"] =
                        "projects/my-project/locations/us-central1/keyRings/my-key-ring",
                    ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix"] = "my-app",
                }
            )
            .Build();
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddGoogleCloudKmsRemoteKeyProvider(configuration);
        // end-snippet
        await using var provider = services.BuildServiceProvider();

        // Find the ES256 row on P-256, and bind a key that Cloud KMS holds by its version name.
        var resolver = provider.GetRequiredService<IRemoteKeyResolver>();
        var resolution = resolver.Resolve(
            new RemoteKeyAlgorithmSelector
            {
                Provider = RemoteKeyProviderNames.GoogleCloudKms,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
            }
        );
        var binding = resolution.Bind(
            "projects/my-project/locations/us-central1/keyRings/my-key-ring/cryptoKeys/my-app-signing-h/cryptoKeyVersions/1"
        );
        // end-snippet

        var reference = binding.Reference.ToString();
        Assert.Equal(
            "google-cloud-kms:projects/my-project/locations/us-central1/keyRings/my-key-ring/cryptoKeys/my-app-signing-h/cryptoKeyVersions/1",
            reference
        );
        Assert.IsType<RemoteSigningAlgorithm>(binding.Algorithm);
    }
}
