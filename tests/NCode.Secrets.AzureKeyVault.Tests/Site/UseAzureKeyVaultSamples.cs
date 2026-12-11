// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AzureKeyVault.Tests.Site;

// The sample of docs/site/guides/use-azure-key-vault.mdx.
public class UseAzureKeyVaultSamples
{
    [Fact]
    public async Task SiteUseAzureKeyVaultSample_Runs()
    {
        // begin-snippet: SiteUseAzureKeyVault
        // begin-snippet: SiteConfigureAzureKeyVault
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri"] =
                        "https://contoso.vault.azure.net",
                    ["SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix"] = "my-app",
                }
            )
            .Build();
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddAzureKeyVaultRemoteKeyProvider(configuration);
        // end-snippet
        await using var provider = services.BuildServiceProvider();

        // Find the ES256 row on P-256, and bind a key that Key Vault holds by its version identifier.
        var resolver = provider.GetRequiredService<IRemoteKeyResolver>();
        var resolution = resolver.Resolve(
            new RemoteKeyAlgorithmSelector
            {
                Provider = RemoteKeyProviderNames.AzureKeyVault,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
            }
        );
        var binding = resolution.Bind(
            "https://contoso.vault.azure.net/keys/my-app-signing-h/0123456789abcdef0123456789abcdef"
        );
        // end-snippet

        var reference = binding.Reference.ToString();
        Assert.Equal(
            "azure-key-vault:https://contoso.vault.azure.net/keys/my-app-signing-h/0123456789abcdef0123456789abcdef",
            reference
        );
        Assert.IsType<RemoteSigningAlgorithm>(binding.Algorithm);
    }
}
