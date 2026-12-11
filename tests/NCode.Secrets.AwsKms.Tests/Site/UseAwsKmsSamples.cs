// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests.Site;

// The sample of docs/site/guides/use-aws-kms.mdx.
public class UseAwsKmsSamples
{
    [Fact]
    public async Task SiteUseAwsKmsSample_Runs()
    {
        // begin-snippet: SiteUseAwsKms
        // begin-snippet: SiteConfigureAwsKms
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:AwsKms:Region"] = "us-west-2",
                    ["SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix"] = "my-app",
                }
            )
            .Build();
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddAwsKmsRemoteKeyProvider(configuration);
        // end-snippet
        await using var provider = services.BuildServiceProvider();

        // Find the ES256 row on P-256, and bind a key that AWS KMS holds by its ARN.
        var resolver = provider.GetRequiredService<IRemoteKeyResolver>();
        var resolution = resolver.Resolve(
            new RemoteKeyAlgorithmSelector
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
            }
        );
        var binding = resolution.Bind(
            "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        );
        // end-snippet

        var reference = binding.Reference.ToString();
        Assert.Equal(
            "aws-kms:arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            reference
        );
        Assert.IsType<RemoteSigningAlgorithm>(binding.Algorithm);
    }
}
