// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests.Site;

// The sample of docs/site/guides/use-a-key-management-service.mdx.
public class UseAKeyManagementServiceSamples
{
    [Fact]
    public async Task SiteRegisterAwsKmsSample_Runs()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:AwsKms:Region"] = "us-west-2",
                    ["SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix"] = "my-app",
                }
            )
            .Build();

        // begin-snippet: SiteRegisterAwsKms
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddAwsKmsRemoteKeyProvider(configuration);
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyProvider>();
        Assert.Contains(providers, x => x.Name == RemoteKeyProviderNames.AwsKms);
    }
}
