// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Azure;
using Azure.Security.KeyVault.Keys;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Moq.Language.Flow;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AzureKeyVault.Tests;

// See ADR-1669: the provider that the catalog returns records each listing as one call.
public class RemoteKeyListingTelemetryTests : BaseTests
{
    private const string VaultUri = "https://contoso.vault.azure.net";

    private static RemoteKeyListRequest Request { get; } = new() { Deployment = "deployment-1" };

    private Mock<IAzureKeyVaultClientFactory> ClientFactory { get; }

    public RemoteKeyListingTelemetryTests()
    {
        ClientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
    }

    // The factory's answer to the listing's request for the names of the vault's keys.
    private ISetup<IAzureKeyVaultClientFactory, ValueTask<List<string>>> SetupFirstPage() =>
        ClientFactory.Setup(x =>
            x.ExecuteKeyClientAsync(
                new Uri(VaultUri),
                It.IsAny<Func<KeyClient, CancellationToken, ValueTask<List<string>>>>(),
                It.IsAny<CancellationToken>()
            )
        );

    // The provider that the catalog returns, over the factory's test double.
    private ServiceProvider CreateServices()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri"] = VaultUri,
                    ["SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix"] = "my-app",
                }
            )
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton(ClientFactory.Object);
        services.AddSecretsLibrary().AddAzureKeyVaultRemoteKeyProvider(configuration);
        return services.BuildServiceProvider();
    }

    private static IRemoteKeyManager GetProvider(ServiceProvider services)
    {
        var catalog = services.GetRequiredService<IRemoteKeyServiceCatalog>();
        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(
                RemoteKeyProviderNames.AzureKeyVault,
                out var provider
            )
        );
        return provider;
    }

    #region ListKeysAsync Tests

    [Fact]
    public async Task ListKeysAsync_WhenTheListingEnds_RecordsTheSuccess()
    {
        SetupFirstPage().ReturnsAsync([]).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.AzureKeyVault);

        var listings = await provider
            .ListKeysAsync(Request, CancellationToken.None)
            .ToListAsync(TestContext.Current.CancellationToken);

        Assert.Empty(listings);
        recorder.AssertSingleListing("success", errorType: null);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheServiceFails_RecordsTheFailureWithoutItsMessage()
    {
        var exception = new RequestFailedException(403, "The key key-1 is disabled.");
        SetupFirstPage().ThrowsAsync(exception).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.AzureKeyVault);

        var thrown = await Assert.ThrowsAsync<RequestFailedException>(async () =>
            await provider
                .ListKeysAsync(Request, CancellationToken.None)
                .ToListAsync(TestContext.Current.CancellationToken)
        );

        Assert.Same(exception, thrown);
        recorder.AssertSingleListing("failure", "Azure.RequestFailedException");
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var canceled = new CancellationToken(canceled: true);
        SetupFirstPage().ThrowsAsync(new OperationCanceledException(canceled)).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.AzureKeyVault);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await provider.ListKeysAsync(Request, canceled).ToListAsync(CancellationToken.None)
        );

        recorder.AssertSingleListing("canceled", "System.OperationCanceledException");
    }

    #endregion
}
