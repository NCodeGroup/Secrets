// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Moq.Language.Flow;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests;

// See ADR-1669: the provider that the catalog returns records each listing as one call.
public class RemoteKeyListingTelemetryTests : BaseTests
{
    private const string Region = "us-west-2";

    private static RemoteKeyListRequest Request { get; } = new() { Deployment = "deployment-1" };

    private Mock<IAwsKmsClientFactory> ClientFactory { get; }

    public RemoteKeyListingTelemetryTests()
    {
        ClientFactory = CreateStrictMock<IAwsKmsClientFactory>();
    }

    // The factory's answer to the listing's first page request.
    private ISetup<IAwsKmsClientFactory, ValueTask<ListKeysResponse>> SetupFirstPage() =>
        ClientFactory.Setup(x =>
            x.ExecuteAsync(
                Region,
                It.IsAny<
                    Func<
                        IAmazonKeyManagementService,
                        CancellationToken,
                        ValueTask<ListKeysResponse>
                    >
                >(),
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
                    ["SecretProtection:RemoteKeyProviders:AwsKms:Region"] = Region,
                    ["SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix"] = "my-app",
                }
            )
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton(ClientFactory.Object);
        services.AddSecretsLibrary().AddAwsKmsRemoteKeyProvider(configuration);
        return services.BuildServiceProvider();
    }

    private static IRemoteKeyManager GetProvider(ServiceProvider services)
    {
        var catalog = services.GetRequiredService<IRemoteKeyServiceCatalog>();
        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AwsKms, out var provider)
        );
        return provider;
    }

    #region ListKeysAsync Tests

    [Fact]
    public async Task ListKeysAsync_WhenTheListingEnds_RecordsTheSuccess()
    {
        SetupFirstPage().ReturnsAsync(new ListKeysResponse { Keys = [] }).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.AwsKms);

        var listings = await provider
            .ListKeysAsync(Request, CancellationToken.None)
            .ToListAsync(TestContext.Current.CancellationToken);

        Assert.Empty(listings);
        recorder.AssertSingleListing("success", errorType: null);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheServiceFails_RecordsTheFailureWithoutItsMessage()
    {
        var exception = new AmazonKeyManagementServiceException("The key key-1 is disabled.");
        SetupFirstPage().ThrowsAsync(exception).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.AwsKms);

        var thrown = await Assert.ThrowsAsync<AmazonKeyManagementServiceException>(async () =>
            await provider
                .ListKeysAsync(Request, CancellationToken.None)
                .ToListAsync(TestContext.Current.CancellationToken)
        );

        Assert.Same(exception, thrown);
        recorder.AssertSingleListing(
            "failure",
            "Amazon.KeyManagementService.AmazonKeyManagementServiceException"
        );
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var canceled = new CancellationToken(canceled: true);
        SetupFirstPage().ThrowsAsync(new OperationCanceledException(canceled)).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.AwsKms);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await provider.ListKeysAsync(Request, canceled).ToListAsync(CancellationToken.None)
        );

        recorder.AssertSingleListing("canceled", "System.OperationCanceledException");
    }

    #endregion
}
