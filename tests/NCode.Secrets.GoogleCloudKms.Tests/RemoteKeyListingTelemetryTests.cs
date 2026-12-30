// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Google.Cloud.Kms.V1;
using Grpc.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Moq.Language.Flow;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

// See ADR-1669: the provider that the catalog returns records each listing as one call.
public class RemoteKeyListingTelemetryTests : BaseTests
{
    private const string KeyRing =
        "projects/my-project/locations/us-central1/keyRings/ncode-identity";

    private static RemoteKeyListRequest Request { get; } = new() { Deployment = "deployment-1" };

    private Mock<IGoogleCloudKmsClientFactory> ClientFactory { get; }

    public RemoteKeyListingTelemetryTests()
    {
        ClientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
    }

    // The factory's answer to the listing's request for the key ring's crypto keys.
    private ISetup<IGoogleCloudKmsClientFactory, ValueTask<List<CryptoKey>>> SetupFirstPage() =>
        ClientFactory.Setup(x =>
            x.ExecuteAsync(
                It.IsAny<
                    Func<KeyManagementServiceClient, CancellationToken, ValueTask<List<CryptoKey>>>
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
                    ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing"] = KeyRing,
                    ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix"] = "my-app",
                }
            )
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton(ClientFactory.Object);
        services.AddSecretsLibrary().AddGoogleCloudKmsRemoteKeyProvider(configuration);
        return services.BuildServiceProvider();
    }

    private static IRemoteKeyManager GetProvider(ServiceProvider services)
    {
        var catalog = services.GetRequiredService<IRemoteKeyServiceCatalog>();
        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(
                RemoteKeyProviderNames.GoogleCloudKms,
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
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.GoogleCloudKms);

        var listings = await provider
            .ListKeysAsync(Request, CancellationToken.None)
            .ToListAsync(TestContext.Current.CancellationToken);

        Assert.Empty(listings);
        recorder.AssertSingleListing("success", errorType: null);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheServiceFails_RecordsTheFailureWithoutItsMessage()
    {
        var exception = new RpcException(
            new Status(StatusCode.Unavailable, "The key key-1 is disabled.")
        );
        SetupFirstPage().ThrowsAsync(exception).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.GoogleCloudKms);

        var thrown = await Assert.ThrowsAsync<RpcException>(async () =>
            await provider
                .ListKeysAsync(Request, CancellationToken.None)
                .ToListAsync(TestContext.Current.CancellationToken)
        );

        Assert.Same(exception, thrown);
        recorder.AssertSingleListing("failure", "Grpc.Core.RpcException");
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var canceled = new CancellationToken(canceled: true);
        SetupFirstPage().ThrowsAsync(new OperationCanceledException(canceled)).Verifiable();
        await using var services = CreateServices();
        var provider = GetProvider(services);
        using var recorder = new RemoteKeyListingRecorder(RemoteKeyProviderNames.GoogleCloudKms);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await provider.ListKeysAsync(Request, canceled).ToListAsync(CancellationToken.None)
        );

        recorder.AssertSingleListing("canceled", "System.OperationCanceledException");
    }

    #endregion
}
