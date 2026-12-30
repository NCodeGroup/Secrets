// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Moq;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests.Facades;

public class DefaultAwsKmsClientFactoryTests : BaseTests
{
    private const string Region = "us-west-2";

    private const string OtherRegion = "eu-central-1";

    private const string RoleArn = "arn:aws:iam::444455556666:role/tenant-root";

    private const string OtherRoleArn = "arn:aws:iam::444455556666:role/other-root";

    private static DefaultAwsKmsClientFactory CreateFactory() => new(TimeProvider.System);

    private static RemoteKeyAccess CreateAccess(
        string identity = RoleArn,
        string binding = "tenant-1",
        string sessionName = "session-1"
    ) =>
        new()
        {
            Identity = identity,
            Binding = binding,
            SessionName = sessionName,
        };

    // A factory whose clients of an access are built by the test, without any network call; the mocks of the test
    // class verify its setups when the test ends.
    private Mock<DefaultAwsKmsClientFactory> CreatePartialFactory()
    {
        var mock = CreateStrictMock<DefaultAwsKmsClientFactory>(TimeProvider.System);
        mock.CallBase = true;
        return mock;
    }

    // Builds a client of an assumed role without any network call.
    private static AssumedRoleKmsClient CreateTestClient(string region)
    {
        var source = new BasicAWSCredentials("AKIDEXAMPLE", "secret");
        var credentials = new AssumeRoleAWSCredentials(
            source,
            RoleArn,
            "test",
            new AssumeRoleAWSCredentialsOptions()
        );
        var config = AwsKmsClientConfiguration.Create(region);
        var client = new AmazonKeyManagementServiceClient(credentials, config);
        return new AssumedRoleKmsClient(client, credentials);
    }

    // The client that the operation receives, which the factory hands out for the region.
    private static async ValueTask<IAmazonKeyManagementService> GetClientAsync(
        DefaultAwsKmsClientFactory factory,
        string region,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteAsync(
            region,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    // The client that the operation receives, which the factory hands out for a call that is never retried.
    private static async ValueTask<IAmazonKeyManagementService> GetClientWithoutRetryAsync(
        DefaultAwsKmsClientFactory factory,
        string region,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteWithoutRetryAsync(
            region,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    #region ExecuteAsync Tests

    [Fact]
    public async Task ExecuteAsync_SameRegion_RunsOperationsWithTheSameClient()
    {
        using var factory = CreateFactory();

        var first = await GetClientAsync(factory, Region, CancellationToken.None);
        var second = await GetClientAsync(factory, Region, CancellationToken.None);

        Assert.Same(first, second);
    }

    [Fact]
    public async Task ExecuteAsync_Region_RunsOperationsWithTheRetryingConfiguration()
    {
        using var factory = CreateFactory();

        var client = await GetClientAsync(factory, Region, CancellationToken.None);

        Assert.Equal(AwsKmsClientConfiguration.MaxErrorRetry, client.Config.MaxErrorRetry);
        Assert.Equal(Region, client.Config.RegionEndpoint.SystemName);
    }

    [Fact]
    public async Task ExecuteAsync_NullOperation_Throws()
    {
        using var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory.ExecuteAsync<int>(Region, null!, CancellationToken.None).AsTask()
        );
        Assert.Equal("operation", exception.ParamName);
    }

    #endregion

    #region ExecuteAsync With An Access Tests

    // The client that the operation receives, which the factory hands out for the region and access.
    private static async ValueTask<IAmazonKeyManagementService> GetAccessClientAsync(
        DefaultAwsKmsClientFactory factory,
        string region,
        RemoteKeyAccess access,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteAsync(
            region,
            access,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    [Fact]
    public async Task ExecuteAsync_SameRegionAndAccess_RunsOperationsWithTheSameClient()
    {
        var access = CreateAccess();
        var assumed = CreateTestClient(Region);
        var mock = CreatePartialFactory();
        mock.Setup(x => x.CreateAssumedRoleClient(Region, access)).Returns(assumed).Verifiable();
        using var factory = mock.Object;

        var first = await GetAccessClientAsync(factory, Region, access, CancellationToken.None);
        var second = await GetAccessClientAsync(
            factory,
            Region,
            CreateAccess(),
            CancellationToken.None
        );

        Assert.Same(assumed.Client, first);
        Assert.Same(first, second);
        mock.Verify(x => x.CreateAssumedRoleClient(Region, access), Times.Once());
    }

    [Fact]
    public async Task ExecuteAsync_AnotherRegionIdentityBindingOrSessionName_RunsOperationsWithAnotherClient()
    {
        var mock = CreatePartialFactory();
        mock.Setup(x => x.CreateAssumedRoleClient(It.IsAny<string>(), It.IsAny<RemoteKeyAccess>()))
            .Returns((string region, RemoteKeyAccess _) => CreateTestClient(region))
            .Verifiable();
        using var factory = mock.Object;

        var clients = new[]
        {
            await GetAccessClientAsync(factory, Region, CreateAccess(), CancellationToken.None),
            await GetAccessClientAsync(
                factory,
                OtherRegion,
                CreateAccess(),
                CancellationToken.None
            ),
            await GetAccessClientAsync(
                factory,
                Region,
                CreateAccess(identity: OtherRoleArn),
                CancellationToken.None
            ),
            await GetAccessClientAsync(
                factory,
                Region,
                CreateAccess(binding: "tenant-2"),
                CancellationToken.None
            ),
            await GetAccessClientAsync(
                factory,
                Region,
                CreateAccess(sessionName: "session-2"),
                CancellationToken.None
            ),
        };

        Assert.Equal(clients.Length, clients.Distinct().Count());
    }

    [Fact]
    public async Task ExecuteAsync_BindingAndSessionNameThatJoinToTheSameText_RunsOperationsWithAnotherClient()
    {
        var mock = CreatePartialFactory();
        mock.Setup(x => x.CreateAssumedRoleClient(Region, It.IsAny<RemoteKeyAccess>()))
            .Returns(() => CreateTestClient(Region))
            .Verifiable();
        using var factory = mock.Object;

        var first = await GetAccessClientAsync(
            factory,
            Region,
            CreateAccess(binding: "a|b", sessionName: "c"),
            CancellationToken.None
        );
        var second = await GetAccessClientAsync(
            factory,
            Region,
            CreateAccess(binding: "a", sessionName: "b|c"),
            CancellationToken.None
        );

        Assert.NotSame(first, second);
    }

    [Fact]
    public async Task ExecuteAsync_FirstOperationOfAnAccessFails_CreatesAnotherClientOnTheNextCall()
    {
        var access = CreateAccess();
        var mock = CreatePartialFactory();
        mock.Setup(x => x.CreateAssumedRoleClient(Region, access))
            .Returns(() => CreateTestClient(Region))
            .Verifiable();
        using var factory = mock.Object;
        var failure = new InvalidOperationException("The role cannot be assumed.");

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            factory
                .ExecuteAsync<int>(
                    Region,
                    access,
                    (_, _) => ValueTask.FromException<int>(failure),
                    CancellationToken.None
                )
                .AsTask()
        );
        await GetAccessClientAsync(factory, Region, access, CancellationToken.None);

        Assert.Same(failure, exception);
        mock.Verify(x => x.CreateAssumedRoleClient(Region, access), Times.Exactly(2));
    }

    [Fact]
    public async Task ExecuteAsync_NullAccess_Throws()
    {
        using var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteAsync(
                    Region,
                    (RemoteKeyAccess)null!,
                    (_, _) => ValueTask.FromResult(1),
                    CancellationToken.None
                )
                .AsTask()
        );
        Assert.Equal("access", exception.ParamName);
    }

    [Fact]
    public async Task ExecuteAsync_AccessAndNullOperation_Throws()
    {
        using var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteAsync<int>(Region, CreateAccess(), null!, CancellationToken.None)
                .AsTask()
        );
        Assert.Equal("operation", exception.ParamName);
    }

    #endregion

    #region ExecuteWithoutRetryAsync Tests

    [Fact]
    public async Task ExecuteWithoutRetryAsync_Region_RunsOperationsWithAClientThatNeverRetries()
    {
        using var factory = CreateFactory();

        var client = await GetClientWithoutRetryAsync(factory, Region, CancellationToken.None);

        Assert.Equal(0, client.Config.MaxErrorRetry);
        Assert.Equal(Region, client.Config.RegionEndpoint.SystemName);
    }

    [Fact]
    public async Task ExecuteWithoutRetryAsync_SameRegion_RunsOperationsWithTheSameClient()
    {
        using var factory = CreateFactory();

        var first = await GetClientWithoutRetryAsync(factory, Region, CancellationToken.None);
        var second = await GetClientWithoutRetryAsync(factory, Region, CancellationToken.None);

        Assert.Same(first, second);
    }

    [Fact]
    public async Task ExecuteWithoutRetryAsync_DifferentRegions_RunsOperationsWithDifferentClients()
    {
        using var factory = CreateFactory();

        var first = await GetClientWithoutRetryAsync(factory, Region, CancellationToken.None);
        var second = await GetClientWithoutRetryAsync(factory, OtherRegion, CancellationToken.None);

        Assert.NotSame(first, second);
        Assert.Equal(OtherRegion, second.Config.RegionEndpoint.SystemName);
    }

    [Fact]
    public async Task ExecuteWithoutRetryAsync_SameRegion_RunsOperationsWithAnotherClientThanTheRetryingOne()
    {
        using var factory = CreateFactory();

        var retrying = await GetClientAsync(factory, Region, CancellationToken.None);
        var withoutRetry = await GetClientWithoutRetryAsync(
            factory,
            Region,
            CancellationToken.None
        );

        Assert.NotSame(retrying, withoutRetry);
    }

    [Fact]
    public async Task ExecuteWithoutRetryAsync_Operation_ReturnsItsResult()
    {
        using var factory = CreateFactory();

        var result = await factory.ExecuteWithoutRetryAsync(
            Region,
            (_, _) => ValueTask.FromResult(42),
            CancellationToken.None
        );

        Assert.Equal(42, result);
    }

    [Fact]
    public async Task ExecuteWithoutRetryAsync_NullOperation_Throws()
    {
        using var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory.ExecuteWithoutRetryAsync<int>(Region, null!, CancellationToken.None).AsTask()
        );
        Assert.Equal("operation", exception.ParamName);
    }

    #endregion

    #region Dispose Tests

    [Fact]
    public async Task Dispose_CreatedClients_DisposesEachClient()
    {
        var factory = CreateFactory();
        var client = await GetClientAsync(factory, Region, CancellationToken.None);
        var clientWithoutRetry = await GetClientWithoutRetryAsync(
            factory,
            Region,
            CancellationToken.None
        );
        var request = new ListKeysRequest();

        factory.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            client.ListKeysAsync(request, TestContext.Current.CancellationToken)
        );
        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            clientWithoutRetry.ListKeysAsync(request, TestContext.Current.CancellationToken)
        );
    }

    #endregion
}
