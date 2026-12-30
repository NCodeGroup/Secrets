// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Google.Cloud.Kms.V1;
using Microsoft.Extensions.Time.Testing;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests.Facades;

public class DefaultGoogleCloudKmsClientFactoryTests : BaseTests
{
    private const string ServiceAccount = "signer@my-project.iam.gserviceaccount.com";

    private const string OtherServiceAccount = "other@my-project.iam.gserviceaccount.com";

    private static RemoteKeyAccess CreateAccess(string identity = ServiceAccount) =>
        new() { Identity = identity, SessionName = "session-1" };

    private static DefaultGoogleCloudKmsClientFactory CreateFactory(
        Func<CancellationToken, ValueTask<KeyManagementServiceClient>> createClient,
        Func<
            RemoteKeyAccess,
            CancellationToken,
            ValueTask<KeyManagementServiceClient>
        >? createImpersonatedClient = null,
        TimeProvider? timeProvider = null
    ) =>
        new(
            timeProvider ?? TimeProvider.System,
            createClient,
            createImpersonatedClient
                ?? (
                    (_, _) =>
                        ValueTask.FromException<KeyManagementServiceClient>(
                            new InvalidOperationException("No access was expected.")
                        )
                )
        );

    // The client that the operation receives, which the factory hands out.
    private static async ValueTask<KeyManagementServiceClient> GetClientAsync(
        DefaultGoogleCloudKmsClientFactory factory,
        CancellationToken cancellationToken
    ) => await factory.ExecuteAsync((client, _) => ValueTask.FromResult(client), cancellationToken);

    #region ExecuteAsync Tests

    [Fact]
    public async Task ExecuteAsync_TwoCalls_CreatesTheClientOnce()
    {
        var client = CreateStrictMock<KeyManagementServiceClient>().Object;
        var createCount = 0;
        using var factory = CreateFactory(_ =>
        {
            createCount++;
            return ValueTask.FromResult(client);
        });

        var first = await GetClientAsync(factory, CancellationToken.None);
        var second = await GetClientAsync(factory, CancellationToken.None);

        Assert.Same(client, first);
        Assert.Same(client, second);
        Assert.Equal(1, createCount);
    }

    [Fact]
    public async Task ExecuteAsync_WhenCreatingTheClientFails_CreatesItAgainOnTheNextCall()
    {
        var client = CreateStrictMock<KeyManagementServiceClient>().Object;
        var failure = new InvalidOperationException("No credentials were found.");
        var createCount = 0;
        using var factory = CreateFactory(_ =>
        {
            createCount++;
            return createCount == 1
                ? ValueTask.FromException<KeyManagementServiceClient>(failure)
                : ValueTask.FromResult(client);
        });

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await GetClientAsync(factory, CancellationToken.None)
        );
        var second = await GetClientAsync(factory, CancellationToken.None);

        Assert.Same(failure, exception);
        Assert.Same(client, second);
        Assert.Equal(2, createCount);
    }

    [Fact]
    public async Task ExecuteAsync_Operation_ReturnsItsResult()
    {
        var client = CreateStrictMock<KeyManagementServiceClient>().Object;
        using var factory = CreateFactory(_ => ValueTask.FromResult(client));

        var result = await factory.ExecuteAsync(
            (_, _) => ValueTask.FromResult(42),
            CancellationToken.None
        );

        Assert.Equal(42, result);
    }

    [Fact]
    public async Task ExecuteAsync_NullOperation_Throws()
    {
        using var factory = new DefaultGoogleCloudKmsClientFactory(TimeProvider.System);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory.ExecuteAsync<int>(null!, CancellationToken.None).AsTask()
        );
        Assert.Equal("operation", exception.ParamName);
    }

    #endregion

    #region ExecuteAsync With An Access Tests

    // The client that the operation receives, which the factory hands out for the access.
    private static async ValueTask<KeyManagementServiceClient> GetAccessClientAsync(
        DefaultGoogleCloudKmsClientFactory factory,
        RemoteKeyAccess access,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteAsync(
            access,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    [Fact]
    public async Task ExecuteAsyncWithAnAccess_SameServiceAccount_CreatesTheClientOnce()
    {
        var deploymentClient = CreateStrictMock<KeyManagementServiceClient>().Object;
        var created = new List<string>();
        using var factory = CreateFactory(
            _ => ValueTask.FromResult(deploymentClient),
            (access, _) =>
            {
                created.Add(access.Identity);
                return ValueTask.FromResult(CreateStrictMock<KeyManagementServiceClient>().Object);
            }
        );

        var first = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);
        var second = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);
        var other = await GetAccessClientAsync(
            factory,
            CreateAccess(OtherServiceAccount),
            CancellationToken.None
        );
        var own = await GetClientAsync(factory, CancellationToken.None);

        Assert.Same(first, second);
        Assert.NotSame(first, other);
        Assert.Same(deploymentClient, own);
        Assert.Equal([ServiceAccount, OtherServiceAccount], created);
    }

    [Fact]
    public async Task ExecuteAsyncWithAnAccess_IdleForADay_CreatesTheClientAgain()
    {
        var timeProvider = new FakeTimeProvider();
        var createCount = 0;
        using var factory = CreateFactory(
            _ =>
                ValueTask.FromException<KeyManagementServiceClient>(
                    new InvalidOperationException("No deployment client was expected.")
                ),
            (_, _) =>
            {
                createCount++;
                return ValueTask.FromResult(CreateStrictMock<KeyManagementServiceClient>().Object);
            },
            timeProvider
        );

        var first = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);
        timeProvider.Advance(TimeSpan.FromDays(1) + TimeSpan.FromSeconds(1));
        var second = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);

        Assert.NotSame(first, second);
        Assert.Equal(2, createCount);
    }

    [Fact]
    public async Task ExecuteAsyncWithAnAccess_NullArguments_Throw()
    {
        using var factory = new DefaultGoogleCloudKmsClientFactory(TimeProvider.System);

        var accessException = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteAsync(null!, (_, _) => ValueTask.FromResult(0), CancellationToken.None)
                .AsTask()
        );
        var operationException = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory.ExecuteAsync<int>(CreateAccess(), null!, CancellationToken.None).AsTask()
        );

        Assert.Equal("access", accessException.ParamName);
        Assert.Equal("operation", operationException.ParamName);
    }

    [Fact]
    public void Constructor_NullTimeProvider_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new DefaultGoogleCloudKmsClientFactory(null!)
        );

        Assert.Equal("timeProvider", exception.ParamName);
    }

    #endregion

    #region Dispose Tests

    [Fact]
    public async Task Dispose_CachedServiceAccountClient_DropsTheClient()
    {
        var createCount = 0;
        var factory = CreateFactory(
            _ =>
                ValueTask.FromException<KeyManagementServiceClient>(
                    new InvalidOperationException("No deployment client was expected.")
                ),
            (_, _) =>
            {
                createCount++;
                var client = CreateStrictMock<KeyManagementServiceClient>().Object;
                return ValueTask.FromResult(client);
            }
        );
        var access = CreateAccess();

        var first = await GetAccessClientAsync(factory, access, CancellationToken.None);
        factory.Dispose();
        var second = await GetAccessClientAsync(factory, access, CancellationToken.None);

        Assert.NotSame(first, second);
        Assert.Equal(2, createCount);
    }

    #endregion
}
