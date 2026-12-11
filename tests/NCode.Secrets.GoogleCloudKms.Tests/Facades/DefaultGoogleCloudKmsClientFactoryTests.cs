// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Google.Cloud.Kms.V1;
using NCode.Secrets.GoogleCloudKms.Facades;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests.Facades;

public class DefaultGoogleCloudKmsClientFactoryTests : BaseTests
{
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
        var factory = new DefaultGoogleCloudKmsClientFactory(_ =>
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
        var factory = new DefaultGoogleCloudKmsClientFactory(_ =>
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
        var factory = new DefaultGoogleCloudKmsClientFactory(_ => ValueTask.FromResult(client));

        var result = await factory.ExecuteAsync(
            (_, _) => ValueTask.FromResult(42),
            CancellationToken.None
        );

        Assert.Equal(42, result);
    }

    [Fact]
    public async Task ExecuteAsync_NullOperation_Throws()
    {
        var factory = new DefaultGoogleCloudKmsClientFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory.ExecuteAsync<int>(null!, CancellationToken.None).AsTask()
        );
        Assert.Equal("operation", exception.ParamName);
    }

    #endregion
}
