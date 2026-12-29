// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Google.Cloud.Kms.V1;
using Grpc.Core;
using Moq;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

public class GoogleCloudKmsCallsTests : BaseTests
{
    private const string KeyVersionId =
        "projects/my-project/locations/us-central1/keyRings/ncode-identity/cryptoKeys/k/cryptoKeyVersions/1";

    private Mock<IGoogleCloudKmsClientFactory> ClientFactory { get; }

    private Mock<KeyManagementServiceClient> Client { get; }

    public GoogleCloudKmsCallsTests()
    {
        ClientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        Client = CreateStrictMock<KeyManagementServiceClient>();
    }

    private int Calls { get; set; }

    private void SetupFactory(
        Func<
            Func<KeyManagementServiceClient, CancellationToken, ValueTask<int>>,
            CancellationToken,
            ValueTask<int>
        > result
    ) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    It.IsAny<Func<KeyManagementServiceClient, CancellationToken, ValueTask<int>>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    Func<KeyManagementServiceClient, CancellationToken, ValueTask<int>> operation,
                    CancellationToken cancellationToken
                ) =>
                {
                    Calls++;
                    return result(operation, cancellationToken);
                }
            )
            .Verifiable();

    #region RunRefusableAsync Tests

    [Fact]
    public async Task RunRefusableAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = new RemoteKeyAccess
        {
            Identity = "signer@my-project.iam.gserviceaccount.com",
            SessionName = "session-1",
        };
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    access,
                    It.IsAny<Func<KeyManagementServiceClient, CancellationToken, ValueTask<int>>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    RemoteKeyAccess _,
                    Func<KeyManagementServiceClient, CancellationToken, ValueTask<int>> operation,
                    CancellationToken cancellationToken
                ) => operation(Client.Object, cancellationToken)
            )
            .Verifiable();

        var result = await GoogleCloudKmsCalls.RunRefusableAsync<int>(
            ClientFactory.Object,
            access,
            (client, _) =>
            {
                Assert.Same(Client.Object, client);
                return new ValueTask<int>(42);
            },
            KeyVersionId,
            CancellationToken.None
        );

        Assert.Equal(42, result);
    }

    [Fact]
    public async Task RunRefusableAsync_WhenOnlyTheFirstAttemptAnswersInvalidArgument_ReturnsResult()
    {
        var rpcException = new RpcException(new Status(StatusCode.InvalidArgument, "bad"));
        SetupFactory(
            (_, _) =>
                Calls == 1 ? ValueTask.FromException<int>(rpcException) : new ValueTask<int>(42)
        );

        var result = await GoogleCloudKmsCalls.RunRefusableAsync<int>(
            ClientFactory.Object,
            null,
            (_, _) => new ValueTask<int>(1),
            KeyVersionId,
            CancellationToken.None
        );

        Assert.Equal(42, result);
        Assert.Equal(2, Calls);
    }

    [Fact]
    public async Task RunRefusableAsync_WhenBothAttemptsAnswerInvalidArgument_ThrowsCryptographicException()
    {
        var rpcException = new RpcException(new Status(StatusCode.InvalidArgument, "bad"));
        SetupFactory((_, _) => ValueTask.FromException<int>(rpcException));

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await GoogleCloudKmsCalls.RunRefusableAsync<int>(
                ClientFactory.Object,
                null,
                (_, _) => new ValueTask<int>(1),
                KeyVersionId,
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"Google Cloud KMS key version '{KeyVersionId}' refused the ciphertext.",
            exception.Message
        );
        Assert.Same(rpcException, exception.InnerException);
        Assert.Equal(2, Calls);
    }

    [Fact]
    public async Task RunRefusableAsync_Unavailable_Propagates()
    {
        var rpcException = new RpcException(new Status(StatusCode.Unavailable, "down"));
        SetupFactory((_, _) => ValueTask.FromException<int>(rpcException));

        var exception = await Assert.ThrowsAsync<RpcException>(async () =>
            await GoogleCloudKmsCalls.RunRefusableAsync<int>(
                ClientFactory.Object,
                null,
                (_, _) => new ValueTask<int>(1),
                KeyVersionId,
                CancellationToken.None
            )
        );

        Assert.Equal(StatusCode.Unavailable, exception.StatusCode);
        Assert.Equal(1, Calls);
    }

    [Fact]
    public async Task RunRefusableAsync_Success_PassesTheOperationAndTokenAndReturnsItsResult()
    {
        using var cancellationSource = new CancellationTokenSource();
        var token = cancellationSource.Token;
        SetupFactory((operation, cancellationToken) => operation(Client.Object, cancellationToken));

        var result = await GoogleCloudKmsCalls.RunRefusableAsync<int>(
            ClientFactory.Object,
            null,
            (client, cancellationToken) =>
            {
                Assert.Same(Client.Object, client);
                Assert.Equal(token, cancellationToken);
                return new ValueTask<int>(42);
            },
            KeyVersionId,
            token
        );

        Assert.Equal(42, result);
        Assert.Equal(1, Calls);
    }

    [Fact]
    public async Task RunRefusableAsync_Canceled_PropagatesTheCancellation()
    {
        var canceled = new OperationCanceledException();
        SetupFactory((_, _) => ValueTask.FromException<int>(canceled));

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await GoogleCloudKmsCalls.RunRefusableAsync<int>(
                ClientFactory.Object,
                null,
                (_, _) => new ValueTask<int>(1),
                KeyVersionId,
                CancellationToken.None
            )
        );

        Assert.Same(canceled, exception);
        Assert.Equal(1, Calls);
    }

    #endregion

    #region ThrowIfAccessIsNotValid Tests

    [Fact]
    public void ThrowIfAccessIsNotValid_NoAccessOrAServiceAccount_DoesNotThrow()
    {
        GoogleCloudKmsCalls.ThrowIfAccessIsNotValid(null, "request");
        GoogleCloudKmsCalls.ThrowIfAccessIsNotValid(
            new RemoteKeyAccess
            {
                Identity = "signer@my-project.iam.gserviceaccount.com",
                SessionName = "session-1",
            },
            "request"
        );
    }

    [Fact]
    public void ThrowIfAccessIsNotValid_NotAServiceAccount_ThrowsArgumentException()
    {
        var access = new RemoteKeyAccess
        {
            Identity = "arn:aws:iam::123456789012:role/signer",
            SessionName = "session-1",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            GoogleCloudKmsCalls.ThrowIfAccessIsNotValid(access, "request")
        );

        Assert.Equal("request", exception.ParamName);
        Assert.StartsWith(GoogleCloudKmsCalls.NotServiceAccountMessage, exception.Message);
    }

    #endregion
}
