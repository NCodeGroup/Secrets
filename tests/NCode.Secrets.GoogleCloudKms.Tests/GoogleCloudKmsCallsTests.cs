// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Google.Cloud.Kms.V1;
using Grpc.Core;
using Moq;
using NCode.Secrets.GoogleCloudKms.Facades;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

public class GoogleCloudKmsCallsTests : BaseTests
{
    private const string KeyVersionId =
        "projects/my-project/locations/us-central1/keyRings/ncode-identity/cryptoKeys/k/cryptoKeyVersions/1";

    private Mock<IGoogleCloudKmsClientFactory> ClientFactory { get; }

    public GoogleCloudKmsCallsTests()
    {
        ClientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
    }

    private int Calls { get; set; }

    private void SetupFactory(Func<ValueTask<int>> result) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    It.IsAny<Func<KeyManagementServiceClient, CancellationToken, ValueTask<int>>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(() =>
            {
                Calls++;
                return result();
            })
            .Verifiable();

    #region RunRefusableAsync Tests

    [Fact]
    public async Task RunRefusableAsync_WhenOnlyTheFirstAttemptAnswersInvalidArgument_ReturnsResult()
    {
        SetupFactory(() =>
            Calls == 1
                ? throw new RpcException(new Status(StatusCode.InvalidArgument, "bad"))
                : new ValueTask<int>(42)
        );

        var result = await GoogleCloudKmsCalls.RunRefusableAsync<int>(
            ClientFactory.Object,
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
        SetupFactory(() => throw rpcException);

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await GoogleCloudKmsCalls.RunRefusableAsync<int>(
                ClientFactory.Object,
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
    }

    [Fact]
    public async Task RunRefusableAsync_Unavailable_Propagates()
    {
        SetupFactory(() => throw new RpcException(new Status(StatusCode.Unavailable, "down")));

        var exception = await Assert.ThrowsAsync<RpcException>(async () =>
            await GoogleCloudKmsCalls.RunRefusableAsync<int>(
                ClientFactory.Object,
                (_, _) => new ValueTask<int>(1),
                KeyVersionId,
                CancellationToken.None
            )
        );

        Assert.Equal(StatusCode.Unavailable, exception.StatusCode);
    }

    [Fact]
    public async Task RunRefusableAsync_Success_ReturnsResult()
    {
        SetupFactory(() => new ValueTask<int>(42));

        var result = await GoogleCloudKmsCalls.RunRefusableAsync<int>(
            ClientFactory.Object,
            (_, _) => new ValueTask<int>(1),
            KeyVersionId,
            CancellationToken.None
        );

        Assert.Equal(42, result);
    }

    #endregion
}
