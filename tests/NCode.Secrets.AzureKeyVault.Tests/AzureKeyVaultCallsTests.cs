// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Azure;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Moq;
using NCode.Secrets.AzureKeyVault.Facades;
using Xunit;

namespace NCode.Secrets.AzureKeyVault.Tests;

public class AzureKeyVaultCallsTests : BaseTests
{
    private const string KeyVersionId =
        "https://contoso.vault.azure.net/keys/ncode-key/0123456789abcdef0123456789abcdef";

    private const string OtherKeyVersionId =
        "https://contoso.vault.azure.net/keys/other-key/fedcba9876543210fedcba9876543210";

    private const string AlgorithmName = "RSA-OAEP-256";

    private static KeyWrapAlgorithm Algorithm { get; } = new(AlgorithmName);

    private Mock<IAzureKeyVaultClientFactory> ClientFactory { get; }

    private Mock<CryptographyClient> CryptographyClient { get; }

    public AzureKeyVaultCallsTests()
    {
        ClientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        CryptographyClient = CreateStrictMock<CryptographyClient>();
    }

    // The factory runs the operation with the cryptography client mock, as it runs it with the client of the key.
    private void SetupCryptographyClient() =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    KeyVersionId,
                    It.IsAny<
                        Func<CryptographyClient, CancellationToken, ValueTask<UnwrapResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    Func<CryptographyClient, CancellationToken, ValueTask<UnwrapResult>> operation,
                    CancellationToken token
                ) => operation(CryptographyClient.Object, token)
            )
            .Verifiable();

    private void SetupUnwrapKey(UnwrapResult result) =>
        CryptographyClient
            .Setup(x =>
                x.UnwrapKeyAsync(
                    It.Is<KeyWrapAlgorithm>(a => a == Algorithm),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(result)
            .Verifiable();

    #region UnwrapKeyAsync Tests

    [Fact]
    public async Task UnwrapKeyAsync_ServiceRefusesTheCiphertext_ThrowsCryptographicException()
    {
        var failure = new RequestFailedException(400, "Bad ciphertext.");
        SetupCryptographyClient();
        CryptographyClient
            .Setup(x =>
                x.UnwrapKeyAsync(
                    It.Is<KeyWrapAlgorithm>(a => a == Algorithm),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(failure)
            .Verifiable();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            AzureKeyVaultCalls
                .UnwrapKeyAsync(
                    ClientFactory.Object,
                    KeyVersionId,
                    null,
                    AlgorithmName,
                    new byte[384],
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Same(failure, exception.InnerException);
        Assert.Contains(KeyVersionId, exception.Message);
    }

    [Fact]
    public async Task UnwrapKeyAsync_ResultFromAnotherKey_ThrowsIOException()
    {
        var contentKey = RandomNumberGenerator.GetBytes(32);
        SetupCryptographyClient();
        SetupUnwrapKey(
            CryptographyModelFactory.UnwrapResult(OtherKeyVersionId, contentKey, Algorithm)
        );

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            AzureKeyVaultCalls
                .UnwrapKeyAsync(
                    ClientFactory.Object,
                    KeyVersionId,
                    null,
                    AlgorithmName,
                    new byte[384],
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyVersionId, exception.Message);
        Assert.All(contentKey, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task UnwrapKeyAsync_ResultOfAnotherAlgorithm_ThrowsIOException()
    {
        var contentKey = RandomNumberGenerator.GetBytes(32);
        SetupCryptographyClient();
        SetupUnwrapKey(
            CryptographyModelFactory.UnwrapResult(
                KeyVersionId,
                contentKey,
                new KeyWrapAlgorithm("RSA-OAEP")
            )
        );

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            AzureKeyVaultCalls
                .UnwrapKeyAsync(
                    ClientFactory.Object,
                    KeyVersionId,
                    null,
                    AlgorithmName,
                    new byte[384],
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(AlgorithmName, exception.Message);
        Assert.All(contentKey, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task UnwrapKeyAsync_KeyLongerThanTheBuffer_ThrowsCryptographicException()
    {
        var contentKey = RandomNumberGenerator.GetBytes(32);
        SetupCryptographyClient();
        SetupUnwrapKey(CryptographyModelFactory.UnwrapResult(KeyVersionId, contentKey, Algorithm));

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            AzureKeyVaultCalls
                .UnwrapKeyAsync(
                    ClientFactory.Object,
                    KeyVersionId,
                    null,
                    AlgorithmName,
                    new byte[384],
                    new byte[31],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyVersionId, exception.Message);
        Assert.All(contentKey, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task UnwrapKeyAsync_MatchingResult_WritesKeyAndZeroesTheArray()
    {
        var contentKey = RandomNumberGenerator.GetBytes(32);
        var expected = contentKey.ToArray();
        SetupCryptographyClient();
        SetupUnwrapKey(CryptographyModelFactory.UnwrapResult(KeyVersionId, contentKey, Algorithm));
        var buffer = new byte[64];

        var written = await AzureKeyVaultCalls.UnwrapKeyAsync(
            ClientFactory.Object,
            KeyVersionId,
            null,
            AlgorithmName,
            new byte[384],
            buffer,
            CancellationToken.None
        );

        Assert.Equal(expected, buffer[..written]);
        Assert.All(contentKey, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task UnwrapKeyAsync_Canceled_PropagatesTheCancellation()
    {
        var canceled = new OperationCanceledException();
        SetupCryptographyClient();
        CryptographyClient
            .Setup(x =>
                x.UnwrapKeyAsync(
                    It.Is<KeyWrapAlgorithm>(a => a == Algorithm),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(canceled)
            .Verifiable();

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(() =>
            AzureKeyVaultCalls
                .UnwrapKeyAsync(
                    ClientFactory.Object,
                    KeyVersionId,
                    null,
                    AlgorithmName,
                    new byte[384],
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Same(canceled, exception);
        CryptographyClient.Verify(
            x =>
                x.UnwrapKeyAsync(
                    It.IsAny<KeyWrapAlgorithm>(),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                ),
            Times.Once()
        );
    }

    #endregion
}
