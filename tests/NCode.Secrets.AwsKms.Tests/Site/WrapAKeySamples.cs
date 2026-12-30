// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using NCode.Buffers;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests.Site;

// The samples of docs/site/guides/wrap-a-key.mdx.
public class WrapAKeySamples : BaseTests
{
    private const string KeyArn =
        "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    [Fact]
    public async Task SiteRegisterKeyWrapperSample_Runs()
    {
        // begin-snippet: SiteRegisterKeyWrapper
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddAwsKmsRemoteKeyWrapper();
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var found = catalog.TryGet<IRemoteKeyWrapper>(
            RemoteKeyProviderNames.AwsKms,
            out var wrapper
        );
        Assert.True(found);
        Assert.NotNull(wrapper);
        Assert.True(wrapper.BindsContext);
    }

    [Fact]
    public async Task SiteWrapAKeySample_Runs()
    {
        byte[] wrapped = [9, 8, 7, 6, 5, 4, 3, 2, 1];
        byte[] rootKey = [1, 2, 3, 4, 5, 6, 7, 8];
        var client = CreateStrictMock<IAmazonKeyManagementService>();
        client
            .Setup(x => x.EncryptAsync(It.IsAny<EncryptRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
                new EncryptResponse
                {
                    KeyId = KeyArn,
                    CiphertextBlob = new MemoryStream(wrapped.ToArray()),
                }
            )
            .Verifiable();
        client
            .Setup(x => x.DecryptAsync(It.IsAny<DecryptRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
                new DecryptResponse
                {
                    KeyId = KeyArn,
                    Plaintext = new MemoryStream(rootKey.ToArray()),
                }
            )
            .Verifiable();
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        clientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    It.IsAny<string>(),
                    It.IsAny<
                        Func<
                            IAmazonKeyManagementService,
                            CancellationToken,
                            ValueTask<EncryptResponse>
                        >
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    Func<
                        IAmazonKeyManagementService,
                        CancellationToken,
                        ValueTask<EncryptResponse>
                    > operation,
                    CancellationToken token
                ) => operation(client.Object, token)
            )
            .Verifiable();
        clientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    It.IsAny<string>(),
                    It.IsAny<
                        Func<
                            IAmazonKeyManagementService,
                            CancellationToken,
                            ValueTask<DecryptResponse>
                        >
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    Func<
                        IAmazonKeyManagementService,
                        CancellationToken,
                        ValueTask<DecryptResponse>
                    > operation,
                    CancellationToken token
                ) => operation(client.Object, token)
            )
            .Verifiable();
        var services = new ServiceCollection();
        services.AddSingleton(clientFactory.Object);
        services.AddSecretsLibrary().AddAwsKmsRemoteKeyWrapper();
        await using var provider = services.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var cancellationToken = TestContext.Current.CancellationToken;

        // begin-snippet: SiteWrapAKey
        if (!catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.AwsKms, out var wrapper))
        {
            throw new InvalidOperationException("No AWS KMS wrapper is registered.");
        }

        var request = new RemoteKeyWrapRequest
        {
            KeyId = KeyArn,
            Label = "my-app",
            Context = "tenant-1"u8.ToArray(),
        };
        var ciphertext = new ArrayBufferWriter<byte>();
        var result = await wrapper.WrapAsync(request, rootKey, ciphertext, cancellationToken);

        // Store result.KeyId with the wrapped key: it is the key that unwraps it.
        var unwrapRequest = new RemoteKeyWrapRequest
        {
            KeyId = result.KeyId,
            Label = request.Label,
            Context = request.Context,
        };
        using var unwrapped = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        await wrapper.UnwrapAsync(
            unwrapRequest,
            ciphertext.WrittenMemory,
            unwrapped,
            cancellationToken
        );
        // end-snippet

        Assert.Equal(KeyArn, result.KeyId);
        var wrappedKey = ciphertext.WrittenSpan.ToArray();
        Assert.Equal(wrapped, wrappedKey);
        var unwrappedKey = unwrapped.WrittenSpan.ToArray();
        Assert.Equal(rootKey, unwrappedKey);
    }
}
