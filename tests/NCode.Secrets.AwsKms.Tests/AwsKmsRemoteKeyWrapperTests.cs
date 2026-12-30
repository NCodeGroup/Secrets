// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Moq;
using NCode.Buffers;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests;

public class AwsKmsRemoteKeyWrapperTests : BaseTests
{
    private const string KeyArn =
        "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    private const string OtherKeyArn =
        "arn:aws:kms:us-west-2:111122223333:key/abcd1234-34cd-12ab-56ef-0987654321ba";

    private const string AliasArn = "arn:aws:kms:us-west-2:111122223333:alias/my-key";

    private const string OtherAccountKeyArn =
        "arn:aws:kms:us-west-2:444455556666:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    private const string Label = "ncode-secrets";

    private static byte[] Key { get; } = [1, 2, 3, 4, 5, 6, 7, 8];

    private static byte[] Wrapped { get; } = [9, 8, 7, 6, 5, 4, 3, 2, 1];

    private static byte[] Context { get; } = [0xFB, 0xFF, 0x01];

    private Mock<IAwsKmsClientFactory> ClientFactory { get; }

    private Mock<IAmazonKeyManagementService> Client { get; }

    public AwsKmsRemoteKeyWrapperTests()
    {
        ClientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        Client = CreateStrictMock<IAmazonKeyManagementService>();
    }

    private AwsKmsRemoteKeyWrapper CreateWrapper() => new(ClientFactory.Object);

    private static RemoteKeyWrapRequest CreateRequest(
        string keyId = KeyArn,
        RemoteKeyAccess? access = null
    ) =>
        new()
        {
            KeyId = keyId,
            Access = access,
            Label = Label,
            Context = Context,
        };

    private static RemoteKeyAccess CreateAccess(string binding = "tenant-1") =>
        new()
        {
            Identity = "arn:aws:iam::111122223333:role/my-role",
            Binding = binding,
            SessionName = "session-1",
        };

    private void SetupClient<TResult>() =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    "us-west-2",
                    It.IsAny<
                        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>>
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
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    private void SetupAccessClient<TResult>(RemoteKeyAccess access) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    "us-west-2",
                    access,
                    It.IsAny<
                        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    RemoteKeyAccess _,
                    Func<
                        IAmazonKeyManagementService,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    private static string ExpectedContext() =>
        BinaryTextEncoding.EncodeToString(Context, BinaryTextFormat.Base64UrlStrict);

    private void SetupEncrypt(Action<EncryptRequest> check, EncryptResponse response) =>
        Client
            .Setup(x => x.EncryptAsync(It.IsAny<EncryptRequest>(), It.IsAny<CancellationToken>()))
            .Callback((EncryptRequest request, CancellationToken _) => check(request))
            .ReturnsAsync(response)
            .Verifiable();

    private void SetupDecrypt(Action<DecryptRequest> check, DecryptResponse response) =>
        Client
            .Setup(x => x.DecryptAsync(It.IsAny<DecryptRequest>(), It.IsAny<CancellationToken>()))
            .Callback((DecryptRequest request, CancellationToken _) => check(request))
            .ReturnsAsync(response)
            .Verifiable();

    private void SetupDecryptThrows(Exception exception) =>
        Client
            .Setup(x => x.DecryptAsync(It.IsAny<DecryptRequest>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(exception)
            .Verifiable();

    private static void CheckEncryptRequest(EncryptRequest request, string keyId)
    {
        Assert.Equal(keyId, request.KeyId);
        Assert.Equal(EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT, request.EncryptionAlgorithm);
        var entry = Assert.Single(request.EncryptionContext);
        Assert.Equal(Label, entry.Key);
        Assert.Equal(ExpectedContext(), entry.Value);
        Assert.Equal(Key, request.Plaintext.ToArray());
    }

    private static void CheckDecryptRequest(DecryptRequest request)
    {
        Assert.Equal(KeyArn, request.KeyId);
        Assert.Equal(EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT, request.EncryptionAlgorithm);
        var entry = Assert.Single(request.EncryptionContext);
        Assert.Equal(Label, entry.Key);
        Assert.Equal(ExpectedContext(), entry.Value);
        Assert.Equal(Wrapped, request.CiphertextBlob.ToArray());
    }

    #region Members Tests

    [Fact]
    public void Members_NewWrapper_DescribeTheService()
    {
        var wrapper = CreateWrapper();

        Assert.Equal(RemoteKeyProviderNames.AwsKms, wrapper.Name);
        Assert.True(wrapper.BindsContext);
        Assert.True(wrapper.TryValidateKeyId(AliasArn, out _));
        Assert.False(wrapper.TryValidateKeyId("my-key", out var keyFailure));
        Assert.Equal(AwsKmsCalls.NotKeyArnMessage, keyFailure);
        Assert.True(wrapper.TryValidateIdentity(CreateAccess().Identity, out _));
        Assert.False(wrapper.TryValidateIdentity("my-role", out _));
        Assert.True(wrapper.TryGetLocation(KeyArn, out var location));
        Assert.Equal("us-west-2", location);
    }

    #endregion

    #region WrapAsync Tests

    [Fact]
    public async Task WrapAsync_KeyAndContext_SendsThemAndWritesTheWrappedKey()
    {
        SetupClient<EncryptResponse>();
        SetupEncrypt(
            request => CheckEncryptRequest(request, KeyArn),
            new EncryptResponse { KeyId = KeyArn, CiphertextBlob = new MemoryStream(Wrapped) }
        );
        var writer = new ArrayBufferWriter<byte>();

        var result = await CreateWrapper()
            .WrapAsync(CreateRequest(), Key, writer, TestContext.Current.CancellationToken);

        Assert.Equal(KeyArn, result.KeyId);
        Assert.Equal(Wrapped, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task WrapAsync_WithAnAlias_ReturnsTheArnOfTheKey()
    {
        SetupClient<EncryptResponse>();
        SetupEncrypt(
            request => CheckEncryptRequest(request, AliasArn),
            new EncryptResponse { KeyId = KeyArn, CiphertextBlob = new MemoryStream(Wrapped) }
        );
        var writer = new ArrayBufferWriter<byte>();

        var result = await CreateWrapper()
            .WrapAsync(CreateRequest(AliasArn), Key, writer, TestContext.Current.CancellationToken);

        Assert.Equal(KeyArn, result.KeyId);
    }

    [Fact]
    public async Task WrapAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess();
        SetupAccessClient<EncryptResponse>(access);
        SetupEncrypt(
            request => CheckEncryptRequest(request, KeyArn),
            new EncryptResponse { KeyId = KeyArn, CiphertextBlob = new MemoryStream(Wrapped) }
        );
        var writer = new ArrayBufferWriter<byte>();

        var result = await CreateWrapper()
            .WrapAsync(
                CreateRequest(access: access),
                Key,
                writer,
                TestContext.Current.CancellationToken
            );

        Assert.Equal(KeyArn, result.KeyId);
    }

    [Theory]
    [InlineData(KeyArn, OtherKeyArn)]
    [InlineData(AliasArn, OtherAccountKeyArn)]
    [InlineData(KeyArn, AliasArn)]
    [InlineData(KeyArn, null)]
    public async Task WrapAsync_ResponseNamesAnotherKey_ThrowsIOException(
        string keyId,
        string? responseKeyId
    )
    {
        SetupClient<EncryptResponse>();
        SetupEncrypt(
            _ => { },
            new EncryptResponse
            {
                KeyId = responseKeyId,
                CiphertextBlob = new MemoryStream(Wrapped),
            }
        );
        var writer = new ArrayBufferWriter<byte>();

        await Assert.ThrowsAsync<IOException>(async () =>
            await CreateWrapper()
                .WrapAsync(CreateRequest(keyId), Key, writer, TestContext.Current.CancellationToken)
        );
        Assert.Equal(0, writer.WrittenCount);
    }

    [Fact]
    public async Task WrapAsync_ResponseHasNoWrappedKey_ThrowsIOException()
    {
        SetupClient<EncryptResponse>();
        SetupEncrypt(_ => { }, new EncryptResponse { KeyId = KeyArn });
        var writer = new ArrayBufferWriter<byte>();

        await Assert.ThrowsAsync<IOException>(async () =>
            await CreateWrapper()
                .WrapAsync(CreateRequest(), Key, writer, TestContext.Current.CancellationToken)
        );
        Assert.Equal(0, writer.WrittenCount);
    }

    [Fact]
    public async Task WrapAsync_KeyIdIsNotAnArn_ThrowsArgumentException()
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await CreateWrapper()
                .WrapAsync(
                    CreateRequest("my-key"),
                    Key,
                    new ArrayBufferWriter<byte>(),
                    TestContext.Current.CancellationToken
                )
        );
        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task WrapAsync_WithAnAccessWithoutABinding_ThrowsArgumentException()
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await CreateWrapper()
                .WrapAsync(
                    CreateRequest(access: CreateAccess(binding: "")),
                    Key,
                    new ArrayBufferWriter<byte>(),
                    TestContext.Current.CancellationToken
                )
        );
        Assert.Equal("request", exception.ParamName);
        Assert.Contains("no binding", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WrapAsync_NullArguments_Throw()
    {
        var wrapper = CreateWrapper();

        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.WrapAsync(
                null!,
                Key,
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.WrapAsync(
                CreateRequest(),
                Key,
                null!,
                TestContext.Current.CancellationToken
            )
        );
    }

    #endregion

    #region UnwrapAsync Tests

    [Fact]
    public async Task UnwrapAsync_WrappedKeyAndContext_SendsThemAndWritesTheKey()
    {
        var plaintextBytes = Key.ToArray();
        var plaintext = new MemoryStream(
            plaintextBytes,
            0,
            plaintextBytes.Length,
            writable: true,
            publiclyVisible: true
        );
        SetupClient<DecryptResponse>();
        SetupDecrypt(
            CheckDecryptRequest,
            new DecryptResponse { KeyId = KeyArn, Plaintext = plaintext }
        );
        var writer = new ArrayBufferWriter<byte>();

        await CreateWrapper()
            .UnwrapAsync(CreateRequest(), Wrapped, writer, TestContext.Current.CancellationToken);

        Assert.Equal(Key, writer.WrittenSpan.ToArray());
        Assert.All(plaintextBytes, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task UnwrapAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess();
        SetupAccessClient<DecryptResponse>(access);
        SetupDecrypt(
            CheckDecryptRequest,
            new DecryptResponse { KeyId = KeyArn, Plaintext = new MemoryStream(Key.ToArray()) }
        );
        var writer = new ArrayBufferWriter<byte>();

        await CreateWrapper()
            .UnwrapAsync(
                CreateRequest(access: access),
                Wrapped,
                writer,
                TestContext.Current.CancellationToken
            );

        Assert.Equal(Key, writer.WrittenSpan.ToArray());
    }

    public static TheoryData<Exception> RefusalExceptions =>
        [new InvalidCiphertextException("refused"), new IncorrectKeyException("refused")];

    [Theory]
    [MemberData(nameof(RefusalExceptions))]
    public async Task UnwrapAsync_ServiceRefuses_ThrowsCryptographicException(Exception refusal)
    {
        SetupClient<DecryptResponse>();
        SetupDecryptThrows(refusal);
        var writer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await CreateWrapper()
                .UnwrapAsync(
                    CreateRequest(),
                    Wrapped,
                    writer,
                    TestContext.Current.CancellationToken
                )
        );
        Assert.Same(refusal, exception.InnerException);
        Assert.Equal(0, writer.WrittenCount);
    }

    [Fact]
    public async Task UnwrapAsync_Outage_Propagates()
    {
        var outage = new KMSInternalException("outage");
        SetupClient<DecryptResponse>();
        SetupDecryptThrows(outage);

        var exception = await Assert.ThrowsAsync<KMSInternalException>(async () =>
            await CreateWrapper()
                .UnwrapAsync(
                    CreateRequest(),
                    Wrapped,
                    new ArrayBufferWriter<byte>(),
                    TestContext.Current.CancellationToken
                )
        );
        Assert.Same(outage, exception);
    }

    [Fact]
    public async Task UnwrapAsync_ResponseNamesAnotherKey_ThrowsIOExceptionAndZeroesTheKey()
    {
        var plaintextBytes = Key.ToArray();
        var plaintext = new MemoryStream(
            plaintextBytes,
            0,
            plaintextBytes.Length,
            writable: true,
            publiclyVisible: true
        );
        SetupClient<DecryptResponse>();
        SetupDecrypt(_ => { }, new DecryptResponse { KeyId = OtherKeyArn, Plaintext = plaintext });
        var writer = new ArrayBufferWriter<byte>();

        await Assert.ThrowsAsync<IOException>(async () =>
            await CreateWrapper()
                .UnwrapAsync(
                    CreateRequest(),
                    Wrapped,
                    writer,
                    TestContext.Current.CancellationToken
                )
        );
        Assert.Equal(0, writer.WrittenCount);
        Assert.All(plaintextBytes, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task UnwrapAsync_ResponseHasNoKey_ThrowsIOException()
    {
        SetupClient<DecryptResponse>();
        SetupDecrypt(_ => { }, new DecryptResponse { KeyId = KeyArn });

        await Assert.ThrowsAsync<IOException>(async () =>
            await CreateWrapper()
                .UnwrapAsync(
                    CreateRequest(),
                    Wrapped,
                    new ArrayBufferWriter<byte>(),
                    TestContext.Current.CancellationToken
                )
        );
    }

    [Fact]
    public async Task UnwrapAsync_KeyIdIsNotAnArn_ThrowsArgumentException()
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await CreateWrapper()
                .UnwrapAsync(
                    CreateRequest("my-key"),
                    Wrapped,
                    new ArrayBufferWriter<byte>(),
                    TestContext.Current.CancellationToken
                )
        );
        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task UnwrapAsync_NullArguments_Throw()
    {
        var wrapper = CreateWrapper();

        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.UnwrapAsync(
                null!,
                Wrapped,
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.UnwrapAsync(
                CreateRequest(),
                Wrapped,
                null!,
                TestContext.Current.CancellationToken
            )
        );
    }

    #endregion
}
