// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Grpc.Core;
using Moq;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

public class GoogleCloudKmsRemoteKeyWrapperTests : BaseTests
{
    private const string CryptoKeyName =
        "projects/my-project/locations/us-central1/keyRings/ncode-identity/cryptoKeys/root";

    private const string VersionName = CryptoKeyName + "/cryptoKeyVersions/3";

    private const string OtherVersionName =
        "projects/my-project/locations/us-central1/keyRings/ncode-identity/cryptoKeys/other/cryptoKeyVersions/3";

    private const string ServiceAccount = "wrapper@my-project.iam.gserviceaccount.com";

    private static byte[] Context { get; } = [1, 2, 3];

    private Mock<IGoogleCloudKmsClientFactory> ClientFactory { get; }

    private Mock<KeyManagementServiceClient> Client { get; }

    public GoogleCloudKmsRemoteKeyWrapperTests()
    {
        ClientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        Client = CreateStrictMock<KeyManagementServiceClient>();
    }

    private GoogleCloudKmsRemoteKeyWrapper CreateWrapper() => new(ClientFactory.Object);

    private static RemoteKeyAccess CreateAccess(string identity = ServiceAccount) =>
        new() { Identity = identity, SessionName = "session-1" };

    private static RemoteKeyWrapRequest CreateRequest(
        string keyId,
        RemoteKeyAccess? access = null
    ) =>
        new()
        {
            KeyId = keyId,
            Access = access,
            Label = "root",
            Context = Context,
        };

    // The factory runs the operation of the wrapper with the client mock, as it runs it with the host's client.
    private void SetupClient<TResult>() =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    It.IsAny<
                        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    Func<
                        KeyManagementServiceClient,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    // The factory runs the operation with the client mock, as it runs it with the client of the access.
    private void SetupAccessClient<TResult>(RemoteKeyAccess access) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    access,
                    It.IsAny<
                        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    RemoteKeyAccess _,
                    Func<
                        KeyManagementServiceClient,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    private void SetupEncrypt(
        Func<EncryptRequest, EncryptResponse> respond,
        Action<EncryptRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x => x.EncryptAsync(It.IsAny<EncryptRequest>(), It.IsAny<CallSettings>()))
            .Returns(
                (EncryptRequest request, CallSettings? settings) =>
                {
                    capture?.Invoke(request, settings);
                    return Task.FromResult(respond(request));
                }
            )
            .Verifiable();

    private void SetupDecrypt(
        Func<DecryptRequest, Task<DecryptResponse>> respond,
        Action<DecryptRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x => x.DecryptAsync(It.IsAny<DecryptRequest>(), It.IsAny<CallSettings>()))
            .Returns(
                (DecryptRequest request, CallSettings? settings) =>
                {
                    capture?.Invoke(request, settings);
                    return respond(request);
                }
            )
            .Verifiable();

    private static EncryptResponse CreateEncryptResponse(
        byte[] ciphertext,
        string name = VersionName,
        bool verifiedPlaintext = true,
        bool verifiedContext = true,
        long? ciphertextCrc32C = null
    ) =>
        new()
        {
            Name = name,
            Ciphertext = ByteString.CopyFrom(ciphertext),
            CiphertextCrc32C = ciphertextCrc32C ?? GoogleCloudKmsChecksum.Compute(ciphertext),
            VerifiedPlaintextCrc32C = verifiedPlaintext,
            VerifiedAdditionalAuthenticatedDataCrc32C = verifiedContext,
        };

    private static DecryptResponse CreateDecryptResponse(
        byte[] plaintext,
        long? plaintextCrc32C = null
    ) =>
        new()
        {
            Plaintext = ByteString.CopyFrom(plaintext),
            PlaintextCrc32C = plaintextCrc32C ?? GoogleCloudKmsChecksum.Compute(plaintext),
        };

    #region Property Tests

    [Fact]
    public void Properties_NewWrapper_NameTheServiceAndBindTheContext()
    {
        var wrapper = CreateWrapper();

        Assert.Equal(RemoteKeyProviderNames.GoogleCloudKms, wrapper.Name);
        Assert.True(wrapper.BindsContext);
    }

    #endregion

    #region TryValidateKeyId Tests

    [Theory]
    [InlineData(CryptoKeyName)]
    [InlineData(VersionName)]
    public void TryValidateKeyId_CryptoKeyOrVersionName_ReturnsTrue(string keyId)
    {
        var wrapper = CreateWrapper();

        Assert.True(wrapper.TryValidateKeyId(keyId, out var failure));
        Assert.Null(failure);
    }

    [Theory]
    [InlineData("")]
    [InlineData("projects/my-project/locations/us-central1/keyRings/ncode-identity")]
    [InlineData("arn:aws:kms:us-east-1:111122223333:key/1234")]
    public void TryValidateKeyId_OtherValue_ReturnsFalse(string keyId)
    {
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryValidateKeyId(keyId, out var failure));
        Assert.Equal(GoogleCloudKmsRemoteKeyWrapper.NotCryptoKeyNameMessage, failure);
    }

    [Fact]
    public void TryValidateKeyId_Null_Throws()
    {
        var wrapper = CreateWrapper();

        Assert.Throws<ArgumentNullException>(() => wrapper.TryValidateKeyId(null!, out _));
    }

    #endregion

    #region TryValidateIdentity Tests

    [Fact]
    public void TryValidateIdentity_ServiceAccount_ReturnsTrue()
    {
        var wrapper = CreateWrapper();

        Assert.True(wrapper.TryValidateIdentity(ServiceAccount, out var failure));
        Assert.Null(failure);
    }

    [Fact]
    public void TryValidateIdentity_OtherValue_ReturnsFalse()
    {
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryValidateIdentity("not-an-account", out var failure));
        Assert.Equal(GoogleCloudKmsCalls.NotServiceAccountMessage, failure);
    }

    #endregion

    #region TryGetLocation Tests

    [Theory]
    [InlineData(CryptoKeyName)]
    [InlineData(VersionName)]
    public void TryGetLocation_KeyName_ReturnsTheLocation(string keyId)
    {
        var wrapper = CreateWrapper();

        Assert.True(wrapper.TryGetLocation(keyId, out var location));
        Assert.Equal("us-central1", location);
    }

    [Fact]
    public void TryGetLocation_OtherValue_ReturnsFalse()
    {
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryGetLocation("not-a-key", out var location));
        Assert.Null(location);
    }

    [Fact]
    public void TryGetLocation_Null_Throws()
    {
        var wrapper = CreateWrapper();

        Assert.Throws<ArgumentNullException>(() => wrapper.TryGetLocation(null!, out _));
    }

    #endregion

    #region WrapAsync Tests

    [Fact]
    public async Task WrapAsync_SendsKeyAndContextWithChecksums_WritesCiphertext()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var wrapped = RandomNumberGenerator.GetBytes(80);
        using var cancellationSource = new CancellationTokenSource();
        EncryptRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<EncryptResponse>();
        SetupEncrypt(
            _ => CreateEncryptResponse(wrapped),
            (request, settings) =>
            {
                sent = request;
                sentSettings = settings;
            }
        );
        var buffer = new ArrayBufferWriter<byte>();

        var result = await CreateWrapper()
            .WrapAsync(CreateRequest(CryptoKeyName), key, buffer, cancellationSource.Token);

        Assert.Equal(VersionName, result.KeyId);
        Assert.Equal(wrapped, buffer.WrittenSpan.ToArray());
        var request = Assert.IsType<EncryptRequest>(sent);
        Assert.Equal(CryptoKeyName, request.Name);
        Assert.Equal(key, request.Plaintext.ToByteArray());
        Assert.Equal(Context, request.AdditionalAuthenticatedData.ToByteArray());
        Assert.Equal(GoogleCloudKmsChecksum.Compute(key), request.PlaintextCrc32C);
        Assert.Equal(
            GoogleCloudKmsChecksum.Compute(Context),
            request.AdditionalAuthenticatedDataCrc32C
        );
        var settingsSent = Assert.IsType<CallSettings>(sentSettings);
        Assert.Same(GoogleCloudKmsCallSettings.Retrying.Retry, settingsSent.Retry);
        Assert.Equal(cancellationSource.Token, settingsSent.CancellationToken);
    }

    [Fact]
    public async Task WrapAsync_VersionName_AcceptsTheSameVersion()
    {
        SetupClient<EncryptResponse>();
        SetupEncrypt(_ => CreateEncryptResponse([4, 5, 6]));
        var buffer = new ArrayBufferWriter<byte>();

        var result = await CreateWrapper()
            .WrapAsync(CreateRequest(VersionName), new byte[32], buffer, CancellationToken.None);

        Assert.Equal(VersionName, result.KeyId);
    }

    [Fact]
    public async Task WrapAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess();
        SetupAccessClient<EncryptResponse>(access);
        SetupEncrypt(_ => CreateEncryptResponse([4, 5, 6]));
        var buffer = new ArrayBufferWriter<byte>();

        var result = await CreateWrapper()
            .WrapAsync(
                CreateRequest(CryptoKeyName, access),
                new byte[32],
                buffer,
                CancellationToken.None
            );

        Assert.Equal(VersionName, result.KeyId);
    }

    [Fact]
    public async Task WrapAsync_AccessThatIsNotAServiceAccount_ThrowsArgumentException()
    {
        var request = CreateRequest(CryptoKeyName, CreateAccess("not-an-account"));

        await Assert.ThrowsAsync<ArgumentException>("request", () =>
            CreateWrapper()
                .WrapAsync(
                    request,
                    new byte[32],
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task WrapAsync_KeyIdThatIsNotACryptoKey_ThrowsArgumentException()
    {
        var request = CreateRequest("not-a-key");

        var exception = await Assert.ThrowsAsync<ArgumentException>("request", () =>
            CreateWrapper()
                .WrapAsync(
                    request,
                    new byte[32],
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );
        Assert.StartsWith(
            GoogleCloudKmsRemoteKeyWrapper.NotCryptoKeyNameMessage,
            exception.Message
        );
    }

    public static TheoryData<EncryptResponse> UnverifiedResponses { get; } =
        new()
        {
            CreateEncryptResponse([4, 5, 6], verifiedPlaintext: false),
            CreateEncryptResponse([4, 5, 6], verifiedContext: false),
            CreateEncryptResponse([4, 5, 6], ciphertextCrc32C: 1),
            CreateEncryptResponse([4, 5, 6], name: OtherVersionName),
            CreateEncryptResponse([4, 5, 6], name: CryptoKeyName),
        };

    [Theory]
    [MemberData(nameof(UnverifiedResponses))]
    public async Task WrapAsync_UnverifiedResponse_ThrowsIOExceptionAndWritesNothing(
        EncryptResponse response
    )
    {
        SetupClient<EncryptResponse>();
        SetupEncrypt(_ => response);
        var buffer = new ArrayBufferWriter<byte>();

        await Assert.ThrowsAsync<IOException>(() =>
            CreateWrapper()
                .WrapAsync(
                    CreateRequest(CryptoKeyName),
                    new byte[32],
                    buffer,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task WrapAsync_ReportsAnotherVersionOfARequestedVersion_ThrowsIOException()
    {
        SetupClient<EncryptResponse>();
        SetupEncrypt(_ =>
            CreateEncryptResponse([4, 5, 6], name: CryptoKeyName + "/cryptoKeyVersions/4")
        );

        await Assert.ThrowsAsync<IOException>(() =>
            CreateWrapper()
                .WrapAsync(
                    CreateRequest(VersionName),
                    new byte[32],
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task WrapAsync_Outage_PropagatesAndWritesNothing()
    {
        var outage = new RpcException(new Status(StatusCode.Unavailable, "down"));
        SetupClient<EncryptResponse>();
        Client
            .Setup(x => x.EncryptAsync(It.IsAny<EncryptRequest>(), It.IsAny<CallSettings>()))
            .ThrowsAsync(outage)
            .Verifiable();
        var buffer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<RpcException>(() =>
            CreateWrapper()
                .WrapAsync(
                    CreateRequest(CryptoKeyName),
                    new byte[32],
                    buffer,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Same(outage, exception);
        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task WrapAsync_NullArguments_Throw()
    {
        var wrapper = CreateWrapper();

        await Assert.ThrowsAsync<ArgumentNullException>("request", () =>
            wrapper
                .WrapAsync(
                    null!,
                    new byte[32],
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );
        await Assert.ThrowsAsync<ArgumentNullException>("ciphertext", () =>
            wrapper
                .WrapAsync(
                    CreateRequest(CryptoKeyName),
                    new byte[32],
                    null!,
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    #endregion

    #region UnwrapAsync Tests

    [Fact]
    public async Task UnwrapAsync_SendsCiphertextAndContextToTheCryptoKey_WritesTheKey()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var wrapped = RandomNumberGenerator.GetBytes(80);
        using var cancellationSource = new CancellationTokenSource();
        DecryptRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<DecryptResponse>();
        SetupDecrypt(
            _ => Task.FromResult(CreateDecryptResponse(key)),
            (request, settings) =>
            {
                sent = request;
                sentSettings = settings;
            }
        );
        var buffer = new ArrayBufferWriter<byte>();

        await CreateWrapper()
            .UnwrapAsync(CreateRequest(VersionName), wrapped, buffer, cancellationSource.Token);

        Assert.Equal(key, buffer.WrittenSpan.ToArray());
        var request = Assert.IsType<DecryptRequest>(sent);
        Assert.Equal(CryptoKeyName, request.Name);
        Assert.Equal(wrapped, request.Ciphertext.ToByteArray());
        Assert.Equal(Context, request.AdditionalAuthenticatedData.ToByteArray());
        Assert.Equal(GoogleCloudKmsChecksum.Compute(wrapped), request.CiphertextCrc32C);
        Assert.Equal(
            GoogleCloudKmsChecksum.Compute(Context),
            request.AdditionalAuthenticatedDataCrc32C
        );
        var settingsSent = Assert.IsType<CallSettings>(sentSettings);
        Assert.Same(GoogleCloudKmsCallSettings.Retrying.Retry, settingsSent.Retry);
        Assert.Equal(cancellationSource.Token, settingsSent.CancellationToken);
    }

    [Fact]
    public async Task UnwrapAsync_AfterTheCopy_ZeroesThePlaintextOfTheResponse()
    {
        var response = CreateDecryptResponse(RandomNumberGenerator.GetBytes(32));
        SetupClient<DecryptResponse>();
        SetupDecrypt(_ => Task.FromResult(response));

        await CreateWrapper()
            .UnwrapAsync(
                CreateRequest(VersionName),
                new byte[80],
                new ArrayBufferWriter<byte>(),
                CancellationToken.None
            );

        Assert.All(response.Plaintext.ToByteArray(), value => Assert.Equal(0, value));
    }

    [Fact]
    public async Task UnwrapAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess();
        SetupAccessClient<DecryptResponse>(access);
        SetupDecrypt(_ => Task.FromResult(CreateDecryptResponse([7, 8, 9])));
        var buffer = new ArrayBufferWriter<byte>();

        await CreateWrapper()
            .UnwrapAsync(
                CreateRequest(VersionName, access),
                new byte[80],
                buffer,
                CancellationToken.None
            );

        Assert.Equal([7, 8, 9], buffer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task UnwrapAsync_RefusedTwice_ThrowsCryptographicExceptionAndWritesNothing()
    {
        var calls = 0;
        SetupClient<DecryptResponse>();
        SetupDecrypt(_ =>
        {
            calls++;
            return Task.FromException<DecryptResponse>(
                new RpcException(new Status(StatusCode.InvalidArgument, "refused"))
            );
        });
        var buffer = new ArrayBufferWriter<byte>();

        await Assert.ThrowsAsync<CryptographicException>(() =>
            CreateWrapper()
                .UnwrapAsync(
                    CreateRequest(VersionName),
                    new byte[80],
                    buffer,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal(2, calls);
        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task UnwrapAsync_Outage_PropagatesAfterOneCallAndWritesNothing()
    {
        var outage = new RpcException(new Status(StatusCode.Unavailable, "down"));
        var calls = 0;
        SetupClient<DecryptResponse>();
        SetupDecrypt(_ =>
        {
            calls++;
            return Task.FromException<DecryptResponse>(outage);
        });
        var buffer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<RpcException>(() =>
            CreateWrapper()
                .UnwrapAsync(
                    CreateRequest(VersionName),
                    new byte[80],
                    buffer,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Same(outage, exception);
        Assert.Equal(1, calls);
        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task UnwrapAsync_PlaintextChecksumMismatch_ThrowsIOExceptionAndWritesNothing()
    {
        var response = CreateDecryptResponse([7, 8, 9], plaintextCrc32C: 1);
        SetupClient<DecryptResponse>();
        SetupDecrypt(_ => Task.FromResult(response));
        var buffer = new ArrayBufferWriter<byte>();

        await Assert.ThrowsAsync<IOException>(() =>
            CreateWrapper()
                .UnwrapAsync(
                    CreateRequest(VersionName),
                    new byte[80],
                    buffer,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal(0, buffer.WrittenCount);
        Assert.All(response.Plaintext.ToByteArray(), value => Assert.Equal(0, value));
    }

    [Fact]
    public async Task UnwrapAsync_CryptoKeyName_ThrowsArgumentException()
    {
        var request = CreateRequest(CryptoKeyName);

        var exception = await Assert.ThrowsAsync<ArgumentException>("request", () =>
            CreateWrapper()
                .UnwrapAsync(
                    request,
                    new byte[80],
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );
        Assert.StartsWith(
            GoogleCloudKmsRemoteKeyWrapper.NotCryptoKeyVersionNameMessage,
            exception.Message
        );
    }

    [Fact]
    public async Task UnwrapAsync_AccessThatIsNotAServiceAccount_ThrowsArgumentException()
    {
        var request = CreateRequest(VersionName, CreateAccess("not-an-account"));

        await Assert.ThrowsAsync<ArgumentException>("request", () =>
            CreateWrapper()
                .UnwrapAsync(
                    request,
                    new byte[80],
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task UnwrapAsync_NullArguments_Throw()
    {
        var wrapper = CreateWrapper();

        await Assert.ThrowsAsync<ArgumentNullException>("request", () =>
            wrapper
                .UnwrapAsync(
                    null!,
                    new byte[80],
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );
        await Assert.ThrowsAsync<ArgumentNullException>("key", () =>
            wrapper
                .UnwrapAsync(
                    CreateRequest(VersionName),
                    new byte[80],
                    null!,
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    #endregion
}
