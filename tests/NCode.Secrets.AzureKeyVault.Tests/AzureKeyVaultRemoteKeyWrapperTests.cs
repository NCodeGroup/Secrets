// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Azure;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Moq;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.AzureKeyVault.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AzureKeyVault.Tests;

public class AzureKeyVaultRemoteKeyWrapperTests : BaseTests
{
    private const string KeyId = "https://contoso.vault.azure.net/keys/ncode-key";

    private const string KeyVersionId =
        "https://contoso.vault.azure.net/keys/ncode-key/0123456789abcdef0123456789abcdef";

    private const string OtherKeyVersionId =
        "https://contoso.vault.azure.net/keys/other-key/fedcba9876543210fedcba9876543210";

    private const string Directory = "contoso.onmicrosoft.com";

    private static KeyWrapAlgorithm Algorithm { get; } = new("RSA-OAEP-256");

    private Mock<IAzureKeyVaultClientFactory> ClientFactory { get; }

    private Mock<CryptographyClient> CryptographyClient { get; }

    private AzureKeyVaultRemoteKeyProviderOptions WrapperOptions { get; } = new();

    public AzureKeyVaultRemoteKeyWrapperTests()
    {
        ClientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        CryptographyClient = CreateStrictMock<CryptographyClient>();
    }

    private AzureKeyVaultRemoteKeyWrapper CreateWrapper() =>
        new(ClientFactory.Object, Microsoft.Extensions.Options.Options.Create(WrapperOptions));

    private static RemoteKeyWrapRequest CreateRequest(
        string keyId,
        RemoteKeyAccess? access = null
    ) =>
        new()
        {
            KeyId = keyId,
            Label = "ncode-secrets/data-protection",
            Context = new byte[] { 1, 2, 3 },
            Access = access,
        };

    private static RemoteKeyAccess CreateAccess(string identity) =>
        new() { Identity = identity, SessionName = "session-1" };

    // The factory runs the operation with the cryptography client mock, as it runs it with the client of the key.
    private void SetupCryptographyClient<TResult>(string keyId) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    keyId,
                    It.IsAny<Func<CryptographyClient, CancellationToken, ValueTask<TResult>>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    Func<CryptographyClient, CancellationToken, ValueTask<TResult>> operation,
                    CancellationToken token
                ) => operation(CryptographyClient.Object, token)
            )
            .Verifiable();

    private void SetupAccessCryptographyClient<TResult>(string keyId, RemoteKeyAccess access) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    keyId,
                    access,
                    It.IsAny<Func<CryptographyClient, CancellationToken, ValueTask<TResult>>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    RemoteKeyAccess _,
                    Func<CryptographyClient, CancellationToken, ValueTask<TResult>> operation,
                    CancellationToken token
                ) => operation(CryptographyClient.Object, token)
            )
            .Verifiable();

    private void SetupWrapKey(WrapResult result, Action<byte[]>? capture = null) =>
        CryptographyClient
            .Setup(x =>
                x.WrapKeyAsync(
                    It.Is<KeyWrapAlgorithm>(a => a == Algorithm),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback((KeyWrapAlgorithm _, byte[] key, CancellationToken _) => capture?.Invoke(key))
            .ReturnsAsync(result)
            .Verifiable();

    private void SetupUnwrapKey(UnwrapResult result, Action<byte[]>? capture = null) =>
        CryptographyClient
            .Setup(x =>
                x.UnwrapKeyAsync(
                    It.Is<KeyWrapAlgorithm>(a => a == Algorithm),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback(
                (KeyWrapAlgorithm _, byte[] encryptedKey, CancellationToken _) =>
                    capture?.Invoke(encryptedKey)
            )
            .ReturnsAsync(result)
            .Verifiable();

    #region Property Tests

    [Fact]
    public void Name_NewWrapper_IsAzureKeyVault()
    {
        var wrapper = CreateWrapper();

        Assert.Equal(RemoteKeyProviderNames.AzureKeyVault, wrapper.Name);
        Assert.False(wrapper.BindsContext);
    }

    #endregion

    #region TryValidateKeyId Tests

    [Theory]
    [InlineData(KeyId)]
    [InlineData(KeyVersionId)]
    [InlineData("https://contoso.managedhsm.azure.net/keys/ncode-key")]
    [InlineData("https://CONTOSO.VAULT.AZURE.CN/keys/ncode-key")]
    [InlineData("https://contoso.vault.usgovcloudapi.net/keys/ncode-key")]
    public void TryValidateKeyId_KeyOnADefaultHost_Succeeds(string keyId)
    {
        var wrapper = CreateWrapper();

        Assert.True(wrapper.TryValidateKeyId(keyId, out var failure));
        Assert.Null(failure);
    }

    [Fact]
    public void TryValidateKeyId_NotAKeyId_Fails()
    {
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryValidateKeyId("https://contoso.vault.azure.net", out var failure));
        Assert.Equal(AzureKeyVaultRemoteKeyWrapper.NotKeyIdMessage, failure);
    }

    [Theory]
    [InlineData("https://contoso.example.com/keys/ncode-key")]
    [InlineData("https://vault.azure.net.example.com/keys/ncode-key")]
    public void TryValidateKeyId_KeyOnAnotherHost_Fails(string keyId)
    {
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryValidateKeyId(keyId, out var failure));
        Assert.Contains(".vault.azure.net", failure);
    }

    [Fact]
    public void TryValidateKeyId_ConfiguredSuffixes_ReplaceTheDefault()
    {
        WrapperOptions.AllowedHostSuffixes.Add(".managedhsm.azure.net");
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryValidateKeyId(KeyId, out var failure));
        Assert.Contains(".managedhsm.azure.net", failure);
        Assert.True(
            wrapper.TryValidateKeyId("https://contoso.managedhsm.azure.net/keys/ncode-key", out _)
        );
    }

    [Fact]
    public void TryValidateKeyId_NullKeyId_Throws()
    {
        var wrapper = CreateWrapper();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            wrapper.TryValidateKeyId(null!, out _)
        );
        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region TryValidateIdentity Tests

    [Fact]
    public void TryValidateIdentity_Directory_Succeeds()
    {
        var wrapper = CreateWrapper();

        Assert.True(wrapper.TryValidateIdentity(Directory, out var failure));
        Assert.Null(failure);
    }

    [Fact]
    public void TryValidateIdentity_NotADirectory_Fails()
    {
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryValidateIdentity("not a directory", out var failure));
        Assert.NotNull(failure);
    }

    #endregion

    #region TryGetLocation Tests

    [Fact]
    public void TryGetLocation_KeyId_ReturnsFalse()
    {
        var wrapper = CreateWrapper();

        Assert.False(wrapper.TryGetLocation(KeyId, out var location));
        Assert.Null(location);
    }

    [Fact]
    public void TryGetLocation_NullKeyId_Throws()
    {
        var wrapper = CreateWrapper();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            wrapper.TryGetLocation(null!, out _)
        );
        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region WrapAsync Tests

    [Fact]
    public async Task WrapAsync_KeyWithoutVersion_WrapsWithTheKeyAndReturnsItsVersion()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var wrapped = RandomNumberGenerator.GetBytes(384);
        byte[]? sent = null;
        SetupCryptographyClient<WrapResult>(KeyId);
        SetupWrapKey(CryptographyModelFactory.WrapResult(KeyVersionId, wrapped, Algorithm), x =>
            sent = x
        );
        var wrapper = CreateWrapper();
        var ciphertext = new ArrayBufferWriter<byte>();

        var result = await wrapper.WrapAsync(
            CreateRequest(KeyId),
            key,
            ciphertext,
            TestContext.Current.CancellationToken
        );

        Assert.Equal(KeyVersionId, result.KeyId);
        Assert.Equal(wrapped, ciphertext.WrittenSpan.ToArray());
        // The array handed to the SDK is zeroed once the call returns.
        Assert.NotNull(sent);
        Assert.All(sent, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task WrapAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess(Directory);
        SetupAccessCryptographyClient<WrapResult>(KeyId, access);
        SetupWrapKey(
            CryptographyModelFactory.WrapResult(
                KeyVersionId,
                RandomNumberGenerator.GetBytes(384),
                Algorithm
            )
        );
        var wrapper = CreateWrapper();

        var result = await wrapper.WrapAsync(
            CreateRequest(KeyId, access),
            RandomNumberGenerator.GetBytes(32),
            new ArrayBufferWriter<byte>(),
            TestContext.Current.CancellationToken
        );

        Assert.Equal(KeyVersionId, result.KeyId);
    }

    [Fact]
    public async Task WrapAsync_WithAnAccessThatIsNotADirectory_ThrowsArgumentException()
    {
        var wrapper = CreateWrapper();

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await wrapper.WrapAsync(
                CreateRequest(KeyId, CreateAccess("not a directory")),
                RandomNumberGenerator.GetBytes(32),
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task WrapAsync_KeyOnAnotherHost_ThrowsArgumentException()
    {
        var wrapper = CreateWrapper();

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await wrapper.WrapAsync(
                CreateRequest("https://contoso.example.com/keys/ncode-key"),
                RandomNumberGenerator.GetBytes(32),
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task WrapAsync_KeyUnder3072Bits_ThrowsArgumentException()
    {
        SetupCryptographyClient<WrapResult>(KeyId);
        SetupWrapKey(
            CryptographyModelFactory.WrapResult(
                KeyVersionId,
                RandomNumberGenerator.GetBytes(256),
                Algorithm
            )
        );
        var wrapper = CreateWrapper();
        var ciphertext = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await wrapper.WrapAsync(
                CreateRequest(KeyId),
                RandomNumberGenerator.GetBytes(32),
                ciphertext,
                TestContext.Current.CancellationToken
            )
        );
        Assert.Equal("request", exception.ParamName);
        Assert.Contains("3072", exception.Message);
        Assert.Equal(0, ciphertext.WrittenCount);
    }

    [Theory]
    [InlineData(OtherKeyVersionId)]
    [InlineData(KeyId)]
    [InlineData(null)]
    public async Task WrapAsync_ResultFromAnotherKey_ThrowsIOException(string? resultKeyId)
    {
        SetupCryptographyClient<WrapResult>(KeyId);
        SetupWrapKey(
            CryptographyModelFactory.WrapResult(
                resultKeyId,
                RandomNumberGenerator.GetBytes(384),
                Algorithm
            )
        );
        var wrapper = CreateWrapper();

        await Assert.ThrowsAsync<IOException>(async () =>
            await wrapper.WrapAsync(
                CreateRequest(KeyId),
                RandomNumberGenerator.GetBytes(32),
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
    }

    [Fact]
    public async Task WrapAsync_ResultOfAnotherAlgorithm_ThrowsIOException()
    {
        SetupCryptographyClient<WrapResult>(KeyId);
        SetupWrapKey(
            CryptographyModelFactory.WrapResult(
                KeyVersionId,
                RandomNumberGenerator.GetBytes(384),
                KeyWrapAlgorithm.RsaOaep
            )
        );
        var wrapper = CreateWrapper();

        await Assert.ThrowsAsync<IOException>(async () =>
            await wrapper.WrapAsync(
                CreateRequest(KeyId),
                RandomNumberGenerator.GetBytes(32),
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
    }

    [Fact]
    public async Task WrapAsync_NullArguments_Throw()
    {
        var wrapper = CreateWrapper();

        var requestException = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.WrapAsync(
                null!,
                ReadOnlyMemory<byte>.Empty,
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
        var ciphertextException = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.WrapAsync(
                CreateRequest(KeyId),
                ReadOnlyMemory<byte>.Empty,
                null!,
                TestContext.Current.CancellationToken
            )
        );

        Assert.Equal("request", requestException.ParamName);
        Assert.Equal("ciphertext", ciphertextException.ParamName);
    }

    #endregion

    #region UnwrapAsync Tests

    [Fact]
    public async Task UnwrapAsync_KeyVersion_UnwrapsWithTheKeyVersion()
    {
        var contentKey = RandomNumberGenerator.GetBytes(32);
        SetupCryptographyClient<UnwrapResult>(KeyVersionId);
        SetupUnwrapKey(CryptographyModelFactory.UnwrapResult(KeyVersionId, contentKey, Algorithm));
        var wrapper = CreateWrapper();
        var key = new ArrayBufferWriter<byte>();

        await wrapper.UnwrapAsync(
            CreateRequest(KeyVersionId),
            RandomNumberGenerator.GetBytes(384),
            key,
            TestContext.Current.CancellationToken
        );

        Assert.Equal(contentKey.Length, key.WrittenCount);
    }

    [Fact]
    public async Task UnwrapAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess(Directory);
        var contentKey = RandomNumberGenerator.GetBytes(32);
        var expected = contentKey.ToArray();
        SetupAccessCryptographyClient<UnwrapResult>(KeyVersionId, access);
        SetupUnwrapKey(CryptographyModelFactory.UnwrapResult(KeyVersionId, contentKey, Algorithm));
        var wrapper = CreateWrapper();
        var key = new ArrayBufferWriter<byte>();

        await wrapper.UnwrapAsync(
            CreateRequest(KeyVersionId, access),
            RandomNumberGenerator.GetBytes(384),
            key,
            TestContext.Current.CancellationToken
        );

        Assert.Equal(expected, key.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task UnwrapAsync_KeyWithoutAVersion_ThrowsArgumentException()
    {
        var wrapper = CreateWrapper();

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await wrapper.UnwrapAsync(
                CreateRequest(KeyId),
                RandomNumberGenerator.GetBytes(384),
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
        Assert.Equal("request", exception.ParamName);
        Assert.StartsWith(AzureKeyVaultRemoteKeyWrapper.NotKeyVersionIdMessage, exception.Message);
    }

    [Fact]
    public async Task UnwrapAsync_ServiceRefusesTheWrappedKey_ThrowsCryptographicException()
    {
        SetupCryptographyClient<UnwrapResult>(KeyVersionId);
        CryptographyClient
            .Setup(x =>
                x.UnwrapKeyAsync(
                    It.IsAny<KeyWrapAlgorithm>(),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new RequestFailedException(400, "Bad Request"))
            .Verifiable();
        var wrapper = CreateWrapper();
        var buffer = new ArrayBufferWriter<byte>();

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await wrapper.UnwrapAsync(
                CreateRequest(KeyVersionId),
                RandomNumberGenerator.GetBytes(384),
                buffer,
                TestContext.Current.CancellationToken
            )
        );
        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task UnwrapAsync_WrappedKeyUnder3072Bits_ThrowsCryptographicExceptionWithoutACall()
    {
        // The strict client factory has no setup, so a call would throw a MockException instead.
        var wrapper = CreateWrapper();
        var buffer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await wrapper.UnwrapAsync(
                CreateRequest(KeyVersionId),
                RandomNumberGenerator.GetBytes(256),
                buffer,
                TestContext.Current.CancellationToken
            )
        );
        Assert.Contains("3072", exception.Message);
        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task UnwrapAsync_WrappedKeyThatFillsItsArray_IsPassedWithoutACopy()
    {
        var wrapped = RandomNumberGenerator.GetBytes(384);
        var contentKey = RandomNumberGenerator.GetBytes(32);
        byte[]? sent = null;
        SetupCryptographyClient<UnwrapResult>(KeyVersionId);
        SetupUnwrapKey(
            CryptographyModelFactory.UnwrapResult(KeyVersionId, contentKey, Algorithm),
            encryptedKey => sent = encryptedKey
        );
        var wrapper = CreateWrapper();

        await wrapper.UnwrapAsync(
            CreateRequest(KeyVersionId),
            wrapped,
            new ArrayBufferWriter<byte>(),
            TestContext.Current.CancellationToken
        );

        Assert.Same(wrapped, sent);
    }

    [Fact]
    public async Task UnwrapAsync_WrappedKeyInPartOfAnArray_IsPassedAsACopy()
    {
        var array = RandomNumberGenerator.GetBytes(385);
        var wrapped = array.AsMemory(1);
        var contentKey = RandomNumberGenerator.GetBytes(32);
        byte[]? sent = null;
        SetupCryptographyClient<UnwrapResult>(KeyVersionId);
        SetupUnwrapKey(
            CryptographyModelFactory.UnwrapResult(KeyVersionId, contentKey, Algorithm),
            encryptedKey => sent = encryptedKey
        );
        var wrapper = CreateWrapper();

        await wrapper.UnwrapAsync(
            CreateRequest(KeyVersionId),
            wrapped,
            new ArrayBufferWriter<byte>(),
            TestContext.Current.CancellationToken
        );

        Assert.NotSame(array, sent);
        Assert.Equal(wrapped.ToArray(), sent);
    }

    [Fact]
    public async Task UnwrapAsync_Outage_PropagatesAndWritesNothing()
    {
        var outage = new RequestFailedException(503, "Service Unavailable");
        SetupCryptographyClient<UnwrapResult>(KeyVersionId);
        CryptographyClient
            .Setup(x =>
                x.UnwrapKeyAsync(
                    It.IsAny<KeyWrapAlgorithm>(),
                    It.IsAny<byte[]>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(outage)
            .Verifiable();
        var wrapper = CreateWrapper();
        var buffer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<RequestFailedException>(async () =>
            await wrapper.UnwrapAsync(
                CreateRequest(KeyVersionId),
                RandomNumberGenerator.GetBytes(384),
                buffer,
                TestContext.Current.CancellationToken
            )
        );
        Assert.Same(outage, exception);
        Assert.Equal(0, buffer.WrittenCount);
    }

    [Fact]
    public async Task UnwrapAsync_NullArguments_Throw()
    {
        var wrapper = CreateWrapper();

        var requestException = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.UnwrapAsync(
                null!,
                ReadOnlyMemory<byte>.Empty,
                new ArrayBufferWriter<byte>(),
                TestContext.Current.CancellationToken
            )
        );
        var keyException = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await wrapper.UnwrapAsync(
                CreateRequest(KeyVersionId),
                ReadOnlyMemory<byte>.Empty,
                null!,
                TestContext.Current.CancellationToken
            )
        );

        Assert.Equal("request", requestException.ParamName);
        Assert.Equal("key", keyException.ParamName);
    }

    #endregion
}
