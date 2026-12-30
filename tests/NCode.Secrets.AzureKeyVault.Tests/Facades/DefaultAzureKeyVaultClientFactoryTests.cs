// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AzureKeyVault.Tests.Facades;

public class DefaultAzureKeyVaultClientFactoryTests
{
    private const string KeyId = "https://contoso.vault.azure.net/keys/ncode-identity-root";

    private const string KeyVersionId = KeyId + "/0123456789abcdef0123456789abcdef";

    private static Uri VaultUri { get; } = new("https://contoso.vault.azure.net");

    private static Uri OtherVaultUri { get; } = new("https://fabrikam.vault.azure.net");

    private const string Directory = "contoso.onmicrosoft.com";

    private const string OtherDirectory = "00000000-0000-0000-0000-000000000001";

    private static DefaultAzureKeyVaultClientFactory CreateFactory() => new(TimeProvider.System);

    private static RemoteKeyAccess CreateAccess(string identity = Directory) =>
        new() { Identity = identity, SessionName = "session-1" };

    // The client that the operation receives, which the factory hands out for the key.
    private static async ValueTask<CryptographyClient> GetClientAsync(
        DefaultAzureKeyVaultClientFactory factory,
        string keyId,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteAsync(
            keyId,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    #region ExecuteAsync Tests

    [Fact]
    public async Task ExecuteAsync_KeyVersionId_RunsOperationsWithTheSameClient()
    {
        var factory = CreateFactory();

        var first = await GetClientAsync(factory, KeyVersionId, CancellationToken.None);
        var second = await GetClientAsync(factory, KeyVersionId, CancellationToken.None);

        Assert.Same(first, second);
    }

    [Fact]
    public async Task ExecuteAsync_VersionlessKeyId_RunsOperationsWithNewClients()
    {
        var factory = CreateFactory();

        var first = await GetClientAsync(factory, KeyId, CancellationToken.None);
        var second = await GetClientAsync(factory, KeyId, CancellationToken.None);

        Assert.NotSame(first, second);
    }

    [Fact]
    public async Task ExecuteAsync_NullOperation_Throws()
    {
        var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteAsync<CryptographyClient>(KeyVersionId, null!, CancellationToken.None)
                .AsTask()
        );

        Assert.Equal("operation", exception.ParamName);
    }

    #endregion

    #region ExecuteKeyClientAsync Tests

    private static async ValueTask<KeyClient> GetKeyClientAsync(
        DefaultAzureKeyVaultClientFactory factory,
        Uri vaultUri,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteKeyClientAsync(
            vaultUri,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    [Fact]
    public async Task ExecuteKeyClientAsync_SameVault_RunsOperationsWithTheSameClient()
    {
        var factory = CreateFactory();

        var first = await GetKeyClientAsync(factory, VaultUri, CancellationToken.None);
        var second = await GetKeyClientAsync(factory, VaultUri, CancellationToken.None);

        Assert.Same(first, second);
        Assert.Equal(VaultUri, first.VaultUri);
    }

    [Fact]
    public async Task ExecuteKeyClientAsync_DifferentVaults_RunsOperationsWithDifferentClients()
    {
        var factory = CreateFactory();

        var first = await GetKeyClientAsync(factory, VaultUri, CancellationToken.None);
        var second = await GetKeyClientAsync(factory, OtherVaultUri, CancellationToken.None);

        Assert.NotSame(first, second);
        Assert.Equal(OtherVaultUri, second.VaultUri);
    }

    [Fact]
    public async Task ExecuteKeyClientAsync_Operation_ReturnsItsResult()
    {
        var factory = CreateFactory();

        var result = await factory.ExecuteKeyClientAsync(
            VaultUri,
            (_, _) => ValueTask.FromResult(42),
            CancellationToken.None
        );

        Assert.Equal(42, result);
    }

    [Fact]
    public async Task ExecuteKeyClientAsync_NullVaultUri_Throws()
    {
        var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteKeyClientAsync(
                    null!,
                    (_, _) => ValueTask.FromResult(0),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("vaultUri", exception.ParamName);
    }

    [Fact]
    public async Task ExecuteKeyClientAsync_NullOperation_Throws()
    {
        var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory.ExecuteKeyClientAsync<int>(VaultUri, null!, CancellationToken.None).AsTask()
        );

        Assert.Equal("operation", exception.ParamName);
    }

    #endregion

    #region ExecuteKeyClientWithoutRetryAsync Tests

    private static async ValueTask<KeyClient> GetKeyClientWithoutRetryAsync(
        DefaultAzureKeyVaultClientFactory factory,
        Uri vaultUri,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteKeyClientWithoutRetryAsync(
            vaultUri,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    [Fact]
    public async Task ExecuteKeyClientWithoutRetryAsync_SameVault_RunsOperationsWithTheSameClient()
    {
        var factory = CreateFactory();

        var first = await GetKeyClientWithoutRetryAsync(factory, VaultUri, CancellationToken.None);
        var second = await GetKeyClientWithoutRetryAsync(factory, VaultUri, CancellationToken.None);

        Assert.Same(first, second);
        Assert.Equal(VaultUri, first.VaultUri);
    }

    [Fact]
    public async Task ExecuteKeyClientWithoutRetryAsync_DifferentVaults_RunsOperationsWithDifferentClients()
    {
        var factory = CreateFactory();

        var first = await GetKeyClientWithoutRetryAsync(factory, VaultUri, CancellationToken.None);
        var second = await GetKeyClientWithoutRetryAsync(
            factory,
            OtherVaultUri,
            CancellationToken.None
        );

        Assert.NotSame(first, second);
        Assert.Equal(OtherVaultUri, second.VaultUri);
    }

    [Fact]
    public async Task ExecuteKeyClientWithoutRetryAsync_SameVault_RunsOperationsWithAnotherClientThanTheRetryingOne()
    {
        var factory = CreateFactory();

        var withRetry = await GetKeyClientAsync(factory, VaultUri, CancellationToken.None);
        var withoutRetry = await GetKeyClientWithoutRetryAsync(
            factory,
            VaultUri,
            CancellationToken.None
        );

        Assert.NotSame(withRetry, withoutRetry);
    }

    [Fact]
    public async Task ExecuteKeyClientWithoutRetryAsync_Operation_ReturnsItsResult()
    {
        var factory = CreateFactory();

        var result = await factory.ExecuteKeyClientWithoutRetryAsync(
            VaultUri,
            (_, _) => ValueTask.FromResult(42),
            CancellationToken.None
        );

        Assert.Equal(42, result);
    }

    [Fact]
    public async Task ExecuteKeyClientWithoutRetryAsync_NullVaultUri_Throws()
    {
        var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteKeyClientWithoutRetryAsync(
                    null!,
                    (_, _) => ValueTask.FromResult(0),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("vaultUri", exception.ParamName);
    }

    [Fact]
    public async Task ExecuteKeyClientWithoutRetryAsync_NullOperation_Throws()
    {
        var factory = CreateFactory();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteKeyClientWithoutRetryAsync<int>(VaultUri, null!, CancellationToken.None)
                .AsTask()
        );

        Assert.Equal("operation", exception.ParamName);
    }

    #endregion

    #region ExecuteAsync With An Access Tests

    private static async ValueTask<CryptographyClient> GetAccessClientAsync(
        DefaultAzureKeyVaultClientFactory factory,
        RemoteKeyAccess access,
        CancellationToken cancellationToken
    ) =>
        await factory.ExecuteAsync(
            KeyVersionId,
            access,
            (client, _) => ValueTask.FromResult(client),
            cancellationToken
        );

    [Fact]
    public async Task ExecuteAsyncWithAnAccess_SameDirectory_RunsOperationsWithTheSameClient()
    {
        using var factory = CreateFactory();

        var first = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);
        var second = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);

        Assert.Same(first, second);
    }

    [Fact]
    public async Task ExecuteAsyncWithAnAccess_OtherDirectoryOrNoAccess_RunsOperationsWithOtherClients()
    {
        using var factory = CreateFactory();

        var first = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);
        var other = await GetAccessClientAsync(
            factory,
            CreateAccess(OtherDirectory),
            CancellationToken.None
        );
        var own = await GetClientAsync(factory, KeyVersionId, CancellationToken.None);

        Assert.NotSame(first, other);
        Assert.NotSame(first, own);
    }

    [Fact]
    public async Task ExecuteAsyncWithAnAccess_FailedFirstCall_CreatesNewClients()
    {
        using var factory = CreateFactory();
        CryptographyClient? failed = null;

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await factory.ExecuteAsync<int>(
                KeyVersionId,
                CreateAccess(),
                (client, _) =>
                {
                    failed = client;
                    return ValueTask.FromException<int>(
                        new InvalidOperationException("Unreachable directory.")
                    );
                },
                CancellationToken.None
            )
        );
        var second = await GetAccessClientAsync(factory, CreateAccess(), CancellationToken.None);

        Assert.NotNull(failed);
        Assert.NotSame(failed, second);
    }

    [Fact]
    public async Task ExecuteAsyncWithAnAccess_NullArguments_Throw()
    {
        using var factory = CreateFactory();

        var accessException = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteAsync(
                    KeyVersionId,
                    null!,
                    (_, _) => ValueTask.FromResult(0),
                    CancellationToken.None
                )
                .AsTask()
        );
        var operationException = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteAsync<int>(KeyVersionId, CreateAccess(), null!, CancellationToken.None)
                .AsTask()
        );

        Assert.Equal("access", accessException.ParamName);
        Assert.Equal("operation", operationException.ParamName);
    }

    [Fact]
    public async Task ExecuteKeyClientAsyncWithAnAccess_SameDirectory_RunsOperationsWithTheSameClient()
    {
        using var factory = CreateFactory();

        var first = await factory.ExecuteKeyClientAsync(
            VaultUri,
            CreateAccess(),
            (client, _) => ValueTask.FromResult(client),
            CancellationToken.None
        );
        var second = await factory.ExecuteKeyClientAsync(
            VaultUri,
            CreateAccess(),
            (client, _) => ValueTask.FromResult(client),
            CancellationToken.None
        );
        var own = await GetKeyClientAsync(factory, VaultUri, CancellationToken.None);

        Assert.Same(first, second);
        Assert.NotSame(first, own);
        Assert.Equal(VaultUri, first.VaultUri);
    }

    [Fact]
    public async Task ExecuteKeyClientAsyncWithAnAccess_NullArguments_Throw()
    {
        using var factory = CreateFactory();

        var vaultException = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteKeyClientAsync(
                    null!,
                    CreateAccess(),
                    (_, _) => ValueTask.FromResult(0),
                    CancellationToken.None
                )
                .AsTask()
        );
        var accessException = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteKeyClientAsync(
                    VaultUri,
                    null!,
                    (_, _) => ValueTask.FromResult(0),
                    CancellationToken.None
                )
                .AsTask()
        );
        var operationException = await Assert.ThrowsAsync<ArgumentNullException>(() =>
            factory
                .ExecuteKeyClientAsync<int>(VaultUri, CreateAccess(), null!, CancellationToken.None)
                .AsTask()
        );

        Assert.Equal("vaultUri", vaultException.ParamName);
        Assert.Equal("access", accessException.ParamName);
        Assert.Equal("operation", operationException.ParamName);
    }

    #endregion
}
