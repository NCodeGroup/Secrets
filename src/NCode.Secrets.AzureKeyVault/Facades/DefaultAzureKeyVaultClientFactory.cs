// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AzureKeyVault.Facades;

/// <summary>
/// Provides the default implementation of <see cref="IAzureKeyVaultClientFactory"/>: one <c>CryptographyClient</c> for
/// each key version identifier, created on first use and shared by every caller, a new <c>CryptographyClient</c> for
/// each call with a versionless key identifier, one <c>DefaultAzureCredential</c> shared by every client of the
/// deployment's own identity, one <c>KeyClient</c> for each vault and one more <c>KeyClient</c> for each vault that
/// never retries. A call without an access runs with the deployment's own identity.
/// </summary>
/// <remarks>
/// A client downloads its key on first use and then runs the public-key operations, such as wrapping and verifying,
/// locally with that key version for its whole lifetime, so a versionless identifier gets a new client for each call,
/// and such an operation therefore always uses the key's current version.
/// <c>DefaultAzureCredential</c> honors the <c>AZURE_TOKEN_CREDENTIALS</c> environment variable: a host that sets it to
/// <c>WorkloadIdentityCredential</c> has exactly one credential tried.
/// A call with an access uses one <see cref="AzureDirectoryClients"/> for each Microsoft Entra directory that an access
/// names, held by a <see cref="KeyAccessClientCache{TClient}"/>, which keeps the credential and clients of a directory
/// once a call through them succeeds and drops them after a day unused. The directory's own credential requests tokens
/// for that directory, so the deployment's multi-tenant application reaches a key in a directory that consented to it.
/// </remarks>
/// <param name="timeProvider">The provider of the time that measures how long the clients of a directory are
/// unused.</param>
// See ADR-1569 decision 2.
// See ADR-1745 decision 4.
internal sealed class DefaultAzureKeyVaultClientFactory(TimeProvider timeProvider)
    : IAzureKeyVaultClientFactory,
        IDisposable
{
    /// <summary>
    /// Gets the time after which the clients of a directory that are not used are dropped.
    /// </summary>
    private static TimeSpan DirectoryIdleTimeout { get; } = TimeSpan.FromDays(1);

    /// <summary>
    /// Gets the credential and clients of the directories that accesses name, by directory.
    /// </summary>
    private KeyAccessClientCache<AzureDirectoryClients> DirectoryClients { get; } =
        new(timeProvider, DirectoryIdleTimeout);

    /// <summary>
    /// Gets the credential and clients of the deployment's own identity, created on first use.
    /// </summary>
    private Lazy<AzureDirectoryClients> OwnClients { get; } =
        new(() => AzureDirectoryClients.Create(directory: null));

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteAsync<TResult>(
        string keyId,
        Func<CryptographyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(operation);

        var ownClient = OwnClients.Value.GetClient(keyId);
        return operation(ownClient, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteAsync<TResult>(
        string keyId,
        RemoteKeyAccess access,
        Func<CryptographyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(operation);

        return DirectoryClients.UseAsync(
            access.Identity,
            token => CreateDirectoryClientsAsync(access.Identity, token),
            (clients, token) =>
            {
                var client = clients.GetClient(keyId);
                return operation(client, token);
            },
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteKeyClientAsync<TResult>(
        Uri vaultUri,
        RemoteKeyAccess access,
        Func<KeyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(vaultUri);
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(operation);

        return DirectoryClients.UseAsync(
            access.Identity,
            token => CreateDirectoryClientsAsync(access.Identity, token),
            (clients, token) =>
            {
                var keyClient = clients.GetKeyClient(vaultUri);
                return operation(keyClient, token);
            },
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteKeyClientAsync<TResult>(
        Uri vaultUri,
        Func<KeyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(vaultUri);
        ArgumentNullException.ThrowIfNull(operation);

        var keyClient = OwnClients.Value.GetKeyClient(vaultUri);
        return operation(keyClient, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteKeyClientWithoutRetryAsync<TResult>(
        Uri vaultUri,
        Func<KeyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(vaultUri);
        ArgumentNullException.ThrowIfNull(operation);

        var keyClient = OwnClients.Value.GetKeyClientWithoutRetry(vaultUri);
        return operation(keyClient, cancellationToken);
    }

    /// <summary>
    /// Drops the credentials and clients of the directories that accesses name.
    /// </summary>
    public void Dispose() => DirectoryClients.Dispose();

    /// <summary>
    /// Creates the credential and clients of the Microsoft Entra directory that an access names.
    /// </summary>
    /// <param name="directory">The directory that the access names.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The credential and clients of the directory.</returns>
    private static ValueTask<AzureDirectoryClients> CreateDirectoryClientsAsync(
        string directory,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var directoryClients = AzureDirectoryClients.Create(directory);
        return ValueTask.FromResult(directoryClients);
    }
}
