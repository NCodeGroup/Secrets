// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.AzureKeyVault.Facades;

/// <summary>
/// Provides the default implementation of <see cref="IAzureKeyVaultClientFactory"/>: one
/// <c>CryptographyClient</c> for each key version identifier, created on first use and shared by every caller, a
/// new <c>CryptographyClient</c> for each call with a versionless key identifier, one
/// <c>DefaultAzureCredential</c> shared by every client of the deployment's own identity, one
/// <c>KeyClient</c> for each vault and one more <c>KeyClient</c> for each vault that never retries. Every
/// call runs with the deployment's own identity.
/// </summary>
/// <remarks>
/// A client downloads its key on first use and then runs the public-key operations, such as wrapping and verifying,
/// locally with that key version for its whole lifetime, so a versionless identifier gets a new client for each call,
/// and such an operation therefore always uses the key's current version.
/// <c>DefaultAzureCredential</c> honors the <c>AZURE_TOKEN_CREDENTIALS</c> environment variable: a host that
/// sets it to <c>WorkloadIdentityCredential</c> has exactly one credential tried.
/// </remarks>
/// <seealso href="/guides/use-azure-key-vault/"/>
// See ADR-1569 decision 2.
[PublicAPI]
public sealed class DefaultAzureKeyVaultClientFactory : IAzureKeyVaultClientFactory
{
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
}
