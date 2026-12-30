// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AzureKeyVault.Facades;

/// <summary>
/// Runs calls with the Azure Key Vault cryptography client for a key and the key client for a vault. The Azure Key
/// Vault provider makes every call to the service through it, and a test can replace it so that nothing calls Azure.
/// </summary>
// See ADR-1569 decision 2.
internal interface IAzureKeyVaultClientFactory
{
    /// <summary>
    /// Runs an operation with the client for the specified key, with the deployment's own identity. The same client
    /// serves every call with the same key version identifier, and a new client serves each call with a versionless
    /// identifier, so an operation the client runs locally always uses the key's current version.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="keyId">The identifier of a Key Vault or Managed HSM key, with or without a version, such as
    /// <c>https://contoso.vault.azure.net/keys/my-key</c>.</param>
    /// <param name="operation">The operation to run with the <c>CryptographyClient</c> that performs cryptographic
    /// operations with the key.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    ValueTask<TResult> ExecuteAsync<TResult>(
        string keyId,
        Func<CryptographyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Runs an operation with the client for the specified key, with a token of the Microsoft Entra directory that the
    /// access names. The clients of a directory are kept once a call through them succeeds, and dropped after a day
    /// unused.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="keyId">The identifier of a Key Vault or Managed HSM key, with or without a version.</param>
    /// <param name="access">The access whose identity names the directory, by its identifier or domain name.</param>
    /// <param name="operation">The operation to run with the <c>CryptographyClient</c> that performs cryptographic
    /// operations with the key.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    // See ADR-1745 decision 4.
    ValueTask<TResult> ExecuteAsync<TResult>(
        string keyId,
        RemoteKeyAccess access,
        Func<CryptographyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Runs an operation with the client for the keys of a vault, with a token of the Microsoft Entra directory that
    /// the access names. The clients of a directory are kept once a call through them succeeds, and dropped after a
    /// day unused.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="vaultUri">The URI of a Key Vault or Managed HSM, such as
    /// <c>https://contoso.vault.azure.net</c>.</param>
    /// <param name="access">The access whose identity names the directory, by its identifier or domain name.</param>
    /// <param name="operation">The operation to run with the <c>KeyClient</c> that reads the keys of the
    /// vault.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    // See ADR-1745 decision 4.
    ValueTask<TResult> ExecuteKeyClientAsync<TResult>(
        Uri vaultUri,
        RemoteKeyAccess access,
        Func<KeyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Runs an operation with the client for the keys of a vault, with the deployment's own identity. The same client
    /// serves every call with the same vault.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="vaultUri">The URI of a Key Vault or Managed HSM, such as
    /// <c>https://contoso.vault.azure.net</c>.</param>
    /// <param name="operation">The operation to run with the <c>KeyClient</c> that creates, reads and disables the keys
    /// of the vault.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    ValueTask<TResult> ExecuteKeyClientAsync<TResult>(
        Uri vaultUri,
        Func<KeyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Runs an operation with the client for the keys of a vault that never retries a request, with the deployment's
    /// own identity. A key creation runs with it, so a request that the service may have processed is never repeated
    /// and a second key is never created. The same client serves every call with the same vault.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="vaultUri">The URI of a Key Vault or Managed HSM, such as
    /// <c>https://contoso.vault.azure.net</c>.</param>
    /// <param name="operation">The operation to run with the <c>KeyClient</c> that creates the keys of the
    /// vault.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    ValueTask<TResult> ExecuteKeyClientWithoutRetryAsync<TResult>(
        Uri vaultUri,
        Func<KeyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );
}
