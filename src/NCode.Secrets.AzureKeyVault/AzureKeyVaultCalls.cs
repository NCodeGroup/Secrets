// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Cryptography;
using Azure;
using Azure.Security.KeyVault.Keys.Cryptography;
using NCode.Secrets.AzureKeyVault.Facades;

namespace NCode.Secrets.AzureKeyVault;

/// <summary>
/// Provides the code that every call of the Azure Key Vault service shares: the call that unwraps a content key, and
/// the check of its response against the request.
/// </summary>
internal static class AzureKeyVaultCalls
{
    /// <summary>
    /// Unwraps a content key with a key of the vault, checks the response against the request, and copies the content
    /// key into the caller's buffer.
    /// </summary>
    /// <param name="clientFactory">The factory that runs the call with the client of the key.</param>
    /// <param name="keyId">The identifier of the key version that unwraps the content key.</param>
    /// <param name="algorithmName">The name of the key-wrap algorithm to unwrap with.</param>
    /// <param name="encryptedKey">The wrapped content key.</param>
    /// <param name="plaintext">The buffer that receives the content key.</param>
    /// <param name="cancellationToken">The token that cancels the call.</param>
    /// <returns>The length of the content key written to <paramref name="plaintext"/>.</returns>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key version or another algorithm unwrapped the content key.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the ciphertext or the content key does not fit in the buffer.
    /// </exception>
    internal static async ValueTask<int> UnwrapKeyAsync(
        IAzureKeyVaultClientFactory clientFactory,
        string keyId,
        string algorithmName,
        byte[] encryptedKey,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        var algorithm = new KeyWrapAlgorithm(algorithmName);

        UnwrapResult result;
        try
        {
            result = await clientFactory
                .ExecuteAsync(
                    keyId,
                    (client, token) =>
                    {
                        var unwrapTask = client.UnwrapKeyAsync(algorithm, encryptedKey, token);
                        return new ValueTask<UnwrapResult>(unwrapTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RequestFailedException exception)
            when (exception.Status == (int)HttpStatusCode.BadRequest)
        {
            throw new CryptographicException(
                $"Azure Key Vault key '{keyId}' refused the ciphertext.",
                exception
            );
        }

        // The SDK hands over an array that nothing else references and leaves the unwrapped key in it, so it is
        // zeroed once copied.
        var key = result.Key;
        try
        {
            if (
                result.KeyId is not { } resultKeyId
                || !AzureKeyVaultKeyId.IsVersionOf(resultKeyId, keyId)
            )
            {
                throw new IOException(
                    $"Azure Key Vault key '{keyId}' was asked to unwrap a key, but the service reports another key unwrapped it."
                );
            }

            if (result.Algorithm != algorithm)
            {
                throw new IOException(
                    $"Azure Key Vault key '{keyId}' was asked to unwrap with '{algorithmName}', but the service reports another algorithm unwrapped it."
                );
            }

            var length = key.Length;
            if (length > plaintext.Length)
            {
                throw new CryptographicException(
                    $"The content key of Azure Key Vault key '{keyId}' does not fit in the buffer."
                );
            }

            key.CopyTo(plaintext);
            return length;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
