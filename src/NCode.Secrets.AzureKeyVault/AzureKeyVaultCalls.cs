// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Azure;
using Azure.Security.KeyVault.Keys.Cryptography;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AzureKeyVault;

/// <summary>
/// Provides the code that every call of the Azure Key Vault service shares: the checks of an identity and an access,
/// the client of a call with or without an access, the call that unwraps a content key, and the check of its response
/// against the request.
/// </summary>
internal static partial class AzureKeyVaultCalls
{
    /// <summary>
    /// The most characters a domain name has.
    /// </summary>
    private const int MaxDomainNameLength = 253;

    /// <summary>
    /// The message that says an identity is not that of a Microsoft Entra directory.
    /// </summary>
    internal const string NotDirectoryMessage =
        "The identity is not the identifier or domain name of a Microsoft Entra directory.";

    /// <summary>
    /// Gets the regular expression that a domain name must match: at least two labels of ASCII letters, digits and
    /// inner hyphens.
    /// </summary>
    /// <returns>The generated <see cref="Regex"/> for a domain name.</returns>
    [GeneratedRegex(
        @"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+\z"
    )]
    private static partial Regex DomainNamePattern();

    /// <summary>
    /// Determines whether an identity names a Microsoft Entra directory, by its identifier or its domain name.
    /// </summary>
    /// <param name="identity">The identity to check.</param>
    /// <param name="failure">The reason the identity is not valid, or <see langword="null"/> when it is.</param>
    /// <returns><see langword="true"/> when the identity names a directory.</returns>
    internal static bool TryValidateIdentity(
        string identity,
        [NotNullWhen(false)] out string? failure
    )
    {
        ArgumentNullException.ThrowIfNull(identity);

        if (
            Guid.TryParseExact(identity, "D", out _)
            || (identity.Length <= MaxDomainNameLength && DomainNamePattern().IsMatch(identity))
        )
        {
            failure = null;
            return true;
        }

        failure = NotDirectoryMessage;
        return false;
    }

    /// <summary>
    /// Throws when a request carries an access whose identity names no Microsoft Entra directory.
    /// </summary>
    /// <param name="access">The access of the request, or <see langword="null"/> for none.</param>
    /// <param name="paramName">The name of the request's parameter.</param>
    /// <exception cref="ArgumentException">Thrown when the identity of the access names no directory.</exception>
    internal static void ThrowIfAccessIsNotValid(RemoteKeyAccess? access, string paramName)
    {
        if (access is not null && !TryValidateIdentity(access.Identity, out var failure))
        {
            throw new ArgumentException(failure, paramName);
        }
    }

    /// <summary>
    /// Runs an operation with the client for a key: with the deployment's own identity when there is no access, or
    /// with a token of the directory that the access names.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="clientFactory">The factory that runs the call.</param>
    /// <param name="keyId">The identifier of the key.</param>
    /// <param name="access">The access of the request, or <see langword="null"/> for none.</param>
    /// <param name="operation">The operation to run with the client of the key.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    internal static ValueTask<TResult> ExecuteAsync<TResult>(
        IAzureKeyVaultClientFactory clientFactory,
        string keyId,
        RemoteKeyAccess? access,
        Func<CryptographyClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    ) =>
        access is null
            ? clientFactory.ExecuteAsync(keyId, operation, cancellationToken)
            : clientFactory.ExecuteAsync(keyId, access, operation, cancellationToken);

    /// <summary>
    /// Unwraps a content key with a key of the vault, checks the response against the request, and copies the content
    /// key into the caller's buffer.
    /// </summary>
    /// <param name="clientFactory">The factory that runs the call with the client of the key.</param>
    /// <param name="keyId">The identifier of the key version that unwraps the content key.</param>
    /// <param name="access">The access of the request, or <see langword="null"/> for none.</param>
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
        RemoteKeyAccess? access,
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
            result = await ExecuteAsync(
                    clientFactory,
                    keyId,
                    access,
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
