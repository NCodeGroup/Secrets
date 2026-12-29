// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Grpc.Core;
using NCode.Secrets.GoogleCloudKms.Facades;

namespace NCode.Secrets.GoogleCloudKms;

/// <summary>
/// Holds the call code that the Google Cloud KMS service's operations share: the settings of a call, the mapping of a
/// refused ciphertext and the checks of a response against its integrity checksums.
/// </summary>
internal static class GoogleCloudKmsCalls
{
    /// <summary>
    /// The number of sends, the first included, that <see cref="RunRefusableAsync{TResult}"/> makes of a request the
    /// service answers with <c>InvalidArgument</c> (ADR-1749 decision 1).
    /// </summary>
    private const int RefusableMaxSends = 2;

    /// <summary>
    /// Merges the settings of a call with a cancellation token.
    /// </summary>
    /// <param name="settings">The settings of the call, such as <see cref="GoogleCloudKmsCallSettings.Retrying"/>.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The settings with the cancellation token.</returns>
    internal static CallSettings CreateCallSettings(
        CallSettings settings,
        CancellationToken cancellationToken
    )
    {
        var tokenSettings = CallSettings.FromCancellationToken(cancellationToken);
        return settings.MergedWith(tokenSettings);
    }

    /// <summary>
    /// Runs an operation that sends a ciphertext to the service, and maps the service's refusal of the ciphertext to a
    /// <see cref="CryptographicException"/>.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="clientFactory">The factory of the client that runs the operation.</param>
    /// <param name="operation">The operation to run with the client.</param>
    /// <param name="keyId">The resource name of the key version that was asked to process the ciphertext.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    /// <exception cref="CryptographicException">The service refuses the ciphertext with <c>InvalidArgument</c>.</exception>
    internal static async ValueTask<TResult> RunRefusableAsync<TResult>(
        IGoogleCloudKmsClientFactory clientFactory,
        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>> operation,
        string keyId,
        CancellationToken cancellationToken
    )
    {
        // Cloud KMS answers a request whose checksum doesn't match with INVALID_ARGUMENT and asks the client to retry a
        // limited number of times (https://docs.cloud.google.com/kms/docs/data-integrity-guidelines); a refused
        // ciphertext answers the same status, so one more attempt tells a request damaged on its way from a
        // ciphertext the key refuses (ADR-1749).
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await clientFactory
                    .ExecuteAsync(operation, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (RpcException exception) when (exception.StatusCode == StatusCode.InvalidArgument)
            {
                if (attempt < RefusableMaxSends)
                {
                    continue;
                }

                throw new CryptographicException(
                    $"Google Cloud KMS key version '{keyId}' refused the ciphertext.",
                    exception
                );
            }
        }
    }

    /// <summary>
    /// Checks a decryption's response against its integrity checksums, and copies its plaintext into the caller's
    /// buffer.
    /// </summary>
    /// <param name="keyId">The resource name of the key version that was asked to decrypt.</param>
    /// <param name="response">The service's response.</param>
    /// <param name="plaintext">The buffer that receives the plaintext.</param>
    /// <returns>The number of bytes written to <paramref name="plaintext"/>.</returns>
    /// <exception cref="IOException">The service does not confirm the integrity of the request and
    /// response.</exception>
    /// <exception cref="CryptographicException">The content key does not fit in the buffer.</exception>
    internal static int CopyPlaintext(
        string keyId,
        AsymmetricDecryptResponse response,
        Memory<byte> plaintext
    )
    {
        var bytes = response.Plaintext.Span;
        if (
            !response.VerifiedCiphertextCrc32C
            || response.PlaintextCrc32C != GoogleCloudKmsChecksum.Compute(bytes)
        )
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the decryption for '{keyId}'; the call can be retried."
            );
        }

        if (bytes.Length > plaintext.Length)
        {
            throw new CryptographicException(
                $"The content key of Google Cloud KMS key version '{keyId}' does not fit in the buffer."
            );
        }

        bytes.CopyTo(plaintext.Span);
        return bytes.Length;
    }

    /// <summary>
    /// Checks a decapsulation's response against its integrity checksums and the name of the key version, and copies
    /// its shared secret into the caller's buffer.
    /// </summary>
    /// <param name="keyId">The resource name of the key version that was asked to decapsulate.</param>
    /// <param name="response">The service's response.</param>
    /// <param name="sharedSecret">The buffer that receives the shared secret.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="IOException">The service does not confirm the integrity of the request and response, or
    /// reports that another key version decapsulated the ciphertext.</exception>
    /// <exception cref="CryptographicException">The shared secret does not fit in the buffer.</exception>
    internal static int CopySharedSecret(
        string keyId,
        DecapsulateResponse response,
        Memory<byte> sharedSecret
    )
    {
        var bytes = response.SharedSecret.Span;
        if (
            !response.VerifiedCiphertextCrc32C
            || !response.HasSharedSecretCrc32C
            || response.SharedSecretCrc32C != GoogleCloudKmsChecksum.Compute(bytes)
        )
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the decapsulation for '{keyId}'; the call can be retried."
            );
        }

        if (!string.Equals(response.Name, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"Google Cloud KMS key version '{keyId}' was asked to decapsulate, but the service reports that '{response.Name}' decapsulated the ciphertext; the call can be retried."
            );
        }

        if (bytes.Length > sharedSecret.Length)
        {
            throw new CryptographicException(
                $"The shared secret of Google Cloud KMS key version '{keyId}' does not fit in the buffer."
            );
        }

        bytes.CopyTo(sharedSecret.Span);
        return bytes.Length;
    }
}
