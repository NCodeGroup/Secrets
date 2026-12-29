// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Decrypts with a key that a key management service holds.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1744 decision 1.
[PublicAPI]
public interface IRemoteKeyDecryptor : IRemoteKeyService
{
    /// <summary>
    /// Asks the key management service to decrypt the ciphertext with the request's key and writes the plaintext
    /// into the caller's buffer.
    /// </summary>
    /// <param name="request">The ciphertext to decrypt and the key to decrypt with.</param>
    /// <param name="plaintext">The buffer that receives the plaintext.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="plaintext"/>.</returns>
    /// <exception cref="CryptographicException">
    /// The service refuses the ciphertext, or the plaintext does not fit in <paramref name="plaintext"/>.
    /// </exception>
    /// <exception cref="IOException">
    /// The response names another key or algorithm than requested, or fails a checksum.
    /// </exception>
    // See ADR-1576.
    ValueTask<int> DecryptAsync(
        RemoteDecryptionRequest request,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    );
}
