// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Decapsulates the ciphertext of a key encapsulation mechanism, such as ML-KEM, with a key that a key management
/// service holds.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1744 decision 1.
[PublicAPI]
public interface IRemoteKeyDecapsulator : IRemoteKeyService
{
    /// <summary>
    /// Asks the key management service to decapsulate the ciphertext with the request's key, and writes the shared
    /// secret into the caller's buffer.
    /// </summary>
    /// <param name="request">The sender's ciphertext and the key to decapsulate with.</param>
    /// <param name="sharedSecret">The buffer that receives the shared secret.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="CryptographicException">
    /// The service refuses the ciphertext, or the shared secret does not fit in <paramref name="sharedSecret"/>.
    /// </exception>
    /// <exception cref="IOException">
    /// The response names another key or algorithm than requested, or fails a checksum.
    /// </exception>
    // See ADR-1604 decision 6.
    ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    );
}
