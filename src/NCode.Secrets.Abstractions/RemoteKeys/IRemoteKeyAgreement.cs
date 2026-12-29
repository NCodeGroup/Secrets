// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Agrees a shared secret with a key that a key management service holds.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1744 decision 1.
[PublicAPI]
public interface IRemoteKeyAgreement : IRemoteKeyService
{
    /// <summary>
    /// Asks the key management service to agree a shared secret between the request's key and the peer's public
    /// key, and writes the raw shared secret <c>Z</c> into the caller's buffer.
    /// </summary>
    /// <param name="request">The peer's public key and the key to agree with.</param>
    /// <param name="sharedSecret">The buffer that receives the shared secret.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="CryptographicException">
    /// The service refuses the peer's public key, or the shared secret does not fit in
    /// <paramref name="sharedSecret"/>.
    /// </exception>
    /// <exception cref="IOException">
    /// The response names another key or algorithm than requested, or fails a checksum.
    /// </exception>
    // See ADR-1576.
    ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    );
}
