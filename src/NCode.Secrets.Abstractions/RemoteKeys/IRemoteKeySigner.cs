// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Signs with a key that a key management service holds.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1744 decision 1.
[PublicAPI]
public interface IRemoteKeySigner : IRemoteKeyService
{
    /// <summary>
    /// Asks the key management service to sign the data of the request with the request's key, and writes the
    /// signature exactly as the service returns it into the caller's buffer.
    /// </summary>
    /// <param name="request">The data to sign and the key to sign with.</param>
    /// <param name="signature">The buffer that receives the signature.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="signature"/>.</returns>
    /// <exception cref="CryptographicException">The signature does not fit in
    /// <paramref name="signature"/>.</exception>
    ValueTask<int> SignAsync(
        RemoteSignatureRequest request,
        Memory<byte> signature,
        CancellationToken cancellationToken
    );
}
