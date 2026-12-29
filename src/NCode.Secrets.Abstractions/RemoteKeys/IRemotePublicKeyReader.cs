// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Reads the public half of a key that a key management service holds. Every service implements it.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1744 decision 1.
[PublicAPI]
public interface IRemotePublicKeyReader : IRemoteKeyService
{
    /// <summary>
    /// Reads the public half of a key from the key management service and checks that the key is usable for the
    /// request's algorithm.
    /// </summary>
    /// <param name="request">The key to read and the algorithm it must match.</param>
    /// <param name="subjectPublicKeyInfo">The writer that receives the DER-encoded
    /// <c>SubjectPublicKeyInfo</c>.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the public half is written.</returns>
    /// <exception cref="ArgumentException">The request's key identifier is not one the service reads, its algorithm
    /// row names a key specification the service does not know, or its access is one the service can't take
    /// on.</exception>
    /// <exception cref="CryptographicException">The service refuses the key: its usage, specification or signing
    /// algorithms do not match the request's algorithm row, or it holds no public key.</exception>
    /// <exception cref="IOException">The service's response fails an integrity check.</exception>
    ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    );
}
