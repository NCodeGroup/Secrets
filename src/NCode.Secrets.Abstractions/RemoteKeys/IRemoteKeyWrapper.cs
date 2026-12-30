// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Wraps and unwraps a caller's key under a key that a key management service holds, which the request names on each
/// call, and binds the caller's context to the wrapped key where the service can.
/// </summary>
/// <remarks>
/// Only a ciphertext or a context that the service rejects is a <see cref="CryptographicException"/>; a response that
/// fails an integrity check or names another key than the request is an <see cref="IOException"/>, and every other
/// failure, such as an outage, propagates unchanged, so it is never read as a wrong key.
/// </remarks>
/// <seealso href="/guides/wrap-a-key/"/>
// See ADR-1745 decision 1.
[PublicAPI]
public interface IRemoteKeyWrapper : IRemoteKeyService
{
    /// <summary>
    /// Gets a value indicating whether the service binds the request's label and context to the wrapped key, so that
    /// an unwrap with another label or context fails. A caller that needs a bound context checks it first.
    /// </summary>
    // See ADR-1745 decision 3.
    bool BindsContext { get; }

    /// <summary>
    /// Asks the key management service to wrap the key under the request's key and writes the wrapped key into the
    /// caller's writer.
    /// </summary>
    /// <param name="request">The key to wrap under, the access, the label and the context.</param>
    /// <param name="key">The key to wrap.</param>
    /// <param name="ciphertext">The writer that receives the wrapped key.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The identifier of the key that wrapped it, which unwraps it.</returns>
    /// <exception cref="ArgumentException">
    /// The request's key identifier or access is not one the service accepts.
    /// </exception>
    /// <exception cref="IOException">
    /// The response names another key than requested, or fails a checksum.
    /// </exception>
    ValueTask<RemoteKeyWrapResult> WrapAsync(
        RemoteKeyWrapRequest request,
        ReadOnlyMemory<byte> key,
        IBufferWriter<byte> ciphertext,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Asks the key management service to unwrap the wrapped key with the request's key and writes the key into the
    /// caller's writer, which a failed unwrap doesn't advance.
    /// </summary>
    /// <param name="request">The key that wrapped it, the access, the label and the context of its wrap.</param>
    /// <param name="ciphertext">The wrapped key.</param>
    /// <param name="key">The writer that receives the key; pass a sensitive one, such as
    /// <c>BufferFactory.CreateContiguousBufferWriter(isSensitive: true)</c>, which rents from the secure pool and zeroes
    /// the key when it is disposed.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the key is written.</returns>
    /// <exception cref="ArgumentException">
    /// The request's key identifier or access is not one the service accepts.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// The service rejects the wrapped key, or the label or context of the request.
    /// </exception>
    /// <exception cref="IOException">
    /// The response names another key than requested, or fails a checksum.
    /// </exception>
    ValueTask UnwrapAsync(
        RemoteKeyWrapRequest request,
        ReadOnlyMemory<byte> ciphertext,
        IBufferWriter<byte> key,
        CancellationToken cancellationToken
    );
}
