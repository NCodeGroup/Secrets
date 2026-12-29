// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes one decryption for a <see cref="IRemoteKeyDecryptor"/> to perform.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1576.
[PublicAPI]
public sealed class RemoteDecryptionRequest
{
    /// <summary>
    /// Gets the key management service's identifier for the key to decrypt with.
    /// </summary>
    public required string KeyId { get; init; }

    /// <summary>
    /// Gets the access through which the service reaches the key, or <see langword="null"/> for the host's own
    /// credentials.
    /// </summary>
    public RemoteKeyAccess? Access { get; init; }

    /// <summary>
    /// Gets the row of the mapping vocabulary that selects the key management service's decryption algorithm.
    /// </summary>
    public required RemoteDecryptionAlgorithm Algorithm { get; init; }

    /// <summary>
    /// Gets the ciphertext to decrypt. The memory is valid until the call to
    /// <see cref="IRemoteKeyDecryptor.DecryptAsync"/> completes.
    /// </summary>
    public required ReadOnlyMemory<byte> Ciphertext { get; init; }
}
