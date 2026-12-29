// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes one decapsulation for a <see cref="IRemoteKeyDecapsulator"/> to perform.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1604 decision 6.
[PublicAPI]
public sealed class RemoteDecapsulationRequest
{
    /// <summary>
    /// Gets the key management service's identifier for the key to decapsulate with.
    /// </summary>
    public required string KeyId { get; init; }

    /// <summary>
    /// Gets the access through which the service reaches the key, or <see langword="null"/> for the host's own
    /// credentials.
    /// </summary>
    public RemoteKeyAccess? Access { get; init; }

    /// <summary>
    /// Gets the row of the mapping vocabulary that selects the key management service's key encapsulation mechanism.
    /// </summary>
    public required RemoteKeyEncapsulationAlgorithm Algorithm { get; init; }

    /// <summary>
    /// Gets the ciphertext of the sender, from which the key management service recovers the shared secret. The memory
    /// is valid until the call to the provider's decapsulation completes.
    /// </summary>
    public required ReadOnlyMemory<byte> Ciphertext { get; init; }
}
