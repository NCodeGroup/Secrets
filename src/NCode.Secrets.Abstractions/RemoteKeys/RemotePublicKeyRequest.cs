// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes the public half of a key for a <see cref="IRemotePublicKeyReader"/> to read.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1568.
// See ADR-1576.
[PublicAPI]
public sealed class RemotePublicKeyRequest
{
    /// <summary>
    /// Gets the key management service's identifier for the key whose public half to read.
    /// </summary>
    public required string KeyId { get; init; }

    /// <summary>
    /// Gets the access through which the service reaches the key, or <see langword="null"/> for the host's own
    /// credentials.
    /// </summary>
    public RemoteKeyAccess? Access { get; init; }

    /// <summary>
    /// Gets the row of the mapping vocabulary that selects the key's type, size and curve, which the public half must
    /// match.
    /// </summary>
    public required RemoteKeyAlgorithm Algorithm { get; init; }
}
