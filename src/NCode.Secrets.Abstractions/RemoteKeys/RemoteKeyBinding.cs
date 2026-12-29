// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Binds a remote secret key to the services that reach it, the key's reference and the row of the mapping
/// vocabulary that selects how the key management service signs.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1575 and ADR-1744 decisions 2 and 4.
[PublicAPI]
public sealed class RemoteKeyBinding
{
    /// <summary>
    /// Gets the contracts of the key management service that holds the key.
    /// </summary>
    public required RemoteKeyServices Services { get; init; }

    /// <summary>
    /// Gets the access through which the service reaches the key, which the binding passes to each request it makes,
    /// or <see langword="null"/> for the host's own credentials.
    /// </summary>
    public RemoteKeyAccess? Access { get; init; }

    /// <summary>
    /// Gets the reference to the key in the key management service.
    /// </summary>
    public required RemoteKeyReference Reference { get; init; }

    /// <summary>
    /// Gets the row of the mapping vocabulary that the key was created for.
    /// </summary>
    public required RemoteKeyAlgorithm Algorithm { get; init; }
}
