// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// The contracts of the key management service that reaches a key and the row of the mapping vocabulary that applies
/// to a key, as <see cref="IRemoteKeyResolver.Resolve"/> finds them.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1578 decision 1.
[PublicAPI]
public sealed class RemoteKeyResolution
{
    /// <summary>
    /// Gets the contracts of the key management service.
    /// </summary>
    public required RemoteKeyServices Services { get; init; }

    /// <summary>
    /// Gets the row of the mapping vocabulary that applies to the key.
    /// </summary>
    public required RemoteKeyAlgorithm Algorithm { get; init; }

    /// <summary>
    /// Binds a key of the key management service to the services and the row.
    /// </summary>
    /// <param name="keyId">The key management service's identifier for the key.</param>
    /// <returns>The binding of the key to the services, its reference and the row.</returns>
    /// <exception cref="ArgumentException"><paramref name="keyId"/> is empty.</exception>
    public RemoteKeyBinding Bind(string keyId) =>
        new()
        {
            Services = Services,
            Reference = new RemoteKeyReference(Services.Name, keyId),
            Algorithm = Algorithm,
        };
}
