// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Finds the contracts of the registered key management services by the service's name. The catalog that the
/// library registers holds each registered <see cref="IRemoteKeyService"/> and the contracts it implements, and puts
/// each <see cref="IRemoteKeyManager"/> behind a manager that records each call that creates, destroys or retags a
/// key, and each listing of keys, as a span, a count and a duration; a catalog that a host registers in its place
/// records them only if it does so itself. Code that only needs to know which services and rows exist reads
/// <see cref="IRemoteKeyDescriptorCatalog"/> instead.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1744 decision 2.
[PublicAPI]
public interface IRemoteKeyServiceCatalog
{
    /// <summary>
    /// Looks up the contracts of the service with the specified name.
    /// </summary>
    /// <param name="name">The service name, compared ordinally. See <see cref="RemoteKeyProviderNames"/>.</param>
    /// <param name="services">When this method returns <see langword="true"/>, the contracts of the service with that
    /// name.</param>
    /// <returns><see langword="true"/> when a service is registered with the name; otherwise
    /// <see langword="false"/>.</returns>
    bool TryGetServices(string name, [NotNullWhen(true)] out RemoteKeyServices? services);
}
