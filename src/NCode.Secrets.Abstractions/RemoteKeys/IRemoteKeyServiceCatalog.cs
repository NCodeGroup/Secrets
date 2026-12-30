// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Finds the contracts of the registered key management services by the service's name, each by its contract type
/// with <c>TryGet&lt;TContract&gt;</c>. The catalog that the library registers binds each registered
/// <see cref="IRemoteKeyService"/> to each registered <see cref="RemoteKeyContract"/> it implements, and puts the
/// implementation of a contract that declares a recording decorator, such as <see cref="IRemoteKeyManager"/> and
/// <see cref="IRemoteKeyWrapper"/>, behind it, so that each call is recorded as a span, a count and a duration; a
/// catalog that a host registers in its place records them only if it does so itself. Code that only needs to know
/// which services and rows exist reads <see cref="IRemoteKeyDescriptorCatalog"/> instead.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1744 decision 2 and ADR-1750 decision 1.
[PublicAPI]
public interface IRemoteKeyServiceCatalog
{
    /// <summary>
    /// Gets the name of each registered service, described or not.
    /// </summary>
    IReadOnlyCollection<string> Names { get; }

    /// <summary>
    /// Looks up the contracts of the service with the specified name.
    /// </summary>
    /// <param name="name">The service name, compared ordinally. See <see cref="RemoteKeyProviderNames"/>.</param>
    /// <param name="services">When this method returns <see langword="true"/>, the contracts of the service with that
    /// name.</param>
    /// <returns><see langword="true"/> when a service is registered with the name; otherwise
    /// <see langword="false"/>.</returns>
    bool TryGetServices(string name, [NotNullWhen(true)] out RemoteKeyServices? services);

    /// <summary>
    /// Looks up the wrapper of the service with the specified name, which a host registers apart from the service's
    /// other contracts.
    /// </summary>
    /// <param name="name">The service name, compared ordinally. See <see cref="RemoteKeyProviderNames"/>.</param>
    /// <param name="wrapper">When this method returns <see langword="true"/>, the service's wrapper.</param>
    /// <returns><see langword="true"/> when a wrapper is registered with the name; otherwise
    /// <see langword="false"/>.</returns>
    // See ADR-1744 decision 2 and ADR-1745 decision 7.
    bool TryGetWrapper(string name, [NotNullWhen(true)] out IRemoteKeyWrapper? wrapper);
}
