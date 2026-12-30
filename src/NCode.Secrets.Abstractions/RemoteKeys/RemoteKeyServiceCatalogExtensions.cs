// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides extension members for the <see cref="IRemoteKeyServiceCatalog"/> abstraction that find one contract of a
/// registered service by the service's name.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1744 decision 3.
[PublicAPI]
public static class RemoteKeyServiceCatalogExtensions
{
    /// <param name="catalog">The <see cref="IRemoteKeyServiceCatalog"/> instance.</param>
    extension(IRemoteKeyServiceCatalog catalog)
    {
        /// <summary>
        /// Looks up one contract of the service with the specified name, such as its <see cref="IRemoteKeyManager"/>,
        /// which a sweep or an import of keys calls, or its <see cref="IRemoteKeyWrapper"/>.
        /// </summary>
        /// <typeparam name="TContract">The contract, an interface that extends
        /// <see cref="IRemoteKeyService"/>.</typeparam>
        /// <param name="name">The service name, compared ordinally.</param>
        /// <param name="contract">When this method returns <see langword="true"/>, the service's implementation of the
        /// contract.</param>
        /// <returns><see langword="true"/> when a service is registered with the name and implements the contract;
        /// otherwise <see langword="false"/>.</returns>
        // See ADR-1750 decision 1.
        public bool TryGet<TContract>(string name, [NotNullWhen(true)] out TContract? contract)
            where TContract : class, IRemoteKeyService
        {
            ArgumentNullException.ThrowIfNull(catalog);
            ArgumentNullException.ThrowIfNull(name);

            contract = null;
            return catalog.TryGetServices(name, out var services) && services.TryGet(out contract);
        }

        /// <summary>
        /// Looks up the manager of the service with the specified name, which a sweep or an import of keys calls. A
        /// service that manages no keys, such as the key ring, has none.
        /// </summary>
        /// <param name="name">The service name, compared ordinally.</param>
        /// <param name="manager">When this method returns <see langword="true"/>, the service's manager.</param>
        /// <returns><see langword="true"/> when a service is registered with the name and manages keys; otherwise
        /// <see langword="false"/>.</returns>
        public bool TryGetManager(string name, [NotNullWhen(true)] out IRemoteKeyManager? manager)
        {
            ArgumentNullException.ThrowIfNull(catalog);
            ArgumentNullException.ThrowIfNull(name);

            manager = catalog.TryGetServices(name, out var services) ? services.Manager : null;
            return manager is not null;
        }
    }
}
