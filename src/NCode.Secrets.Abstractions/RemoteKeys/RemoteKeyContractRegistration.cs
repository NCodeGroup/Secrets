// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides extension methods for <see cref="IServiceCollection"/> that register a remote-key contract, which the
/// method that registers the contract's implementation calls.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1750 decision 2.
[PublicAPI]
public static class RemoteKeyContractRegistration
{
    /// <param name="serviceCollection">The <see cref="IServiceCollection"/> to add the contract to.</param>
    extension(IServiceCollection serviceCollection)
    {
        /// <summary>
        /// Registers the declaration of the contract <typeparamref name="TContract"/>, unless one is registered
        /// already, so that registering it twice does nothing.
        /// </summary>
        /// <typeparam name="TContract">The contract, an interface that extends
        /// <see cref="IRemoteKeyService"/>.</typeparam>
        /// <param name="contract">The declaration of the contract.</param>
        /// <returns>The same <see cref="IServiceCollection"/> so that calls can be chained.</returns>
        public IServiceCollection TryAddRemoteKeyContract<TContract>(
            RemoteKeyContract<TContract> contract
        )
            where TContract : class, IRemoteKeyService
        {
            ArgumentNullException.ThrowIfNull(serviceCollection);
            ArgumentNullException.ThrowIfNull(contract);

            // The descriptor's implementation type is RemoteKeyContract<TContract>, so a second one is not added.
            var descriptor = ServiceDescriptor.Singleton<RemoteKeyContract>(contract);
            serviceCollection.TryAddEnumerable(descriptor);
            return serviceCollection;
        }
    }
}
