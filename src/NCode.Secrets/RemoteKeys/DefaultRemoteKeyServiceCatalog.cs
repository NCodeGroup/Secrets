// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides the default implementation of <see cref="IRemoteKeyServiceCatalog"/>. It holds the contracts of the
/// registered <see cref="IRemoteKeyService"/> instances by name, each manager behind a
/// <see cref="RecordingRemoteKeyManager"/> that records each call that creates, destroys or retags a key, and each
/// listing of keys, and the registered services are exactly the services that
/// <see cref="IRemoteKeyDescriptorCatalog"/> describes. It also holds the registered <see cref="IRemoteKeyWrapper"/>
/// instances by name, each behind a <see cref="RecordingRemoteKeyWrapper"/>, which need no descriptor.
/// </summary>
/// <param name="services">The registered remote key services.</param>
/// <param name="descriptorCatalog">The catalog of described remote key providers.</param>
/// <param name="wrappers">The registered remote key wrappers.</param>
/// <exception cref="InvalidOperationException">A service name is invalid, two services of one name implement one
/// contract, a name has no public key reader or no descriptor, a descriptor has no service, a wrapper name is invalid,
/// or two wrappers have one name.</exception>
// See ADR-1744 decision 2 and ADR-1745 decision 7.
internal sealed class DefaultRemoteKeyServiceCatalog(
    IEnumerable<IRemoteKeyService> services,
    IRemoteKeyDescriptorCatalog descriptorCatalog,
    IEnumerable<IRemoteKeyWrapper> wrappers
) : IRemoteKeyServiceCatalog
{
    /// <summary>
    /// Gets the contracts of the registered remote key services by their names, which
    /// <see cref="TryGetServices"/> looks up.
    /// </summary>
    private FrozenDictionary<string, RemoteKeyServices> ServicesByName { get; } =
        IndexServices(services, descriptorCatalog);

    /// <inheritdoc />
    public bool TryGetServices(string name, [NotNullWhen(true)] out RemoteKeyServices? services) =>
        ServicesByName.TryGetValue(name, out services);

    /// <summary>
    /// Gets the registered wrappers by their names, each behind its recording wrapper, which
    /// <see cref="TryGetWrapper"/> looks up.
    /// </summary>
    private FrozenDictionary<string, IRemoteKeyWrapper> WrappersByName { get; } =
        IndexWrappers(wrappers);

    /// <inheritdoc />
    public bool TryGetWrapper(string name, [NotNullWhen(true)] out IRemoteKeyWrapper? wrapper) =>
        WrappersByName.TryGetValue(name, out wrapper);

    /// <summary>
    /// Indexes the registered wrappers by name, each behind a <see cref="RecordingRemoteKeyWrapper"/>, after it checks
    /// that each wrapper has a valid name and that no two wrappers have one name.
    /// </summary>
    /// <param name="wrappers">The registered remote key wrappers.</param>
    /// <returns>The wrappers, each behind its recording wrapper, by their names.</returns>
    /// <exception cref="InvalidOperationException">A wrapper name is invalid, or two wrappers have one
    /// name.</exception>
    private static FrozenDictionary<string, IRemoteKeyWrapper> IndexWrappers(
        IEnumerable<IRemoteKeyWrapper> wrappers
    )
    {
        var byName = new Dictionary<string, IRemoteKeyWrapper>(StringComparer.Ordinal);
        foreach (var wrapper in wrappers)
        {
            var name = wrapper.Name;
            if (!RemoteKeyReference.IsValidProviderName(name))
            {
                throw new InvalidOperationException(
                    $"The remote key wrapper name '{name}' is not valid."
                );
            }

            var recorder = new RemoteKeyCallRecorder(name, ["wrap_key", "unwrap_key"]);
            IRemoteKeyWrapper recording = new RecordingRemoteKeyWrapper(wrapper, recorder);
            if (!byName.TryAdd(name, recording))
            {
                throw new InvalidOperationException(
                    $"The remote key wrapper '{name}' is registered more than once."
                );
            }
        }

        return byName.ToFrozenDictionary(StringComparer.Ordinal);
    }

    /// <summary>
    /// Takes a contract slot of a name's group for a service, or throws when another service took it.
    /// </summary>
    /// <typeparam name="T">The contract.</typeparam>
    /// <param name="slot">The slot of the group.</param>
    /// <param name="contract">The service's implementation of the contract.</param>
    /// <param name="name">The service's name.</param>
    /// <param name="contractName">The contract's name, for the message.</param>
    /// <returns>The contract, to store in the slot.</returns>
    /// <exception cref="InvalidOperationException">Another service took the slot.</exception>
    private static T Take<T>(T? slot, T contract, string name, string contractName)
        where T : class
    {
        if (slot is not null)
        {
            throw new InvalidOperationException(
                $"The remote key service '{name}' is registered more than once for {contractName}."
            );
        }

        return contract;
    }

    /// <summary>
    /// Indexes the contracts of the registered services by name after it checks that each service has a valid name,
    /// takes each contract once, that each name has a public key reader and is described by the descriptor catalog,
    /// and that every described name has a service.
    /// </summary>
    /// <param name="services">The registered remote key services.</param>
    /// <param name="descriptorCatalog">The catalog of described remote key providers.</param>
    /// <returns>The contracts of the services, each manager behind its recording manager, by their names.</returns>
    /// <exception cref="InvalidOperationException">A service name is invalid, two services of one name implement one
    /// contract, a name has no public key reader or no descriptor, or a descriptor has no service.</exception>
    private static FrozenDictionary<string, RemoteKeyServices> IndexServices(
        IEnumerable<IRemoteKeyService> services,
        IRemoteKeyDescriptorCatalog descriptorCatalog
    )
    {
        var described = descriptorCatalog
            .Providers.Select(x => x.Name)
            .ToHashSet(StringComparer.Ordinal);

        var groups = new Dictionary<string, RemoteKeyServiceGroup>(StringComparer.Ordinal);
        foreach (var service in services)
        {
            var name = service.Name;
            if (!RemoteKeyReference.IsValidProviderName(name))
            {
                throw new InvalidOperationException(
                    $"The remote key service name '{name}' is not valid."
                );
            }

            if (!groups.TryGetValue(name, out var group))
            {
                group = new RemoteKeyServiceGroup();
                groups.Add(name, group);
            }

            if (service is IRemotePublicKeyReader reader)
            {
                group.PublicKeyReader = Take(
                    group.PublicKeyReader,
                    reader,
                    name,
                    nameof(IRemotePublicKeyReader)
                );
            }

            if (service is IRemoteKeySigner signer)
                group.Signer = Take(group.Signer, signer, name, nameof(IRemoteKeySigner));

            if (service is IRemoteKeyDecryptor decryptor)
            {
                group.Decryptor = Take(
                    group.Decryptor,
                    decryptor,
                    name,
                    nameof(IRemoteKeyDecryptor)
                );
            }

            if (service is IRemoteKeyAgreement agreement)
            {
                group.KeyAgreement = Take(
                    group.KeyAgreement,
                    agreement,
                    name,
                    nameof(IRemoteKeyAgreement)
                );
            }

            if (service is IRemoteKeyDecapsulator decapsulator)
            {
                group.Decapsulator = Take(
                    group.Decapsulator,
                    decapsulator,
                    name,
                    nameof(IRemoteKeyDecapsulator)
                );
            }

            if (service is IRemoteKeyManager manager)
            {
                var recorder = new RemoteKeyCallRecorder(
                    name,
                    ["create_key", "destroy_key", "retag_key", "list_keys"]
                );
                IRemoteKeyManager recording = new RecordingRemoteKeyManager(manager, recorder);
                group.Manager = Take(group.Manager, recording, name, nameof(IRemoteKeyManager));
            }

            if (!described.Contains(name))
            {
                throw new InvalidOperationException(
                    $"The remote key service '{name}' is not described by any IRemoteKeyDescriptorSource."
                );
            }
        }

        var byName = new Dictionary<string, RemoteKeyServices>(StringComparer.Ordinal);
        foreach (var (name, group) in groups)
        {
            if (group.PublicKeyReader is null)
            {
                throw new InvalidOperationException(
                    $"The remote key service '{name}' has no public key reader."
                );
            }

            var contracts = new RemoteKeyServices
            {
                Name = name,
                PublicKeyReader = group.PublicKeyReader,
                Signer = group.Signer,
                Decryptor = group.Decryptor,
                KeyAgreement = group.KeyAgreement,
                Decapsulator = group.Decapsulator,
                Manager = group.Manager,
            };
            byName.Add(name, contracts);
        }

        foreach (var name in described)
        {
            if (!byName.ContainsKey(name))
            {
                throw new InvalidOperationException(
                    $"The remote key service '{name}' is described but not registered."
                );
            }
        }

        return byName.ToFrozenDictionary(StringComparer.Ordinal);
    }
}
