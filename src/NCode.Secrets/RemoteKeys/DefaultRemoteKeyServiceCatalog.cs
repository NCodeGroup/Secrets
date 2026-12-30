// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides the default implementation of <see cref="IRemoteKeyServiceCatalog"/>. It binds each registered
/// <see cref="IRemoteKeyService"/> to each registered <see cref="RemoteKeyContract"/> it implements, behind the
/// contract's recording decorator when it has one, and holds the bound contracts by the service's name. It checks
/// every declaration and registration when it is built.
/// </summary>
/// <param name="services">The registered remote key services.</param>
/// <param name="contracts">The registered declarations of remote key contracts.</param>
/// <param name="descriptorCatalog">The catalog of described remote key providers.</param>
/// <exception cref="InvalidOperationException">A contract is declared twice or isn't an interface, an operation is
/// invalid or declared twice, a service name is invalid, a service implements no contract, two services of one name
/// implement one contract, a name has a contract that requires a descriptor and no descriptor, a described name lacks a
/// contract required when described, or a descriptor has no service.</exception>
// See ADR-1744 decision 2 and ADR-1750 decision 4.
internal sealed class DefaultRemoteKeyServiceCatalog(
    IEnumerable<IRemoteKeyService> services,
    IEnumerable<RemoteKeyContract> contracts,
    IRemoteKeyDescriptorCatalog descriptorCatalog
) : IRemoteKeyServiceCatalog
{
    /// <summary>
    /// Gets the contracts of the registered remote key services by their names, which
    /// <see cref="TryGetServices"/> looks up.
    /// </summary>
    private FrozenDictionary<string, RemoteKeyServices> ServicesByName { get; } =
        IndexServices(services, contracts, descriptorCatalog);

    /// <inheritdoc />
    public IReadOnlyCollection<string> Names => ServicesByName.Keys;

    /// <inheritdoc />
    public bool TryGetServices(string name, [NotNullWhen(true)] out RemoteKeyServices? services) =>
        ServicesByName.TryGetValue(name, out services);

    /// <inheritdoc />
    public bool TryGetWrapper(string name, [NotNullWhen(true)] out IRemoteKeyWrapper? wrapper) =>
        this.TryGet(name, out wrapper);

    /// <summary>
    /// Checks the registered declarations: that each declares an interface once, and that each operation is written
    /// in lowercase letters, digits and underscores and is declared by one contract alone.
    /// </summary>
    /// <param name="contracts">The registered declarations of remote key contracts.</param>
    /// <returns>The declarations, in their order.</returns>
    /// <exception cref="InvalidOperationException">A declaration fails a check.</exception>
    private static List<RemoteKeyContract> CheckContracts(IEnumerable<RemoteKeyContract> contracts)
    {
        var declared = new List<RemoteKeyContract>();
        var types = new HashSet<Type>();
        var operations = new HashSet<string>(StringComparer.Ordinal);
        foreach (var contract in contracts)
        {
            var type = contract.ContractType;
            if (!type.IsInterface || type == typeof(IRemoteKeyService))
            {
                throw new InvalidOperationException(
                    $"The remote key contract '{type}' is not an interface that extends IRemoteKeyService."
                );
            }

            if (!types.Add(type))
            {
                throw new InvalidOperationException(
                    $"The remote key contract {type.Name} is declared more than once."
                );
            }

            foreach (var operation in contract.Operations)
            {
                if (!IsValidOperation(operation))
                {
                    throw new InvalidOperationException(
                        $"The operation '{operation}' of the remote key contract {type.Name} is not valid."
                    );
                }

                if (!operations.Add(operation))
                {
                    throw new InvalidOperationException(
                        $"The operation '{operation}' is declared by more than one remote key contract."
                    );
                }
            }

            declared.Add(contract);
        }

        return declared;
    }

    /// <summary>
    /// Determines whether an operation is a lowercase letter followed by lowercase letters, digits and underscores, as
    /// the operations that tag a call are.
    /// </summary>
    /// <param name="operation">The operation.</param>
    /// <returns><see langword="true"/> when the operation is valid; otherwise <see langword="false"/>.</returns>
    private static bool IsValidOperation(string? operation) =>
        !string.IsNullOrEmpty(operation)
        && char.IsAsciiLetterLower(operation[0])
        && operation.All(x => char.IsAsciiLetterLower(x) || char.IsAsciiDigit(x) || x == '_');

    /// <summary>
    /// Binds each registered service to each contract it implements and indexes the contracts by the service's name,
    /// after it checks the declarations and the registrations.
    /// </summary>
    /// <param name="services">The registered remote key services.</param>
    /// <param name="contracts">The registered declarations of remote key contracts.</param>
    /// <param name="descriptorCatalog">The catalog of described remote key providers.</param>
    /// <returns>The contracts of the services by their names.</returns>
    /// <exception cref="InvalidOperationException">A declaration or a registration fails a check.</exception>
    private static FrozenDictionary<string, RemoteKeyServices> IndexServices(
        IEnumerable<IRemoteKeyService> services,
        IEnumerable<RemoteKeyContract> contracts,
        IRemoteKeyDescriptorCatalog descriptorCatalog
    )
    {
        var declared = CheckContracts(contracts);
        var described = descriptorCatalog
            .Providers.Select(x => x.Name)
            .ToHashSet(StringComparer.Ordinal);

        var boundByName = new Dictionary<string, Dictionary<Type, IRemoteKeyService>>(
            StringComparer.Ordinal
        );
        foreach (var service in services)
        {
            var name = service.Name;
            if (!RemoteKeyReference.IsValidProviderName(name))
            {
                throw new InvalidOperationException(
                    $"The remote key service name '{name}' is not valid."
                );
            }

            if (!boundByName.TryGetValue(name, out var bound))
            {
                bound = [];
                boundByName.Add(name, bound);
            }

            var matched = false;
            foreach (var contract in declared)
            {
                var recorder = new RemoteKeyCallRecorder(name, contract.Operations);
                var instance = contract.Bind(service, recorder);
                if (instance is null)
                    continue;

                matched = true;
                if (!bound.TryAdd(contract.ContractType, instance))
                {
                    throw new InvalidOperationException(
                        $"The remote key service '{name}' is registered more than once for {contract.ContractType.Name}."
                    );
                }

                if (contract.RequiresDescriptor && !described.Contains(name))
                {
                    throw new InvalidOperationException(
                        $"The remote key service '{name}' is not described by any IRemoteKeyDescriptorSource."
                    );
                }
            }

            if (!matched)
            {
                var serviceType = service.GetType();
                throw new InvalidOperationException(
                    $"The remote key service '{name}' of type '{serviceType}' implements no registered remote key contract."
                );
            }
        }

        var byName = new Dictionary<string, RemoteKeyServices>(StringComparer.Ordinal);
        foreach (var (name, bound) in boundByName)
        {
            var isDescribed = described.Contains(name);
            if (isDescribed)
            {
                foreach (var contract in declared)
                {
                    if (contract.RequiredWhenDescribed && !bound.ContainsKey(contract.ContractType))
                    {
                        throw new InvalidOperationException(
                            $"The remote key service '{name}' has no {contract.ContractType.Name}, which every described service has."
                        );
                    }
                }
            }

            var contractsOfName = RemoteKeyServices.Create(name, isDescribed, bound);
            byName.Add(name, contractsOfName);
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
