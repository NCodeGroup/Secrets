// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// The contracts that one key management service implements, as <see cref="IRemoteKeyServiceCatalog"/> finds them by
/// the service's name, each found by its contract type with <see cref="TryGet{TContract}"/>.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1744 decision 2 and ADR-1750 decision 1.
[PublicAPI]
public sealed class RemoteKeyServices
{
    private Dictionary<Type, IRemoteKeyService> ContractMap { get; } = [];

    /// <summary>
    /// Gets the name of the service, which each of its contracts has as its <see cref="IRemoteKeyService.Name"/>.
    /// </summary>
    public required string Name { get; init; }

    /// <summary>
    /// Gets a value indicating whether an <see cref="IRemoteKeyDescriptorSource"/> describes the service, so that the
    /// resolver binds its keys.
    /// </summary>
    public bool IsDescribed { get; private init; } = true;

    /// <summary>
    /// Gets the type of each contract the service implements.
    /// </summary>
    public IReadOnlyCollection<Type> Contracts => ContractMap.Keys;

    /// <summary>
    /// Gets the contract that reads the public half of a key.
    /// </summary>
    public IRemotePublicKeyReader PublicKeyReader
    {
        get => GetRequired<IRemotePublicKeyReader>();
        init => Set(value);
    }

    /// <summary>
    /// Gets the contract that signs, or <see langword="null"/> when the service has no signing operation.
    /// </summary>
    public IRemoteKeySigner? Signer
    {
        get => Find<IRemoteKeySigner>();
        init => Set(value);
    }

    /// <summary>
    /// Gets the contract that decrypts, or <see langword="null"/> when the service has no decryption operation.
    /// </summary>
    public IRemoteKeyDecryptor? Decryptor
    {
        get => Find<IRemoteKeyDecryptor>();
        init => Set(value);
    }

    /// <summary>
    /// Gets the contract that agrees a shared secret, or <see langword="null"/> when the service has no key
    /// agreement operation.
    /// </summary>
    public IRemoteKeyAgreement? KeyAgreement
    {
        get => Find<IRemoteKeyAgreement>();
        init => Set(value);
    }

    /// <summary>
    /// Gets the contract that decapsulates, or <see langword="null"/> when the service has no decapsulation
    /// operation.
    /// </summary>
    public IRemoteKeyDecapsulator? Decapsulator
    {
        get => Find<IRemoteKeyDecapsulator>();
        init => Set(value);
    }

    /// <summary>
    /// Gets the contract that creates, lists, retags and destroys keys, or <see langword="null"/> when the service
    /// manages no keys, as the key ring doesn't.
    /// </summary>
    public IRemoteKeyManager? Manager
    {
        get => Find<IRemoteKeyManager>();
        init => Set(value);
    }

    /// <summary>
    /// Creates the contracts of one service, as a catalog or a test builds them.
    /// </summary>
    /// <param name="name">The name of the service.</param>
    /// <param name="isDescribed">Whether an <see cref="IRemoteKeyDescriptorSource"/> describes the service.</param>
    /// <param name="contracts">Each contract the service implements, keyed by its contract type.</param>
    /// <returns>The contracts of the service.</returns>
    /// <exception cref="ArgumentException">A key isn't an interface that extends <see cref="IRemoteKeyService"/>, a
    /// value doesn't implement its key, or a key is given twice.</exception>
    public static RemoteKeyServices Create(
        string name,
        bool isDescribed,
        IEnumerable<KeyValuePair<Type, IRemoteKeyService>> contracts
    )
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(contracts);

        var services = new RemoteKeyServices { Name = name, IsDescribed = isDescribed };
        foreach (var (contractType, contract) in contracts)
        {
            ArgumentNullException.ThrowIfNull(contractType, nameof(contracts));
            ArgumentNullException.ThrowIfNull(contract, nameof(contracts));

            if (
                !contractType.IsInterface
                || contractType == typeof(IRemoteKeyService)
                || !typeof(IRemoteKeyService).IsAssignableFrom(contractType)
            )
            {
                throw new ArgumentException(
                    $"The type '{contractType}' is not an interface that extends IRemoteKeyService.",
                    nameof(contracts)
                );
            }

            if (!contractType.IsInstanceOfType(contract))
            {
                throw new ArgumentException(
                    $"The contract given for '{contractType}' does not implement it.",
                    nameof(contracts)
                );
            }

            if (!services.ContractMap.TryAdd(contractType, contract))
            {
                throw new ArgumentException(
                    $"The contract '{contractType}' is given more than once.",
                    nameof(contracts)
                );
            }
        }

        return services;
    }

    /// <summary>
    /// Looks up the service's implementation of a contract.
    /// </summary>
    /// <typeparam name="TContract">The contract, an interface that extends <see cref="IRemoteKeyService"/>.</typeparam>
    /// <param name="contract">When this method returns <see langword="true"/>, the service's implementation of the
    /// contract.</param>
    /// <returns><see langword="true"/> when the service implements the contract; otherwise
    /// <see langword="false"/>.</returns>
    public bool TryGet<TContract>([NotNullWhen(true)] out TContract? contract)
        where TContract : class, IRemoteKeyService
    {
        contract = Find<TContract>();
        return contract is not null;
    }

    /// <summary>
    /// Gets the service's implementation of a contract that it must have.
    /// </summary>
    /// <typeparam name="TContract">The contract, an interface that extends <see cref="IRemoteKeyService"/>.</typeparam>
    /// <returns>The service's implementation of the contract.</returns>
    /// <exception cref="NotSupportedException">The service doesn't implement the contract.</exception>
    public TContract GetRequired<TContract>()
        where TContract : class, IRemoteKeyService =>
        Find<TContract>()
        ?? throw new NotSupportedException(
            $"The remote key service '{Name}' does not implement {typeof(TContract).Name}."
        );

    private TContract? Find<TContract>()
        where TContract : class, IRemoteKeyService =>
        ContractMap.TryGetValue(typeof(TContract), out var contract) ? (TContract)contract : null;

    private void Set<TContract>(TContract? contract)
        where TContract : class, IRemoteKeyService
    {
        if (contract is null)
            ContractMap.Remove(typeof(TContract));
        else
            ContractMap[typeof(TContract)] = contract;
    }
}
