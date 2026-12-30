// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Declares one remote-key contract to the catalog: which operations its calls record, which rules a service that has
/// it follows, and how the catalog binds a service to it. A package registers each contract it declares with
/// <c>TryAddRemoteKeyContract</c>; <c>AddSecretsLibrary</c> registers the seven of
/// <c>NCode.Secrets.Abstractions</c>.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1750 decision 2.
[PublicAPI]
public abstract class RemoteKeyContract
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RemoteKeyContract"/> class, which only
    /// <see cref="RemoteKeyContract{TContract}"/> derives from.
    /// </summary>
    private protected RemoteKeyContract() { }

    /// <summary>
    /// Gets the contract's type, an interface that extends <see cref="IRemoteKeyService"/>.
    /// </summary>
    public abstract Type ContractType { get; }

    /// <summary>
    /// Gets the operations that the contract's calls record, each in lowercase letters, digits and underscores, such as
    /// <c>wrap_key</c>, and none declared by another contract; a default array declares none.
    /// </summary>
    public ImmutableArray<string> Operations
    {
        get;
        init => field = value.IsDefault ? [] : value;
    } = [];

    /// <summary>
    /// Gets a value indicating whether a service that has the contract must be described by an
    /// <see cref="IRemoteKeyDescriptorSource"/>, as a service whose keys the resolver binds must be.
    /// </summary>
    public bool RequiresDescriptor { get; init; }

    /// <summary>
    /// Gets a value indicating whether every described service must have the contract, as it must have
    /// <see cref="IRemotePublicKeyReader"/>.
    /// </summary>
    public bool RequiredWhenDescribed { get; init; }

    /// <summary>
    /// Binds a registered service to the contract.
    /// </summary>
    /// <param name="service">The registered service.</param>
    /// <param name="recorder">The recorder bound to the service's name and the contract's operations.</param>
    /// <returns>The service as the contract, behind its recording decorator when the contract has one, or
    /// <see langword="null"/> when the service doesn't implement the contract.</returns>
    public abstract IRemoteKeyService? Bind(
        IRemoteKeyService service,
        IRemoteKeyCallRecorder recorder
    );
}

/// <summary>
/// Declares the remote-key contract <typeparamref name="TContract"/> to the catalog.
/// </summary>
/// <typeparam name="TContract">The contract, an interface that extends <see cref="IRemoteKeyService"/>.</typeparam>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1750 decisions 2 and 5.
[PublicAPI]
public sealed class RemoteKeyContract<TContract> : RemoteKeyContract
    where TContract : class, IRemoteKeyService
{
    /// <inheritdoc />
    public override Type ContractType => typeof(TContract);

    /// <summary>
    /// Gets the function that puts a registered implementation behind a decorator that records each of its calls once
    /// through the recorder it receives, or <see langword="null"/> for a contract whose calls the key model records,
    /// such as <see cref="IRemoteKeySigner"/>.
    /// </summary>
    public Func<TContract, IRemoteKeyCallRecorder, TContract>? Recording { get; init; }

    /// <inheritdoc />
    public override IRemoteKeyService? Bind(
        IRemoteKeyService service,
        IRemoteKeyCallRecorder recorder
    )
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentNullException.ThrowIfNull(recorder);

        if (service is not TContract contract)
            return null;

        return Recording is null ? contract : Recording(contract, recorder);
    }
}
