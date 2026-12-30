// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Declares the seven contracts of <c>NCode.Secrets.Abstractions</c>, which <c>AddSecretsLibrary</c> registers. The
/// key model records the calls of the five that a remote key uses, so they have no recording decorator; the manager and
/// the wrapper, which a host calls, each have one.
/// </summary>
// See ADR-1750 decisions 2 and 5, and ADR-1748.
internal static class RemoteKeyContracts
{
    /// <summary>
    /// Gets the declaration of <see cref="IRemotePublicKeyReader"/>, which every described service has.
    /// </summary>
    public static RemoteKeyContract<IRemotePublicKeyReader> PublicKeyReader { get; } =
        new()
        {
            Operations = [RemoteKeyTelemetry.GetPublicKeyOperation],
            RequiresDescriptor = true,
            RequiredWhenDescribed = true,
        };

    /// <summary>
    /// Gets the declaration of <see cref="IRemoteKeySigner"/>.
    /// </summary>
    public static RemoteKeyContract<IRemoteKeySigner> Signer { get; } =
        new() { Operations = [RemoteKeyTelemetry.SignOperation], RequiresDescriptor = true };

    /// <summary>
    /// Gets the declaration of <see cref="IRemoteKeyDecryptor"/>.
    /// </summary>
    public static RemoteKeyContract<IRemoteKeyDecryptor> Decryptor { get; } =
        new() { Operations = [RemoteKeyTelemetry.DecryptOperation], RequiresDescriptor = true };

    /// <summary>
    /// Gets the declaration of <see cref="IRemoteKeyAgreement"/>.
    /// </summary>
    public static RemoteKeyContract<IRemoteKeyAgreement> KeyAgreement { get; } =
        new()
        {
            Operations = [RemoteKeyTelemetry.DeriveSharedSecretOperation],
            RequiresDescriptor = true,
        };

    /// <summary>
    /// Gets the declaration of <see cref="IRemoteKeyDecapsulator"/>.
    /// </summary>
    public static RemoteKeyContract<IRemoteKeyDecapsulator> Decapsulator { get; } =
        new() { Operations = [RemoteKeyTelemetry.DecapsulateOperation], RequiresDescriptor = true };

    /// <summary>
    /// Gets the declaration of <see cref="IRemoteKeyManager"/>, whose calls a host makes and its decorator records.
    /// </summary>
    public static RemoteKeyContract<IRemoteKeyManager> Manager { get; } =
        new()
        {
            Operations =
            [
                RemoteKeyTelemetry.CreateKeyOperation,
                RemoteKeyTelemetry.DestroyKeyOperation,
                RemoteKeyTelemetry.RetagKeyOperation,
                RemoteKeyTelemetry.ListKeysOperation,
            ],
            RequiresDescriptor = true,
            Recording = (manager, recorder) => new RecordingRemoteKeyManager(manager, recorder),
        };

    /// <summary>
    /// Gets the declaration of <see cref="IRemoteKeyWrapper"/>, which needs no descriptor and whose calls a host makes
    /// and its decorator records.
    /// </summary>
    public static RemoteKeyContract<IRemoteKeyWrapper> Wrapper { get; } =
        new()
        {
            Operations =
            [
                RemoteKeyTelemetry.WrapKeyOperation,
                RemoteKeyTelemetry.UnwrapKeyOperation,
            ],
            Recording = (wrapper, recorder) => new RecordingRemoteKeyWrapper(wrapper, recorder),
        };

    /// <summary>
    /// Gets the seven declarations, in the order <see cref="AddTo"/> registers them, as a test builds a catalog with.
    /// </summary>
    public static IReadOnlyList<RemoteKeyContract> All { get; } =
    [PublicKeyReader, Signer, Decryptor, KeyAgreement, Decapsulator, Manager, Wrapper];

    /// <summary>
    /// Registers the seven declarations, each unless it is registered already.
    /// </summary>
    /// <param name="serviceCollection">The <see cref="IServiceCollection"/> to add the declarations to.</param>
    public static void AddTo(IServiceCollection serviceCollection)
    {
        serviceCollection
            .TryAddRemoteKeyContract(PublicKeyReader)
            .TryAddRemoteKeyContract(Signer)
            .TryAddRemoteKeyContract(Decryptor)
            .TryAddRemoteKeyContract(KeyAgreement)
            .TryAddRemoteKeyContract(Decapsulator)
            .TryAddRemoteKeyContract(Manager)
            .TryAddRemoteKeyContract(Wrapper);
    }
}
