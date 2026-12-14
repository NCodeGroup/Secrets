// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides the default implementation of <see cref="IRemoteKeyProviderCatalog"/>. It holds the registered
/// <see cref="IRemoteKeyProvider"/> instances by name, each behind a <see cref="RecordingRemoteKeyProvider"/> that
/// records each call that creates, destroys or retags a key, and each listing of keys, and the registered providers
/// are exactly the providers that <see cref="IRemoteKeyDescriptorCatalog"/> describes.
/// </summary>
/// <param name="providers">The registered remote key providers.</param>
/// <param name="descriptorCatalog">The catalog of described remote key providers.</param>
/// <exception cref="InvalidOperationException">A provider name is invalid or registered twice, a provider has no
/// descriptor, or a descriptor has no provider.</exception>
// See ADR-1568.
// See ADR-1656 and ADR-1669: the catalog is where a host reaches a provider to create, destroy, retag and list keys.
internal sealed class DefaultRemoteKeyProviderCatalog(
    IEnumerable<IRemoteKeyProvider> providers,
    IRemoteKeyDescriptorCatalog descriptorCatalog
) : IRemoteKeyProviderCatalog
{
    /// <summary>
    /// Gets the registered remote key providers, each behind its recording provider, by their names, which
    /// <see cref="TryGetProvider"/> looks up.
    /// </summary>
    private FrozenDictionary<string, IRemoteKeyProvider> ProvidersByName { get; } =
        IndexProviders(providers, descriptorCatalog);

    /// <inheritdoc />
    public bool TryGetProvider(string name, [NotNullWhen(true)] out IRemoteKeyProvider? provider) =>
        ProvidersByName.TryGetValue(name, out provider);

    /// <summary>
    /// Indexes the registered providers by name after it checks that each provider has a valid name, is registered
    /// once and is described by the descriptor catalog, and that every described provider is registered.
    /// </summary>
    /// <param name="providers">The registered remote key providers.</param>
    /// <param name="descriptorCatalog">The catalog of described remote key providers.</param>
    /// <returns>The providers, each behind its recording provider, by their names.</returns>
    /// <exception cref="InvalidOperationException">A provider name is invalid or registered twice, a provider has no
    /// descriptor, or a descriptor has no provider.</exception>
    private static FrozenDictionary<string, IRemoteKeyProvider> IndexProviders(
        IEnumerable<IRemoteKeyProvider> providers,
        IRemoteKeyDescriptorCatalog descriptorCatalog
    )
    {
        var described = descriptorCatalog
            .Providers.Select(x => x.Name)
            .ToHashSet(StringComparer.Ordinal);

        var byName = new Dictionary<string, IRemoteKeyProvider>(StringComparer.Ordinal);
        foreach (var provider in providers)
        {
            if (!RemoteKeyReference.IsValidProviderName(provider.Name))
            {
                throw new InvalidOperationException(
                    $"The remote key provider name '{provider.Name}' is not valid."
                );
            }

            var recording = new RecordingRemoteKeyProvider(provider);
            if (!byName.TryAdd(provider.Name, recording))
            {
                throw new InvalidOperationException(
                    $"The remote key provider '{provider.Name}' is registered more than once."
                );
            }

            if (!described.Contains(provider.Name))
            {
                throw new InvalidOperationException(
                    $"The remote key provider '{provider.Name}' is not described by any IRemoteKeyDescriptorSource."
                );
            }
        }

        foreach (var name in described)
        {
            if (!byName.ContainsKey(name))
            {
                throw new InvalidOperationException(
                    $"The remote key provider '{name}' is described but not registered."
                );
            }
        }

        return byName.ToFrozenDictionary(StringComparer.Ordinal);
    }
}
