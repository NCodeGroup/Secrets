// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyRing.Options;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

/// <summary>
/// Builds the real container with the key-ring provider over one configured store and reads a key through the
/// resolver, so a test of a key store runs the provider as a host does.
/// </summary>
internal static class StoreHarness
{
    private const string KeyMetadataId = "kid";

    public static ServiceProvider Build(
        string store,
        params IEnumerable<(string Name, string Value)> settings
    )
    {
        var prefix = $"{KeyRingRemoteKeyProviderOptions.DefaultSectionName}:Stores:{store}:";
        var values = settings.Select(x =>
            KeyValuePair.Create<string, string?>(prefix + x.Name, x.Value)
        );
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();

        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddKeyRingRemoteKeyProvider(configuration);
        return services.BuildServiceProvider();
    }

    public static async ValueTask<IRemoteSecretKey> ReadAsync(
        ServiceProvider provider,
        string algorithm,
        string secretType,
        int sizeBits,
        string? curve,
        string keyId,
        CancellationToken cancellationToken
    )
    {
        var resolver = provider.GetRequiredService<IRemoteKeyResolver>();
        var resolution = resolver.Resolve(
            new RemoteKeyAlgorithmSelector
            {
                Provider = RemoteKeyProviderNames.KeyRing,
                Algorithm = algorithm,
                SecretType = secretType,
                KeySizeBits = sizeBits,
                Curve = curve,
            }
        );
        var binding = resolution.Bind(keyId);
        var key = await resolver.ReadKeyAsync(
            binding,
            new KeyMetadata { KeyId = KeyMetadataId },
            cancellationToken
        );

        return Assert.IsAssignableFrom<IRemoteSecretKey>(key);
    }
}
