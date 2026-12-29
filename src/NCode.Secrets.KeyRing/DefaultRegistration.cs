// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Registration;
using NCode.Secrets.KeyRing.Facades;
using NCode.Secrets.KeyRing.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyRing;

/// <summary>
/// Provides opt-in extension methods that register the key ring remote key provider on the secrets-library builder.
/// </summary>
/// <seealso href="/guides/use-a-key-ring/"/>
// See ADR-1710 decisions 5 and 8.
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The secrets-library builder returned by <c>AddSecretsLibrary</c>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the key ring <see cref="IRemoteKeyProvider"/>, which signs, decrypts and agrees keys with RSA and
        /// elliptic-curve keys that a key store of the operating system holds, a Windows CNG key storage provider or
        /// an OpenSSL provider, together with the <see cref="IRemoteKeyDescriptorSource"/> that describes the provider
        /// and maps each JOSE algorithm to the key specification of the device. The
        /// <c>SecretProtection:RemoteKeyProviders:KeyRing</c> section binds
        /// <see cref="KeyRingRemoteKeyProviderOptions"/> strictly and is validated when the host starts. The provider
        /// creates, lists, retags and destroys no key: an operator provisions each key in the device. No key store is
        /// opened before the first call that uses a key.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> holding the
        /// <c>SecretProtection:RemoteKeyProviders:KeyRing</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddKeyRingRemoteKeyProvider(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            var serviceCollection = builder.ServiceCollection;

            serviceCollection
                .AddOptions<KeyRingRemoteKeyProviderOptions>()
                .Configure(options =>
                    KeyRingRemoteKeyProviderOptionsBinder.Bind(configuration, options)
                )
                .ValidateOnStart();

            serviceCollection.AddOptionsValidator<
                KeyRingRemoteKeyProviderOptions,
                KeyRingRemoteKeyProviderOptionsValidator
            >();

            serviceCollection.TryAddSingleton<IKeyRingKeyOpener, DefaultKeyRingKeyOpener>();

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyProvider,
                KeyRingRemoteKeyProvider
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyService,
                KeyRingRemoteKeyProvider
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyDescriptorSource,
                KeyRingRemoteKeyDescriptors
            >();

            return builder;
        }

        /// <summary>
        /// Registers the key ring <see cref="IRemoteKeyProvider"/> and its <see cref="IRemoteKeyDescriptorSource"/> as
        /// <c>AddKeyRingRemoteKeyProvider</c> does, but only when the
        /// <c>SecretProtection:RemoteKeyProviders:KeyRing</c> section exists.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> that may hold the
        /// <c>SecretProtection:RemoteKeyProviders:KeyRing</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddKeyRingRemoteKeyProviderIfConfigured(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            return configuration
                .GetSection(KeyRingRemoteKeyProviderOptions.DefaultSectionName)
                .Exists()
                ? builder.AddKeyRingRemoteKeyProvider(configuration)
                : builder;
        }
    }
}
