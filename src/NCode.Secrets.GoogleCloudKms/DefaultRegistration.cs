// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Registration;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.GoogleCloudKms.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.GoogleCloudKms;

/// <summary>
/// Provides opt-in extension methods that register the Google Cloud Key Management Service remote key provider on the
/// secrets-library builder.
/// </summary>
/// <seealso href="/guides/use-google-cloud-kms/"/>
// See NCodeGroup/Jose ADR-1553 and ADR-1569.
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The secrets-library builder returned by <c>AddSecretsLibrary</c>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the Google Cloud Key Management Service <see cref="IRemoteKeyService"/>, which creates keys that
        /// never leave the service, signs, decrypts and decapsulates with them, and destroys them, together with the
        /// <see cref="IRemoteKeyDescriptorSource"/> that describes the provider and maps each JOSE algorithm, or for a
        /// post-quantum key its parameter set, to the crypto key version algorithm of the service. Cloud KMS agrees no
        /// keys, so the provider holds no key agreement key. The
        /// <c>SecretProtection:RemoteKeyProviders:GoogleCloudKms</c> section binds
        /// <see cref="GoogleCloudKmsRemoteKeyProviderOptions"/> strictly and is validated when the host starts. Without
        /// a key ring the provider creates and lists no keys and still reads, signs with, decrypts with, decapsulates
        /// with and destroys keys by their names. No client is created before the first key is created, signed with,
        /// decrypted with, decapsulated with or destroyed. Credentials come from Application Default Credentials, never
        /// from configuration.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> holding the
        /// <c>SecretProtection:RemoteKeyProviders:GoogleCloudKms</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddGoogleCloudKmsRemoteKeyProvider(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            var serviceCollection = builder.ServiceCollection;

            serviceCollection
                .AddOptions<GoogleCloudKmsRemoteKeyProviderOptions>()
                .Configure(options =>
                    GoogleCloudKmsRemoteKeyProviderOptionsBinder.Bind(configuration, options)
                )
                .ValidateOnStart();

            serviceCollection.AddOptionsValidator<
                GoogleCloudKmsRemoteKeyProviderOptions,
                GoogleCloudKmsRemoteKeyProviderOptionsValidator
            >();

            AddClientFactory(serviceCollection);

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyService,
                GoogleCloudKmsRemoteKeyProvider
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyDescriptorSource,
                GoogleCloudKmsRemoteKeyDescriptors
            >();

            return builder;
        }

        /// <summary>
        /// Registers the Google Cloud Key Management Service <see cref="IRemoteKeyWrapper"/>, which wraps and unwraps
        /// keys with a symmetric crypto key that the request names, and binds the request's context to the wrapped key
        /// as additional authenticated data. It needs no configuration, as every request names its key, and no client
        /// is created before the first wrap or unwrap. A host that only signs doesn't call it. Credentials come from
        /// Application Default Credentials, which impersonate the service account that a request's access names.
        /// </summary>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        /// <seealso href="/guides/wrap-a-key/"/>
        // See ADR-1745 decision 7.
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddGoogleCloudKmsRemoteKeyWrapper()
        {
            ArgumentNullException.ThrowIfNull(builder);

            var serviceCollection = builder.ServiceCollection;

            AddClientFactory(serviceCollection);

            // The wrapper registers as a service, as every contract does (ADR-1750 decision 3).
            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyService,
                GoogleCloudKmsRemoteKeyWrapper
            >();

            return builder;
        }

        /// <summary>
        /// Registers the Google Cloud Key Management Service <see cref="IRemoteKeyService"/> and its
        /// <see cref="IRemoteKeyDescriptorSource"/> as <c>AddGoogleCloudKmsRemoteKeyProvider</c> does, but only when
        /// the <c>SecretProtection:RemoteKeyProviders:GoogleCloudKms</c> section exists. A section without a key ring
        /// registers a provider that creates no keys.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> that may hold the
        /// <c>SecretProtection:RemoteKeyProviders:GoogleCloudKms</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddGoogleCloudKmsRemoteKeyProviderIfConfigured(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            return configuration
                .GetSection(GoogleCloudKmsRemoteKeyProviderOptions.DefaultSectionName)
                .Exists()
                ? builder.AddGoogleCloudKmsRemoteKeyProvider(configuration)
                : builder;
        }
    }

    /// <summary>
    /// Registers what the provider and the wrapper share: the time provider and the factory of the clients, once
    /// however many roles a host registers.
    /// </summary>
    /// <param name="serviceCollection">The service collection to register into.</param>
    private static void AddClientFactory(IServiceCollection serviceCollection)
    {
        serviceCollection.TryAddSingleton(TimeProvider.System);
        serviceCollection.TryAddSingleton<
            IGoogleCloudKmsClientFactory,
            DefaultGoogleCloudKmsClientFactory
        >();
    }
}
