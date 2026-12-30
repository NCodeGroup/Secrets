// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.AzureKeyVault.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AzureKeyVault;

/// <summary>
/// Provides opt-in extension methods that register the Azure Key Vault remote key provider on the secrets-library
/// builder.
/// </summary>
/// <seealso href="/guides/use-azure-key-vault/"/>
// See NCodeGroup/Jose ADR-1553.
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The secrets-library builder returned by <c>AddSecretsLibrary</c>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the Azure Key Vault <see cref="IRemoteKeyService"/>, which creates keys in Azure Key Vault or
        /// Managed HSM that never leave the service, signs with them, unwraps content keys with them and disables them,
        /// together with the <see cref="IRemoteKeyDescriptorSource"/> that describes the provider and maps each JOSE
        /// algorithm to the key type and algorithm of the service. Key Vault agrees no keys, so the provider holds no
        /// key agreement key. The <c>SecretProtection:RemoteKeyProviders:AzureKeyVault</c> section binds
        /// <see cref="AzureKeyVaultRemoteKeyProviderOptions"/> strictly and is validated when the host starts. Without
        /// a vault URI the provider creates and lists no keys and still reads, signs with, decrypts with and destroys
        /// keys by their identifiers. No client is created before the first key is created, signed with, decrypted with
        /// or destroyed. Credentials come from <c>DefaultAzureCredential</c>, never from configuration.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> holding the
        /// <c>SecretProtection:RemoteKeyProviders:AzureKeyVault</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddAzureKeyVaultRemoteKeyProvider(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            var serviceCollection = builder.ServiceCollection;

            AddOptionsAndClientFactory(serviceCollection, configuration);

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyService,
                AzureKeyVaultRemoteKeyProvider
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyDescriptorSource,
                AzureKeyVaultRemoteKeyDescriptors
            >();

            return builder;
        }

        /// <summary>
        /// Registers the Azure Key Vault <see cref="IRemoteKeyWrapper"/>, which wraps and unwraps keys with an RSA key
        /// of 3072 bits or more in Azure Key Vault or Managed HSM that the request names, with <c>RSA-OAEP-256</c>,
        /// and binds no context. The <c>SecretProtection:RemoteKeyProviders:AzureKeyVault</c> section binds
        /// <see cref="AzureKeyVaultRemoteKeyProviderOptions"/> strictly, once for the provider and the wrapper, and is
        /// validated when the host starts; the wrapper reads its <c>AllowedHostSuffixes</c> only. No client is created
        /// before the first wrap or unwrap. A host that only signs doesn't call it. Credentials come from
        /// <c>DefaultAzureCredential</c>, for the deployment's own directory or the one that a request's access names.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> that may hold the
        /// <c>SecretProtection:RemoteKeyProviders:AzureKeyVault</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        /// <seealso href="/guides/wrap-a-key/"/>
        // See ADR-1745 decision 7.
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddAzureKeyVaultRemoteKeyWrapper(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            var serviceCollection = builder.ServiceCollection;

            AddOptionsAndClientFactory(serviceCollection, configuration);

            // The wrapper registers as a service, as every contract does (ADR-1750 decision 3).
            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyService,
                AzureKeyVaultRemoteKeyWrapper
            >();

            return builder;
        }

        /// <summary>
        /// Registers the Azure Key Vault <see cref="IRemoteKeyService"/> and its
        /// <see cref="IRemoteKeyDescriptorSource"/> as <c>AddAzureKeyVaultRemoteKeyProvider</c> does, but only when the
        /// <c>SecretProtection:RemoteKeyProviders:AzureKeyVault</c> section exists. A section without a vault URI
        /// registers a provider that creates no keys.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> that may hold the
        /// <c>SecretProtection:RemoteKeyProviders:AzureKeyVault</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddAzureKeyVaultRemoteKeyProviderIfConfigured(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            return configuration
                .GetSection(AzureKeyVaultRemoteKeyProviderOptions.DefaultSectionName)
                .Exists()
                ? builder.AddAzureKeyVaultRemoteKeyProvider(configuration)
                : builder;
        }
    }

    /// <summary>
    /// Registers what the provider and the wrapper share: the binding of the section, once however many roles a host
    /// registers, its validation when the host starts, and the factory of the clients.
    /// </summary>
    /// <param name="serviceCollection">The service collection to register into.</param>
    /// <param name="configuration">The configuration that holds the section.</param>
    // See ADR-1746 decision 3: the section binds once, so a list in it isn't bound twice.
    private static void AddOptionsAndClientFactory(
        IServiceCollection serviceCollection,
        IConfiguration configuration
    )
    {
        var setup = new AzureKeyVaultRemoteKeyProviderOptionsSetup(configuration);
        var setupDescriptor = ServiceDescriptor.Singleton<
            IConfigureOptions<AzureKeyVaultRemoteKeyProviderOptions>
        >(setup);
        serviceCollection.TryAddEnumerable(setupDescriptor);

        serviceCollection.AddOptions<AzureKeyVaultRemoteKeyProviderOptions>().ValidateOnStart();

        serviceCollection.AddOptionsValidator<
            AzureKeyVaultRemoteKeyProviderOptions,
            AzureKeyVaultRemoteKeyProviderOptionsValidator
        >();

        serviceCollection.TryAddSingleton(TimeProvider.System);
        serviceCollection.TryAddSingleton<
            IAzureKeyVaultClientFactory,
            DefaultAzureKeyVaultClientFactory
        >();
    }
}
