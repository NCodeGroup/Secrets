// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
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
        /// Registers the Azure Key Vault <see cref="IRemoteKeyProvider"/>, which creates keys in Azure Key Vault or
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

            serviceCollection
                .AddOptions<AzureKeyVaultRemoteKeyProviderOptions>()
                .Configure(options =>
                    AzureKeyVaultRemoteKeyProviderOptionsBinder.Bind(configuration, options)
                )
                .ValidateOnStart();

            serviceCollection.AddOptionsValidator<
                AzureKeyVaultRemoteKeyProviderOptions,
                AzureKeyVaultRemoteKeyProviderOptionsValidator
            >();

            serviceCollection.TryAddSingleton<
                IAzureKeyVaultClientFactory,
                DefaultAzureKeyVaultClientFactory
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyProvider,
                AzureKeyVaultRemoteKeyProvider
            >();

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
        /// Registers the Azure Key Vault <see cref="IRemoteKeyProvider"/> and its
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
}
