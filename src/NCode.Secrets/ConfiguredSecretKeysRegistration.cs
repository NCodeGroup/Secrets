// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NCode.LiveCollections;
using NCode.Registration;
using NCode.Secrets.Collections;
using NCode.Secrets.Configuration;
using NCode.Secrets.Keys;

namespace NCode.Secrets;

/// <summary>
/// Provides opt-in extension methods that register the secret keys listed in configuration on the secrets-library
/// builder.
/// </summary>
// See ADR-1598.
[PublicAPI]
public static class ConfiguredSecretKeysRegistration
{
    /// <param name="builder">The secrets-library builder returned by <c>AddSecretsLibrary</c>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the secret keys that the <c>SecretProtection:Keys</c> section lists, which binds strictly onto a
        /// list of entries and is validated when the host starts. Each entry loads from a PEM or PKCS#12 file,
        /// base64url symmetric material or a remote key reference into the default
        /// <see cref="ISecretKeyCollectionProvider"/>, as the host starts and before any hosted service's start, so a
        /// refused entry fails the start with a message that names the entry and never its material. Each change of
        /// the configuration loads the entries again, and a refused reload keeps the keys loaded before and logs an
        /// error. A second call registers nothing.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> holding the <c>SecretProtection:Keys</c>
        /// section.</param>
        /// <returns>The same <see cref="IServiceBuilder{T}"/> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddConfiguredSecretKeys(IConfiguration configuration)
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            var serviceCollection = builder.ServiceCollection;
            if (serviceCollection.Any(x => x.ServiceType == typeof(ConfiguredSecretKeyDataSource)))
            {
                return builder;
            }

            var section = configuration.GetSection(ConfiguredSecretKeysOptions.DefaultSectionName);

            serviceCollection
                .AddOptions<ConfiguredSecretKeysOptions>()
                .Configure(options => ConfiguredSecretKeyDataSource.Bind(section, options))
                .ValidateOnStart();

            var validatorDescriptor = ServiceDescriptor.Singleton<
                IValidateOptions<ConfiguredSecretKeysOptions>,
                ConfiguredSecretKeysOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(validatorDescriptor);

            serviceCollection.TryAddSingleton<ConfiguredSecretKeyLoader>();

            serviceCollection.TryAddSingleton(serviceProvider =>
                ActivatorUtilities.CreateInstance<ConfiguredSecretKeyDataSource>(
                    serviceProvider,
                    section
                )
            );

            // The default ISecretKeyCollectionProvider takes every registered data source of secret keys.
            var dataSourceDescriptor = ServiceDescriptor.Singleton<
                ICollectionDataSource<SecretKey>,
                ConfiguredSecretKeyDataSource
            >(serviceProvider =>
                serviceProvider.GetRequiredService<ConfiguredSecretKeyDataSource>()
            );
            serviceCollection.TryAddEnumerable(dataSourceDescriptor);

            var startupDescriptor = ServiceDescriptor.Singleton<
                IHostedService,
                ConfiguredSecretKeysStartup
            >();
            serviceCollection.TryAddEnumerable(startupDescriptor);

            return builder;
        }
    }
}
