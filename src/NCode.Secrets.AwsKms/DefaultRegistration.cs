// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.AwsKms.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Provides opt-in extension methods that register the AWS Key Management Service remote key provider on the
/// secrets-library builder.
/// </summary>
// See NCodeGroup/Jose ADR-1553.
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The secrets-library builder returned by <c>AddSecretsLibrary</c>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the AWS Key Management Service <see cref="IRemoteKeyProvider"/>, which creates keys that never
        /// leave the service, signs, decrypts, agrees and decapsulates with them, and schedules them for deletion,
        /// together with the <see cref="IRemoteKeyDescriptorSource"/> that describes the provider and maps each JOSE
        /// algorithm, or a post-quantum key's parameter set, to the key specification and algorithm of the service. The
        /// <c>SecretProtection:RemoteKeyProviders:AwsKms</c> section binds <see cref="AwsKmsRemoteKeyProviderOptions"/>
        /// strictly and is validated when the host starts. Without a region the provider creates and lists no keys and
        /// still reads, signs with, decrypts with, agrees with, decapsulates with and destroys keys by their ARNs. No
        /// client is created before the first key is created, signed with, decrypted with, agreed with, decapsulated
        /// with or destroyed. Credentials come from the default credential chain of the AWS SDK, never from
        /// configuration.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> holding the
        /// <c>SecretProtection:RemoteKeyProviders:AwsKms</c> section.</param>
        /// <returns>The same <see cref="IServiceBuilder{T}"/> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddAwsKmsRemoteKeyProvider(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            var serviceCollection = builder.ServiceCollection;

            serviceCollection
                .AddOptions<AwsKmsRemoteKeyProviderOptions>()
                .Configure(options =>
                    configuration
                        .GetSection(AwsKmsRemoteKeyProviderOptions.DefaultSectionName)
                        .BindStrictly(options)
                )
                .ValidateOnStart();

            var validatorDescriptor = ServiceDescriptor.Singleton<
                IValidateOptions<AwsKmsRemoteKeyProviderOptions>,
                AwsKmsRemoteKeyProviderOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(validatorDescriptor);

            serviceCollection.TryAddSingleton<IAwsKmsClientFactory, DefaultAwsKmsClientFactory>();

            var providerDescriptor = ServiceDescriptor.Singleton<
                IRemoteKeyProvider,
                AwsKmsRemoteKeyProvider
            >();
            serviceCollection.TryAddEnumerable(providerDescriptor);

            var descriptorSourceDescriptor = ServiceDescriptor.Singleton<
                IRemoteKeyDescriptorSource,
                AwsKmsRemoteKeyDescriptors
            >();
            serviceCollection.TryAddEnumerable(descriptorSourceDescriptor);

            return builder;
        }

        /// <summary>
        /// Registers the AWS Key Management Service <see cref="IRemoteKeyProvider"/> and its
        /// <see cref="IRemoteKeyDescriptorSource"/> as <c>AddAwsKmsRemoteKeyProvider</c> does, but only when the
        /// <c>SecretProtection:RemoteKeyProviders:AwsKms</c> section exists. A section without a region registers a
        /// provider that creates no keys.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> that may hold the
        /// <c>SecretProtection:RemoteKeyProviders:AwsKms</c> section.</param>
        /// <returns>The same <see cref="IServiceBuilder{T}"/> so that calls can be chained.</returns>
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddAwsKmsRemoteKeyProviderIfConfigured(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            return configuration
                .GetSection(AwsKmsRemoteKeyProviderOptions.DefaultSectionName)
                .Exists()
                ? builder.AddAwsKmsRemoteKeyProvider(configuration)
                : builder;
        }
    }
}
