// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Registration;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.AwsKms.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Provides opt-in extension methods that register the AWS Key Management Service remote key provider on the
/// secrets-library builder.
/// </summary>
/// <seealso href="/guides/use-aws-kms/"/>
// See NCodeGroup/Jose ADR-1553.
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The secrets-library builder returned by <c>AddSecretsLibrary</c>.</param>
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        /// <summary>
        /// Registers the AWS Key Management Service <see cref="IRemoteKeyService"/>, which creates keys that never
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
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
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
                    AwsKmsRemoteKeyProviderOptionsBinder.Bind(configuration, options)
                )
                .ValidateOnStart();

            serviceCollection.AddOptionsValidator<
                AwsKmsRemoteKeyProviderOptions,
                AwsKmsRemoteKeyProviderOptionsValidator
            >();

            AddClientFactory(serviceCollection);

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyService,
                AwsKmsRemoteKeyProvider
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyDescriptorSource,
                AwsKmsRemoteKeyDescriptors
            >();

            return builder;
        }

        /// <summary>
        /// Registers the AWS Key Management Service <see cref="IRemoteKeyWrapper"/>, which wraps and unwraps keys with
        /// a symmetric KMS key that the request names by its ARN, and binds the request's context to the wrapped key in
        /// the encryption context. It needs no configuration, as every request names its key, and no client is created
        /// before the first wrap or unwrap. A host that only signs doesn't call it. Credentials come from the default
        /// credential chain of the AWS SDK, or from the IAM role that a request's access names.
        /// </summary>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
        /// <seealso href="/guides/wrap-a-key/"/>
        // See ADR-1745 decision 7.
        [PublicAPI]
        public IServiceBuilder<SecretsLibrary> AddAwsKmsRemoteKeyWrapper()
        {
            ArgumentNullException.ThrowIfNull(builder);

            var serviceCollection = builder.ServiceCollection;

            AddClientFactory(serviceCollection);

            // The wrapper registers as a service, as every contract does (ADR-1750 decision 3).
            serviceCollection.TryAddEnumerableSingleton<
                IRemoteKeyService,
                AwsKmsRemoteKeyWrapper
            >();

            return builder;
        }

        /// <summary>
        /// Registers the AWS Key Management Service <see cref="IRemoteKeyService"/> and its
        /// <see cref="IRemoteKeyDescriptorSource"/> as <c>AddAwsKmsRemoteKeyProvider</c> does, but only when the
        /// <c>SecretProtection:RemoteKeyProviders:AwsKms</c> section exists. A section without a region registers a
        /// provider that creates no keys.
        /// </summary>
        /// <param name="configuration">The <see cref="IConfiguration"/> that may hold the
        /// <c>SecretProtection:RemoteKeyProviders:AwsKms</c> section.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that calls can be chained.</returns>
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

    /// <summary>
    /// Registers what the provider and the wrapper share: the time provider and the factory of the clients, once
    /// however many roles a host registers.
    /// </summary>
    /// <param name="serviceCollection">The service collection to register into.</param>
    private static void AddClientFactory(IServiceCollection serviceCollection)
    {
        serviceCollection.TryAddSingleton(TimeProvider.System);
        serviceCollection.TryAddSingleton<IAwsKmsClientFactory, DefaultAwsKmsClientFactory>();
    }
}
