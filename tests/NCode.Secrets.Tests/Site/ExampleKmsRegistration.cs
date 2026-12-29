// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Registration;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Site;

// begin-snippet: SiteRemoteKeyProviderRegistration
// Registers the example-kms provider, the source that describes it, its options and the client it calls through,
// on the builder that AddSecretsLibrary() returns, as each built-in provider package does.
public static class ExampleKmsRegistration
{
    extension(IServiceBuilder<SecretsLibrary> builder)
    {
        public IServiceBuilder<SecretsLibrary> AddExampleKmsRemoteKeyProvider(
            IConfiguration configuration
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);

            var services = builder.ServiceCollection;
            var section = configuration.GetSection(ExampleKmsOptions.DefaultSectionName);
            // The project sets EnableConfigurationBindingGenerator, so the configuration binding source generator
            // intercepts the call to Bind and binds the options without reflection.
            services
                .AddOptions<ExampleKmsOptions>()
                .Configure(options =>
                    section.Bind(options, binderOptions =>
                        binderOptions.ErrorOnUnknownConfiguration = true
                    )
                )
                .ValidateOnStart();
            services.AddOptionsValidator<ExampleKmsOptions, ExampleKmsOptionsValidator>();

            // The client the provider calls through, which a test replaces by registering its own first.
            services.TryAddSingleton<ExampleKmsService>();
            services.TryAddEnumerableSingleton<IRemoteKeyProvider, ExampleKmsProvider>();
            services.TryAddEnumerableSingleton<IRemoteKeyService, ExampleKmsProvider>();
            services.TryAddEnumerableSingleton<IRemoteKeyDescriptorSource, ExampleKmsDescriptors>();
            return builder;
        }
    }
}
// end-snippet
