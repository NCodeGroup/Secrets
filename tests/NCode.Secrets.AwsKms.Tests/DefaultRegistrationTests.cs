// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.AwsKms.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests;

public class DefaultRegistrationTests : BaseTests
{
    private static IConfiguration CreateConfiguration(
        params IEnumerable<(string Key, string? Value)> values
    ) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(x => KeyValuePair.Create(x.Key, x.Value)))
            .Build();

    private static ServiceCollection AddAwsKmsRemote(
        IConfiguration configuration,
        IAwsKmsClientFactory clientFactory,
        int times = 1
    )
    {
        var serviceCollection = new ServiceCollection();

        serviceCollection.AddSingleton(clientFactory);

        var builder = serviceCollection.AddSecretsLibrary();
        for (var i = 0; i < times; ++i)
        {
            builder.AddAwsKmsRemoteKeyProvider(configuration);
        }

        return serviceCollection;
    }

    #region AddAwsKmsRemoteKeyProvider Tests

    [Fact]
    public async Task AddAwsKmsRemoteKeyProvider_RegistersProviderAndAlgorithmsWithoutCreatingClient()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();
        var options = provider.GetRequiredService<IOptions<AwsKmsRemoteKeyProviderOptions>>().Value;

        Assert.Contains(providers, x => x.Name == RemoteKeyProviderNames.AwsKms);
        Assert.Contains(providers, x => x is AwsKmsRemoteKeyProvider);
        Assert.Contains(sources, x => x is AwsKmsRemoteKeyDescriptors);
        Assert.Equal("us-west-2", options.Region);
        Assert.Equal("my-app", options.TagPrefix);
        Assert.Equal(30, options.PendingWindowInDays);
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyProvider_ResolvesThroughTheCatalog()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var descriptorCatalog = provider.GetRequiredService<IRemoteKeyDescriptorCatalog>();

        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AwsKms, out var manager)
        );
        Assert.Equal(RemoteKeyProviderNames.AwsKms, manager.Name);
        Assert.True(
            descriptorCatalog.TryGetAlgorithm(
                new RemoteKeyAlgorithmSelector
                {
                    Provider = RemoteKeyProviderNames.AwsKms,
                    Algorithm = "RS256",
                    SecretType = SecretKeyTypes.Rsa,
                    KeySizeBits = 3072,
                },
                out var algorithm
            )
        );
        Assert.Equal("RSA_3072", algorithm.KeySpec);
        var descriptor = Assert.Single(descriptorCatalog.Providers);
        Assert.True(descriptor.CreatesKeys);
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyProvider_ServiceCatalog_GivesEveryContract()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AwsKms, out var services));
        Assert.Equal(RemoteKeyProviderNames.AwsKms, services.Name);
        Assert.IsType<AwsKmsRemoteKeyProvider>(services.GetRequired<IRemotePublicKeyReader>());
        Assert.True(services.TryGet<IRemoteKeySigner>(out _));
        Assert.True(services.TryGet<IRemoteKeyDecryptor>(out _));
        Assert.True(services.TryGet<IRemoteKeyAgreement>(out _));
        Assert.True(services.TryGet<IRemoteKeyDecapsulator>(out _));
        Assert.True(services.TryGet<IRemoteKeyManager>(out _));
    }

    [Fact]
    public void AddAwsKmsRemoteKeyProvider_CalledTwice_AddsEachServiceOnce()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
            ),
            clientFactory.Object,
            times: 2
        );

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyService)
            && x.ImplementationType == typeof(AwsKmsRemoteKeyProvider)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyDescriptorSource)
            && x.ImplementationType == typeof(AwsKmsRemoteKeyDescriptors)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IValidateOptions<AwsKmsRemoteKeyProviderOptions>)
            && x.ImplementationType == typeof(AwsKmsRemoteKeyProviderOptionsValidator)
        );
        Assert.Single(serviceCollection, x => x.ServiceType == typeof(IAwsKmsClientFactory));
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyProvider_NoRegion_DescribesAProviderThatCreatesNoKeys()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(CreateConfiguration(), clientFactory.Object);

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<AwsKmsRemoteKeyProviderOptions>>();

        Assert.Null(options.Value.Region);
        var descriptor = Assert.Single(
            provider.GetRequiredService<IRemoteKeyDescriptorCatalog>().Providers
        );
        Assert.False(descriptor.CreatesKeys);
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyProvider_UnknownSetting_Throws()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AwsKms:Regionn", "us-west-2")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<AwsKmsRemoteKeyProviderOptions>>();

        var exception = Assert.Throws<InvalidOperationException>(() => options.Value);
        Assert.Contains(AwsKmsRemoteKeyProviderOptions.DefaultSectionName, exception.Message);
    }

    [Fact]
    public void AddAwsKmsRemoteKeyProvider_RegistersNoPostConfiguration()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        Assert.DoesNotContain(serviceCollection, d =>
            d.ServiceType == typeof(IPostConfigureOptions<AwsKmsRemoteKeyProviderOptions>)
        );
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyProvider_RegionWithoutTagPrefix_FailsStartupValidation()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2")),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("TagPrefix", exception.Message);
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyProvider_RegionAndTagPrefix_PassesStartupValidation()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = AddAwsKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    #endregion

    #region AddAwsKmsRemoteKeyWrapper Tests

    [Fact]
    public async Task AddAwsKmsRemoteKeyWrapper_Registered_ResolvesThroughTheCatalogWithoutCreatingClient()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);
        serviceCollection.AddSecretsLibrary().AddAwsKmsRemoteKeyWrapper();

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(
            catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.AwsKms, out var wrapper)
        );
        Assert.Equal(RemoteKeyProviderNames.AwsKms, wrapper.Name);
        Assert.True(wrapper.BindsContext);
        Assert.False(catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AwsKms, out _));
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyWrapper_WithTheProvider_ResolvesBothThroughTheCatalog()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);
        serviceCollection
            .AddSecretsLibrary()
            .AddAwsKmsRemoteKeyProvider(
                CreateConfiguration(
                    ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                    ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
                )
            )
            .AddAwsKmsRemoteKeyWrapper();

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.AwsKms, out _));
        Assert.True(catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AwsKms, out _));
    }

    [Fact]
    public void AddAwsKmsRemoteKeyWrapper_CalledTwice_AddsEachServiceOnce()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection
            .AddSecretsLibrary()
            .AddAwsKmsRemoteKeyWrapper()
            .AddAwsKmsRemoteKeyWrapper();

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyService)
            && x.ImplementationType == typeof(AwsKmsRemoteKeyWrapper)
            && x.Lifetime == ServiceLifetime.Singleton
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IAwsKmsClientFactory) && x.Lifetime == ServiceLifetime.Singleton
        );
    }

    [Fact]
    public void AddAwsKmsRemoteKeyWrapper_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddAwsKmsRemoteKeyWrapper()
        );
        Assert.Equal("builder", exception.ParamName);
    }

    #endregion

    #region AddAwsKmsRemoteKeyProviderIfConfigured Tests

    [Fact]
    public async Task AddAwsKmsRemoteKeyProviderIfConfigured_SectionExists_RegistersProviderAndAlgorithms()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);

        serviceCollection
            .AddSecretsLibrary()
            .AddAwsKmsRemoteKeyProviderIfConfigured(
                CreateConfiguration(
                    ("SecretProtection:RemoteKeyProviders:AwsKms:Region", "us-west-2"),
                    ("SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix", "my-app")
                )
            );

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();

        Assert.Contains(providers, x => x is AwsKmsRemoteKeyProvider);
        Assert.Contains(sources, x => x is AwsKmsRemoteKeyDescriptors);
    }

    [Fact]
    public async Task AddAwsKmsRemoteKeyProviderIfConfigured_NoSection_RegistersNeitherProviderNorAlgorithms()
    {
        var clientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);

        serviceCollection
            .AddSecretsLibrary()
            .AddAwsKmsRemoteKeyProviderIfConfigured(CreateConfiguration());

        await using var provider = serviceCollection.BuildServiceProvider();

        Assert.DoesNotContain(provider.GetServices<IRemoteKeyService>(), x =>
            x is AwsKmsRemoteKeyProvider
        );
        Assert.DoesNotContain(provider.GetServices<IRemoteKeyDescriptorSource>(), x =>
            x is AwsKmsRemoteKeyDescriptors
        );
    }

    [Fact]
    public void AddAwsKmsRemoteKeyProviderIfConfigured_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddAwsKmsRemoteKeyProviderIfConfigured(CreateConfiguration())
        );
        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddAwsKmsRemoteKeyProviderIfConfigured_NullConfiguration_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddAwsKmsRemoteKeyProviderIfConfigured(null!)
        );
        Assert.Equal("configuration", exception.ParamName);
    }

    #endregion
}
