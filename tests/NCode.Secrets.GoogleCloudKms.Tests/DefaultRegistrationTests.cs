// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.GoogleCloudKms.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

public class DefaultRegistrationTests : BaseTests
{
    private const string KeyRing =
        "projects/my-project/locations/us-central1/keyRings/ncode-identity";

    private static IConfiguration CreateConfiguration(
        params IEnumerable<(string Key, string? Value)> values
    ) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(x => KeyValuePair.Create(x.Key, x.Value)))
            .Build();

    private static ServiceCollection AddGoogleCloudKmsRemote(
        IConfiguration configuration,
        IGoogleCloudKmsClientFactory clientFactory,
        int times = 1
    )
    {
        var serviceCollection = new ServiceCollection();

        serviceCollection.AddSingleton(clientFactory);

        var builder = serviceCollection.AddSecretsLibrary();
        for (var i = 0; i < times; ++i)
        {
            builder.AddGoogleCloudKmsRemoteKeyProvider(configuration);
        }

        return serviceCollection;
    }

    #region AddGoogleCloudKmsRemoteKeyProvider Tests

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProvider_RegistersProviderAndAlgorithmsWithoutCreatingClient()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();
        var options = provider
            .GetRequiredService<IOptions<GoogleCloudKmsRemoteKeyProviderOptions>>()
            .Value;

        Assert.Contains(providers, x => x.Name == RemoteKeyProviderNames.GoogleCloudKms);
        Assert.Contains(providers, x => x is GoogleCloudKmsRemoteKeyProvider);
        Assert.Contains(sources, x => x is GoogleCloudKmsRemoteKeyDescriptors);
        Assert.Equal(KeyRing, options.KeyRing);
        Assert.Equal("my-app", options.LabelPrefix);
        Assert.True(options.HardwareProtected);
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProvider_ResolvesThroughTheCatalog()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var descriptorCatalog = provider.GetRequiredService<IRemoteKeyDescriptorCatalog>();

        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(
                RemoteKeyProviderNames.GoogleCloudKms,
                out var manager
            )
        );
        Assert.Equal(RemoteKeyProviderNames.GoogleCloudKms, manager.Name);
        Assert.True(
            descriptorCatalog.TryGetAlgorithm(
                new RemoteKeyAlgorithmSelector
                {
                    Provider = RemoteKeyProviderNames.GoogleCloudKms,
                    Algorithm = "PS256",
                    SecretType = SecretKeyTypes.Rsa,
                    KeySizeBits = 3072,
                },
                out var algorithm
            )
        );
        Assert.Equal("RSA_SIGN_PSS_3072_SHA256", algorithm.KeySpec);
        var descriptor = Assert.Single(descriptorCatalog.Providers);
        Assert.True(descriptor.CreatesKeys);
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProvider_ServiceCatalog_GivesTheContractsOfItsOperations()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(
            catalog.TryGetServices(RemoteKeyProviderNames.GoogleCloudKms, out var services)
        );
        Assert.Equal(RemoteKeyProviderNames.GoogleCloudKms, services.Name);
        Assert.IsType<GoogleCloudKmsRemoteKeyProvider>(
            services.GetRequired<IRemotePublicKeyReader>()
        );
        Assert.True(services.TryGet<IRemoteKeySigner>(out _));
        Assert.True(services.TryGet<IRemoteKeyDecryptor>(out _));
        Assert.False(services.TryGet<IRemoteKeyAgreement>(out _));
        Assert.True(services.TryGet<IRemoteKeyDecapsulator>(out _));
        Assert.True(services.TryGet<IRemoteKeyManager>(out _));
    }

    [Fact]
    public void AddGoogleCloudKmsRemoteKeyProvider_CalledTwice_AddsEachServiceOnce()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
            ),
            clientFactory.Object,
            times: 2
        );

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyService)
            && x.ImplementationType == typeof(GoogleCloudKmsRemoteKeyProvider)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyDescriptorSource)
            && x.ImplementationType == typeof(GoogleCloudKmsRemoteKeyDescriptors)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IValidateOptions<GoogleCloudKmsRemoteKeyProviderOptions>)
            && x.ImplementationType == typeof(GoogleCloudKmsRemoteKeyProviderOptionsValidator)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IGoogleCloudKmsClientFactory)
        );
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProvider_NoKeyRing_DescribesAProviderThatCreatesNoKeys()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<
            IOptions<GoogleCloudKmsRemoteKeyProviderOptions>
        >();

        Assert.Null(options.Value.KeyRing);
        var descriptor = Assert.Single(
            provider.GetRequiredService<IRemoteKeyDescriptorCatalog>().Providers
        );
        Assert.False(descriptor.CreatesKeys);
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProvider_UnknownSetting_Throws()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRingg", KeyRing)
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<
            IOptions<GoogleCloudKmsRemoteKeyProviderOptions>
        >();

        var exception = Assert.Throws<InvalidOperationException>(() => options.Value);
        Assert.Contains(
            GoogleCloudKmsRemoteKeyProviderOptions.DefaultSectionName,
            exception.Message
        );
    }

    [Fact]
    public void AddGoogleCloudKmsRemoteKeyProvider_RegistersNoPostConfiguration()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
            ),
            clientFactory.Object
        );

        Assert.DoesNotContain(serviceCollection, d =>
            d.ServiceType == typeof(IPostConfigureOptions<GoogleCloudKmsRemoteKeyProviderOptions>)
        );
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProvider_KeyRingWithoutLabelPrefix_FailsStartupValidation()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing)
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("LabelPrefix", exception.Message);
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProvider_KeyRingAndLabelPrefix_PassesStartupValidation()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = AddGoogleCloudKmsRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    #endregion

    #region AddGoogleCloudKmsRemoteKeyWrapper Tests

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyWrapper_Registered_ResolvesThroughTheCatalogWithoutCreatingClient()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);
        serviceCollection.AddSecretsLibrary().AddGoogleCloudKmsRemoteKeyWrapper();

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(
            catalog.TryGet<IRemoteKeyWrapper>(
                RemoteKeyProviderNames.GoogleCloudKms,
                out var wrapper
            )
        );
        Assert.Equal(RemoteKeyProviderNames.GoogleCloudKms, wrapper.Name);
        Assert.True(wrapper.BindsContext);
        Assert.False(
            catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.GoogleCloudKms, out _)
        );
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyWrapper_WithTheProvider_ResolvesBothThroughTheCatalog()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);
        serviceCollection
            .AddSecretsLibrary()
            .AddGoogleCloudKmsRemoteKeyProvider(
                CreateConfiguration(
                    ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                    ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
                )
            )
            .AddGoogleCloudKmsRemoteKeyWrapper();

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(
            catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.GoogleCloudKms, out _)
        );
        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.GoogleCloudKms, out _)
        );
    }

    [Fact]
    public void AddGoogleCloudKmsRemoteKeyWrapper_CalledTwice_AddsEachServiceOnce()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection
            .AddSecretsLibrary()
            .AddGoogleCloudKmsRemoteKeyWrapper()
            .AddGoogleCloudKmsRemoteKeyWrapper();

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyService)
            && x.ImplementationType == typeof(GoogleCloudKmsRemoteKeyWrapper)
            && x.Lifetime == ServiceLifetime.Singleton
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IGoogleCloudKmsClientFactory)
            && x.Lifetime == ServiceLifetime.Singleton
        );
    }

    [Fact]
    public void AddGoogleCloudKmsRemoteKeyWrapper_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddGoogleCloudKmsRemoteKeyWrapper()
        );
        Assert.Equal("builder", exception.ParamName);
    }

    #endregion

    #region AddGoogleCloudKmsRemoteKeyProviderIfConfigured Tests

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProviderIfConfigured_SectionExists_RegistersProviderAndAlgorithms()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);

        serviceCollection
            .AddSecretsLibrary()
            .AddGoogleCloudKmsRemoteKeyProviderIfConfigured(
                CreateConfiguration(
                    ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing", KeyRing),
                    ("SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix", "my-app")
                )
            );

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();

        Assert.Contains(providers, x => x is GoogleCloudKmsRemoteKeyProvider);
        Assert.Contains(sources, x => x is GoogleCloudKmsRemoteKeyDescriptors);
    }

    [Fact]
    public async Task AddGoogleCloudKmsRemoteKeyProviderIfConfigured_NoSection_RegistersNeitherProviderNorAlgorithms()
    {
        var clientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);

        serviceCollection
            .AddSecretsLibrary()
            .AddGoogleCloudKmsRemoteKeyProviderIfConfigured(CreateConfiguration());

        await using var provider = serviceCollection.BuildServiceProvider();

        Assert.DoesNotContain(provider.GetServices<IRemoteKeyService>(), x =>
            x is GoogleCloudKmsRemoteKeyProvider
        );
        Assert.DoesNotContain(provider.GetServices<IRemoteKeyDescriptorSource>(), x =>
            x is GoogleCloudKmsRemoteKeyDescriptors
        );
    }

    [Fact]
    public void AddGoogleCloudKmsRemoteKeyProviderIfConfigured_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddGoogleCloudKmsRemoteKeyProviderIfConfigured(CreateConfiguration())
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddGoogleCloudKmsRemoteKeyProviderIfConfigured_NullConfiguration_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddGoogleCloudKmsRemoteKeyProviderIfConfigured(null!)
        );

        Assert.Equal("configuration", exception.ParamName);
    }

    #endregion
}
