// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.AzureKeyVault.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AzureKeyVault.Tests;

public class DefaultRegistrationTests : BaseTests
{
    private const string VaultUri = "https://contoso.vault.azure.net";

    private static IConfiguration CreateConfiguration(
        params IEnumerable<(string Key, string? Value)> values
    ) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(x => KeyValuePair.Create(x.Key, x.Value)))
            .Build();

    private static ServiceCollection AddAzureKeyVaultRemote(
        IConfiguration configuration,
        IAzureKeyVaultClientFactory clientFactory,
        int times = 1
    )
    {
        var serviceCollection = new ServiceCollection();

        serviceCollection.AddSingleton(clientFactory);

        var builder = serviceCollection.AddSecretsLibrary();
        for (var i = 0; i < times; ++i)
        {
            builder.AddAzureKeyVaultRemoteKeyProvider(configuration);
        }

        return serviceCollection;
    }

    #region AddAzureKeyVaultRemoteKeyProvider Tests

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProvider_RegistersProviderAndAlgorithmsWithoutCreatingClient()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri),
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();
        var options = provider
            .GetRequiredService<IOptions<AzureKeyVaultRemoteKeyProviderOptions>>()
            .Value;

        Assert.Contains(providers, x => x.Name == RemoteKeyProviderNames.AzureKeyVault);
        Assert.Contains(providers, x => x is AzureKeyVaultRemoteKeyProvider);
        Assert.Contains(sources, x => x is AzureKeyVaultRemoteKeyDescriptors);
        Assert.Equal(VaultUri, options.VaultUri);
        Assert.Equal("my-app", options.TagPrefix);
        Assert.True(options.HardwareProtected);
        Assert.Equal(25, options.MaxKeyVersions);
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProvider_ResolvesThroughTheCatalog()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri),
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var descriptorCatalog = provider.GetRequiredService<IRemoteKeyDescriptorCatalog>();

        Assert.True(
            catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AzureKeyVault, out var manager)
        );
        Assert.Equal(RemoteKeyProviderNames.AzureKeyVault, manager.Name);
        Assert.True(
            descriptorCatalog.TryGetAlgorithm(
                new RemoteKeyAlgorithmSelector
                {
                    Provider = RemoteKeyProviderNames.AzureKeyVault,
                    Algorithm = "RS256",
                    SecretType = SecretKeyTypes.Rsa,
                    KeySizeBits = 3072,
                },
                out var algorithm
            )
        );
        Assert.Equal("RSA", algorithm.KeySpec);
        var descriptor = Assert.Single(descriptorCatalog.Providers);
        Assert.True(descriptor.CreatesKeys);
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProvider_ServiceCatalog_GivesTheContractsOfItsOperations()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri),
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.AzureKeyVault, out var services));
        Assert.Equal(RemoteKeyProviderNames.AzureKeyVault, services.Name);
        Assert.IsType<AzureKeyVaultRemoteKeyProvider>(
            services.GetRequired<IRemotePublicKeyReader>()
        );
        Assert.True(services.TryGet<IRemoteKeySigner>(out _));
        Assert.True(services.TryGet<IRemoteKeyDecryptor>(out _));
        Assert.False(services.TryGet<IRemoteKeyAgreement>(out _));
        Assert.False(services.TryGet<IRemoteKeyDecapsulator>(out _));
        Assert.True(services.TryGet<IRemoteKeyManager>(out _));
    }

    [Fact]
    public void AddAzureKeyVaultRemoteKeyProvider_CalledTwice_AddsEachServiceOnce()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri),
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix", "my-app")
            ),
            clientFactory.Object,
            times: 2
        );

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyService)
            && x.ImplementationType == typeof(AzureKeyVaultRemoteKeyProvider)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyDescriptorSource)
            && x.ImplementationType == typeof(AzureKeyVaultRemoteKeyDescriptors)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IValidateOptions<AzureKeyVaultRemoteKeyProviderOptions>)
            && x.ImplementationType == typeof(AzureKeyVaultRemoteKeyProviderOptionsValidator)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IConfigureOptions<AzureKeyVaultRemoteKeyProviderOptions>)
        );
        Assert.Single(serviceCollection, x => x.ServiceType == typeof(IAzureKeyVaultClientFactory));
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProvider_NoVaultUri_DescribesAProviderThatCreatesNoKeys()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(CreateConfiguration(), clientFactory.Object);

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<
            IOptions<AzureKeyVaultRemoteKeyProviderOptions>
        >();

        Assert.Null(options.Value.VaultUri);
        var descriptor = Assert.Single(
            provider.GetRequiredService<IRemoteKeyDescriptorCatalog>().Providers
        );
        Assert.False(descriptor.CreatesKeys);
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProvider_UnknownSetting_Throws()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUrii", VaultUri)
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<
            IOptions<AzureKeyVaultRemoteKeyProviderOptions>
        >();

        var exception = Assert.Throws<InvalidOperationException>(() => options.Value);
        Assert.Contains(
            AzureKeyVaultRemoteKeyProviderOptions.DefaultSectionName,
            exception.Message
        );
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProvider_VaultUriWithoutTagPrefix_FailsStartupValidation()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri)
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("TagPrefix", exception.Message);
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProvider_VaultUriAndTagPrefix_PassesStartupValidation()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = AddAzureKeyVaultRemote(
            CreateConfiguration(
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri),
                ("SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix", "my-app")
            ),
            clientFactory.Object
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    #endregion

    #region AddAzureKeyVaultRemoteKeyWrapper Tests

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyWrapper_Registered_ResolvesThroughTheCatalogWithoutCreatingClient()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);
        serviceCollection
            .AddSecretsLibrary()
            .AddAzureKeyVaultRemoteKeyWrapper(
                CreateConfiguration(
                    (
                        "SecretProtection:RemoteKeyProviders:AzureKeyVault:AllowedHostSuffixes:0",
                        ".vault.azure.net"
                    )
                )
            );

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var options = provider
            .GetRequiredService<IOptions<AzureKeyVaultRemoteKeyProviderOptions>>()
            .Value;

        Assert.True(
            catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.AzureKeyVault, out var wrapper)
        );
        Assert.Equal(RemoteKeyProviderNames.AzureKeyVault, wrapper.Name);
        Assert.False(wrapper.BindsContext);
        Assert.False(
            catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AzureKeyVault, out _)
        );
        Assert.Equal([".vault.azure.net"], options.AllowedHostSuffixes);
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyWrapper_WithTheProvider_BindsTheSectionOnce()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var configuration = CreateConfiguration(
            ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri),
            ("SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix", "my-app"),
            (
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:AllowedHostSuffixes:0",
                ".vault.azure.net"
            )
        );
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);
        serviceCollection
            .AddSecretsLibrary()
            .AddAzureKeyVaultRemoteKeyProvider(configuration)
            .AddAzureKeyVaultRemoteKeyWrapper(configuration);

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();
        var options = provider
            .GetRequiredService<IOptions<AzureKeyVaultRemoteKeyProviderOptions>>()
            .Value;

        startupValidator.Validate();
        Assert.True(catalog.TryGet<IRemoteKeyWrapper>(RemoteKeyProviderNames.AzureKeyVault, out _));
        Assert.True(catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AzureKeyVault, out _));
        Assert.Equal([".vault.azure.net"], options.AllowedHostSuffixes);
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyWrapper_SuffixWithoutADot_FailsStartupValidation()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);
        serviceCollection
            .AddSecretsLibrary()
            .AddAzureKeyVaultRemoteKeyWrapper(
                CreateConfiguration(
                    (
                        "SecretProtection:RemoteKeyProviders:AzureKeyVault:AllowedHostSuffixes:0",
                        "vault.azure.net"
                    )
                )
            );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains("AllowedHostSuffixes", exception.Message);
    }

    [Fact]
    public void AddAzureKeyVaultRemoteKeyWrapper_CalledTwice_AddsEachServiceOnce()
    {
        var configuration = CreateConfiguration();
        var serviceCollection = new ServiceCollection();
        serviceCollection
            .AddSecretsLibrary()
            .AddAzureKeyVaultRemoteKeyWrapper(configuration)
            .AddAzureKeyVaultRemoteKeyWrapper(configuration);

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyService)
            && x.ImplementationType == typeof(AzureKeyVaultRemoteKeyWrapper)
            && x.Lifetime == ServiceLifetime.Singleton
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IConfigureOptions<AzureKeyVaultRemoteKeyProviderOptions>)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IAzureKeyVaultClientFactory)
            && x.Lifetime == ServiceLifetime.Singleton
        );
    }

    [Fact]
    public void AddAzureKeyVaultRemoteKeyWrapper_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddAzureKeyVaultRemoteKeyWrapper(CreateConfiguration())
        );
        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddAzureKeyVaultRemoteKeyWrapper_NullConfiguration_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddAzureKeyVaultRemoteKeyWrapper(null!)
        );
        Assert.Equal("configuration", exception.ParamName);
    }

    #endregion

    #region AddAzureKeyVaultRemoteKeyProviderIfConfigured Tests

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProviderIfConfigured_SectionExists_RegistersProviderAndAlgorithms()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);

        serviceCollection
            .AddSecretsLibrary()
            .AddAzureKeyVaultRemoteKeyProviderIfConfigured(
                CreateConfiguration(
                    ("SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri", VaultUri),
                    ("SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix", "my-app")
                )
            );

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();

        Assert.Contains(providers, x => x is AzureKeyVaultRemoteKeyProvider);
        Assert.Contains(sources, x => x is AzureKeyVaultRemoteKeyDescriptors);
    }

    [Fact]
    public async Task AddAzureKeyVaultRemoteKeyProviderIfConfigured_NoSection_RegistersNeitherProviderNorAlgorithms()
    {
        var clientFactory = CreateStrictMock<IAzureKeyVaultClientFactory>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(clientFactory.Object);

        serviceCollection
            .AddSecretsLibrary()
            .AddAzureKeyVaultRemoteKeyProviderIfConfigured(CreateConfiguration());

        await using var provider = serviceCollection.BuildServiceProvider();

        Assert.DoesNotContain(provider.GetServices<IRemoteKeyService>(), x =>
            x is AzureKeyVaultRemoteKeyProvider
        );
        Assert.DoesNotContain(provider.GetServices<IRemoteKeyDescriptorSource>(), x =>
            x is AzureKeyVaultRemoteKeyDescriptors
        );
    }

    [Fact]
    public void AddAzureKeyVaultRemoteKeyProviderIfConfigured_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddAzureKeyVaultRemoteKeyProviderIfConfigured(CreateConfiguration())
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddAzureKeyVaultRemoteKeyProviderIfConfigured_NullConfiguration_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddAzureKeyVaultRemoteKeyProviderIfConfigured(null!)
        );

        Assert.Equal("configuration", exception.ParamName);
    }

    #endregion
}
