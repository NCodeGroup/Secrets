// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NCode.LiveCollections;
using NCode.Secrets.Collections;
using NCode.Secrets.Configuration;
using NCode.Secrets.Keys;

namespace NCode.Secrets;

// See ADR-1598.
public class ConfiguredSecretKeysRegistrationTests
{
    private static IConfigurationRoot CreateConfiguration(
        params IEnumerable<(string Key, string? Value)> values
    ) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(x => KeyValuePair.Create(x.Key, x.Value)))
            .Build();

    private static ServiceProvider BuildServiceProvider(IConfiguration configuration, int times = 1)
    {
        var serviceCollection = new ServiceCollection();
        var builder = serviceCollection.AddSecretsLibrary();
        for (var i = 0; i < times; ++i)
        {
            builder.AddConfiguredSecretKeys(configuration);
        }

        var options = new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true };
        return serviceCollection.BuildServiceProvider(options);
    }

    // Runs what a host runs as it starts: the options validated on start, then each hosted service's StartingAsync.
    private static async ValueTask StartAsync(
        IServiceProvider serviceProvider,
        CancellationToken cancellationToken
    )
    {
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();
        startupValidator.Validate();
        foreach (var hostedService in serviceProvider.GetServices<IHostedService>())
        {
            var lifecycleService = Assert.IsAssignableFrom<IHostedLifecycleService>(hostedService);
            await lifecycleService.StartingAsync(cancellationToken);
        }
    }

    private static (string Key, string? Value)[] K1 =>
        [
            ("SecretProtection:Keys:0:KeyId", "key-1"),
            ("SecretProtection:Keys:0:SymmetricKey", "AQID"),
        ];

    #region AddConfiguredSecretKeys Tests

    [Fact]
    public async Task AddConfiguredSecretKeys_WhenTheHostStarts_LoadsTheKeysIntoTheDefaultProvider()
    {
        var configuration = CreateConfiguration([.. K1, ("SecretProtection:Keys:0:Use", "enc")]);
        await using var serviceProvider = BuildServiceProvider(configuration);

        await StartAsync(serviceProvider, CancellationToken.None);

        var provider = serviceProvider.GetRequiredService<ISecretKeyCollectionProvider>();
        var found = provider.Collection.TryGetByKeyId("key-1", out var secretKey);
        Assert.True(found);
        var symmetricKey = Assert.IsAssignableFrom<SymmetricSecretKey>(secretKey);
        Assert.Equal("enc", symmetricKey.Metadata.Use);
    }

    [Fact]
    public async Task AddConfiguredSecretKeys_OnAConfigurationChange_RaisesTheCollectionsChangeNotification()
    {
        var configuration = CreateConfiguration(K1);
        await using var serviceProvider = BuildServiceProvider(configuration);
        await StartAsync(serviceProvider, CancellationToken.None);
        var provider = serviceProvider.GetRequiredService<ISecretKeyCollectionProvider>();
        Assert.Single(provider.Collection);
        var token = provider.GetChangeToken();

        configuration["SecretProtection:Keys:0:KeyId"] = "key-2";
        configuration.Reload();
        var dataSource = serviceProvider.GetRequiredService<ConfiguredSecretKeyDataSource>();
        await dataSource.LastReload;

        Assert.True(token.HasChanged);
        var foundKey1 = provider.Collection.TryGetByKeyId("key-1", out _);
        var foundKey2 = provider.Collection.TryGetByKeyId("key-2", out _);
        Assert.False(foundKey1);
        Assert.True(foundKey2);
    }

    [Fact]
    public async Task AddConfiguredSecretKeys_WithARefusedEntry_FailsTheStart()
    {
        var configuration = CreateConfiguration(
            ("SecretProtection:Keys:0:KeyId", "key-1"),
            ("SecretProtection:Keys:0:PemFile", "missing-key-file.pem")
        );
        await using var serviceProvider = BuildServiceProvider(configuration);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await StartAsync(serviceProvider, CancellationToken.None)
        );

        Assert.Equal(
            "The secret key entry SecretProtection:Keys:0 with the key id 'key-1' is refused: its file does not exist.",
            exception.Message
        );
    }

    [Fact]
    public async Task AddConfiguredSecretKeys_WithAnEntryOfTheWrongShape_FailsTheStartupValidation()
    {
        var configuration = CreateConfiguration([
            .. K1,
            ("SecretProtection:Keys:0:Password", "hunter2"),
        ]);
        await using var serviceProvider = BuildServiceProvider(configuration);
        var startupValidator = serviceProvider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(() =>
            startupValidator.Validate()
        );

        Assert.Equal(
            ["SecretProtection:Keys:0:Password must be set only beside PemFile or Pkcs12File."],
            exception.Failures
        );
    }

    [Fact]
    public void AddConfiguredSecretKeys_CalledTwice_AddsEachServiceOnce()
    {
        var configuration = CreateConfiguration(K1);
        var serviceCollection = new ServiceCollection();

        serviceCollection
            .AddSecretsLibrary()
            .AddConfiguredSecretKeys(configuration)
            .AddConfiguredSecretKeys(configuration);

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(ConfiguredSecretKeyDataSource)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(ICollectionDataSource<SecretKey>)
        );
        Assert.Single(serviceCollection, x => x.ServiceType == typeof(IHostedService));
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IValidateOptions<ConfiguredSecretKeysOptions>)
        );
    }

    [Fact]
    public void AddConfiguredSecretKeys_RegistersEachServiceAsASingleton()
    {
        var configuration = CreateConfiguration(K1);
        var serviceCollection = new ServiceCollection();

        serviceCollection.AddSecretsLibrary().AddConfiguredSecretKeys(configuration);

        var loader = Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(ConfiguredSecretKeyLoader)
        );
        Assert.Equal(ServiceLifetime.Singleton, loader.Lifetime);
        Assert.Equal(typeof(ConfiguredSecretKeyLoader), loader.ImplementationType);
        var dataSource = Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(ConfiguredSecretKeyDataSource)
        );
        Assert.Equal(ServiceLifetime.Singleton, dataSource.Lifetime);
        Assert.NotNull(dataSource.ImplementationFactory);
        var collectionDataSource = Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(ICollectionDataSource<SecretKey>)
        );
        Assert.Equal(ServiceLifetime.Singleton, collectionDataSource.Lifetime);
        Assert.NotNull(collectionDataSource.ImplementationFactory);
        var hostedService = Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IHostedService)
        );
        Assert.Equal(ServiceLifetime.Singleton, hostedService.Lifetime);
        Assert.Equal(typeof(ConfiguredSecretKeysStartup), hostedService.ImplementationType);
        var validator = Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IValidateOptions<ConfiguredSecretKeysOptions>)
        );
        Assert.Equal(ServiceLifetime.Singleton, validator.Lifetime);
        Assert.Equal(typeof(ConfiguredSecretKeysOptionsValidator), validator.ImplementationType);
    }

    [Fact]
    public async Task AddConfiguredSecretKeys_CalledTwice_BindsEachEntryOnce()
    {
        var configuration = CreateConfiguration(K1);
        await using var serviceProvider = BuildServiceProvider(configuration, times: 2);

        var options = serviceProvider.GetRequiredService<IOptions<ConfiguredSecretKeysOptions>>();

        var entry = Assert.Single(options.Value.Keys);
        Assert.Equal("key-1", entry.KeyId);
    }

    #endregion
}
