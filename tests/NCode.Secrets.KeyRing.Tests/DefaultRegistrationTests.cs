// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Registration;
using NCode.Secrets.KeyRing.Facades;
using NCode.Secrets.KeyRing.Options;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

public class DefaultRegistrationTests
{
    private const string StorePrefix =
        KeyRingRemoteKeyProviderOptions.DefaultSectionName + ":Stores:tpm:";

    private static IConfiguration CreateConfiguration(
        params IEnumerable<(string Key, string? Value)> values
    ) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(x => KeyValuePair.Create(x.Key, x.Value)))
            .Build();

    private static List<(string Key, string? Value)> ValidStore()
    {
        if (OperatingSystem.IsWindows())
        {
            return [(StorePrefix + "Provider", "Microsoft Software Key Storage Provider")];
        }

        return
        [
            (StorePrefix + "Provider", "tpm2"),
            (StorePrefix + "KeyUriTemplate", "handle:{key}"),
        ];
    }

    private static ServiceCollection AddKeyRingRemote(
        IConfiguration configuration,
        IKeyRingKeyOpener? opener = null,
        int times = 1
    )
    {
        var serviceCollection = new ServiceCollection();

        if (opener is not null)
        {
            serviceCollection.AddSingleton(opener);
        }

        var builder = serviceCollection.AddSecretsLibrary();
        for (var i = 0; i < times; ++i)
        {
            builder.AddKeyRingRemoteKeyProvider(configuration);
        }

        return serviceCollection;
    }

    #region AddKeyRingRemoteKeyProvider Tests

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_ValidStore_RegistersProviderSourceOpenerAndOptions()
    {
        var serviceCollection = AddKeyRingRemote(CreateConfiguration(ValidStore()));

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();
        var opener = provider.GetRequiredService<IKeyRingKeyOpener>();
        var options = provider
            .GetRequiredService<IOptions<KeyRingRemoteKeyProviderOptions>>()
            .Value;

        Assert.Contains(providers, x => x.Name == RemoteKeyProviderNames.KeyRing);
        Assert.Contains(providers, x => x is KeyRingRemoteKeyProvider);
        Assert.Contains(sources, x => x is KeyRingRemoteKeyDescriptors);
        Assert.IsType<DefaultKeyRingKeyOpener>(opener);
        var store = Assert.Single(options.Stores);
        Assert.Equal("tpm", store.Key);
        Assert.Equal(1, store.Value.MaxConcurrency);
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_ValidStore_ResolvesThroughTheCatalog()
    {
        var serviceCollection = AddKeyRingRemote(CreateConfiguration(ValidStore()));

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var descriptorCatalog = provider.GetRequiredService<IRemoteKeyDescriptorCatalog>();

        Assert.False(catalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.KeyRing, out _));
        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.KeyRing, out var services));
        Assert.Equal(RemoteKeyProviderNames.KeyRing, services.Name);
        var descriptor = Assert.Single(descriptorCatalog.Providers);
        Assert.False(descriptor.CreatesKeys);
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_ValidStore_ResolvesItsServicesThroughTheServiceCatalog()
    {
        var serviceCollection = AddKeyRingRemote(CreateConfiguration(ValidStore()));

        await using var provider = serviceCollection.BuildServiceProvider();
        var catalog = provider.GetRequiredService<IRemoteKeyServiceCatalog>();

        Assert.True(catalog.TryGetServices(RemoteKeyProviderNames.KeyRing, out var services));
        Assert.Equal(RemoteKeyProviderNames.KeyRing, services.Name);
        Assert.IsType<KeyRingRemoteKeyProvider>(services.GetRequired<IRemotePublicKeyReader>());
        Assert.True(services.TryGet<IRemoteKeySigner>(out _));
        Assert.True(services.TryGet<IRemoteKeyDecryptor>(out _));
        Assert.True(services.TryGet<IRemoteKeyAgreement>(out _));
        Assert.False(services.TryGet<IRemoteKeyDecapsulator>(out _));
        Assert.False(services.TryGet<IRemoteKeyManager>(out _));
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_OpenerRegisteredFirst_KeepsIt()
    {
        using var opener = new InMemoryKeyOpener();
        var serviceCollection = AddKeyRingRemote(CreateConfiguration(ValidStore()), opener);

        await using var provider = serviceCollection.BuildServiceProvider();

        Assert.Same(opener, provider.GetRequiredService<IKeyRingKeyOpener>());
    }

    [Fact]
    public void AddKeyRingRemoteKeyProvider_CalledTwice_AddsEachServiceOnce()
    {
        var serviceCollection = AddKeyRingRemote(CreateConfiguration(ValidStore()), times: 2);

        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyService)
            && x.ImplementationType == typeof(KeyRingRemoteKeyProvider)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IRemoteKeyDescriptorSource)
            && x.ImplementationType == typeof(KeyRingRemoteKeyDescriptors)
        );
        Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(IValidateOptions<KeyRingRemoteKeyProviderOptions>)
            && x.ImplementationType == typeof(KeyRingRemoteKeyProviderOptionsValidator)
        );
        Assert.Single(serviceCollection, x => x.ServiceType == typeof(IKeyRingKeyOpener));
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_StoreWithoutProvider_FailsValidation()
    {
        var serviceCollection = AddKeyRingRemote(
            CreateConfiguration((StorePrefix + "MaxConcurrency", "2"))
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<KeyRingRemoteKeyProviderOptions>>();

        var exception = Assert.Throws<OptionsValidationException>(() => options.Value);
        Assert.Contains(exception.Failures, x =>
            x.Contains("tpm:Provider", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_StoreWithoutProvider_FailsStartupValidation()
    {
        var serviceCollection = AddKeyRingRemote(
            CreateConfiguration((StorePrefix + "MaxConcurrency", "2"))
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(startupValidator.Validate);
        Assert.Contains(exception.Failures, x =>
            x.Contains("tpm:Provider", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_ValidStore_PassesStartupValidation()
    {
        var serviceCollection = AddKeyRingRemote(CreateConfiguration(ValidStore()));

        await using var provider = serviceCollection.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Record.Exception(startupValidator.Validate);
        Assert.Null(exception);
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_UnknownSetting_Throws()
    {
        var serviceCollection = AddKeyRingRemote(
            CreateConfiguration([.. ValidStore(), (StorePrefix + "Bogus", "1")])
        );

        await using var provider = serviceCollection.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<KeyRingRemoteKeyProviderOptions>>();

        var exception = Assert.Throws<InvalidOperationException>(() => options.Value);
        Assert.StartsWith(
            "The configuration section 'SecretProtection:RemoteKeyProviders:KeyRing' does not match",
            exception.Message
        );
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProvider_KeyReadThroughTheResolver_SignsWithTheKeyTheOpenerHolds()
    {
        using var opener = new InMemoryKeyOpener();
        var serviceCollection = AddKeyRingRemote(CreateConfiguration(ValidStore()), opener);
        var signingInput = "the signing input"u8.ToArray();
        var signature = new byte[64];

        await using var provider = serviceCollection.BuildServiceProvider();
        var resolver = provider.GetRequiredService<IRemoteKeyResolver>();
        var resolution = resolver.Resolve(
            new RemoteKeyAlgorithmSelector
            {
                Provider = RemoteKeyProviderNames.KeyRing,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
            }
        );
        var binding = resolution.Bind("tpm/signing-key");
        var key = await resolver.ReadKeyAsync(
            binding,
            new KeyMetadata { KeyId = "kid" },
            CancellationToken.None
        );
        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        var written = await remoteKey.SignAsync(
            "ES256",
            signingInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal("key-ring:tpm/signing-key", binding.Reference.ToString());
        Assert.Equal(64, written);
        Assert.True(opener.Ecdsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256));
    }

    [Fact]
    public void AddKeyRingRemoteKeyProvider_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddKeyRingRemoteKeyProvider(CreateConfiguration())
        );
        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddKeyRingRemoteKeyProvider_NullConfiguration_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddKeyRingRemoteKeyProvider(null!)
        );
        Assert.Equal("configuration", exception.ParamName);
    }

    #endregion

    #region AddKeyRingRemoteKeyProviderIfConfigured Tests

    [Fact]
    public async Task AddKeyRingRemoteKeyProviderIfConfigured_SectionExists_RegistersTheProvider()
    {
        var serviceCollection = new ServiceCollection();

        serviceCollection
            .AddSecretsLibrary()
            .AddKeyRingRemoteKeyProviderIfConfigured(CreateConfiguration(ValidStore()));

        await using var provider = serviceCollection.BuildServiceProvider();
        var providers = provider.GetServices<IRemoteKeyService>().ToList();
        var sources = provider.GetServices<IRemoteKeyDescriptorSource>().ToList();

        Assert.Contains(providers, x => x is KeyRingRemoteKeyProvider);
        Assert.Contains(sources, x => x is KeyRingRemoteKeyDescriptors);
    }

    [Fact]
    public async Task AddKeyRingRemoteKeyProviderIfConfigured_NoSection_RegistersNothing()
    {
        var serviceCollection = new ServiceCollection();

        serviceCollection
            .AddSecretsLibrary()
            .AddKeyRingRemoteKeyProviderIfConfigured(CreateConfiguration());

        await using var provider = serviceCollection.BuildServiceProvider();

        Assert.DoesNotContain(provider.GetServices<IRemoteKeyService>(), x =>
            x is KeyRingRemoteKeyProvider
        );
        Assert.DoesNotContain(provider.GetServices<IRemoteKeyDescriptorSource>(), x =>
            x is KeyRingRemoteKeyDescriptors
        );
    }

    [Fact]
    public void AddKeyRingRemoteKeyProviderIfConfigured_NullBuilder_Throws()
    {
        IServiceBuilder<SecretsLibrary> builder = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddKeyRingRemoteKeyProviderIfConfigured(CreateConfiguration())
        );
        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddKeyRingRemoteKeyProviderIfConfigured_NullConfiguration_Throws()
    {
        var builder = new ServiceCollection().AddSecretsLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddKeyRingRemoteKeyProviderIfConfigured(null!)
        );
        Assert.Equal("configuration", exception.ParamName);
    }

    #endregion
}
