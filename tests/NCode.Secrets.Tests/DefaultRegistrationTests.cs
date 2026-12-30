// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests;

public sealed class DefaultRegistrationTests : BaseTests
{
    #region AddSecretsLibrary Tests

    // The library registers logging itself, so it composes on a container that has none.
    [Fact]
    public async Task AddSecretsLibrary_WhenTheHostRegistersNoLogging_ResolvesTheKeyTypeCatalog()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        await using var serviceProvider = serviceCollection.BuildServiceProvider();

        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();

        Assert.True(catalog.TryGet(SecretKeyTypes.Ecc, out _));
    }

    // See ADR-1540.
    [Fact]
    public async Task AddSecretsLibrary_Always_ResolvesTheDefaultSecretKeyMaterialProtector()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        await using var serviceProvider = serviceCollection.BuildServiceProvider();

        var protector = serviceProvider.GetRequiredService<ISecretKeyMaterialProtector>();
        var descriptor = Assert.Single(serviceCollection, x =>
            x.ServiceType == typeof(ISecretKeyMaterialProtector)
        );

        Assert.IsType<DefaultSecretKeyMaterialProtector>(protector);
        Assert.Equal(ServiceLifetime.Singleton, descriptor.Lifetime);
        Assert.Equal(typeof(DefaultSecretKeyMaterialProtector), descriptor.ImplementationType);
    }

    // See ADR-1540.
    [Fact]
    public async Task AddSecretsLibrary_WhenTheHostRegistersAProtectorFirst_KeepsIt()
    {
        var hostProtector = CreateStrictMock<ISecretKeyMaterialProtector>();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton(hostProtector.Object);
        serviceCollection.AddSecretsLibrary();
        await using var serviceProvider = serviceCollection.BuildServiceProvider();

        var protector = serviceProvider.GetRequiredService<ISecretKeyMaterialProtector>();

        Assert.Same(hostProtector.Object, protector);
    }

    // See ADR-1568.
    [Fact]
    public async Task AddSecretsLibrary_ResolvesTheRemoteKeyCatalogs()
    {
        var readerMock = CreateStrictMock<IRemotePublicKeyReader>();
        readerMock.Setup(x => x.Name).Returns(RemoteKeyProviderNames.AwsKms).Verifiable();
        var managerMock = readerMock.As<IRemoteKeyManager>();
        var sourceMock = CreateStrictMock<IRemoteKeyDescriptorSource>();
        sourceMock
            .Setup(x => x.Providers)
            .Returns([new RemoteKeyProviderDescriptor { Name = RemoteKeyProviderNames.AwsKms }])
            .Verifiable();
        sourceMock.Setup(x => x.Algorithms).Returns([]).Verifiable();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton<IRemoteKeyService>(readerMock.Object);
        serviceCollection.AddSingleton(sourceMock.Object);
        serviceCollection.AddSecretsLibrary();
        await using var serviceProvider = serviceCollection.BuildServiceProvider();

        var descriptorCatalog = serviceProvider.GetRequiredService<IRemoteKeyDescriptorCatalog>();
        var serviceCatalog = serviceProvider.GetRequiredService<IRemoteKeyServiceCatalog>();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();

        Assert.IsType<DefaultRemoteKeyDescriptorCatalog>(descriptorCatalog);
        Assert.IsType<DefaultRemoteKeyServiceCatalog>(serviceCatalog);
        Assert.IsType<DefaultRemoteKeyResolver>(resolver);
        Assert.True(
            serviceCatalog.TryGet<IRemoteKeyManager>(RemoteKeyProviderNames.AwsKms, out var manager)
        );
        var recording = Assert.IsType<RecordingRemoteKeyManager>(manager);
        Assert.Same(managerMock.Object, recording.Inner);
    }

    // See ADR-1750 decision 2.
    [Fact]
    public void AddSecretsLibrary_Always_RegistersTheSevenContractsOnce()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        RemoteKeyContracts.AddTo(serviceCollection);

        var contracts = serviceCollection
            .Where(x => x.ServiceType == typeof(RemoteKeyContract))
            .Select(x => Assert.IsAssignableFrom<RemoteKeyContract>(x.ImplementationInstance))
            .Select(x => x.ContractType)
            .ToList();

        Type[] expected =
        [
            typeof(IRemotePublicKeyReader),
            typeof(IRemoteKeySigner),
            typeof(IRemoteKeyDecryptor),
            typeof(IRemoteKeyAgreement),
            typeof(IRemoteKeyDecapsulator),
            typeof(IRemoteKeyManager),
            typeof(IRemoteKeyWrapper),
        ];
        Assert.Equal(expected, contracts);
    }

    // See ADR-1750 decision 2: a test that builds a catalog by hand declares the contracts that the library registers.
    [Fact]
    public void AddSecretsLibrary_Always_RegistersTheContractsThatAllLists()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();

        var contracts = serviceCollection
            .Where(x => x.ServiceType == typeof(RemoteKeyContract))
            .Select(x => Assert.IsAssignableFrom<RemoteKeyContract>(x.ImplementationInstance))
            .ToList();

        Assert.Equal(RemoteKeyContracts.All, contracts);
    }

    [Fact]
    public void AddSecretsLibrary_WhenServiceCollectionIsNull_ThrowsArgumentNullException()
    {
        IServiceCollection serviceCollection = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            serviceCollection.AddSecretsLibrary()
        );

        Assert.Equal("serviceCollection", exception.ParamName);
    }

    #endregion
}
