// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Moq;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1744 decision 3.
public class RemoteKeyServiceCatalogExtensionsTests : BaseTests
{
    private Mock<IRemoteKeyServiceCatalog> CreateCatalog(RemoteKeyServices? services)
    {
        var catalog = CreateStrictMock<IRemoteKeyServiceCatalog>();
        catalog
            .Setup(x => x.TryGetServices(RemoteKeyProviderNames.AwsKms, out services))
            .Returns(services is not null)
            .Verifiable();
        return catalog;
    }

    #region TryGetManager Tests

    [Fact]
    public void TryGetManager_WhenTheServiceManagesKeys_ReturnsItsManager()
    {
        var manager = CreateStrictMock<IRemoteKeyManager>();
        var services = new RemoteKeyServices
        {
            Name = RemoteKeyProviderNames.AwsKms,
            PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>().Object,
            Manager = manager.Object,
        };
        var catalog = CreateCatalog(services);

        var found = catalog.Object.TryGetManager(RemoteKeyProviderNames.AwsKms, out var result);

        Assert.True(found);
        Assert.Same(manager.Object, result);
    }

    [Fact]
    public void TryGetManager_WhenTheServiceManagesNoKeys_ReturnsFalse()
    {
        var services = new RemoteKeyServices
        {
            Name = RemoteKeyProviderNames.AwsKms,
            PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>().Object,
        };
        var catalog = CreateCatalog(services);

        var found = catalog.Object.TryGetManager(RemoteKeyProviderNames.AwsKms, out var result);

        Assert.False(found);
        Assert.Null(result);
    }

    [Fact]
    public void TryGetManager_WhenNoServiceHasTheName_ReturnsFalse()
    {
        var catalog = CreateCatalog(services: null);

        var found = catalog.Object.TryGetManager(RemoteKeyProviderNames.AwsKms, out var result);

        Assert.False(found);
        Assert.Null(result);
    }

    #endregion
}
