// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Moq;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1750 decision 1.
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

    #region TryGet Tests

    [Fact]
    public void TryGet_WhenTheServiceHasTheContract_ReturnsIt()
    {
        var manager = CreateStrictMock<IRemoteKeyManager>();
        var services = RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            [
                new(
                    typeof(IRemotePublicKeyReader),
                    CreateStrictMock<IRemotePublicKeyReader>().Object
                ),
                new(typeof(IRemoteKeyManager), manager.Object),
            ]
        );
        var catalog = CreateCatalog(services);

        var found = catalog.Object.TryGet<IRemoteKeyManager>(
            RemoteKeyProviderNames.AwsKms,
            out var result
        );

        Assert.True(found);
        Assert.Same(manager.Object, result);
    }

    [Fact]
    public void TryGet_WhenTheServiceLacksTheContract_ReturnsFalse()
    {
        var services = RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            [new(typeof(IRemotePublicKeyReader), CreateStrictMock<IRemotePublicKeyReader>().Object)]
        );
        var catalog = CreateCatalog(services);

        var found = catalog.Object.TryGet<IRemoteKeyManager>(
            RemoteKeyProviderNames.AwsKms,
            out var result
        );

        Assert.False(found);
        Assert.Null(result);
    }

    [Fact]
    public void TryGet_WhenNoServiceHasTheName_ReturnsFalse()
    {
        var catalog = CreateCatalog(services: null);

        var found = catalog.Object.TryGet<IRemoteKeyWrapper>(
            RemoteKeyProviderNames.AwsKms,
            out var result
        );

        Assert.False(found);
        Assert.Null(result);
    }

    #endregion
}
