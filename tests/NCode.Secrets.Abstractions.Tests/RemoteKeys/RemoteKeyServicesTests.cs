// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1750 decision 1.
public class RemoteKeyServicesTests : BaseTests
{
    #region Create Tests

    [Fact]
    public void Create_WithContracts_FindsEachByItsType()
    {
        var reader = CreateStrictMock<IRemotePublicKeyReader>();
        var wrapper = CreateStrictMock<IRemoteKeyWrapper>();

        var services = RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            [
                new(typeof(IRemotePublicKeyReader), reader.Object),
                new(typeof(IRemoteKeyWrapper), wrapper.Object),
            ]
        );

        Assert.Equal(RemoteKeyProviderNames.AwsKms, services.Name);
        Assert.True(services.IsDescribed);
        Assert.Equal(
            new HashSet<Type> { typeof(IRemotePublicKeyReader), typeof(IRemoteKeyWrapper) },
            services.Contracts.ToHashSet()
        );
        Assert.True(services.TryGet<IRemoteKeyWrapper>(out var found));
        Assert.Same(wrapper.Object, found);
        Assert.Same(reader.Object, services.GetRequired<IRemotePublicKeyReader>());
    }

    [Fact]
    public void Create_WhenAValueDoesNotImplementItsKey_Throws()
    {
        var reader = CreateStrictMock<IRemotePublicKeyReader>();

        var exception = Assert.Throws<ArgumentException>(() =>
            RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [new(typeof(IRemoteKeySigner), reader.Object)]
            )
        );
        Assert.Equal("contracts", exception.ParamName);
    }

    [Fact]
    public void Create_WhenAKeyIsNotAContract_Throws()
    {
        var reader = CreateStrictMock<IRemotePublicKeyReader>();

        var exception = Assert.Throws<ArgumentException>(() =>
            RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [new(typeof(IRemoteKeyService), reader.Object)]
            )
        );
        Assert.Equal("contracts", exception.ParamName);
    }

    [Fact]
    public void Create_WhenAKeyRepeats_Throws()
    {
        var reader = CreateStrictMock<IRemotePublicKeyReader>();

        var exception = Assert.Throws<ArgumentException>(() =>
            RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [
                    new(typeof(IRemotePublicKeyReader), reader.Object),
                    new(typeof(IRemotePublicKeyReader), reader.Object),
                ]
            )
        );
        Assert.Equal("contracts", exception.ParamName);
    }

    [Fact]
    public void Create_WhenTheNameIsNull_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            RemoteKeyServices.Create(null!, isDescribed: true, [])
        );

        Assert.Equal("name", exception.ParamName);
    }

    [Fact]
    public void Create_WhenTheContractsAreNull_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            RemoteKeyServices.Create(RemoteKeyProviderNames.AwsKms, isDescribed: true, null!)
        );

        Assert.Equal("contracts", exception.ParamName);
    }

    [Fact]
    public void Create_WhenAValueIsNull_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [new(typeof(IRemoteKeySigner), null!)]
            )
        );

        Assert.Equal("contracts", exception.ParamName);
    }

    #endregion

    #region TryGet Tests

    [Fact]
    public void TryGet_WhenTheServiceLacksTheContract_ReturnsFalse()
    {
        var services = RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: false,
            []
        );

        var found = services.TryGet<IRemoteKeyManager>(out var manager);

        Assert.False(found);
        Assert.Null(manager);
        Assert.False(services.IsDescribed);
    }

    #endregion

    #region GetRequired Tests

    [Fact]
    public void GetRequired_WhenTheServiceLacksTheContract_ThrowsNamingTheServiceAndTheContract()
    {
        var services = RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: false,
            []
        );

        var exception = Assert.Throws<NotSupportedException>(() =>
            services.GetRequired<IRemoteKeySigner>()
        );

        Assert.Contains(RemoteKeyProviderNames.AwsKms, exception.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(IRemoteKeySigner), exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
