// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyTypes;

// See ADR-1595 decision 5.
public class SecretKeyTypeCatalogExtensionsTests : BaseTests
{
    #region GenerateKey Tests

    [Fact]
    public void GenerateKey_WhenKeyTypeIsRegistered_ReturnsAKeyOfThatType()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256 };

        var key = catalog.GenerateKey(
            SecretKeyTypes.Symmetric,
            new KeyMetadata { KeyId = "sym" },
            parameters
        );

        var symmetricKey = Assert.IsAssignableFrom<SymmetricSecretKey>(key);
        Assert.Equal(256, symmetricKey.KeySizeBits);
        Assert.Equal("sym", symmetricKey.KeyId);
    }

    [Fact]
    public void GenerateKey_WhenKeyTypeIsNotRegistered_Throws()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256 };

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.GenerateKey("unknown", new KeyMetadata(), parameters)
        );

        Assert.Equal("keyType", exception.ParamName);
    }

    [Fact]
    public void GenerateKey_WhenCatalogIsNull_Throws()
    {
        ISecretKeyTypeCatalog catalog = null!;
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256 };

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.GenerateKey(SecretKeyTypes.Symmetric, new KeyMetadata(), parameters)
        );

        Assert.Equal("catalog", exception.ParamName);
    }

    [Fact]
    public void GenerateKey_WhenKeyTypeIsNull_Throws()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256 };

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.GenerateKey(null!, new KeyMetadata(), parameters)
        );

        Assert.Equal("keyType", exception.ParamName);
    }

    [Fact]
    public void GenerateKey_WhenParametersAreNull_Throws()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            catalog.GenerateKey(SecretKeyTypes.Symmetric, new KeyMetadata(), null!)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion

    #region Scaffolding

    private static ServiceProvider CreateServiceProvider()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        return serviceCollection.BuildServiceProvider();
    }

    #endregion
}
