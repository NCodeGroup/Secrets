// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.KeyTypes;

// See ADR-1595 decision 5.
public class SecretKeyGenerationExtensionsTests : BaseTests
{
    private static ServiceProvider CreateServiceProvider()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        return serviceCollection.BuildServiceProvider();
    }

    [Fact]
    public void GenerateKey_Symmetric_ReturnsAKeyOfTheRequestedSize()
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
    public void GenerateKey_Ecc_ReturnsAKeyOnTheRequestedCurveThatHoldsItsPrivateKey()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 384, Curve = "P-384" };

        var key = catalog.GenerateKey(SecretKeyTypes.Ecc, new KeyMetadata(), parameters);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        Assert.Equal("P-384", eccKey.CurveName);
        Assert.True(eccKey.HasPrivateKey);
    }

    [Fact]
    public void GenerateKey_Rsa_ReturnsAKeyThatHoldsItsPrivateKey()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 2048 };

        var key = catalog.GenerateKey(SecretKeyTypes.Rsa, new KeyMetadata(), parameters);

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(key);
        Assert.Equal(2048, rsaKey.KeySizeBits);
        Assert.True(rsaKey.HasPrivateKey);
    }

    [Fact]
    public void GenerateKey_ParametersTheTypeRefuses_ThrowsWithItsReason()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Assert.True(catalog.TryGet(SecretKeyTypes.Symmetric, out var descriptor));
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 64 };
        var reason = descriptor.ValidateGeneration(parameters);

        var exception = Assert.Throws<ArgumentException>(() =>
            descriptor.GenerateKey(new KeyMetadata(), parameters)
        );

        Assert.NotNull(reason);
        Assert.StartsWith(reason, exception.Message, StringComparison.Ordinal);
        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void GenerateKey_UnregisteredKeyType_Throws()
    {
        using var serviceProvider = CreateServiceProvider();
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256 };

        var exception = Assert.Throws<ArgumentException>(() =>
            catalog.GenerateKey("unknown", new KeyMetadata(), parameters)
        );

        Assert.Equal("keyType", exception.ParamName);
    }
}
