// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyTypes;

// See ADR-1595 decision 5.
public class SecretKeyGenerationExtensionsTests : BaseTests
{
    #region GenerateKey Tests

    [Fact]
    public void GenerateKey_WhenSymmetric_ReturnsAKeyOfTheRequestedSize()
    {
        using var serviceProvider = CreateServiceProvider();
        var descriptor = GetDescriptor(serviceProvider, SecretKeyTypes.Symmetric);
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256 };

        var key = descriptor.GenerateKey(new KeyMetadata { KeyId = "sym" }, parameters);

        var symmetricKey = Assert.IsAssignableFrom<SymmetricSecretKey>(key);
        Assert.Equal(256, symmetricKey.KeySizeBits);
        Assert.Equal("sym", symmetricKey.KeyId);
    }

    [Fact]
    public void GenerateKey_WhenEcc_ReturnsAKeyOnTheRequestedCurveThatHoldsItsPrivateKey()
    {
        using var serviceProvider = CreateServiceProvider();
        var descriptor = GetDescriptor(serviceProvider, SecretKeyTypes.Ecc);
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 384, Curve = "P-384" };

        var key = descriptor.GenerateKey(new KeyMetadata(), parameters);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        Assert.Equal("P-384", eccKey.CurveName);
        Assert.True(eccKey.HasPrivateKey);
    }

    [Fact]
    public void GenerateKey_WhenRsa_ReturnsAKeyThatHoldsItsPrivateKey()
    {
        using var serviceProvider = CreateServiceProvider();
        var descriptor = GetDescriptor(serviceProvider, SecretKeyTypes.Rsa);
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 2048 };

        var key = descriptor.GenerateKey(new KeyMetadata(), parameters);

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(key);
        Assert.Equal(2048, rsaKey.KeySizeBits);
        Assert.True(rsaKey.HasPrivateKey);
    }

    [Fact]
    public void GenerateKey_WhenTheTypeRefusesTheParameters_ThrowsWithItsReason()
    {
        using var serviceProvider = CreateServiceProvider();
        var descriptor = GetDescriptor(serviceProvider, SecretKeyTypes.Symmetric);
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
    public void GenerateKey_WhenDescriptorIsNull_Throws()
    {
        ISecretKeyTypeDescriptor descriptor = null!;
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256 };

        var exception = Assert.Throws<ArgumentNullException>(() =>
            descriptor.GenerateKey(new KeyMetadata(), parameters)
        );

        Assert.Equal("descriptor", exception.ParamName);
    }

    [Fact]
    public void GenerateKey_WhenParametersAreNull_Throws()
    {
        using var serviceProvider = CreateServiceProvider();
        var descriptor = GetDescriptor(serviceProvider, SecretKeyTypes.Symmetric);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            descriptor.GenerateKey(new KeyMetadata(), null!)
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

    private static ISecretKeyTypeDescriptor GetDescriptor(
        ServiceProvider serviceProvider,
        string keyType
    )
    {
        var catalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var found = catalog.TryGet(keyType, out var descriptor);
        Assert.True(found);
        Assert.NotNull(descriptor);
        return descriptor;
    }

    #endregion
}
