// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

// See ADR-1595 decision 4.
public class AsymmetricSecretKeyExtensionsTests : BaseTests
{
    #region TryComputeSubjectPublicKeyInfoHash Tests

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenSha256_WritesTheHashOfTheSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var key = factory.CreateEcc(new KeyMetadata(), ecdsa);
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
        var expected = SHA256.HashData(subjectPublicKeyInfo);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];

        var written = key.TryComputeSubjectPublicKeyInfoHash(
            HashAlgorithmName.SHA256,
            hash,
            out var bytesWritten
        );

        Assert.True(written);
        Assert.Equal(SHA256.HashSizeInBytes, bytesWritten);
        var actual = hash.ToArray();
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenPrivateKeyAndItsPublicHalf_WritesTheSameHash()
    {
        using var rsa = RSA.Create(2048);
        var factory = CreateFactory();
        var privateKey = factory.CreateRsa(new KeyMetadata(), rsa);
        var publicKey = factory.CreateRsaPublicKey(new KeyMetadata(), rsa);
        var privateHash = new byte[SHA384.HashSizeInBytes];
        var publicHash = new byte[SHA384.HashSizeInBytes];

        privateKey.TryComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA384, privateHash, out _);
        publicKey.TryComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA384, publicHash, out _);

        Assert.Equal(privateHash, publicHash);
    }

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenDestinationIsTooSmall_ReturnsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var key = factory.CreateEccPublicKey(new KeyMetadata(), ecdsa);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes - 1];

        var written = key.TryComputeSubjectPublicKeyInfoHash(
            HashAlgorithmName.SHA256,
            hash,
            out var bytesWritten
        );

        Assert.False(written);
        Assert.Equal(0, bytesWritten);
    }

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenKeyIsNull_Throws()
    {
        AsymmetricSecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            key.TryComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA256, [], out _)
        );

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    #region HasSamePublicKey Tests

    [Fact]
    public void HasSamePublicKey_WhenPrivateKeyAndItsPublicHalf_ReturnsTrue()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var privateKey = factory.CreateEcc(new KeyMetadata(), ecdsa);
        var publicKey = factory.CreateEccPublicKey(new KeyMetadata(), ecdsa);

        var same = privateKey.HasSamePublicKey(publicKey);

        Assert.True(same);
    }

    [Fact]
    public void HasSamePublicKey_WhenKeysDiffer_ReturnsFalse()
    {
        using var first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var firstKey = factory.CreateEcc(new KeyMetadata(), first);
        var secondKey = factory.CreateEcc(new KeyMetadata(), second);

        var same = firstKey.HasSamePublicKey(secondKey);

        Assert.False(same);
    }

    [Fact]
    public void HasSamePublicKey_WhenKeyIsNull_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var other = factory.CreateEccPublicKey(new KeyMetadata(), ecdsa);
        AsymmetricSecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => key.HasSamePublicKey(other));

        Assert.Equal("secretKey", exception.ParamName);
    }

    [Fact]
    public void HasSamePublicKey_WhenOtherIsNull_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var key = factory.CreateEcc(new KeyMetadata(), ecdsa);

        var exception = Assert.Throws<ArgumentNullException>(() => key.HasSamePublicKey(null!));

        Assert.Equal("other", exception.ParamName);
    }

    #endregion

    #region Scaffolding

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    #endregion
}
