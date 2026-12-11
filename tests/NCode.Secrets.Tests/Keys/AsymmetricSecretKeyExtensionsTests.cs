// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Keys;

// See ADR-1595 decision 4.
public class AsymmetricSecretKeyExtensionsTests : BaseTests
{
    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    [Fact]
    public void ComputeSubjectPublicKeyInfoHash_Sha256_HashesTheSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);
        var expected = SHA256.HashData(ecdsa.ExportSubjectPublicKeyInfo());

        var hash = key.ComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA256);

        Assert.Equal(expected, hash);
    }

    [Fact]
    public void ComputeSubjectPublicKeyInfoHash_PrivateAndPublicKey_AreTheSame()
    {
        using var rsa = RSA.Create(2048);
        var factory = CreateFactory();
        var privateKey = factory.CreateRsa(new KeyMetadata(), rsa);
        var publicKey = factory.CreateRsaPublicKey(new KeyMetadata(), rsa);

        var privateHash = privateKey.ComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA384);
        var publicHash = publicKey.ComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA384);

        Assert.Equal(privateHash, publicHash);
    }

    [Fact]
    public void HasSamePublicKey_PrivateKeyAndItsPublicHalf_IsTrue()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var privateKey = factory.CreateEcc(new KeyMetadata(), ecdsa);
        var publicKey = factory.CreateEccPublicKey(new KeyMetadata(), ecdsa);

        Assert.True(privateKey.HasSamePublicKey(publicKey));
    }

    [Fact]
    public void HasSamePublicKey_TwoKeys_IsFalse()
    {
        using var first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var firstKey = factory.CreateEcc(new KeyMetadata(), first);
        var secondKey = factory.CreateEcc(new KeyMetadata(), second);

        Assert.False(firstKey.HasSamePublicKey(secondKey));
    }

    [Fact]
    public void HasSamePublicKey_NullOther_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);

        Assert.Throws<ArgumentNullException>(() => key.HasSamePublicKey(null!));
    }
}
