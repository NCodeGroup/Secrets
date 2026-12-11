// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Keys;

// See ADR-1595 decision 1.
public class HasPrivateKeyTests : BaseTests
{
    private static RemoteSigningAlgorithm RsaRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "PS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PSS_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    private static RemoteSigningAlgorithm EccRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ES256",
            SecretType = "ecc",
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    private RemoteKeyBinding CreateBinding(RemoteKeyAlgorithm row) =>
        new()
        {
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            Algorithm = row,
        };

    [Fact]
    public void HasPrivateKey_RsaKeyWithPrivateKey_IsTrue()
    {
        using var rsa = RSA.Create(2048);

        var key = CreateFactory().CreateRsa(new KeyMetadata(), rsa);

        Assert.True(key.HasPrivateKey);
    }

    [Fact]
    public void HasPrivateKey_RsaPublicKey_IsFalse()
    {
        using var rsa = RSA.Create(2048);

        var key = CreateFactory().CreateRsaPublicKey(new KeyMetadata(), rsa);

        Assert.False(key.HasPrivateKey);
    }

    [Fact]
    public void HasPrivateKey_EccKeyWithPrivateKey_IsTrue()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);

        Assert.True(key.HasPrivateKey);
    }

    [Fact]
    public void HasPrivateKey_EccPublicKey_IsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var key = CreateFactory().CreateEccPublicKey(new KeyMetadata(), ecdsa);

        Assert.False(key.HasPrivateKey);
    }

    [Fact]
    public void HasPrivateKey_RemoteRsaKey_IsFalse()
    {
        using var rsa = RSA.Create(2048);
        var binding = CreateBinding(RsaRow);

        var key = new RemoteRsaSecretKey(
            new KeyMetadata(),
            2048,
            rsa.ExportSubjectPublicKeyInfo(),
            binding
        );

        Assert.False(key.HasPrivateKey);
    }

    [Fact]
    public void HasPrivateKey_RemoteEccKey_IsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var binding = CreateBinding(EccRow);

        var key = new RemoteEccSecretKey(
            new KeyMetadata(),
            "P-256",
            256,
            ecdsa.ExportSubjectPublicKeyInfo(),
            binding
        );

        Assert.False(key.HasPrivateKey);
    }
}
