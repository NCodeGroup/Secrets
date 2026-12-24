// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

public class AsymmetricSecretKeyTests : BaseTests
{
    #region ExportSubjectPublicKeyInfo Tests

    [Fact]
    public void ExportSubjectPublicKeyInfo_Always_ReturnsTheSubjectPublicKeyInfoOfTheKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);

        var subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();

        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfo(), subjectPublicKeyInfo);
    }

    [Fact]
    public void ExportSubjectPublicKeyInfo_Always_MatchesThePem()
    {
        using var rsa = RSA.Create(2048);
        var key = CreateFactory().CreateRsaPublicKey(new KeyMetadata(), rsa);

        var subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();

        var expected = PublicKeyPem.ReadSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfoPem());
        Assert.Equal(expected, subjectPublicKeyInfo);
    }

    #endregion

    #region TryExportSubjectPublicKeyInfo Tests

    [Fact]
    public void TryExportSubjectPublicKeyInfo_WhenTheDestinationIsLargeEnough_WritesTheSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);
        var expected = ecdsa.ExportSubjectPublicKeyInfo();
        var destination = new byte[expected.Length + 16];

        var exported = key.TryExportSubjectPublicKeyInfo(destination, out var bytesWritten);

        Assert.True(exported);
        Assert.Equal(expected.Length, bytesWritten);
        Assert.Equal(expected, destination[..bytesWritten]);
    }

    [Fact]
    public void TryExportSubjectPublicKeyInfo_WhenTheDestinationIsTooSmall_ReturnsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);
        var destination = new byte[ecdsa.ExportSubjectPublicKeyInfo().Length - 1];

        var exported = key.TryExportSubjectPublicKeyInfo(destination, out var bytesWritten);

        Assert.False(exported);
        Assert.Equal(0, bytesWritten);
    }

    #endregion

    #region Scaffolding

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    #endregion
}
