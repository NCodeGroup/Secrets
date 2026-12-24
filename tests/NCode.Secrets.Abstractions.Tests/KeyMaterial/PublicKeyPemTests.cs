// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

public sealed class PublicKeyPemTests
{
    #region ReadSubjectPublicKeyInfo Tests

    [Fact]
    public void ReadSubjectPublicKeyInfo_WhenThePemIsAPublicKey_ReturnsItsSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var subjectPublicKeyInfo = PublicKeyPem.ReadSubjectPublicKeyInfo(pem);

        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfo(), subjectPublicKeyInfo);
    }

    [Fact]
    public void ReadSubjectPublicKeyInfo_WhenThePemIsMalformed_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            PublicKeyPem.ReadSubjectPublicKeyInfo("not a PEM document")
        );

        Assert.Equal("pem", exception.ParamName);
        Assert.StartsWith("The supplied PEM material is malformed.", exception.Message);
    }

    [Fact]
    public void ReadSubjectPublicKeyInfo_WhenTheLabelIsNotPublicKey_ThrowsArgumentException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            PublicKeyPem.ReadSubjectPublicKeyInfo(pem)
        );

        Assert.Equal("pem", exception.ParamName);
        Assert.StartsWith(
            "Only 'PUBLIC KEY' PEM material may be imported; got 'PRIVATE KEY'.",
            exception.Message
        );
    }

    [Fact]
    public void ReadSubjectPublicKeyInfo_WhenThePemIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            PublicKeyPem.ReadSubjectPublicKeyInfo(null!)
        );

        Assert.Equal("pem", exception.ParamName);
    }

    #endregion

    #region Label Tests

    [Fact]
    public void Label_Always_IsPublicKey()
    {
        Assert.Equal("PUBLIC KEY", PublicKeyPem.Label);
    }

    #endregion
}
