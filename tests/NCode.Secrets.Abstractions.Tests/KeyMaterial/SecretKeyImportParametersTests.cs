// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

public sealed class SecretKeyImportParametersTests
{
    #region FromSubjectPublicKeyInfo Tests

    [Fact]
    public void FromSubjectPublicKeyInfo_Always_IsAPublicKeyPem()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();

        var parameters = SecretKeyImportParameters.FromSubjectPublicKeyInfo(subjectPublicKeyInfo);

        Assert.Equal(SecretKeyImportFormats.Pem, parameters.Format);
        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfoPem(), parameters.KeyMaterial);
    }

    [Fact]
    public void FromSubjectPublicKeyInfo_Always_ReadsBackToTheSameSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();

        var parameters = SecretKeyImportParameters.FromSubjectPublicKeyInfo(subjectPublicKeyInfo);
        var read = PublicKeyPem.ReadSubjectPublicKeyInfo(parameters.KeyMaterial);

        Assert.Equal(subjectPublicKeyInfo, read);
    }

    #endregion
}
