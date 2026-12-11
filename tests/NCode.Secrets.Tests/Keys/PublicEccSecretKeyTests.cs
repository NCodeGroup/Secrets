// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

public class PublicEccSecretKeyTests
{
    #region HasPrivateKey Property Tests

    // See ADR-1595 decision 1.
    [Fact]
    public void HasPrivateKey_Always_IsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
        var key = new PublicEccSecretKey(
            new KeyMetadata { KeyId = "kid" },
            EccCurveSpecification.P256.CurveName,
            256,
            subjectPublicKeyInfo,
            certificateRawData: null
        );

        Assert.False(key.HasPrivateKey);
    }

    #endregion

    #region GetECCurve Tests

    [Fact]
    public void GetECCurve_WhenSameSizeAsP256_ReturnsActualCurve()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
        var key = new PublicEccSecretKey(
            new KeyMetadata { KeyId = "kid" },
            curveName: null,
            256,
            subjectPublicKeyInfo,
            certificateRawData: null
        );

        var curve = key.GetECCurve();

        Assert.True(
            EccCurveSpecification.IsSameNamedCurve(curve, ECCurve.NamedCurves.brainpoolP256r1)
        );
        Assert.False(EccCurveSpecification.IsSameNamedCurve(curve, ECCurve.NamedCurves.nistP256));
    }

    [Fact]
    public void GetECCurve_WhenCalledTwice_ExportsTheKeyOnce()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = new CountingEccSecretKey(ecdsa);

        var first = key.GetECCurve();
        var second = key.GetECCurve();

        Assert.Equal(1, key.ExportCount);
        Assert.True(EccCurveSpecification.IsSameNamedCurve(first, ECCurve.NamedCurves.nistP256));
        Assert.True(EccCurveSpecification.IsSameNamedCurve(second, ECCurve.NamedCurves.nistP256));
    }

    #endregion

    #region Scaffolding

    private sealed class CountingEccSecretKey(ECDsa ecdsa)
        : EccSecretKey(
            new KeyMetadata { KeyId = "kid" },
            EccCurveSpecification.P256.CurveName,
            256,
            certificateRawData: null
        )
    {
        public int ExportCount { get; private set; }

        public override bool HasPrivateKey => true;

        public override ECDsa ExportECDsa()
        {
            ExportCount++;
            return ECDsa.Create(ecdsa.ExportParameters(includePrivateParameters: true));
        }

        public override ECDiffieHellman ExportECDiffieHellman() =>
            throw new NotSupportedException();
    }

    #endregion
}
