// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

public class PublicEccSecretKeyTests
{
    private static byte[] SignedData { get; } = "signed data"u8.ToArray();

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

    #region VerifyData Tests

    // See ADR-1702 decision 2.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrue()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreatePublicKey(ecdsa);
        var signature = ecdsa.SignData(SignedData, HashAlgorithmName.SHA256);

        var valid = key.VerifyData(SignedData, signature, HashAlgorithmName.SHA256);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenTheDataDiffers_ReturnsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreatePublicKey(ecdsa);
        var signature = ecdsa.SignData(SignedData, HashAlgorithmName.SHA256);

        var valid = key.VerifyData("other data"u8, signature, HashAlgorithmName.SHA256);

        Assert.False(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreatePublicKey(ecdsa);
        var signature = ecdsa.SignData(SignedData, HashAlgorithmName.SHA256);

        var first = key.VerifyData(SignedData, signature, HashAlgorithmName.SHA256);
        var second = key.VerifyData(SignedData, signature, HashAlgorithmName.SHA256);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    [Fact]
    public void VerifyData_WhenTheVerificationThrows_ReturnsTheVerifierToThePool()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreatePublicKey(ecdsa);
        var signature = ecdsa.SignData(SignedData, HashAlgorithmName.SHA256);
        Assert.Equal(0, key.Verifiers.RetainedCount);

        Assert.Throws<ArgumentNullException>(() => key.VerifyData(SignedData, signature, default));

        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    // See ADR-1702 decision 1.
    [Fact]
    public void VerifyData_WhenNotOverridden_ExportsTheKeyForEachCall()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = new CountingEccSecretKey(ecdsa);
        var signature = ecdsa.SignData(SignedData, HashAlgorithmName.SHA256);

        var first = key.VerifyData(SignedData, signature, HashAlgorithmName.SHA256);
        var second = key.VerifyData(SignedData, signature, HashAlgorithmName.SHA256);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(2, key.ExportCount);
    }

    #endregion

    #region Scaffolding

    private static PublicEccSecretKey CreatePublicKey(ECDsa ecdsa)
    {
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
        return new PublicEccSecretKey(
            new KeyMetadata { KeyId = "kid" },
            EccCurveSpecification.P256.CurveName,
            256,
            subjectPublicKeyInfo,
            certificateRawData: null
        );
    }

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
