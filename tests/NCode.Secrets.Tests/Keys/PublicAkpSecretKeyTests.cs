// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Keys;

public class PublicAkpSecretKeyTests
{
    private static byte[] SignedData { get; } = "signed data"u8.ToArray();

    #region HasPrivateKey Property Tests

    [Fact]
    public void HasPrivateKey_Always_IsFalse()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreatePublicKey(mlDsa);

        Assert.False(key.HasPrivateKey);
    }

    #endregion

    #region VerifyData Tests

    // See ADR-1702 decision 2.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrue()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreatePublicKey(mlDsa);
        var signature = mlDsa.SignData(SignedData);

        var valid = key.VerifyData(SignedData, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenTheContextDiffers_ReturnsFalse()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreatePublicKey(mlDsa);
        var signature = mlDsa.SignData(SignedData, "context-a"u8.ToArray());

        var valid = key.VerifyData(SignedData, signature, "context-b"u8);

        Assert.False(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreatePublicKey(mlDsa);
        var signature = mlDsa.SignData(SignedData);

        var first = key.VerifyData(SignedData, signature);
        var second = key.VerifyData(SignedData, signature);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    [Fact]
    public void VerifyData_WhenTheVerificationThrows_ReturnsTheVerifierToThePool()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreatePublicKey(mlDsa);
        var signature = mlDsa.SignData(SignedData);
        var tooLongContext = new byte[256];
        Assert.Equal(0, key.Verifiers.RetainedCount);

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            key.VerifyData(SignedData, signature, tooLongContext)
        );

        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    // See ADR-1702 decision 1.
    [Fact]
    public void VerifyData_WhenNotOverridden_VerifiesWithoutExportingTheKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var publicKey = mlDsa.ExportMLDsaPublicKey();
        var key = new ExportRefusingAkpSecretKey(mlDsa.Algorithm, publicKey);
        var signature = mlDsa.SignData(SignedData);

        var valid = key.VerifyData(SignedData, signature);

        Assert.True(valid);
    }

    #endregion

    #region Scaffolding

    private static PublicAkpSecretKey CreatePublicKey(MLDsa mlDsa)
    {
        var publicKey = mlDsa.ExportMLDsaPublicKey();
        return new PublicAkpSecretKey(
            new KeyMetadata { KeyId = "kid" },
            mlDsa.Algorithm,
            publicKey,
            certificateRawData: null
        );
    }

    private sealed class ExportRefusingAkpSecretKey(
        MLDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey
    )
        : AkpSecretKey(
            new KeyMetadata { KeyId = "kid" },
            algorithm,
            publicKey,
            certificateRawData: null
        )
    {
        public override bool HasPrivateKey => true;

        public override MLDsa ExportMLDsa() =>
            throw new InvalidOperationException("The test key doesn't export its private half.");
    }

    #endregion
}
