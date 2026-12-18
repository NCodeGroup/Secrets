// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's SlhDsa type is [Experimental] (SYSLIB5006).
// See ADR-1597: a test of the algorithm runs where the platform supports it.
// The suppression spans the test class, which names [Experimental] post-quantum members throughout, and ends after it.
#pragma warning disable SYSLIB5006

public class PublicSlhDsaSecretKeyTests
{
    private static byte[] SignedData { get; } = "signed data"u8.ToArray();

    #region VerifyData Tests

    // See ADR-1702 decision 2.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrue()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
        var key = CreatePublicKey(slhDsa);
        var signature = slhDsa.SignData(SignedData);

        var valid = key.VerifyData(SignedData, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenTheContextDiffers_ReturnsFalse()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
        var key = CreatePublicKey(slhDsa);
        var signature = slhDsa.SignData(SignedData, "context-a"u8.ToArray());

        var valid = key.VerifyData(SignedData, signature, "context-b"u8);

        Assert.False(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
        var key = CreatePublicKey(slhDsa);
        var signature = slhDsa.SignData(SignedData);

        var first = key.VerifyData(SignedData, signature);
        var second = key.VerifyData(SignedData, signature);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    [Fact]
    public void VerifyData_WhenTheVerificationThrows_ReturnsTheVerifierToThePool()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
        var key = CreatePublicKey(slhDsa);
        var signature = slhDsa.SignData(SignedData);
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
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
        var publicKey = slhDsa.ExportSlhDsaPublicKey();
        var key = new ExportRefusingSlhDsaSecretKey(slhDsa.Algorithm, publicKey);
        var signature = slhDsa.SignData(SignedData);

        var valid = key.VerifyData(SignedData, signature);

        Assert.True(valid);
    }

    #endregion

    #region Scaffolding

    private static PublicSlhDsaSecretKey CreatePublicKey(SlhDsa slhDsa)
    {
        var publicKey = slhDsa.ExportSlhDsaPublicKey();
        return new PublicSlhDsaSecretKey(
            new KeyMetadata { KeyId = "kid" },
            slhDsa.Algorithm,
            publicKey,
            certificateRawData: null
        );
    }

    private sealed class ExportRefusingSlhDsaSecretKey(
        SlhDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey
    )
        : SlhDsaSecretKey(
            new KeyMetadata { KeyId = "kid" },
            algorithm,
            publicKey,
            certificateRawData: null
        )
    {
        public override bool HasPrivateKey => true;

        public override SlhDsa ExportSlhDsa() =>
            throw new InvalidOperationException("The test key doesn't export its private half.");
    }

    #endregion
}
#pragma warning restore SYSLIB5006
