// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006).
// See ADR-1605: a test of a combination runs where the platform supports it.
// The suppression spans the test class, which names [Experimental] post-quantum members throughout, and ends after it.
#pragma warning disable SYSLIB5006

public class PublicCompositeMlDsaSecretKeyTests
{
    // The size of the ML-DSA-65 public key of an MLDSA65-ECDSA-P256-SHA512 key, in bits.
    private const int MLDsa65KeySizeBits = 1952 * 8;

    private static byte[] SignedData { get; } = "signed data"u8.ToArray();

    #region VerifyData Tests

    // See ADR-1702 decision 2.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrue()
    {
        SkipUnlessSupported();
        using var compositeMLDsa = GenerateKey();
        var key = CreatePublicKey(compositeMLDsa);
        var signature = compositeMLDsa.SignData(SignedData);

        var valid = key.VerifyData(SignedData, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenTheContextDiffers_ReturnsFalse()
    {
        SkipUnlessSupported();
        using var compositeMLDsa = GenerateKey();
        var key = CreatePublicKey(compositeMLDsa);
        var signature = compositeMLDsa.SignData(SignedData, "context-a"u8.ToArray());

        var valid = key.VerifyData(SignedData, signature, "context-b"u8);

        Assert.False(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        SkipUnlessSupported();
        using var compositeMLDsa = GenerateKey();
        var key = CreatePublicKey(compositeMLDsa);
        var signature = compositeMLDsa.SignData(SignedData);

        var first = key.VerifyData(SignedData, signature);
        var second = key.VerifyData(SignedData, signature);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    [Fact]
    public void VerifyData_WhenTheVerificationThrows_ReturnsTheVerifierToThePool()
    {
        SkipUnlessSupported();
        using var compositeMLDsa = GenerateKey();
        var key = CreatePublicKey(compositeMLDsa);
        var signature = compositeMLDsa.SignData(SignedData);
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
        SkipUnlessSupported();
        using var compositeMLDsa = GenerateKey();
        var publicKey = compositeMLDsa.ExportCompositeMLDsaPublicKey();
        var key = new ExportRefusingCompositeMlDsaSecretKey(publicKey);
        var signature = compositeMLDsa.SignData(SignedData);

        var valid = key.VerifyData(SignedData, signature);

        Assert.True(valid);
    }

    #endregion

    #region Scaffolding

    private static void SkipUnlessSupported() =>
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

    private static CompositeMLDsa GenerateKey() =>
        CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

    private static PublicCompositeMlDsaSecretKey CreatePublicKey(CompositeMLDsa compositeMLDsa)
    {
        var publicKey = compositeMLDsa.ExportCompositeMLDsaPublicKey();
        return new PublicCompositeMlDsaSecretKey(
            new KeyMetadata { KeyId = "kid" },
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            MLDsa65KeySizeBits,
            publicKey,
            certificateRawData: null
        );
    }

    private sealed class ExportRefusingCompositeMlDsaSecretKey(ReadOnlyMemory<byte> publicKey)
        : CompositeMlDsaSecretKey(
            new KeyMetadata { KeyId = "kid" },
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            MLDsa65KeySizeBits,
            publicKey,
            certificateRawData: null
        )
    {
        public override bool HasPrivateKey => true;

        public override CompositeMLDsa ExportCompositeMLDsa() =>
            throw new InvalidOperationException("The test key doesn't export its private half.");
    }

    #endregion
}
#pragma warning restore SYSLIB5006
