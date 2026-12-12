// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006).
// See ADR-1605: a test of a combination runs where the platform supports it.
// The suppression spans the test class, which names [Experimental] post-quantum members throughout, and ends after it.
#pragma warning disable SYSLIB5006

public sealed class CompositeMlDsaSecretKeyTests : IAsyncDisposable
{
    // The raw public key of an MLDSA65-ECDSA-P256-SHA512 key, which is the 1952-byte ML-DSA-65 public key followed by a
    // 65-byte P-256 point.
    private static byte[] RawPublicKey { get; } = [1, .. new byte[1952 + 65 - 1]];

    // The size of the ML-DSA-65 public key, in bits.
    private const int KeySizeBits = 1952 * 8;

    private ServiceProvider ServiceProvider { get; }

    public CompositeMlDsaSecretKeyTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    public async ValueTask DisposeAsync()
    {
        await ServiceProvider.DisposeAsync();
    }

    private static PublicCompositeMlDsaSecretKey CreatePublicKey() =>
        new(
            new KeyMetadata(),
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            KeySizeBits,
            RawPublicKey,
            null
        );

    private static PublicCompositeMlDsaSecretKey CreatePublicKey(CompositeMLDsa compositeMLDsa) =>
        new(
            new KeyMetadata(),
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            KeySizeBits,
            compositeMLDsa.ExportCompositeMLDsaPublicKey(),
            null
        );

    private DefaultCompositeMlDsaSecretKey CreatePrivateKey(ReadOnlySpan<byte> pkcs8)
    {
        var protector = ServiceProvider.GetRequiredService<ISecretKeyMaterialProtector>();
        return new DefaultCompositeMlDsaSecretKey(
            protector,
            new KeyMetadata(),
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            KeySizeBits,
            protector.Protect(pkcs8),
            RawPublicKey,
            null
        );
    }

    private DefaultCompositeMlDsaSecretKey CreatePrivateKey() => CreatePrivateKey([1, 2, 3]);

    #region HasPrivateKey Property Tests

    [Fact]
    public void HasPrivateKey_OfADefaultKey_IsTrue()
    {
        Assert.True(CreatePrivateKey().HasPrivateKey);
    }

    [Fact]
    public void HasPrivateKey_OfAPublicKey_IsFalse()
    {
        Assert.False(CreatePublicKey().HasPrivateKey);
    }

    #endregion

    #region KeyType Property Tests

    [Fact]
    public void KeyType_OfADefaultKey_IsCompositeMlDsa()
    {
        Assert.Equal(SecretKeyTypes.CompositeMlDsa, CreatePrivateKey().KeyType);
    }

    [Fact]
    public void KeyType_OfAPublicKey_IsCompositeMlDsa()
    {
        Assert.Equal(SecretKeyTypes.CompositeMlDsa, CreatePublicKey().KeyType);
    }

    #endregion

    #region KeySizeBits Property Tests

    [Fact]
    public void KeySizeBits_OfAPublicKey_IsTheSizeGiven()
    {
        Assert.Equal(15616, CreatePublicKey().KeySizeBits);
    }

    #endregion

    #region AlgorithmName Property Tests

    [Fact]
    public void AlgorithmName_OfAPublicKey_IsTheCombinationName()
    {
        Assert.Equal("MLDSA65-ECDSA-P256-SHA512", CreatePublicKey().AlgorithmName);
    }

    #endregion

    #region ExportPublicKey Tests

    [Fact]
    public void ExportPublicKey_OfAPublicKey_WritesTheRawPublicKey()
    {
        var writer = new ArrayBufferWriter<byte>();

        CreatePublicKey().ExportPublicKey(ref writer);

        Assert.Equal(RawPublicKey, writer.WrittenSpan.ToArray());
    }

    #endregion

    #region ExportCompositeMLDsa Tests

    [Fact]
    public void ExportCompositeMLDsa_OfADefaultKey_SignsWhatThePublicHalfVerifies()
    {
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        using var publicHalf = CompositeMLDsa.ImportSubjectPublicKeyInfo(
            generated.ExportSubjectPublicKeyInfo()
        );
        var key = CreatePrivateKey(generated.ExportPkcs8PrivateKey());
        byte[] data = [1, 2, 3, 4, 5];

        using var exported = key.ExportCompositeMLDsa();
        var signature = exported.SignData(data);

        Assert.True(publicHalf.VerifyData(data, signature));
    }

    [Fact]
    public void ExportCompositeMLDsa_OfAPublicKey_VerifiesWhatThePrivateHalfSigns()
    {
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        var key = CreatePublicKey(generated);
        byte[] data = [1, 2, 3, 4, 5];
        var signature = generated.SignData(data);

        using var exported = key.ExportCompositeMLDsa();

        Assert.True(exported.VerifyData(data, signature));
    }

    #endregion

    #region ExportSubjectPublicKeyInfo Tests

    [Fact]
    public void ExportSubjectPublicKeyInfo_OfAPublicKey_IsTheKeysSubjectPublicKeyInfo()
    {
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        var key = CreatePublicKey(generated);
        var writer = new ArrayBufferWriter<byte>();

        key.ExportSubjectPublicKeyInfo(ref writer);

        Assert.Equal(generated.ExportSubjectPublicKeyInfo(), writer.WrittenSpan.ToArray());
    }

    #endregion
}
#pragma warning restore SYSLIB5006
