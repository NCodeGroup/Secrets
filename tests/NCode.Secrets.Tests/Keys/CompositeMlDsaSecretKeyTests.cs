// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.Tests.KeyTypes;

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

    public static TheoryData<string> CombinationNames =>
        CompositeMlDsaAlgorithmsTests.CombinationNames;

    private ServiceProvider ServiceProvider { get; }
    private ISecretKeyTypeDescriptor Descriptor { get; }

    public CompositeMlDsaSecretKeyTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Descriptor = catalog.TryGet(SecretKeyTypes.CompositeMlDsa, out var descriptor)
            ? descriptor
            : throw new InvalidOperationException();
    }

    private static CompositeMLDsaAlgorithm GetAlgorithm(string name) =>
        CompositeMlDsaAlgorithms.TryGetByName(name, out var algorithm)
            ? algorithm
            : throw new ArgumentOutOfRangeException(nameof(name));

    private static void SkipUnlessSupported(CompositeMLDsaAlgorithm algorithm) =>
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

    private static void SkipWhenSupported(CompositeMLDsaAlgorithm algorithm) =>
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );

    private static SecretKeyGenerationParameters CreateGenerationParameters(string name) =>
        new()
        {
            KeySizeBits = CompositeMlDsaAlgorithms.GetKeySizeBits(GetAlgorithm(name)),
            Curve = name,
        };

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

    #region GenerateKey Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void GenerateKey_WithACombination_CreatesAKeyOfThatCombination(string name)
    {
        SkipUnlessSupported(GetAlgorithm(name));

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = CreateGenerationParameters(name);

        var key = catalog.GenerateKey(SecretKeyTypes.CompositeMlDsa, new KeyMetadata(), parameters);

        var compositeKey = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(key);
        Assert.True(compositeKey.HasPrivateKey);
        Assert.Equal(name, compositeKey.AlgorithmName);
        Assert.Equal(parameters.KeySizeBits, compositeKey.KeySizeBits);
    }

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void GenerateKey_WhereThePlatformLacksTheCombination_Throws(string name)
    {
        SkipWhenSupported(GetAlgorithm(name));

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = CreateGenerationParameters(name);

        Assert.Throws<PlatformNotSupportedException>(() =>
            catalog.GenerateKey(SecretKeyTypes.CompositeMlDsa, new KeyMetadata(), parameters)
        );
    }

    #endregion

    #region GenerateKeyMaterial Tests

    [Fact]
    public void GenerateKeyMaterial_WithInvalidParameters_Throws()
    {
        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 1 };
        var expected = Descriptor.ValidateGeneration(parameters);

        var exception = Assert.Throws<ArgumentException>(() =>
            Descriptor.GenerateKeyMaterial(parameters, ref keyWriter)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.NotNull(expected);
        Assert.StartsWith(expected, exception.Message);
    }

    [Fact]
    public void GenerateKeyMaterial_WithACombination_ReturnsThePublicKeyOfTheWrittenPkcs8()
    {
        const string name = "MLDSA65-ECDSA-P256-SHA512";
        SkipUnlessSupported(GetAlgorithm(name));

        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = CreateGenerationParameters(name);

        using var material = Descriptor.GenerateKeyMaterial(parameters, ref keyWriter);

        using var written = CompositeMLDsa.ImportPkcs8PrivateKey(keyWriter.WrittenSpan);
        Assert.Equal(SecretEncodings.Pkcs8, material.SecretEncoding);
        Assert.Equal(parameters.KeySizeBits, material.KeySizeBits);
        Assert.NotNull(material.PublicKey);
        Assert.Equal(
            written.ExportSubjectPublicKeyInfo(),
            BinaryTextEncoding.DecodeToArray(material.PublicKey, BinaryTextFormat.Base64UrlStrict)
        );
    }

    #endregion

    #region ValidateGeneration Tests

    [Theory]
    [InlineData(15616, "MLDSA65-ECDSA-P256-SHA512", null)]
    [InlineData(20736, "MLDSA87-Ed448-SHAKE256", null)]
    [InlineData(
        10496,
        "MLDSA65-ECDSA-P256-SHA512",
        "The composite ML-DSA key size '10496' bits is invalid for the combination 'MLDSA65-ECDSA-P256-SHA512', whose keys are 15616 bits."
    )]
    [InlineData(
        15616,
        "MLDSA65-ECDSA-P256-SHA256",
        "The composite ML-DSA combination 'MLDSA65-ECDSA-P256-SHA256' is not supported; expected a combination of RFC 10073, such as 'MLDSA65-ECDSA-P256-SHA512'."
    )]
    [InlineData(
        15616,
        null,
        "The composite ML-DSA key size '15616' bits does not select a combination; name the combination, such as 'MLDSA65-ECDSA-P256-SHA512'."
    )]
    public void ValidateGeneration_WithTheParameters_ReturnsTheReasonOrNull(
        int keySizeBits,
        string? curve,
        string? expected
    )
    {
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = keySizeBits,
            Curve = curve,
        };

        Assert.Equal(expected, Descriptor.ValidateGeneration(parameters));
    }

    #endregion

    #region Descriptor Property Tests

    [Fact]
    public void KeyClrType_OfTheDescriptor_IsCompositeMlDsaSecretKey()
    {
        Assert.Equal(typeof(CompositeMlDsaSecretKey), Descriptor.KeyClrType);
    }

    [Fact]
    public void IsAsymmetric_OfTheDescriptor_IsTrue()
    {
        Assert.True(Descriptor.IsAsymmetric);
    }

    [Fact]
    public void SupportsPublicKeyExport_OfTheDescriptor_IsTrue()
    {
        Assert.True(Descriptor.SupportsPublicKeyExport);
    }

    [Fact]
    public void PublicKeyImportFormats_OfTheDescriptor_IsPem()
    {
        Assert.Equal([SecretKeyImportFormats.Pem], Descriptor.PublicKeyImportFormats);
    }

    #endregion
}
#pragma warning restore SYSLIB5006
