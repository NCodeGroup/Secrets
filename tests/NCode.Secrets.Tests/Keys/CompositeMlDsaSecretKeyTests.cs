// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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

    public static TheoryData<string, string, int> EdDsaCombinations =>
        new()
        {
            { "MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39", 32 },
            { "MLDSA65-Ed25519-SHA512", "1.3.6.1.5.5.7.6.48", 32 },
            { "MLDSA87-Ed448-SHAKE256", "1.3.6.1.5.5.7.6.51", 57 },
        };

    // A self-signed certificate of a P-256 key: the factory keeps the certificate it is given without matching it to
    // the key, so any certificate shows that the key carries it.
    private static X509Certificate2 CreateCertificate()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero)
        );
    }

    private ServiceProvider ServiceProvider { get; }
    private ISecretKeyFactory Factory { get; }
    private ISecretKeyTypeDescriptor Descriptor { get; }

    public CompositeMlDsaSecretKeyTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        Factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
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

    private ImportedSecretKeyMaterial Import(string format, string keyMaterial)
    {
        var writer = new ArrayBufferWriter<byte>();
        return Descriptor.ImportPublicKeyMaterial(
            new SecretKeyImportParameters { Format = format, KeyMaterial = keyMaterial },
            ref writer
        );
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

    #region CompositeMlDsaSecretKey ExportPublicKey Tests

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

    #region DeserializeKeyMaterial Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void DeserializeKeyMaterial_WithPkcs8_ReturnsAKeyOfTheCombinationWithAPrivateKey(
        string name
    )
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);
        var pkcs8 = generated.ExportPkcs8PrivateKey();

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            pkcs8
        );

        var compositeKey = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(key);
        Assert.IsType<DefaultCompositeMlDsaSecretKey>(compositeKey);
        Assert.True(compositeKey.HasPrivateKey);
        Assert.Equal(name, compositeKey.AlgorithmName);
        Assert.Equal(CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm), compositeKey.KeySizeBits);
        using var exported = compositeKey.ExportCompositeMLDsa();
        Assert.Equal(pkcs8, exported.ExportPkcs8PrivateKey());
    }

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void DeserializeKeyMaterial_WithSpki_ReturnsAKeyOfTheCombinationWithNoPrivateKey(
        string name
    )
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);
        var spki = generated.ExportSubjectPublicKeyInfo();

        var key = Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Spki, spki);

        var compositeKey = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(key);
        Assert.IsType<PublicCompositeMlDsaSecretKey>(compositeKey);
        Assert.False(compositeKey.HasPrivateKey);
        Assert.Equal(name, compositeKey.AlgorithmName);
        Assert.Equal(CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm), compositeKey.KeySizeBits);
        var writer = new ArrayBufferWriter<byte>();
        compositeKey.ExportPublicKey(ref writer);
        Assert.Equal(generated.ExportCompositeMLDsaPublicKey(), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_WhereThePlatformLacksTheCombination_Throws()
    {
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            32
        );

        Assert.Throws<PlatformNotSupportedException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Pkcs8, pkcs8)
        );
    }

    [Fact]
    public void DeserializeKeyMaterial_WithSpki_WhereThePlatformLacksTheCombination_Throws()
    {
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519);

        var spki = CompositeMlDsaTestMaterial.CreateSubjectPublicKeyInfo(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            new byte[1312 + 32]
        );

        Assert.Throws<PlatformNotSupportedException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Spki, spki)
        );
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8OfABrainpoolCombinationThePlatformLacks_Throws()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();
        // The BCL imports this key although the platform lacks its combination, so the refusal below is the key
        // model's.
        using var imported = CompositeMLDsa.ImportPkcs8PrivateKey(pkcs8);
        Assert.Equal(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1, imported.Algorithm);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Pkcs8, pkcs8)
        );
    }

    [Fact]
    public void DeserializeKeyMaterial_WithAnUnsupportedEncoding_Throws()
    {
        var exception = Assert.Throws<InvalidOperationException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.SymmetricRaw, [1])
        );

        Assert.Equal(
            $"The '{SecretEncodings.SymmetricRaw}' encoding is not supported for a composite ML-DSA secret.",
            exception.Message
        );
    }

    #endregion

    #region ExportPublicKey Tests

    [Fact]
    public void ExportPublicKey_WithACompositeKey_ReturnsItsSubjectPublicKeyInfo()
    {
        SkipUnlessSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            generated.ExportPkcs8PrivateKey()
        );

        var exported = Descriptor.ExportPublicKey(key);

        Assert.NotNull(exported);
        Assert.Equal(
            generated.ExportSubjectPublicKeyInfo(),
            exported.SubjectPublicKeyInfo.ToArray()
        );
        Assert.Equal(generated.ExportSubjectPublicKeyInfoPem(), exported.Pem);
    }

    [Fact]
    public void ExportPublicKey_WithAnotherKeyType_ReturnsNull()
    {
        var factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var symmetricKey = factory.CreateSymmetric(new KeyMetadata(), [1, 2, 3, 4]);

        Assert.Null(Descriptor.ExportPublicKey(symmetricKey));
    }

    #endregion

    #region ImportPublicKeyMaterial Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void ImportPublicKeyMaterial_WithAPublicKeyPem_Imports(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);

        var imported = Import(
            SecretKeyImportFormats.Pem,
            generated.ExportSubjectPublicKeyInfoPem()
        );

        Assert.Equal(CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm), imported.KeySizeBits);
        Assert.Equal(SecretEncodings.Spki, imported.SecretEncoding);
    }

    [Fact]
    public void ImportPublicKeyMaterial_WhereThePlatformLacksTheCombination_Throws()
    {
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519);

        var spki = CompositeMlDsaTestMaterial.CreateSubjectPublicKeyInfo(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            new byte[1312 + 32]
        );
        var pem = PemEncoding.WriteString("PUBLIC KEY", spki);

        Assert.Throws<PlatformNotSupportedException>(() => Import(SecretKeyImportFormats.Pem, pem));
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithAnUnsupportedFormat_Throws()
    {
        var privateKeyPem = PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3, 4]);

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Certificate, privateKeyPem)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains(
            $"The import format '{SecretKeyImportFormats.Certificate}' is not supported for composite ML-DSA keys.",
            exception.Message
        );
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithTextThatIsNotPem_Throws()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, "not PEM")
        );

        Assert.Contains("The supplied PEM material is malformed.", exception.Message);
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithAPrivateKeyPem_Throws()
    {
        var privateKeyPem = PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3, 4]);

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, privateKeyPem)
        );

        Assert.Contains(
            "Only 'PUBLIC KEY' PEM material may be imported for composite ML-DSA keys; got 'PRIVATE KEY'.",
            exception.Message
        );
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithThePublicKeyPemOfAnotherAlgorithm_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, pem)
        );

        Assert.Equal(
            "The supplied PEM is not a supported composite ML-DSA public key.",
            exception.Message
        );
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    #endregion

    #region CreateCompositeMlDsa Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsa_WithAPrivateKey_RoundTripsTheKey(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);
        byte[] data = [1, 2, 3, 4, 5];

        var key = Factory.CreateCompositeMlDsa(new KeyMetadata(), generated);

        Assert.True(key.HasPrivateKey);
        Assert.Equal(SecretKeyTypes.CompositeMlDsa, key.KeyType);
        Assert.Equal(name, key.AlgorithmName);
        Assert.Equal(CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm), key.KeySizeBits);
        using var exported = key.ExportCompositeMLDsa();
        Assert.Equal(generated.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
        var signature = exported.SignData(data);
        Assert.True(generated.VerifyData(data, signature));
    }

    [Fact]
    public void CreateCompositeMlDsa_WithAKeyWithNoPrivateKey_Throws()
    {
        SkipUnlessSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        using var publicOnly = CompositeMLDsa.ImportSubjectPublicKeyInfo(
            generated.ExportSubjectPublicKeyInfo()
        );

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateCompositeMlDsa(new KeyMetadata(), publicOnly)
        );
    }

    [Fact]
    public void CreateCompositeMlDsa_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateCompositeMlDsa(new KeyMetadata(), null!)
        );

        Assert.Equal("key", exception.ParamName);
    }

    [Fact]
    public void CreateCompositeMlDsa_WithACertificate_CreatesAKeyThatCarriesIt()
    {
        SkipUnlessSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        using var certificate = CreateCertificate();

        var key = Factory.CreateCompositeMlDsa(new KeyMetadata(), generated, certificate);

        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
    }

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsa_WhereThePlatformLacksTheCombination_Throws(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipWhenSupported(algorithm);

        using var compositeMLDsa = new Pkcs8OnlyCompositeMLDsa(algorithm, [0]);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsa(new KeyMetadata(), compositeMLDsa)
        );
    }

    #endregion

    #region CreateCompositeMlDsaPublicKey Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsaPublicKey_WithAKey_CreatesAKeyWithItsPublicKey(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);

        var key = Factory.CreateCompositeMlDsaPublicKey(new KeyMetadata(), generated);

        Assert.False(key.HasPrivateKey);
        Assert.Equal(name, key.AlgorithmName);
        Assert.Equal(CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm), key.KeySizeBits);
        var rawPublicKey = new ArrayBufferWriter<byte>();
        key.ExportPublicKey(ref rawPublicKey);
        Assert.Equal(generated.ExportCompositeMLDsaPublicKey(), rawPublicKey.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateCompositeMlDsaPublicKey_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateCompositeMlDsaPublicKey(new KeyMetadata(), null!)
        );

        Assert.Equal("publicKey", exception.ParamName);
    }

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsaPublicKey_WhereThePlatformLacksTheCombination_Throws(
        string name
    )
    {
        var algorithm = GetAlgorithm(name);
        SkipWhenSupported(algorithm);

        using var compositeMLDsa = new Pkcs8OnlyCompositeMLDsa(algorithm, [0]);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsaPublicKey(new KeyMetadata(), compositeMLDsa)
        );
    }

    #endregion

    #region CreateCompositeMlDsaPem Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsaPem_WithAPrivateKeyPem_CreatesTheKey(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);

        var key = Factory.CreateCompositeMlDsaPem(
            new KeyMetadata(),
            generated.ExportPkcs8PrivateKeyPem()
        );

        Assert.True(key.HasPrivateKey);
        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportCompositeMLDsa();
        Assert.Equal(generated.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateCompositeMlDsaPem_WithAnEncryptedPrivateKeyPem_Throws()
    {
        SkipUnlessSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        var pem = generated.ExportEncryptedPkcs8PrivateKeyPem(
            CompositeMlDsaTestMaterial.Password,
            CompositeMlDsaTestMaterial.Pbe
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            Factory.CreateCompositeMlDsaPem(new KeyMetadata(), pem)
        );

        Assert.Equal("chars", exception.ParamName);
        Assert.StartsWith(
            "The PEM holds no unencrypted PKCS#8 private key; its private key's label is 'ENCRYPTED PRIVATE KEY'.",
            exception.Message
        );
    }

    [Fact]
    public void CreateCompositeMlDsaPem_WithAnRsaPrivateKeyPem_NamesItsLabel()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportRSAPrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Factory.CreateCompositeMlDsaPem(new KeyMetadata(), pem)
        );

        Assert.Equal("chars", exception.ParamName);
        Assert.StartsWith(
            "The PEM holds no unencrypted PKCS#8 private key; its private key's label is 'RSA PRIVATE KEY'.",
            exception.Message
        );
    }

    [Fact]
    public void CreateCompositeMlDsaPem_WhereThePlatformLacksTheCombination_Throws()
    {
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            32
        );
        var pem = PemEncoding.WriteString("PRIVATE KEY", pkcs8);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsaPem(new KeyMetadata(), pem)
        );
    }

    #endregion

    #region CreateCompositeMlDsaPkcs8 Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsaPkcs8_WithAPrivateKey_CreatesTheKey(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);

        var key = Factory.CreateCompositeMlDsaPkcs8(
            new KeyMetadata(),
            generated.ExportPkcs8PrivateKey()
        );

        Assert.True(key.HasPrivateKey);
        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportCompositeMLDsa();
        Assert.Equal(generated.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateCompositeMlDsaPkcs8_WhereThePlatformLacksTheCombination_Throws()
    {
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            32
        );

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsaPkcs8(new KeyMetadata(), pkcs8)
        );
    }

    [Fact]
    public void CreateCompositeMlDsaPkcs8_OfABrainpoolCombinationThePlatformLacks_Throws()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();
        // The BCL imports this key although the platform lacks its combination, so the refusal below is the key
        // model's.
        using var imported = CompositeMLDsa.ImportPkcs8PrivateKey(pkcs8);
        Assert.Equal(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1, imported.Algorithm);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsaPkcs8(new KeyMetadata(), pkcs8)
        );
    }

    [Fact]
    public void CreateCompositeMlDsaPkcs8_OfAnotherAlgorithm_Throws()
    {
        using var rsa = RSA.Create(2048);
        var pkcs8 = rsa.ExportPkcs8PrivateKey();

        var exception = Assert.Throws<CryptographicException>(() =>
            Factory.CreateCompositeMlDsaPkcs8(new KeyMetadata(), pkcs8)
        );

        Assert.Equal(
            "The key's algorithm '1.2.840.113549.1.1.1' is not a composite ML-DSA combination.",
            exception.Message
        );
    }

    #endregion

    #region CreateCompositeMlDsaSpki Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsaSpki_WithASubjectPublicKeyInfo_CreatesAKeyWithNoPrivateKey(
        string name
    )
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);
        var spki = generated.ExportSubjectPublicKeyInfo();

        var key = Factory.CreateCompositeMlDsaSpki(new KeyMetadata(), spki);

        Assert.False(key.HasPrivateKey);
        Assert.Equal(name, key.AlgorithmName);
        var writer = new ArrayBufferWriter<byte>();
        key.ExportSubjectPublicKeyInfo(ref writer);
        Assert.Equal(spki, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateCompositeMlDsaSpki_WhereThePlatformLacksTheCombination_Throws()
    {
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519);

        var spki = CompositeMlDsaTestMaterial.CreateSubjectPublicKeyInfo(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            new byte[1312 + 32]
        );

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsaSpki(new KeyMetadata(), spki)
        );
    }

    #endregion

    #region CreateCompositeMlDsaEncryptedPkcs8 Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsaEncryptedPkcs8_RoundTripsTheKey(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);
        var encrypted = generated.ExportEncryptedPkcs8PrivateKey(
            CompositeMlDsaTestMaterial.Password,
            CompositeMlDsaTestMaterial.Pbe
        );

        var key = Factory.CreateCompositeMlDsaEncryptedPkcs8(
            new KeyMetadata(),
            encrypted,
            CompositeMlDsaTestMaterial.Password
        );

        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportCompositeMLDsa();
        Assert.Equal(generated.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateCompositeMlDsaEncryptedPkcs8_WithAWrongPassword_Throws()
    {
        SkipUnlessSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        var encrypted = generated.ExportEncryptedPkcs8PrivateKey(
            CompositeMlDsaTestMaterial.Password,
            CompositeMlDsaTestMaterial.Pbe
        );

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateCompositeMlDsaEncryptedPkcs8(
                new KeyMetadata(),
                encrypted,
                "wrong password"
            )
        );
    }

    [Theory]
    [MemberData(nameof(EdDsaCombinations))]
    public void CreateCompositeMlDsaEncryptedPkcs8_OfAnEdDsaCombinationThePlatformLacks_ThrowsTheCryptographicException(
        string name,
        string oid,
        int edDsaPrivateKeyLength
    )
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        var algorithm = GetAlgorithm(name);
        SkipWhenSupported(algorithm);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(oid, edDsaPrivateKeyLength);
        var encrypted = CompositeMlDsaTestMaterial.Encrypt(algorithm, pkcs8);

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateCompositeMlDsaEncryptedPkcs8(
                new KeyMetadata(),
                encrypted,
                CompositeMlDsaTestMaterial.Password
            )
        );
    }

    [Fact]
    public void CreateCompositeMlDsaEncryptedPkcs8_OfABrainpoolCombinationThePlatformLacks_Throws()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();
        var encrypted = CompositeMlDsaTestMaterial.Encrypt(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            pkcs8
        );

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsaEncryptedPkcs8(
                new KeyMetadata(),
                encrypted,
                CompositeMlDsaTestMaterial.Password
            )
        );
    }

    #endregion

    #region CreateCompositeMlDsaEncryptedPem Tests

    [Theory]
    [MemberData(nameof(CombinationNames))]
    public void CreateCompositeMlDsaEncryptedPem_RoundTripsTheKey(string name)
    {
        var algorithm = GetAlgorithm(name);
        SkipUnlessSupported(algorithm);

        using var generated = CompositeMLDsa.GenerateKey(algorithm);
        var pem = generated.ExportEncryptedPkcs8PrivateKeyPem(
            CompositeMlDsaTestMaterial.Password,
            CompositeMlDsaTestMaterial.Pbe
        );

        var key = Factory.CreateCompositeMlDsaEncryptedPem(
            new KeyMetadata(),
            pem,
            CompositeMlDsaTestMaterial.Password
        );

        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportCompositeMLDsa();
        Assert.Equal(generated.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateCompositeMlDsaEncryptedPem_WithAnUnencryptedPrivateKey_Throws()
    {
        SkipUnlessSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        var pem = generated.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Factory.CreateCompositeMlDsaEncryptedPem(
                new KeyMetadata(),
                pem,
                CompositeMlDsaTestMaterial.Password
            )
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreateCompositeMlDsaEncryptedPem_WithAWrongPassword_Throws()
    {
        SkipUnlessSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);

        using var generated = CompositeMLDsa.GenerateKey(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
        var pem = generated.ExportEncryptedPkcs8PrivateKeyPem(
            CompositeMlDsaTestMaterial.Password,
            CompositeMlDsaTestMaterial.Pbe
        );

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateCompositeMlDsaEncryptedPem(new KeyMetadata(), pem, "wrong password")
        );
    }

    [Fact]
    public void CreateCompositeMlDsaEncryptedPem_OfABrainpoolCombinationThePlatformLacks_Throws()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        SkipWhenSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1);

        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();
        var encrypted = CompositeMlDsaTestMaterial.Encrypt(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            pkcs8
        );
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", encrypted);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateCompositeMlDsaEncryptedPem(
                new KeyMetadata(),
                pem,
                CompositeMlDsaTestMaterial.Password
            )
        );
    }

    #endregion
}
#pragma warning restore SYSLIB5006
