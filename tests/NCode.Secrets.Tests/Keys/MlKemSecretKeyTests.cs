// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Keys;

// ML-KEM's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006).
// See ADR-1597: a test of the algorithm runs where the platform supports it, and a refusal test asserts
// PlatformNotSupportedException where not.
#pragma warning disable SYSLIB5006

public sealed class MlKemSecretKeyTests : IAsyncDisposable
{
    public static TheoryData<string> ParameterSetNames { get; } =
    ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    // The raw public key of an ML-KEM-768 key, which is 1184 bytes.
    private static byte[] RawPublicKey { get; } = [1, .. new byte[1183]];

    private static MLKemAlgorithm GetAlgorithm(string name) =>
        MlKemParameterSets.TryGetByName(name, out var algorithm)
            ? algorithm
            : throw new ArgumentOutOfRangeException(nameof(name));

    // An ML-KEM-768 SubjectPublicKeyInfo, or PKCS#8 key with its seed (RFC 9935), whose key bytes are all zeros.
    private static byte[] CreateZeroKey(bool isPrivate)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (isPrivate)
                writer.WriteInteger(0);
            using (writer.PushSequence())
                writer.WriteObjectIdentifier("2.16.840.1.101.3.4.4.2");
            if (isPrivate)
                writer.WriteOctetString([0x80, 0x40, .. new byte[64]]);
            else
                writer.WriteBitString(new byte[1184]);
        }

        return writer.Encode();
    }

    private static PublicMlKemSecretKey CreatePublicKey() =>
        new(new KeyMetadata(), GetAlgorithm("ML-KEM-768"), RawPublicKey, null);

    // A self-signed certificate of a P-256 key: the factory keeps the certificate it is given without matching it to
    // the key, so any certificate shows that the key carries it.
    private static X509Certificate2 CreateCertificate()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
    }

    private ServiceProvider ServiceProvider { get; }
    private ISecretKeyFactory Factory { get; }
    private ISecretKeyTypeDescriptor Descriptor { get; }

    public MlKemSecretKeyTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        Factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Descriptor = catalog.TryGet(SecretKeyTypes.MlKem, out var descriptor)
            ? descriptor
            : throw new InvalidOperationException();
    }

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

    private DefaultMlKemSecretKey CreatePrivateKey()
    {
        var protector = ServiceProvider.GetRequiredService<ISecretKeyMaterialProtector>();
        return new DefaultMlKemSecretKey(
            protector,
            new KeyMetadata(),
            GetAlgorithm("ML-KEM-768"),
            protector.Protect(CreateZeroKey(isPrivate: true)),
            RawPublicKey,
            null
        );
    }

    #region CreateMlKem Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_CreatesAKeyWithAPrivateKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        Assert.True(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_DescribesTheParameterSet(string name)
    {
        if (!MLKem.IsSupported)
            return;

        var algorithm = GetAlgorithm(name);
        using var mlKem = MLKem.GenerateKey(algorithm);

        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        Assert.Equal(SecretKeyTypes.MlKem, key.KeyType);
        Assert.Equal(name, key.AlgorithmName);
        Assert.Equal(algorithm.EncapsulationKeySizeInBytes * 8, key.KeySizeBits);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_ExportsTheSamePkcs8(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        using var exported = key.ExportMLKem();

        Assert.Equal(mlKem.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_DecapsulatesWhatThePublicHalfEncapsulated(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        using var publicHalf = MLKem.ImportSubjectPublicKeyInfo(mlKem.ExportSubjectPublicKeyInfo());
        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);
        publicHalf.Encapsulate(out var ciphertext, out var sharedSecret);

        using var exported = key.ExportMLKem();

        Assert.Equal(sharedSecret, exported.Decapsulate(ciphertext));
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAKeyWithNoDecapsulationKey_Throws(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        using var publicOnly = MLKem.ImportSubjectPublicKeyInfo(mlKem.ExportSubjectPublicKeyInfo());

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateMlKem(new KeyMetadata(), publicOnly)
        );
    }

    [Fact]
    public void CreateMlKem_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateMlKem(new KeyMetadata(), null!)
        );

        Assert.Equal("key", exception.ParamName);
    }

    [Fact]
    public void CreateMlKem_WithACertificate_CreatesAKeyThatCarriesIt()
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var certificate = CreateCertificate();

        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem, certificate);

        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
    }

    #endregion

    #region CreateMlKemPublicKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPublicKey_WithAKey_CreatesAKeyWithNoPrivateKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemPublicKey(new KeyMetadata(), mlKem);

        Assert.False(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPublicKey_WithAKey_ExportsTheEncapsulationKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKemPublicKey(new KeyMetadata(), mlKem);
        var rawPublicKey = new ArrayBufferWriter<byte>();

        key.ExportPublicKey(ref rawPublicKey);

        Assert.Equal(mlKem.ExportEncapsulationKey(), rawPublicKey.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateMlKemPublicKey_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateMlKemPublicKey(new KeyMetadata(), null!)
        );

        Assert.Equal("publicKey", exception.ParamName);
    }

    [Fact]
    public void CreateMlKemPublicKey_WithACertificate_CreatesAKeyThatCarriesIt()
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var certificate = CreateCertificate();

        var key = Factory.CreateMlKemPublicKey(new KeyMetadata(), mlKem, certificate);

        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
    }

    #endregion

    #region CreateMlKemPem Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPem_WithAPrivateKeyPem_CreatesAKeyWithAPrivateKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemPem(new KeyMetadata(), mlKem.ExportPkcs8PrivateKeyPem());

        Assert.True(key.HasPrivateKey);
    }

    [Fact]
    public void CreateMlKemPem_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        if (MLKem.IsSupported)
            return;

        var pkcs8 = CreateZeroKey(isPrivate: true);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemPem(new KeyMetadata(), PemEncoding.WriteString("PRIVATE KEY", pkcs8))
        );
    }

    #endregion

    #region CreateMlKemPkcs8 Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPkcs8_WithAPrivateKey_CreatesAKeyWithAPrivateKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemPkcs8(new KeyMetadata(), mlKem.ExportPkcs8PrivateKey());

        Assert.True(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPkcs8_WithAPrivateKey_ExportsTheSamePkcs8(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var pkcs8 = mlKem.ExportPkcs8PrivateKey();
        var key = Factory.CreateMlKemPkcs8(new KeyMetadata(), pkcs8);

        using var exported = key.ExportMLKem();

        Assert.Equal(pkcs8, exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateMlKemPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        if (MLKem.IsSupported)
            return;

        var pkcs8 = CreateZeroKey(isPrivate: true);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemPkcs8(new KeyMetadata(), pkcs8)
        );
    }

    #endregion

    #region CreateMlKemSpki Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemSpki_WithASubjectPublicKeyInfo_CreatesAKeyWithNoPrivateKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemSpki(new KeyMetadata(), mlKem.ExportSubjectPublicKeyInfo());

        Assert.False(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemSpki_WithASubjectPublicKeyInfo_ExportsTheSamePublicKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKemSpki(new KeyMetadata(), mlKem.ExportSubjectPublicKeyInfo());

        using var exported = key.ExportMLKem();

        Assert.Equal(
            mlKem.ExportSubjectPublicKeyInfoPem(),
            exported.ExportSubjectPublicKeyInfoPem()
        );
    }

    [Fact]
    public void CreateMlKemSpki_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        if (MLKem.IsSupported)
            return;

        var subjectPublicKeyInfo = CreateZeroKey(isPrivate: false);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemSpki(new KeyMetadata(), subjectPublicKeyInfo)
        );
    }

    #endregion

    #region DeserializeKeyMaterial Tests

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_ReturnsAKeyWithAPrivateKey()
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            mlKem.ExportPkcs8PrivateKey()
        );

        Assert.True(Assert.IsAssignableFrom<MlKemSecretKey>(key).HasPrivateKey);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithSpki_ReturnsAKeyWithNoPrivateKey()
    {
        if (!MLKem.IsSupported)
            return;

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Spki,
            CreateZeroKey(isPrivate: false)
        );

        Assert.False(Assert.IsAssignableFrom<MlKemSecretKey>(key).HasPrivateKey);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithSpki_ReturnsTheKeyOfTheEncodedParameterSet()
    {
        if (!MLKem.IsSupported)
            return;

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Spki,
            CreateZeroKey(isPrivate: false)
        );

        Assert.Equal("ML-KEM-768", Assert.IsAssignableFrom<MlKemSecretKey>(key).AlgorithmName);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        if (MLKem.IsSupported)
            return;

        var pkcs8 = CreateZeroKey(isPrivate: true);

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
            $"The '{SecretEncodings.SymmetricRaw}' encoding is not supported for an ML-KEM secret.",
            exception.Message
        );
    }

    #endregion

    #region ExportPublicKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void ExportPublicKey_WithAnMlKemKey_ReturnsItsSubjectPublicKeyInfo(string name)
    {
        if (!MLKem.IsSupported)
            return;

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        var exported = Descriptor.ExportPublicKey(key);

        Assert.Equal(mlKem.ExportSubjectPublicKeyInfo(), exported?.SubjectPublicKeyInfo.ToArray());
    }

    [Fact]
    public void ExportPublicKey_WithAnotherKeyType_ReturnsNull()
    {
        var symmetricKey = Factory.CreateSymmetric(new KeyMetadata(), [1, 2, 3, 4]);

        Assert.Null(Descriptor.ExportPublicKey(symmetricKey));
    }

    #endregion

    #region ImportPublicKeyMaterial Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void ImportPublicKeyMaterial_WithAPublicKeyPem_Imports(string name)
    {
        if (!MLKem.IsSupported)
            return;

        var algorithm = GetAlgorithm(name);
        using var mlKem = MLKem.GenerateKey(algorithm);

        var imported = Import(SecretKeyImportFormats.Pem, mlKem.ExportSubjectPublicKeyInfoPem());

        Assert.Equal(algorithm.EncapsulationKeySizeInBytes * 8, imported.KeySizeBits);
    }

    [Fact]
    public void ImportPublicKeyMaterial_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        if (MLKem.IsSupported)
            return;

        var pem = PemEncoding.WriteString("PUBLIC KEY", CreateZeroKey(isPrivate: false));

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
            $"The import format '{SecretKeyImportFormats.Certificate}' is not supported for ML-KEM keys.",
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
            "Only 'PUBLIC KEY' PEM material may be imported for ML-KEM keys; got 'PRIVATE KEY'.",
            exception.Message
        );
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithThePublicKeyPemOfAnotherAlgorithm_Throws()
    {
        if (!MLKem.IsSupported)
            return;

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, pem)
        );

        Assert.Equal("The supplied PEM is not a supported ML-KEM public key.", exception.Message);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    #endregion

    #region GenerateKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WithAParameterSet_CreatesAKeyWithAPrivateKey(string name)
    {
        if (!MLKem.IsSupported)
            return;

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        var key = catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters);

        Assert.True(Assert.IsAssignableFrom<MlKemSecretKey>(key).HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WithAParameterSet_CreatesAKeyOfThatParameterSet(string name)
    {
        if (!MLKem.IsSupported)
            return;

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        var key = catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters);

        Assert.Equal(name, Assert.IsAssignableFrom<MlKemSecretKey>(key).AlgorithmName);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WhereThePlatformLacksTheAlgorithm_Throws(string name)
    {
        if (MLKem.IsSupported)
            return;

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        Assert.Throws<PlatformNotSupportedException>(() =>
            catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters)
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

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKeyMaterial_WithAParameterSet_ReturnsThePkcs8Encoding(string name)
    {
        if (!MLKem.IsSupported)
            return;

        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        using var material = Descriptor.GenerateKeyMaterial(parameters, ref keyWriter);

        Assert.Equal(SecretEncodings.Pkcs8, material.SecretEncoding);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKeyMaterial_WithAParameterSet_ReturnsThePublicKeyOfTheWrittenKey(
        string name
    )
    {
        if (!MLKem.IsSupported)
            return;

        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        using var material = Descriptor.GenerateKeyMaterial(parameters, ref keyWriter);

        using var written = MLKem.ImportPkcs8PrivateKey(keyWriter.WrittenSpan);
        Assert.NotNull(material.PublicKey);
        Assert.Equal(
            written.ExportSubjectPublicKeyInfo(),
            BinaryTextEncoding.DecodeToArray(material.PublicKey, BinaryTextFormat.Base64UrlStrict)
        );
    }

    #endregion

    #region ValidateGeneration Tests

    [Theory]
    [InlineData(
        6400,
        "ML-KEM-768",
        "The ML-KEM key size '6400' bits is invalid for the parameter set 'ML-KEM-768', whose keys are 9472 bits."
    )]
    [InlineData(
        6400,
        "ML-KEM-2048",
        "The ML-KEM parameter set 'ML-KEM-2048' is not supported; expected 'ML-KEM-512', 'ML-KEM-768', or 'ML-KEM-1024'."
    )]
    [InlineData(
        1024,
        null,
        "The ML-KEM key size '1024' bits does not match a supported parameter set."
    )]
    [InlineData(9472, null, null)]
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
    public void KeyType_OfADefaultKey_IsMlKem()
    {
        Assert.Equal(SecretKeyTypes.MlKem, CreatePrivateKey().KeyType);
    }

    [Fact]
    public void KeyType_OfAPublicKey_IsMlKem()
    {
        Assert.Equal(SecretKeyTypes.MlKem, CreatePublicKey().KeyType);
    }

    #endregion

    #region KeySizeBits Property Tests

    [Fact]
    public void KeySizeBits_OfADefaultKey_IsThePublicKeySizeInBits()
    {
        Assert.Equal(1184 * 8, CreatePrivateKey().KeySizeBits);
    }

    [Fact]
    public void KeySizeBits_OfAPublicKey_IsThePublicKeySizeInBits()
    {
        Assert.Equal(1184 * 8, CreatePublicKey().KeySizeBits);
    }

    #endregion

    #region AlgorithmName Property Tests

    [Fact]
    public void AlgorithmName_OfAPublicKey_IsTheParameterSetName()
    {
        Assert.Equal("ML-KEM-768", CreatePublicKey().AlgorithmName);
    }

    #endregion

    #region MlKemSecretKey ExportPublicKey Tests

    [Fact]
    public void ExportPublicKey_OfAPublicKey_WritesTheRawPublicKey()
    {
        var writer = new ArrayBufferWriter<byte>();

        CreatePublicKey().ExportPublicKey(ref writer);

        Assert.Equal(RawPublicKey, writer.WrittenSpan.ToArray());
    }

    #endregion

    #region Descriptor Property Tests

    [Fact]
    public void KeyClrType_OfTheDescriptor_IsMlKemSecretKey()
    {
        Assert.Equal(typeof(MlKemSecretKey), Descriptor.KeyClrType);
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
