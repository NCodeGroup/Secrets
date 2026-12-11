// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Formats.Asn1;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Keys;

// ML-KEM's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006).
// See ADR-1597: a test of the algorithm runs where the platform supports it, and a refusal test asserts
// PlatformNotSupportedException where not.
#pragma warning disable SYSLIB5006

public sealed class MlKemSecretKeyTests : IAsyncDisposable
{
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

    public static TheoryData<string> ParameterSetNames { get; } =
    ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    private static MLKemAlgorithm GetAlgorithm(string name) =>
        MlKemParameterSets.TryGetByName(name, out var algorithm)
            ? algorithm
            : throw new ArgumentOutOfRangeException(nameof(name));

    private void Import(string format, string keyMaterial)
    {
        var writer = new ArrayBufferWriter<byte>();
        Descriptor.ImportPublicKeyMaterial(
            new SecretKeyImportParameters { Format = format, KeyMaterial = keyMaterial },
            ref writer
        );
    }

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

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void Factory_CreatesAKeyFromEachEncodingAndUsesIt(string name)
    {
        if (!MLKem.IsSupported)
            return;

        var algorithm = GetAlgorithm(name);
        using var mlKem = MLKem.GenerateKey(algorithm);
        var pkcs8 = mlKem.ExportPkcs8PrivateKey();
        var subjectPublicKeyInfo = mlKem.ExportSubjectPublicKeyInfo();
        using var publicOnly = MLKem.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

        var fromKey = Factory.CreateMlKem(new KeyMetadata(), mlKem);
        var fromPem = Factory.CreateMlKemPem(new KeyMetadata(), mlKem.ExportPkcs8PrivateKeyPem());
        var fromPkcs8 = Factory.CreateMlKemPkcs8(new KeyMetadata(), pkcs8);
        var fromPublicKey = Factory.CreateMlKemPublicKey(new KeyMetadata(), mlKem);
        var fromSpki = Factory.CreateMlKemSpki(new KeyMetadata(), subjectPublicKeyInfo);
        var rawPublicKey = new ArrayBufferWriter<byte>();
        fromPublicKey.ExportPublicKey(ref rawPublicKey);
        using var privateHalf = fromPkcs8.ExportMLKem();
        using var publicHalf = fromSpki.ExportMLKem();
        publicHalf.Encapsulate(out var ciphertext, out var sharedSecret);

        Assert.Equal(SecretKeyTypes.MlKem, fromKey.KeyType);
        Assert.Equal(name, fromKey.AlgorithmName);
        Assert.Equal(algorithm.EncapsulationKeySizeInBytes * 8, fromKey.KeySizeBits);
        Assert.True(fromKey.HasPrivateKey && fromPem.HasPrivateKey && fromPkcs8.HasPrivateKey);
        Assert.False(fromPublicKey.HasPrivateKey || fromSpki.HasPrivateKey);
        Assert.Equal(pkcs8, privateHalf.ExportPkcs8PrivateKey());
        Assert.Equal(
            mlKem.ExportSubjectPublicKeyInfoPem(),
            fromSpki.ExportSubjectPublicKeyInfoPem()
        );
        Assert.Equal(mlKem.ExportEncapsulationKey(), rawPublicKey.WrittenSpan.ToArray());
        Assert.Equal(sharedSecret, privateHalf.Decapsulate(ciphertext));
        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateMlKem(new KeyMetadata(), publicOnly)
        );
        Assert.True(
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Pkcs8, pkcs8)
                is MlKemSecretKey { HasPrivateKey: true }
        );
        Assert.Equal(
            subjectPublicKeyInfo,
            Descriptor.ExportPublicKey(fromKey)?.SubjectPublicKeyInfo.ToArray()
        );
        Import(SecretKeyImportFormats.Pem, mlKem.ExportSubjectPublicKeyInfoPem());
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_GeneratesWhereSupportedAndOtherwiseThrowsPlatformNotSupported(
        string name
    )
    {
        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var keySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8;
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = keySizeBits,
            Curve = name,
        };

        if (!MLKem.IsSupported)
        {
            Assert.Throws<PlatformNotSupportedException>(() =>
                catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters)
            );
            return;
        }

        var key = Assert.IsAssignableFrom<MlKemSecretKey>(
            catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters)
        );
        Assert.True(key.HasPrivateKey);
        Assert.Equal(name, key.AlgorithmName);
    }

    [Fact]
    public void FixedVectors_ImportWhereSupportedAndOtherwiseThrowPlatformNotSupported()
    {
        var subjectPublicKeyInfo = CreateZeroKey(isPrivate: false);
        var pkcs8 = CreateZeroKey(isPrivate: true);
        var metadata = new KeyMetadata();

        if (!MLKem.IsSupported)
        {
            Assert.Throws<PlatformNotSupportedException>(() =>
                Factory.CreateMlKemSpki(metadata, subjectPublicKeyInfo)
            );
            Assert.Throws<PlatformNotSupportedException>(() =>
                Factory.CreateMlKemPkcs8(metadata, pkcs8)
            );
            Assert.Throws<PlatformNotSupportedException>(() =>
                Factory.CreateMlKemPem(metadata, PemEncoding.WriteString("PRIVATE KEY", pkcs8))
            );
            Assert.Throws<PlatformNotSupportedException>(() =>
                Descriptor.DeserializeKeyMaterial(metadata, SecretEncodings.Pkcs8, pkcs8)
            );
            Assert.Throws<PlatformNotSupportedException>(() =>
                Import(
                    SecretKeyImportFormats.Pem,
                    PemEncoding.WriteString("PUBLIC KEY", subjectPublicKeyInfo)
                )
            );
            return;
        }

        var key = Descriptor.DeserializeKeyMaterial(
            metadata,
            SecretEncodings.Spki,
            subjectPublicKeyInfo
        );
        Assert.Equal("ML-KEM-768", Assert.IsAssignableFrom<MlKemSecretKey>(key).AlgorithmName);
    }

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
    public void ValidateGeneration_ReturnsWhyTheParametersSelectNoParameterSet(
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

    // On any platform, the keys hold their parameter set and public key, and the descriptor refuses what it can't read.
    [Fact]
    public void KeysAndDescriptor_WorkWithoutThePlatformsAlgorithm()
    {
        var protector = ServiceProvider.GetRequiredService<ISecretKeyMaterialProtector>();
        var algorithm = GetAlgorithm("ML-KEM-768");
        var protectedPkcs8 = protector.Protect(CreateZeroKey(isPrivate: true));
        var rawPublicKey = new byte[1184];
        rawPublicKey[0] = 1;
        var publicKey = new PublicMlKemSecretKey(new KeyMetadata(), algorithm, rawPublicKey, null);
        var privateKey = new DefaultMlKemSecretKey(
            protector,
            new KeyMetadata(),
            algorithm,
            protectedPkcs8,
            rawPublicKey,
            null
        );
        var writer = new ArrayBufferWriter<byte>();
        publicKey.ExportPublicKey(ref writer);
        var symmetricKey = Factory.CreateSymmetric(new KeyMetadata(), [1, 2, 3, 4]);
        var privateKeyPem = PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3, 4]);
        var keyWriter = new ArrayBufferWriter<byte>();
        var invalidParameters = new SecretKeyGenerationParameters { KeySizeBits = 1 };

        Assert.Equal(SecretKeyTypes.MlKem, publicKey.KeyType);
        Assert.Equal("ML-KEM-768", publicKey.AlgorithmName);
        Assert.Equal(1184 * 8, publicKey.KeySizeBits);
        Assert.False(publicKey.HasPrivateKey);
        Assert.True(privateKey.HasPrivateKey);
        Assert.Equal(rawPublicKey, writer.WrittenSpan.ToArray());
        Assert.Equal(typeof(MlKemSecretKey), Descriptor.KeyClrType);
        Assert.True(Descriptor.IsAsymmetric && Descriptor.SupportsPublicKeyExport);
        Assert.Equal([SecretKeyImportFormats.Pem], Descriptor.PublicKeyImportFormats);
        Assert.Null(Descriptor.ExportPublicKey(symmetricKey));
        Assert.Throws<InvalidOperationException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.SymmetricRaw, [1])
        );
        Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Certificate, privateKeyPem)
        );
        Assert.Throws<ArgumentException>(() => Import(SecretKeyImportFormats.Pem, "not PEM"));
        Assert.Throws<ArgumentException>(() => Import(SecretKeyImportFormats.Pem, privateKeyPem));
        Assert.Throws<ArgumentException>(() =>
            Descriptor.GenerateKeyMaterial(invalidParameters, ref keyWriter)
        );
    }
}
