// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Formats.Asn1;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Keys;

// .NET 10's SlhDsa type is [Experimental] (SYSLIB5006).
// See ADR-1597: a test of the algorithm runs where the platform supports it, and a refusal test asserts
// PlatformNotSupportedException where not.
#pragma warning disable SYSLIB5006

public sealed class SlhDsaSecretKeyTests : IAsyncDisposable
{
    private ServiceProvider ServiceProvider { get; }
    private ISecretKeyFactory Factory { get; }
    private ISecretKeyTypeDescriptor Descriptor { get; }

    public SlhDsaSecretKeyTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        Factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Descriptor = catalog.TryGet(SecretKeyTypes.SlhDsa, out var descriptor)
            ? descriptor
            : throw new InvalidOperationException();
    }

    public async ValueTask DisposeAsync()
    {
        await ServiceProvider.DisposeAsync();
    }

    public static TheoryData<string> ParameterSetNames { get; } =
    [
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-256f",
    ];

    private static SlhDsaAlgorithm GetAlgorithm(string name) =>
        SlhDsaParameterSets.TryGetByName(name, out var algorithm)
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

    // An SLH-DSA-SHA2-128s SubjectPublicKeyInfo, or PKCS#8 key (RFC 9909), whose key bytes are all zeros.
    private static byte[] CreateZeroKey(bool isPrivate)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (isPrivate)
                writer.WriteInteger(0);
            using (writer.PushSequence())
                writer.WriteObjectIdentifier("2.16.840.1.101.3.4.3.20");
            if (isPrivate)
                writer.WriteOctetString(new byte[64]);
            else
                writer.WriteBitString(new byte[32]);
        }

        return writer.Encode();
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void Factory_CreatesAKeyFromEachEncodingAndUsesIt(string name)
    {
        if (!SlhDsa.IsSupported)
            return;

        var algorithm = GetAlgorithm(name);
        using var slhDsa = SlhDsa.GenerateKey(algorithm);
        var pkcs8 = slhDsa.ExportPkcs8PrivateKey();
        var subjectPublicKeyInfo = slhDsa.ExportSubjectPublicKeyInfo();
        using var publicOnly = SlhDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);

        var fromKey = Factory.CreateSlhDsa(new KeyMetadata(), slhDsa);
        var fromPem = Factory.CreateSlhDsaPem(new KeyMetadata(), slhDsa.ExportPkcs8PrivateKeyPem());
        var fromPkcs8 = Factory.CreateSlhDsaPkcs8(new KeyMetadata(), pkcs8);
        var fromPublicKey = Factory.CreateSlhDsaPublicKey(new KeyMetadata(), slhDsa);
        var fromSpki = Factory.CreateSlhDsaSpki(new KeyMetadata(), subjectPublicKeyInfo);
        var rawPublicKey = new ArrayBufferWriter<byte>();
        fromPublicKey.ExportPublicKey(ref rawPublicKey);
        using var privateHalf = fromPkcs8.ExportSlhDsa();
        using var publicHalf = fromSpki.ExportSlhDsa();
        byte[] data = [1, 2, 3, 4, 5];
        var signature = privateHalf.SignData(data);

        Assert.Equal(SecretKeyTypes.SlhDsa, fromKey.KeyType);
        Assert.Equal(name, fromKey.AlgorithmName);
        Assert.Equal(algorithm.PublicKeySizeInBytes * 8, fromKey.KeySizeBits);
        Assert.True(fromKey.HasPrivateKey && fromPem.HasPrivateKey && fromPkcs8.HasPrivateKey);
        Assert.False(fromPublicKey.HasPrivateKey || fromSpki.HasPrivateKey);
        Assert.Equal(pkcs8, privateHalf.ExportPkcs8PrivateKey());
        Assert.Equal(
            slhDsa.ExportSubjectPublicKeyInfoPem(),
            fromSpki.ExportSubjectPublicKeyInfoPem()
        );
        Assert.Equal(slhDsa.ExportSlhDsaPublicKey(), rawPublicKey.WrittenSpan.ToArray());
        Assert.True(publicHalf.VerifyData(data, signature));
        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateSlhDsa(new KeyMetadata(), publicOnly)
        );
        Assert.True(
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Pkcs8, pkcs8)
                is SlhDsaSecretKey { HasPrivateKey: true }
        );
        Assert.Equal(
            subjectPublicKeyInfo,
            Descriptor.ExportPublicKey(fromKey)?.SubjectPublicKeyInfo.ToArray()
        );
        Import(SecretKeyImportFormats.Pem, slhDsa.ExportSubjectPublicKeyInfoPem());
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_GeneratesWhereSupportedAndOtherwiseThrowsPlatformNotSupported(
        string name
    )
    {
        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var keySizeBits = GetAlgorithm(name).PublicKeySizeInBytes * 8;
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = keySizeBits,
            Curve = name,
        };

        if (!SlhDsa.IsSupported)
        {
            Assert.Throws<PlatformNotSupportedException>(() =>
                catalog.GenerateKey(SecretKeyTypes.SlhDsa, new KeyMetadata(), parameters)
            );
            return;
        }

        var key = Assert.IsAssignableFrom<SlhDsaSecretKey>(
            catalog.GenerateKey(SecretKeyTypes.SlhDsa, new KeyMetadata(), parameters)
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

        if (!SlhDsa.IsSupported)
        {
            Assert.Throws<PlatformNotSupportedException>(() =>
                Factory.CreateSlhDsaSpki(metadata, subjectPublicKeyInfo)
            );
            Assert.Throws<PlatformNotSupportedException>(() =>
                Factory.CreateSlhDsaPkcs8(metadata, pkcs8)
            );
            Assert.Throws<PlatformNotSupportedException>(() =>
                Factory.CreateSlhDsaPem(metadata, PemEncoding.WriteString("PRIVATE KEY", pkcs8))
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
        Assert.Equal(
            "SLH-DSA-SHA2-128s",
            Assert.IsAssignableFrom<SlhDsaSecretKey>(key).AlgorithmName
        );
    }

    [Theory]
    [InlineData(
        384,
        "SLH-DSA-SHA2-128s",
        "The SLH-DSA key size '384' bits is invalid for the parameter set 'SLH-DSA-SHA2-128s', whose keys are 256 bits."
    )]
    [InlineData(
        256,
        "SLH-DSA-SHA2-128x",
        "The SLH-DSA parameter set 'SLH-DSA-SHA2-128x' is not supported; expected a SHA2 or SHAKE parameter set, such as 'SLH-DSA-SHA2-128s'."
    )]
    [InlineData(
        256,
        null,
        "The SLH-DSA key size '256' bits does not select a parameter set; name the parameter set, such as 'SLH-DSA-SHA2-128s'."
    )]
    [InlineData(512, "SLH-DSA-SHAKE-256f", null)]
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
        var algorithm = GetAlgorithm("SLH-DSA-SHA2-128s");
        var protectedPkcs8 = protector.Protect(CreateZeroKey(isPrivate: true));
        var rawPublicKey = new byte[32];
        rawPublicKey[0] = 1;
        var publicKey = new PublicSlhDsaSecretKey(new KeyMetadata(), algorithm, rawPublicKey, null);
        var privateKey = new DefaultSlhDsaSecretKey(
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

        Assert.Equal(SecretKeyTypes.SlhDsa, publicKey.KeyType);
        Assert.Equal("SLH-DSA-SHA2-128s", publicKey.AlgorithmName);
        Assert.Equal(32 * 8, publicKey.KeySizeBits);
        Assert.False(publicKey.HasPrivateKey);
        Assert.True(privateKey.HasPrivateKey);
        Assert.Equal(rawPublicKey, writer.WrittenSpan.ToArray());
        Assert.Equal(typeof(SlhDsaSecretKey), Descriptor.KeyClrType);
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
