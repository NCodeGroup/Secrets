// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;
using NCode.Secrets.Tests.KeyMaterial;

namespace NCode.Secrets.Tests.KeyTypes;

// See ADR-1604.
public class AkpSecretKeyTypeDescriptorTests : BaseTests
{
    private const string MlDsa44Oid = "2.16.840.1.101.3.4.3.17";

    #region CreateRemoteKey Tests

    [Fact]
    public void CreateRemoteKey_WhenTheRowMatches_ReturnsARemoteKeyOfTheRowsParameterSet()
    {
        var descriptor = new AkpSecretKeyTypeDescriptor(
            SecretKeyMaterialProtector,
            new DefaultSecretKeyFactory(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]))
        );
        var binding = new RemoteKeyBinding
        {
            Services = RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [
                    new(
                        typeof(IRemotePublicKeyReader),
                        CreateStrictMock<IRemotePublicKeyReader>().Object
                    ),
                ]
            ),
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            Algorithm = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "ML-DSA-44",
                SecretType = SecretKeyTypes.Akp,
                KeySizeBits = 10496,
                Curve = "ML-DSA-44",
                KeySpec = "ML_DSA_44",
                SigningAlgorithm = "ML_DSA_SHAKE_256",
                IsExternalMu = true,
            },
        };
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa44Oid,
            RandomNumberGenerator.GetBytes(1312)
        );

        var key = descriptor.CreateRemoteKey(
            new KeyMetadata { KeyId = "kid" },
            subjectPublicKeyInfo,
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        Assert.Equal("ML-DSA-44", akpKey.AlgorithmName);
    }

    #endregion

    // ML-DSA's certificate, PEM and SubjectPublicKeyInfo members are [Experimental] (SYSLIB5006); see ADR-1590.
#pragma warning disable SYSLIB5006

    // See ADR-1620 decision 5.
    private AkpSecretKeyTypeDescriptor CreateDescriptor() =>
        new(
            SecretKeyMaterialProtector,
            new DefaultSecretKeyFactory(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]))
        );

    // Imports public key material and returns a copy of the DER the descriptor wrote, which a host stores.
    private static ImportedSecretKeyMaterial Import(
        AkpSecretKeyTypeDescriptor descriptor,
        string format,
        string keyMaterial,
        out byte[] storedMaterial
    )
    {
        var parameters = new SecretKeyImportParameters
        {
            Format = format,
            KeyMaterial = keyMaterial,
        };
        var buffer = BufferFactory.CreateArrayBufferWriter();
        var material = descriptor.ImportPublicKeyMaterial(parameters, ref buffer);
        storedMaterial = buffer.WrittenSpan.ToArray();
        return material;
    }

    #region PublicKeyImportFormats Property Tests

    [Fact]
    public void PublicKeyImportFormats_Always_ArePemAndCertificate()
    {
        string[] expected = [SecretKeyImportFormats.Pem, SecretKeyImportFormats.Certificate];

        var descriptor = CreateDescriptor();

        Assert.Equal(expected, descriptor.PublicKeyImportFormats);
    }

    #endregion

    #region ImportPublicKeyMaterial Tests

    [Fact]
    public void ImportPublicKeyMaterial_FromAnMlDsaCertificate_StoresAndReadsBackItsCertificate()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var descriptor = CreateDescriptor();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using var certificate = DefaultSecretKeyFactoryMlDsaCertificateTests.CreateSelfSigned(
            mlDsa
        );
        var base64Der = BinaryTextEncoding.EncodeToString(
            certificate.RawData,
            BinaryTextFormat.Base64
        );

        var material = Import(
            descriptor,
            SecretKeyImportFormats.Certificate,
            base64Der,
            out var storedMaterial
        );
        var secretKey = descriptor.DeserializeKeyMaterial(
            new KeyMetadata { KeyId = "kid" },
            material.SecretEncoding,
            storedMaterial
        );
        var key = Assert.IsAssignableFrom<AkpSecretKey>(secretKey);

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes * 8, material.KeySizeBits);
        Assert.False(key.HasPrivateKey);
        Assert.Equal("ML-DSA-65", key.AlgorithmName);
        var certificateRawData = key.CertificateRawData?.ToArray();
        Assert.Equal(certificate.RawData, certificateRawData);
    }

    [Fact]
    public void ImportPublicKeyMaterial_FromAnMlDsaCertificatePem_ProducesX509Material()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        using var certificate = DefaultSecretKeyFactoryMlDsaCertificateTests.CreateSelfSigned(
            mlDsa
        );
        var pem = certificate.ExportCertificatePem();
        var descriptor = CreateDescriptor();

        var material = Import(descriptor, SecretKeyImportFormats.Pem, pem, out var stored);

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(certificate.RawData, stored);
    }

    [Fact]
    public void ImportPublicKeyMaterial_FromAnRsaCertificate_IsRejected()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        var pem = certificate.ExportCertificatePem();
        var descriptor = CreateDescriptor();

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(descriptor, SecretKeyImportFormats.Certificate, pem, out _)
        );

        Assert.Equal("keyMaterial", exception.ParamName);
    }

    [Fact]
    public void ImportPublicKeyMaterial_FromAnMlDsaPublicKeyPem_ProducesSpkiMaterial()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        var pem = mlDsa.ExportSubjectPublicKeyInfoPem();
        var descriptor = CreateDescriptor();

        var material = Import(descriptor, SecretKeyImportFormats.Pem, pem, out var stored);

        Assert.Equal(SecretEncodings.Spki, material.SecretEncoding);
        Assert.Equal(MLDsaAlgorithm.MLDsa87.PublicKeySizeInBytes * 8, material.KeySizeBits);
        var expectedSpki = mlDsa.ExportSubjectPublicKeyInfo();
        Assert.Equal(expectedSpki, stored);
    }

    [Fact]
    public void ImportPublicKeyMaterial_FromAnRsaPublicKeyPem_IsRejected()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportSubjectPublicKeyInfoPem();
        var descriptor = CreateDescriptor();

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(descriptor, SecretKeyImportFormats.Pem, pem, out _)
        );

        Assert.Equal("The supplied PEM is not a supported AKP public key.", exception.Message);
    }

    #endregion

#pragma warning restore SYSLIB5006
}
