// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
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
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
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

    #region Certificate Tests

    // See ADR-1610 decision 5.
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

    [Fact]
    public void PublicKeyImportFormats_ArePemAndCertificate()
    {
        string[] expected = [SecretKeyImportFormats.Pem, SecretKeyImportFormats.Certificate];

        Assert.Equal(expected, CreateDescriptor().PublicKeyImportFormats);
    }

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
        var key = Assert.IsAssignableFrom<AkpSecretKey>(
            descriptor.DeserializeKeyMaterial(
                new KeyMetadata { KeyId = "kid" },
                material.SecretEncoding,
                storedMaterial
            )
        );

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes * 8, material.KeySizeBits);
        Assert.False(key.HasPrivateKey);
        Assert.Equal("ML-DSA-65", key.AlgorithmName);
        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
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

        var material = Import(CreateDescriptor(), SecretKeyImportFormats.Pem, pem, out var stored);

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(certificate.RawData, stored);
    }

    #endregion

#pragma warning restore SYSLIB5006
}
