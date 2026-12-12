// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyMaterial;

// ML-DSA's certificate, PKCS#8 and SubjectPublicKeyInfo members are [Experimental] (SYSLIB5006); see ADR-1590 and
// ADR-1610. The suppression spans the test class, which names them throughout, and ends after it.
#pragma warning disable SYSLIB5006

// The keys ISecretKeyFactory creates from a self-signed certificate whose key is ML-DSA (ADR-1610).
public class DefaultSecretKeyFactoryMlDsaCertificateTests : BaseTests
{
    public static TheoryData<string> MlDsaParameterSetNames { get; } =
    ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    private static byte[] SignedData { get; } = [1, 2, 3, 4, 5];

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    private static MLDsaAlgorithm GetMlDsaAlgorithm(string name) =>
        name switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            _ => MLDsaAlgorithm.MLDsa87,
        };

    // A self-signed certificate of an ML-DSA key, with its private key.
    internal static X509Certificate2 CreateSelfSigned(MLDsa key)
    {
        var request = new CertificateRequest("CN=test", key);
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
    }

    #region Create Tests

    [Theory]
    [MemberData(nameof(MlDsaParameterSetNames))]
    public void Create_FromAnMlDsaCertificateWithItsPrivateKey_ReturnsAnAkpKeyThatSigns(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(GetMlDsaAlgorithm(name));
        using var certificate = CreateSelfSigned(mlDsa);

        var created = factory.Create(new KeyMetadata(), certificate);
        var key = Assert.IsAssignableFrom<AkpSecretKey>(created);

        Assert.True(key.HasPrivateKey);
        Assert.Equal(name, key.AlgorithmName);
        Assert.Equal(certificate.Thumbprint, key.KeyId);
        var certificateRawData = key.CertificateRawData?.ToArray();
        Assert.Equal(certificate.RawData, certificateRawData);
        Assert.Empty(key.IssuerCertificatesRawData);

        using var exported = key.ExportMLDsa();
        var signature = exported.SignData(SignedData);
        var isValid = mlDsa.VerifyData(SignedData, signature);
        Assert.True(isValid);
    }

    [Theory]
    [MemberData(nameof(MlDsaParameterSetNames))]
    public void Create_FromAnMlDsaPublicCertificate_ReturnsAVerifyOnlyAkpKey(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(GetMlDsaAlgorithm(name));
        using var withPrivateKey = CreateSelfSigned(mlDsa);
        using var publicOnly = X509CertificateLoader.LoadCertificate(withPrivateKey.RawData);
        var signature = mlDsa.SignData(SignedData);

        var created = factory.Create(new KeyMetadata(), publicOnly);
        var key = Assert.IsAssignableFrom<AkpSecretKey>(created);

        Assert.False(key.HasPrivateKey);
        Assert.Equal(name, key.AlgorithmName);
        Assert.Equal(publicOnly.Thumbprint, key.KeyId);
        var certificateRawData = key.CertificateRawData?.ToArray();
        Assert.Equal(publicOnly.RawData, certificateRawData);

        using var exported = key.ExportMLDsa();
        var isValid = exported.VerifyData(SignedData, signature);
        Assert.True(isValid);
    }

    #endregion
}
#pragma warning restore SYSLIB5006
