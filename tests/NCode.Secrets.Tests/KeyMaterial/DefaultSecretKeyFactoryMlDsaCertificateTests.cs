// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyMaterial;

// ML-DSA's certificate, PKCS#8 and SubjectPublicKeyInfo members are [Experimental] (SYSLIB5006); see ADR-1590 and
// ADR-1620. The suppression spans the test class, which names them throughout, and ends after it.
#pragma warning disable SYSLIB5006

// The keys ISecretKeyFactory creates from a self-signed certificate whose key is ML-DSA (ADR-1620).
public class DefaultSecretKeyFactoryMlDsaCertificateTests : BaseTests
{
    public static TheoryData<string> MlDsaParameterSetNames { get; } =
    ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    private static byte[] SignedData { get; } = [1, 2, 3, 4, 5];

    // A self-signed ML-DSA-44 certificate without its private key, made once by .NET 10.0.404 on Windows through
    // CertificateRequest.CreateSelfSigned and never edited: where the platform lacks ML-DSA, X509CertificateLoader still
    // loads it, and reading its key throws.
    private const string MlDsaPublicCertificateBase64 = """
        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
        AAAAAA4eJjQ=
        """;

    private static byte[] MlDsaPublicCertificate { get; } =
        BinaryTextEncoding.DecodeToArray(MlDsaPublicCertificateBase64, BinaryTextFormat.Base64);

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

    [Fact]
    public void Create_FromAnMlDsaPublicCertificate_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaPresent);

        var factory = CreateSecretKeyFactory();
        using var certificate = X509CertificateLoader.LoadCertificate(MlDsaPublicCertificate);

        Assert.Throws<PlatformNotSupportedException>(() =>
            factory.Create(new KeyMetadata(), certificate)
        );
    }

    #endregion
}
#pragma warning restore SYSLIB5006
