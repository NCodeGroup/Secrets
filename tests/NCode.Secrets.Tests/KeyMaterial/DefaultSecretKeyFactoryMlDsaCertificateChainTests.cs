// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyMaterial;

// ML-DSA's certificate members are [Experimental] (SYSLIB5006); see ADR-1590 and ADR-1620. The suppression spans the
// test class, which names them throughout, and ends after it.
#pragma warning disable SYSLIB5006

// The keys ISecretKeyFactory creates from an ML-DSA certificate and its issuer's, as a chain or a PKCS#12 file, which
// keep the issuer's certificate (ADR-1581 and ADR-1620).
public class DefaultSecretKeyFactoryMlDsaCertificateChainTests : BaseTests
{
    private const string Password = "correct horse battery staple";

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    // An ML-DSA CA, a certificate it issued, with its private key, and the CA's public certificate. The CA signs
    // through an X509SignatureGenerator, since CertificateRequest.Create can't read an ML-DSA key from an issuer's
    // certificate.
    private static (X509Certificate2 Leaf, X509Certificate2 Issuer) CreateIssuedCertificate(
        MLDsa leafKey
    )
    {
        using var issuerKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var issuerRequest = new CertificateRequest("CN=test-ca", issuerKey);
        issuerRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var issuer = issuerRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-2),
            DateTimeOffset.UtcNow.AddDays(2)
        );

        var leafRequest = new CertificateRequest("CN=test", leafKey);
        var issuerSignature = X509SignatureGenerator.CreateForMLDsa(issuerKey);
        using var leafPublic = leafRequest.Create(
            issuer.SubjectName,
            issuerSignature,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1),
            [1, 2, 3, 4]
        );

        return (
            leafPublic.CopyWithPrivateKey(leafKey),
            X509CertificateLoader.LoadCertificate(issuer.Export(X509ContentType.Cert))
        );
    }

    #region Create Tests

    [Fact]
    public void Create_FromACollectionOfAnMlDsaLeafAndItsIssuer_KeepsTheIssuersCertificate()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var leafKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var (leaf, issuer) = CreateIssuedCertificate(leafKey);
        using var _ = leaf;
        using var __ = issuer;

        var created = factory.Create(new KeyMetadata(), [issuer, leaf]);
        var key = Assert.IsAssignableFrom<AkpSecretKey>(created);

        Assert.True(key.HasPrivateKey);
        var certificateRawData = key.CertificateRawData?.ToArray();
        Assert.Equal(leaf.RawData, certificateRawData);
        var issuerRawData = Assert.Single(key.IssuerCertificatesRawData);
        var issuerBytes = issuerRawData.ToArray();
        Assert.Equal(issuer.RawData, issuerBytes);
    }

    #endregion

    #region CreatePkcs12 Tests

    [Fact]
    public void CreatePkcs12_FromAnMlDsaLeafAndItsIssuer_KeepsTheIssuersCertificate()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var leafKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        var (leaf, issuer) = CreateIssuedCertificate(leafKey);
        using var _ = leaf;
        using var __ = issuer;
        var pfx = new X509Certificate2Collection { issuer, leaf }.Export(
            X509ContentType.Pkcs12,
            Password
        );

        var created = factory.CreatePkcs12(new KeyMetadata(), pfx, Password);
        var key = Assert.IsAssignableFrom<AkpSecretKey>(created);

        Assert.True(key.HasPrivateKey);
        Assert.Equal("ML-DSA-87", key.AlgorithmName);
        var certificateRawData = key.CertificateRawData?.ToArray();
        Assert.Equal(leaf.RawData, certificateRawData);
        var issuerRawData = Assert.Single(key.IssuerCertificatesRawData);
        var issuerBytes = issuerRawData.ToArray();
        Assert.Equal(issuer.RawData, issuerBytes);
    }

    #endregion
}
#pragma warning restore SYSLIB5006
