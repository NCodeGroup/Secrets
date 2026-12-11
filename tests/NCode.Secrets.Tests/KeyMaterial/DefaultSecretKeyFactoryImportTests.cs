// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.KeyMaterial;

// ML-DSA's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006); see NCodeGroup/Jose ADR-1118.
#pragma warning disable SYSLIB5006

// The imports of password-protected key files and the imports that detect a key's family (ADR-1596).
public class DefaultSecretKeyFactoryImportTests : BaseTests
{
    private const string Password = "correct horse battery staple";

    private static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 1000);

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    [Fact]
    public void CreateRsaEncryptedPkcs8_RoundTripsTheKey()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var encrypted = rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateRsaEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        Assert.True(key.HasPrivateKey);
        using var exported = key.ExportRSA();
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateRsaEncryptedPem_RoundTripsTheKey()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateRsaEncryptedPem(new KeyMetadata(), pem, Password);

        Assert.True(key.HasPrivateKey);
        using var exported = key.ExportRSA();
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateRsaEncryptedPkcs8_WithAWrongPassword_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var encrypted = rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateRsaEncryptedPkcs8(new KeyMetadata(), encrypted, "wrong password")
        );
    }

    [Fact]
    public void CreateEccEncryptedPkcs8_RoundTripsTheKey()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var encrypted = ecdh.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEccEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        Assert.Equal("P-256", key.CurveName);
        using var exported = key.ExportECDiffieHellman();
        Assert.Equal(ecdh.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateEccEncryptedPem_RoundTripsTheKey()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var pem = ecdh.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEccEncryptedPem(new KeyMetadata(), pem, Password);

        Assert.Equal("P-384", key.CurveName);
        using var exported = key.ExportECDiffieHellman();
        Assert.Equal(ecdh.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateEccEncryptedPem_WithAWrongPassword_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdh.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccEncryptedPem(new KeyMetadata(), pem, "wrong password")
        );
    }

    [Fact]
    public void CreateAkpEncryptedPkcs8_RoundTripsTheKey()
    {
        if (!MLDsa.IsSupported)
            return;

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var encrypted = mlDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateAkpEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        Assert.True(key.HasPrivateKey);
        Assert.Equal("ML-DSA-65", key.AlgorithmName);
        using var exported = key.ExportMLDsa();
        Assert.Equal(mlDsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateAkpEncryptedPem_RoundTripsTheKey()
    {
        if (!MLDsa.IsSupported)
            return;

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var pem = mlDsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateAkpEncryptedPem(new KeyMetadata(), pem, Password);

        Assert.True(key.HasPrivateKey);
        Assert.Equal("ML-DSA-44", key.AlgorithmName);
        using var exported = key.ExportMLDsa();
        Assert.Equal(mlDsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreatePkcs12_WithoutAnIssuer_CreatesTheKeyOfItsCertificate()
    {
        var factory = CreateSecretKeyFactory();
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
        var pfx = certificate.Export(X509ContentType.Pkcs12, Password);

        var key = Assert.IsAssignableFrom<RsaSecretKey>(
            factory.CreatePkcs12(new KeyMetadata(), pfx, Password)
        );

        Assert.True(key.HasPrivateKey);
        Assert.Equal(certificate.Thumbprint, key.KeyId);
        Assert.Empty(key.IssuerCertificatesRawData);
    }

    [Fact]
    public void CreatePkcs12_WithAnIssuer_KeepsTheIssuersCertificate()
    {
        var factory = CreateSecretKeyFactory();
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (leaf, issuer) = DefaultSecretKeyFactoryTests.CreateIssuedCertificate(leafKey);
        using var _ = leaf;
        using var __ = issuer;
        var pfx = new X509Certificate2Collection { issuer, leaf }.Export(
            X509ContentType.Pkcs12,
            Password
        );
        Assert.NotNull(pfx);

        var key = Assert.IsAssignableFrom<EccSecretKey>(
            factory.CreatePkcs12(new KeyMetadata(), pfx, Password)
        );

        Assert.True(key.HasPrivateKey);
        Assert.Equal(leaf.RawData, key.CertificateRawData?.ToArray());
        var issuerRawData = Assert.Single(key.IssuerCertificatesRawData);
        Assert.Equal(issuer.RawData, issuerRawData.ToArray());
    }

    [Fact]
    public void CreatePkcs12_WithAWrongPassword_Throws()
    {
        var factory = CreateSecretKeyFactory();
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
        var pfx = certificate.Export(X509ContentType.Pkcs12, Password);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreatePkcs12(new KeyMetadata(), pfx, "wrong password")
        );
    }
}
