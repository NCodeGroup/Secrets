// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.Tests.Keys;
using NCode.Secrets.Tests.KeyTypes;

namespace NCode.Secrets.Tests.KeyMaterial;

// ML-DSA's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006); see NCodeGroup/Jose ADR-1118.
// The suppression spans the test class, which names [Experimental] post-quantum members throughout, and ends after it.
#pragma warning disable SYSLIB5006

// The imports of password-protected key files and the imports that detect a key's family (ADR-1596).
public class DefaultSecretKeyFactoryImportTests : BaseTests
{
    private const string Password = "correct horse battery staple";

    private static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 1000);

    // RFC 8410, section 10.3's example of an Ed25519 private key, as the RFC prints it: a family the model has no key type for.
    private static byte[] Ed25519Pkcs8 { get; } =
        BinaryTextEncoding.DecodeToArray(
            "302E020100300506032B657004220420D4EE72DBF913584AD5B6D8F1F769F8AD3AFE7C28CBF1D4FBE097A88F44755842",
            BinaryTextFormat.HexUpper
        );

    // Ed25519Pkcs8 encrypted with Password by OpenSSL 3.5.9, from a file holding its bytes: openssl pkcs8 -topk8
    // -inform DER -in ed25519.der -outform DER -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 1000
    // -passout "pass:correct horse battery staple". An encrypted key of a family the model has no key type for.
    private static byte[] Ed25519EncryptedPkcs8 { get; } =
        BinaryTextEncoding.DecodeToArray(
            "3081A3305F06092A864886F70D01050D3052303106092A864886F70D01050C3024041004FE18E43A13C697C5AB26CF6E"
                + "69C4BD020203E8300C06082A864886F70D02090500301D060960864801650304012A0410A52B3559E49F24F8D2131AD9"
                + "F40296550440D3C7900E2A9FEDCCB5010E6AA4B7394C34EE561E4AC39A716AB585E9035529565651C0A955A4C1D67EAE"
                + "5F0C6D2FEC7E52C79143C4074633AB43E095430C642E",
            BinaryTextFormat.HexUpper
        );

    // A PKCS#8 private key whose algorithm identifier is id-alg-ml-kem-768 (RFC 9935) and whose key is empty: where the
    // platform lacks ML-KEM, the BCL refuses it before it reads the key. DER assembled by hand, not by a tool: a
    // PrivateKeyInfo (RFC 5208) of version 0, the algorithm 2.16.840.1.101.3.4.4.2 without parameters, and an empty
    // OCTET STRING as its private key.
    private static byte[] MlKemPkcs8WithoutAKey { get; } =
        BinaryTextEncoding.DecodeToArray(
            "3012020100300B06096086480165030404020400",
            BinaryTextFormat.HexUpper
        );

    // A PKCS#8 private key whose algorithm identifier is id-slh-dsa-sha2-128s (RFC 9909) and whose key is empty: where
    // the platform lacks SLH-DSA, the BCL refuses it before it reads the key. DER assembled by hand, not by a tool: a
    // PrivateKeyInfo (RFC 5208) of version 0, the algorithm 2.16.840.1.101.3.4.3.20 without parameters, and an empty
    // OCTET STRING as its private key.
    private static byte[] SlhDsaPkcs8WithoutAKey { get; } =
        BinaryTextEncoding.DecodeToArray(
            "3012020100300B06096086480165030403140400",
            BinaryTextFormat.HexUpper
        );

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    #region CreateRsaEncryptedPem Tests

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
    public void CreateRsaEncryptedPem_WithAnUnencryptedPrivateKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateRsaEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreateRsaEncryptedPem_WithAWrongPassword_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateRsaEncryptedPem(new KeyMetadata(), pem, "wrong password")
        );
    }

    [Fact]
    public void CreateRsaEncryptedPem_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var encrypted = rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);
        var truncated = TruncateCiphertext(encrypted);
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", truncated);

        var exception = Assert.Throws<CryptographicException>(() =>
            factory.CreateRsaEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.IsType<ArgumentOutOfRangeException>(exception.InnerException);
    }

    #endregion

    #region CreateRsaEncryptedPkcs8 Tests

    [Fact]
    public void CreateRsaEncryptedPkcs8_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var truncated = TruncateCiphertext(rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe));

        var exception = Assert.Throws<CryptographicException>(() =>
            factory.CreateRsaEncryptedPkcs8(new KeyMetadata(), truncated, Password)
        );

        Assert.IsType<ArgumentOutOfRangeException>(exception.InnerException);
    }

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
    public void CreateRsaEncryptedPkcs8_WithBytesAfterTheKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        byte[] encrypted = [.. rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe), 0x00];

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateRsaEncryptedPkcs8(new KeyMetadata(), encrypted, Password)
        );
    }

    #endregion

    #region CreateEccEncryptedPem Tests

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
    public void CreateEccEncryptedPem_WithAnUnencryptedPrivateKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdh.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateEccEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    #endregion

    #region CreateEccEncryptedPkcs8 Tests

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
    public void CreateEccEncryptedPkcs8_WithBytesAfterTheKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] encrypted = [.. ecdh.ExportEncryptedPkcs8PrivateKey(Password, Pbe), 0x00];

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccEncryptedPkcs8(new KeyMetadata(), encrypted, Password)
        );
    }

    [Fact]
    public void CreateEccEncryptedPkcs8_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var truncated = TruncateCiphertext(ecdsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe));

        var exception = Assert.Throws<CryptographicException>(() =>
            factory.CreateEccEncryptedPkcs8(new KeyMetadata(), truncated, Password)
        );

        Assert.IsType<ArgumentOutOfRangeException>(exception.InnerException);
    }

    #endregion

    #region CreateAkpEncryptedPem Tests

    [Fact]
    public void CreateAkpEncryptedPem_RoundTripsTheKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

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
    public void CreateAkpEncryptedPem_WithAnUnencryptedPrivateKey_Throws()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var pem = mlDsa.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateAkpEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreateAkpEncryptedPem_WithAWrongPassword_Throws()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var pem = mlDsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateAkpEncryptedPem(new KeyMetadata(), pem, "wrong password")
        );
    }

    #endregion

    #region CreateAkpEncryptedPkcs8 Tests

    [Fact]
    public void CreateAkpEncryptedPkcs8_RoundTripsTheKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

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
    public void CreateAkpEncryptedPkcs8_WithAWrongPassword_Throws()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var encrypted = mlDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateAkpEncryptedPkcs8(new KeyMetadata(), encrypted, "wrong password")
        );
    }

    [Fact]
    public void CreateAkpEncryptedPkcs8_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var truncated = TruncateCiphertext(mlDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe));

        var exception = Assert.Throws<CryptographicException>(() =>
            factory.CreateAkpEncryptedPkcs8(new KeyMetadata(), truncated, Password)
        );

        Assert.IsType<ArgumentOutOfRangeException>(exception.InnerException);
    }

    #endregion

    #region CreateMlKemEncryptedPkcs8 Tests

    [Fact]
    public void CreateMlKemEncryptedPkcs8_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var factory = CreateSecretKeyFactory();
        using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var encrypted = key.ExportEncryptedPkcs8PrivateKey(Password, Pbe);
        var truncated = TruncateCiphertext(encrypted);

        var exception = Assert.Throws<CryptographicException>(() =>
            factory.CreateMlKemEncryptedPkcs8(new KeyMetadata(), truncated, Password)
        );

        Assert.IsType<ArgumentOutOfRangeException>(exception.InnerException);
    }

    #endregion

    #region CreateSlhDsaEncryptedPkcs8 Tests

    [Fact]
    public void CreateSlhDsaEncryptedPkcs8_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var encrypted = key.ExportEncryptedPkcs8PrivateKey(Password, Pbe);
        var truncated = TruncateCiphertext(encrypted);

        var exception = Assert.Throws<CryptographicException>(() =>
            factory.CreateSlhDsaEncryptedPkcs8(new KeyMetadata(), truncated, Password)
        );

        Assert.IsType<ArgumentOutOfRangeException>(exception.InnerException);
    }

    #endregion

    #region CreateCompositeMlDsaEncryptedPkcs8 Tests

    [Fact]
    public void CreateCompositeMlDsaEncryptedPkcs8_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        var factory = CreateSecretKeyFactory();
        using var key = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);
        var encrypted = key.ExportEncryptedPkcs8PrivateKey(Password, Pbe);
        var truncated = TruncateCiphertext(encrypted);

        var exception = Assert.Throws<CryptographicException>(() =>
            factory.CreateCompositeMlDsaEncryptedPkcs8(new KeyMetadata(), truncated, Password)
        );

        Assert.IsType<ArgumentOutOfRangeException>(exception.InnerException);
    }

    #endregion

    #region Scaffolding

    // A ciphertext of the length the platform's block cipher refuses, as a fuzzer finds it, which the BCL reports with
    // ArgumentOutOfRangeException instead of CryptographicException.
    private static byte[] TruncateCiphertext(byte[] encryptedPkcs8)
    {
        var reader = new AsnReader(encryptedPkcs8, AsnEncodingRules.DER).ReadSequence();
        var algorithm = reader.ReadEncodedValue();
        var ciphertext = reader.ReadOctetString();

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(algorithm.Span);
            writer.WriteOctetString(ciphertext.AsSpan(0, ciphertext.Length - 1));
        }

        return writer.Encode();
    }

    #endregion

    #region CreatePkcs12 Tests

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

    [Fact]
    public void CreatePkcs12_WithNoPrivateKey_Throws()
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
        var rawData = certificate.RawData;
        using var publicCertificate = X509CertificateLoader.LoadCertificate(rawData);
        var pfx = publicCertificate.Export(X509ContentType.Pkcs12, Password);

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreatePkcs12(new KeyMetadata(), pfx, Password)
        );

        Assert.Equal("bytes", exception.ParamName);
    }

    #endregion

    #region CreatePkcs8 Tests

    [Fact]
    public void CreatePkcs8_FromAnRsaKey_CreatesAnRsaKey()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pkcs8 = rsa.ExportPkcs8PrivateKey();

        var key = factory.CreatePkcs8(new KeyMetadata(), pkcs8);

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(key);
        using var exported = rsaKey.ExportRSA();
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreatePkcs8_FromAnEllipticCurveKey_CreatesAnEccKey()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = ecdh.ExportPkcs8PrivateKey();

        var key = factory.CreatePkcs8(new KeyMetadata(), pkcs8);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        Assert.Equal("P-256", eccKey.CurveName);
        using var exported = eccKey.ExportECDiffieHellman();
        Assert.Equal(ecdh.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreatePkcs8_FromAnMlDsaKey_CreatesAnAkpKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        var pkcs8 = mlDsa.ExportPkcs8PrivateKey();

        var key = factory.CreatePkcs8(new KeyMetadata(), pkcs8);

        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        Assert.Equal("ML-DSA-87", akpKey.AlgorithmName);
    }

    [Theory]
    [MemberData(
        nameof(MlKemSecretKeyTests.ParameterSetNames),
        MemberType = typeof(MlKemSecretKeyTests)
    )]
    public void CreatePkcs8_FromAnMlKemKey_CreatesAnMlKemKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var factory = CreateSecretKeyFactory();
        Assert.True(MlKemParameterSets.TryGetByName(name, out var algorithm));
        using var mlKem = MLKem.GenerateKey(algorithm);
        var pkcs8 = mlKem.ExportPkcs8PrivateKey();

        var key = factory.CreatePkcs8(new KeyMetadata(), pkcs8);

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        Assert.Equal(name, mlKemKey.AlgorithmName);
    }

    [Fact]
    public void CreatePkcs8_FromAnMlKemKey_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        var factory = CreateSecretKeyFactory();

        Assert.Throws<PlatformNotSupportedException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), MlKemPkcs8WithoutAKey)
        );
    }

    [Theory]
    [MemberData(
        nameof(SlhDsaSecretKeyTests.ParameterSetNames),
        MemberType = typeof(SlhDsaSecretKeyTests)
    )]
    public void CreatePkcs8_FromAnSlhDsaKey_CreatesAnSlhDsaKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var factory = CreateSecretKeyFactory();
        Assert.True(SlhDsaParameterSets.TryGetByName(name, out var algorithm));
        using var slhDsa = SlhDsa.GenerateKey(algorithm);
        var pkcs8 = slhDsa.ExportPkcs8PrivateKey();

        var key = factory.CreatePkcs8(new KeyMetadata(), pkcs8);

        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal(name, slhDsaKey.AlgorithmName);
    }

    [Fact]
    public void CreatePkcs8_FromAnSlhDsaKey_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        var factory = CreateSecretKeyFactory();

        Assert.Throws<PlatformNotSupportedException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), SlhDsaPkcs8WithoutAKey)
        );
    }

    [Theory]
    [MemberData(
        nameof(CompositeMlDsaAlgorithmsTests.CombinationNames),
        MemberType = typeof(CompositeMlDsaAlgorithmsTests)
    )]
    public void CreatePkcs8_FromACompositeMlDsaKey_CreatesACompositeMlDsaKey(string name)
    {
        Assert.True(CompositeMlDsaAlgorithms.TryGetByName(name, out var algorithm));
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        var factory = CreateSecretKeyFactory();
        using var compositeMLDsa = CompositeMLDsa.GenerateKey(algorithm);
        var pkcs8 = compositeMLDsa.ExportPkcs8PrivateKey();

        var key = factory.CreatePkcs8(new KeyMetadata(), pkcs8);

        var compositeKey = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(key);
        Assert.Equal(name, compositeKey.AlgorithmName);
    }

    [Fact]
    public void CreatePkcs8_FromACompositeMlDsaKey_WhereThePlatformLacksTheCombination_Throws()
    {
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );

        var factory = CreateSecretKeyFactory();
        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            32
        );

        Assert.Throws<PlatformNotSupportedException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), pkcs8)
        );
    }

    [Fact]
    public void CreatePkcs8_ForAFamilyWithoutAKeyType_Throws()
    {
        var factory = CreateSecretKeyFactory();

        Assert.Throws<NotSupportedException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), Ed25519Pkcs8)
        );
    }

    [Fact]
    public void CreatePkcs8_WithMalformedBytes_Throws()
    {
        var factory = CreateSecretKeyFactory();
        byte[] malformed = [0x30, 0x03, 0x02, 0x01];

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), malformed)
        );
    }

    #endregion

    #region CreatePem Tests

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CreatePem_FromAnRsaKey_CreatesAnRsaKey(bool pkcs8)
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = pkcs8 ? rsa.ExportPkcs8PrivateKeyPem() : rsa.ExportRSAPrivateKeyPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(key);
        using var exported = rsaKey.ExportRSA();
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CreatePem_FromAnEllipticCurveKey_CreatesAnEccKey(bool pkcs8)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = pkcs8 ? ecdh.ExportPkcs8PrivateKeyPem() : ecdh.ExportECPrivateKeyPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        using var exported = eccKey.ExportECDiffieHellman();
        Assert.Equal(ecdh.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreatePem_FromAnMlDsaKey_CreatesAnAkpKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var pem = mlDsa.ExportPkcs8PrivateKeyPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        Assert.Equal("ML-DSA-44", akpKey.AlgorithmName);
    }

    [Fact]
    public void CreatePem_FromAnMlKemKey_CreatesAnMlKemKey()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var factory = CreateSecretKeyFactory();
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem512);
        var pem = mlKem.ExportPkcs8PrivateKeyPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        Assert.Equal("ML-KEM-512", mlKemKey.AlgorithmName);
    }

    [Fact]
    public void CreatePem_FromAnSlhDsaKey_CreatesAnSlhDsaKey()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake128f);
        var pem = slhDsa.ExportPkcs8PrivateKeyPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal("SLH-DSA-SHAKE-128f", slhDsaKey.AlgorithmName);
    }

    [Fact]
    public void CreatePem_FromACompositeMlDsaKey_CreatesACompositeMlDsaKey()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256;
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        var factory = CreateSecretKeyFactory();
        using var compositeMLDsa = CompositeMLDsa.GenerateKey(algorithm);
        var pem = compositeMLDsa.ExportPkcs8PrivateKeyPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var compositeKey = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(key);
        Assert.Equal(algorithm.Name, compositeKey.AlgorithmName);
    }

    [Fact]
    public void CreatePem_FromACompositeMlDsaKey_WhereThePlatformLacksTheCombination_Throws()
    {
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );

        var factory = CreateSecretKeyFactory();
        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            32
        );
        var pem = PemEncoding.WriteString("PRIVATE KEY", pkcs8);

        Assert.Throws<PlatformNotSupportedException>(() =>
            factory.CreatePem(new KeyMetadata(), pem)
        );
    }

    [Fact]
    public void CreatePem_WithACertificateBeforeTheKey_SkipsTheCertificate()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        var pem = certificate.ExportCertificatePem() + "\n" + ecdsa.ExportPkcs8PrivateKeyPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        Assert.IsAssignableFrom<EccSecretKey>(key);
    }

    [Fact]
    public void CreatePem_ForAFamilyWithoutAKeyType_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var pem = PemEncoding.WriteString("PRIVATE KEY", Ed25519Pkcs8);

        Assert.Throws<NotSupportedException>(() => factory.CreatePem(new KeyMetadata(), pem));
    }

    [Fact]
    public void CreatePem_WithNoPrivateKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportSubjectPublicKeyInfoPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreatePem(new KeyMetadata(), pem)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreatePem_WithTwoPrivateKeys_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = rsa.ExportPkcs8PrivateKeyPem() + "\n" + ecdh.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreatePem(new KeyMetadata(), pem)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreatePem_WithAnEncryptedPrivateKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdh.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreatePem(new KeyMetadata(), pem)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreatePem_WithAnRsaPrivateKeyAndAPublicKey_CreatesTheRsaKey()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportRSAPrivateKeyPem() + "\n" + rsa.ExportSubjectPublicKeyInfoPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(key);
        Assert.True(rsaKey.HasPrivateKey);
    }

    [Fact]
    public void CreatePem_WithAnEllipticCurvePrivateKeyAndAPublicKey_CreatesTheEccKey()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdh.ExportECPrivateKeyPem() + "\n" + ecdh.ExportSubjectPublicKeyInfoPem();

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        Assert.True(eccKey.HasPrivateKey);
    }

    [Fact]
    public void CreatePem_WithMalformedPkcs8_Throws()
    {
        var factory = CreateSecretKeyFactory();
        byte[] malformed = [0x30, 0x03, 0x02, 0x01];
        var pem = PemEncoding.WriteString("PRIVATE KEY", malformed);

        Assert.ThrowsAny<CryptographicException>(() => factory.CreatePem(new KeyMetadata(), pem));
    }

    #endregion

    #region CreateEncryptedPkcs8 Tests

    [Fact]
    public void CreateEncryptedPkcs8_FromAnRsaKey_CreatesAnRsaKey()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var encrypted = rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(key);
        using var exported = rsaKey.ExportRSA();
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateEncryptedPkcs8_FromAnEllipticCurveKey_CreatesAnEccKey()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var encrypted = ecdh.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        using var exported = eccKey.ExportECDiffieHellman();
        Assert.Equal(ecdh.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateEncryptedPkcs8_FromAnMlDsaKey_CreatesAnAkpKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var encrypted = mlDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        Assert.Equal("ML-DSA-65", akpKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPkcs8_FromAnMlKemKey_CreatesAnMlKemKey()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var factory = CreateSecretKeyFactory();
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var encrypted = mlKem.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        Assert.Equal("ML-KEM-768", mlKemKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPkcs8_FromAnSlhDsaKey_CreatesAnSlhDsaKey()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_192f);
        var encrypted = slhDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal("SLH-DSA-SHA2-192f", slhDsaKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPkcs8_FromACompositeMlDsaKey_CreatesACompositeMlDsaKey()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384;
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        var factory = CreateSecretKeyFactory();
        using var compositeMLDsa = CompositeMLDsa.GenerateKey(algorithm);
        var encrypted = compositeMLDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        var compositeKey = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(key);
        Assert.Equal(algorithm.Name, compositeKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPkcs8_FromABrainpoolCompositeMlDsaKeyThePlatformLacks_Throws()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(
                CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1
            ),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );

        var factory = CreateSecretKeyFactory();
        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();
        var encrypted = CompositeMlDsaTestMaterial.Encrypt(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            pkcs8
        );

        Assert.Throws<PlatformNotSupportedException>(() =>
            factory.CreateEncryptedPkcs8(
                new KeyMetadata(),
                encrypted,
                CompositeMlDsaTestMaterial.Password
            )
        );
    }

    [Fact]
    public void CreateEncryptedPkcs8_FromAnEd25519CompositeMlDsaKeyThePlatformLacks_Throws()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );

        var factory = CreateSecretKeyFactory();
        var pkcs8 = CompositeMlDsaTestMaterial.CreateEdDsaPkcs8(
            CompositeMlDsaTestMaterial.MLDsa44WithEd25519Oid,
            32
        );
        var encrypted = CompositeMlDsaTestMaterial.Encrypt(
            CompositeMLDsaAlgorithm.MLDsa44WithEd25519,
            pkcs8
        );

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPkcs8(
                new KeyMetadata(),
                encrypted,
                CompositeMlDsaTestMaterial.Password
            )
        );
    }

    [Fact]
    public void CreateEncryptedPkcs8_WithAWrongPassword_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var encrypted = ecdh.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, "wrong password")
        );

        var failures = Assert.IsType<AggregateException>(exception.InnerException);
        var familiesTried =
            2
            + (MLDsa.IsSupported ? 1 : 0)
            + (MLKem.IsSupported ? 1 : 0)
            + (SlhDsa.IsSupported ? 1 : 0)
            + (CompositeMLDsa.IsSupported ? 1 : 0);
        Assert.Equal(familiesTried, failures.InnerExceptions.Count);
    }

    [Fact]
    public void CreateEncryptedPkcs8_WithAWrongPassword_WhereThePlatformLacksCompositeMlDsa_TriesNoCompositeKey()
    {
        Assert.SkipWhen(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaPresent);

        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var encrypted = ecdh.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, "wrong password")
        );

        var failures = Assert.IsType<AggregateException>(exception.InnerException);
        var familiesTried =
            2
            + (MLDsa.IsSupported ? 1 : 0)
            + (MLKem.IsSupported ? 1 : 0)
            + (SlhDsa.IsSupported ? 1 : 0);
        Assert.Equal(familiesTried, failures.InnerExceptions.Count);
    }

    [Fact]
    public void CreateEncryptedPkcs8_WithBytesAfterTheKey_ThrowsForTheBytes()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        byte[] encrypted = [.. rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe), 0x00];

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password)
        );

        Assert.Equal(
            "The encrypted PKCS#8 private key is followed by bytes it does not account for.",
            exception.Message
        );
    }

    [Fact]
    public void CreateEncryptedPkcs8_ForAFamilyWithoutAKeyType_Throws()
    {
        var factory = CreateSecretKeyFactory();

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPkcs8(new KeyMetadata(), Ed25519EncryptedPkcs8, Password)
        );
    }

    [Fact]
    public void CreateEncryptedPkcs8_WithATruncatedCiphertext_ThrowsACryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var truncated = TruncateCiphertext(rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe));

        Assert.Throws<CryptographicException>(() =>
            factory.CreateEncryptedPkcs8(new KeyMetadata(), truncated, Password)
        );
    }

    #endregion

    #region CreateEncryptedPem Tests

    [Fact]
    public void CreateEncryptedPem_FromAnRsaKey_CreatesAnRsaKey()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEncryptedPem(new KeyMetadata(), pem, Password);

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(key);
        using var exported = rsaKey.ExportRSA();
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateEncryptedPem_FromAnEllipticCurveKey_CreatesAnEccKey()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var pem = ecdh.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEncryptedPem(new KeyMetadata(), pem, Password);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        Assert.Equal("P-384", eccKey.CurveName);
        using var exported = eccKey.ExportECDiffieHellman();
        Assert.Equal(ecdh.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateEncryptedPem_FromAnMlDsaKey_CreatesAnAkpKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var pem = mlDsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEncryptedPem(new KeyMetadata(), pem, Password);

        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        Assert.Equal("ML-DSA-44", akpKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPem_FromAnMlKemKey_CreatesAnMlKemKey()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var factory = CreateSecretKeyFactory();
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        var pem = mlKem.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEncryptedPem(new KeyMetadata(), pem, Password);

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        Assert.Equal("ML-KEM-1024", mlKemKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPem_FromAnSlhDsaKey_CreatesAnSlhDsaKey()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake256s);
        var pem = slhDsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEncryptedPem(new KeyMetadata(), pem, Password);

        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal("SLH-DSA-SHAKE-256s", slhDsaKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPem_FromACompositeMlDsaKey_CreatesACompositeMlDsaKey()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss;
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        var factory = CreateSecretKeyFactory();
        using var compositeMLDsa = CompositeMLDsa.GenerateKey(algorithm);
        var pem = compositeMLDsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEncryptedPem(new KeyMetadata(), pem, Password);

        var compositeKey = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(key);
        Assert.Equal(algorithm.Name, compositeKey.AlgorithmName);
    }

    [Fact]
    public void CreateEncryptedPem_FromABrainpoolCompositeMlDsaKeyThePlatformLacks_Throws()
    {
        Assert.SkipUnless(CompositeMLDsa.IsSupported, PostQuantumSkipReasons.CompositeMLDsaMissing);
        Assert.SkipWhen(
            CompositeMLDsa.IsAlgorithmSupported(
                CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1
            ),
            PostQuantumSkipReasons.CompositeMLDsaCombinationPresent
        );

        var factory = CreateSecretKeyFactory();
        var pkcs8 = CompositeMlDsaTestMaterial.CreateMLDsa65WithECDsaBrainpoolP256r1Pkcs8();
        var encrypted = CompositeMlDsaTestMaterial.Encrypt(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            pkcs8
        );
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", encrypted);

        Assert.Throws<PlatformNotSupportedException>(() =>
            factory.CreateEncryptedPem(new KeyMetadata(), pem, CompositeMlDsaTestMaterial.Password)
        );
    }

    [Fact]
    public void CreateEncryptedPem_WithAWrongPassword_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPem(new KeyMetadata(), pem, "wrong password")
        );
    }

    [Fact]
    public void CreateEncryptedPem_WithAnUnencryptedPrivateKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdh.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreateEncryptedPem_WithNoPrivateKey_Throws()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdh.ExportSubjectPublicKeyInfoPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreateEncryptedPem_ForAFamilyWithoutAKeyType_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", Ed25519EncryptedPkcs8);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPem(new KeyMetadata(), pem, Password)
        );
    }

    #endregion
}
#pragma warning restore SYSLIB5006
