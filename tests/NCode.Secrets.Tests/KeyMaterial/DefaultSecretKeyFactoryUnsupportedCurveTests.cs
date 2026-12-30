// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.KeyMaterial;

// The elliptic-curve imports of a key whose curve the platform doesn't support, or whose public point is off its
// curve: the platform refuses some of them with a PlatformNotSupportedException, and the factory with the
// CryptographicException that ISecretKeyFactory documents. See ADR-1609.
public class DefaultSecretKeyFactoryUnsupportedCurveTests : BaseTests
{
    private const string Password = "correct horse battery staple";

    // Why a test skips its check that the factory keeps the platform's PlatformNotSupportedException as the inner
    // exception: the platform refuses the key with a CryptographicException of its own, which the factory lets through.
    private const string PlatformThrowsItsOwnCryptographicException =
        "Needs a platform that refuses the key with a PlatformNotSupportedException, which the factory translates, and the platform's cryptography refuses it with a CryptographicException of its own, as Windows does for a PKCS#8 key whose curve identifier names no curve.";

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    // The PKCS#8 encrypted with Password under PBES2, with PBKDF2-HMAC-SHA256 and AES-256-CBC (RFC 8018), as an
    // EncryptedPrivateKeyInfo (RFC 5958): the platform encrypts only a key it can import.
    private static byte[] EncryptPkcs8(byte[] pkcs8)
    {
        byte[] salt = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] iv = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        const int iterationCount = 1000;
        var key = Rfc2898DeriveBytes.Pbkdf2(
            Password.AsSpan(),
            salt,
            iterationCount,
            HashAlgorithmName.SHA256,
            outputLength: 32
        );
        using var aes = Aes.Create();
        aes.Key = key;
        var ciphertext = aes.EncryptCbc(pkcs8, iv);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.113549.1.5.13"); // id-PBES2
                using (writer.PushSequence())
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.2.840.113549.1.5.12"); // id-PBKDF2
                        using (writer.PushSequence())
                        {
                            writer.WriteOctetString(salt);
                            writer.WriteInteger(iterationCount);
                            using (writer.PushSequence())
                            {
                                writer.WriteObjectIdentifier("1.2.840.113549.2.9"); // hmacWithSHA256
                                writer.WriteNull();
                            }
                        }
                    }

                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("2.16.840.1.101.3.4.1.42"); // aes256-CBC
                        writer.WriteOctetString(iv);
                    }
                }
            }

            writer.WriteOctetString(ciphertext);
        }
        return writer.Encode();
    }

    // What the platform's own elliptic-curve import throws for the key, or null when it imports the key.
    private static Exception? ImportWithThePlatform(Action<ECDsa> import)
    {
        using var key = ECDsa.Create();
        return Record.Exception(() => import(key));
    }

    private RemoteKeyBinding CreateSigningBinding() =>
        new()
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
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
                KeySpec = "ECC_NIST_P256",
                SigningAlgorithm = "ECDSA_SHA_256",
                DigestAlgorithm = HashAlgorithmName.SHA256,
                IsDerEncodedSignature = true,
            },
        };

    #region CreateEccSpki Tests

    [Fact]
    public void CreateEccSpki_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportSubjectPublicKeyInfo());

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccSpki(new KeyMetadata(), spki)
        );

        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    // The last byte is the last byte of the public point's y coordinate, so the changed point is off the curve.
    [Fact]
    public void CreateEccSpki_WithAPointOffTheCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        spki[^1] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccSpki(new KeyMetadata(), spki)
        );
    }

    #endregion

    #region CreateEccPem Tests

    [Fact]
    public void CreateEccPem_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sec1 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportECPrivateKey());
        var pem = PemEncoding.WriteString("EC PRIVATE KEY", sec1);

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccPem(new KeyMetadata(), pem)
        );

        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    #endregion

    #region CreatePem Tests

    [Fact]
    public void CreatePem_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sec1 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportECPrivateKey());
        var pem = PemEncoding.WriteString("EC PRIVATE KEY", sec1);

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreatePem(new KeyMetadata(), pem)
        );

        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    #endregion

    #region CreateEccRemote Tests

    [Fact]
    public void CreateEccRemote_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportSubjectPublicKeyInfo());
        var binding = CreateSigningBinding();

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccRemote(new KeyMetadata(), spki, binding)
        );

        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    #endregion

    #region CreateEccEncryptedPkcs8 Tests

    // The tests' own encryption of a valid key imports, so the tests of a key with an unknown curve fail on its curve.
    [Fact]
    public void CreateEccEncryptedPkcs8_WithAValidKeyTheTestsEncrypt_ImportsTheKey()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var encrypted = EncryptPkcs8(ecdsa.ExportPkcs8PrivateKey());

        var key = factory.CreateEccEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        using var exported = key.ExportECDsa();
        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfo(), exported.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void CreateEccEncryptedPkcs8_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportPkcs8PrivateKey());
        var encrypted = EncryptPkcs8(pkcs8);
        var platformException = ImportWithThePlatform(key =>
            key.ImportEncryptedPkcs8PrivateKey(Password, encrypted, out _)
        );

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccEncryptedPkcs8(new KeyMetadata(), encrypted, Password)
        );

        Assert.SkipUnless(
            platformException is PlatformNotSupportedException,
            PlatformThrowsItsOwnCryptographicException
        );
        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    #endregion

    #region CreateEccPkcs8 Tests

    [Fact]
    public void CreateEccPkcs8_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportPkcs8PrivateKey());
        var platformException = ImportWithThePlatform(key =>
            key.ImportPkcs8PrivateKey(pkcs8, out _)
        );

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccPkcs8(new KeyMetadata(), pkcs8)
        );

        Assert.SkipUnless(
            platformException is PlatformNotSupportedException,
            PlatformThrowsItsOwnCryptographicException
        );
        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    #endregion

    #region CreatePkcs8 Tests

    [Fact]
    public void CreatePkcs8_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportPkcs8PrivateKey());
        var platformException = ImportWithThePlatform(key =>
            key.ImportPkcs8PrivateKey(pkcs8, out _)
        );

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), pkcs8)
        );

        Assert.SkipUnless(
            platformException is PlatformNotSupportedException,
            PlatformThrowsItsOwnCryptographicException
        );
        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    #endregion

    #region CreateEccEncryptedPem Tests

    [Fact]
    public void CreateEccEncryptedPem_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportPkcs8PrivateKey());
        var encrypted = EncryptPkcs8(pkcs8);
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", encrypted);
        var platformException = ImportWithThePlatform(key =>
            key.ImportEncryptedPkcs8PrivateKey(Password, encrypted, out _)
        );

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.SkipUnless(
            platformException is PlatformNotSupportedException,
            PlatformThrowsItsOwnCryptographicException
        );
        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    #endregion

    #region CreateEncryptedPkcs8 Tests

    [Fact]
    public void CreateEncryptedPkcs8_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportPkcs8PrivateKey());
        var encrypted = EncryptPkcs8(pkcs8);
        var platformException = ImportWithThePlatform(key =>
            key.ImportEncryptedPkcs8PrivateKey(Password, encrypted, out _)
        );

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password)
        );

        Assert.SkipUnless(
            platformException is PlatformNotSupportedException,
            PlatformThrowsItsOwnCryptographicException
        );
        // The elliptic-curve family's failure is one of the failures of each family tried (ADR-1596 decision 4).
        var failures = Assert.IsType<AggregateException>(exception.InnerException);
        Assert.Single(failures.InnerExceptions, failure =>
            failure.InnerException is PlatformNotSupportedException
        );
    }

    #endregion

    #region CreateEncryptedPem Tests

    [Fact]
    public void CreateEncryptedPem_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportPkcs8PrivateKey());
        var encrypted = EncryptPkcs8(pkcs8);
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", encrypted);
        var platformException = ImportWithThePlatform(key =>
            key.ImportEncryptedPkcs8PrivateKey(Password, encrypted, out _)
        );

        var exception = Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.SkipUnless(
            platformException is PlatformNotSupportedException,
            PlatformThrowsItsOwnCryptographicException
        );
        // The elliptic-curve family's failure is one of the failures of each family tried (ADR-1596 decision 4).
        var failures = Assert.IsType<AggregateException>(exception.InnerException);
        Assert.Single(failures.InnerExceptions, failure =>
            failure.InnerException is PlatformNotSupportedException
        );
    }

    #endregion
}
