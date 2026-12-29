// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyTypes;

// See ADR-1560 (public-key import).
public class AsymmetricSecretKeyImportExportTests : BaseTests
{
    // The messages of the ArgumentException each descriptor throws for a PUBLIC KEY PEM that isn't a valid key of its
    // family.
    private const string NotAValidRsaKey = "The supplied public key PEM is not a valid RSA key.";

    private const string NotAValidEllipticCurveKey =
        "The supplied public key PEM is not a valid elliptic-curve key.";

    private static KeyMetadata Metadata { get; } =
        new()
        {
            KeyId = "kid-1",
            Use = "sig",
            Algorithm = "RS256",
        };

    private ISecretKeyFactory Factory { get; }

    public AsymmetricSecretKeyImportExportTests()
    {
        Factory = new DefaultSecretKeyFactory(
            SecretKeyMaterialProtector,
            new DefaultEccCurveCatalog([])
        );
    }

    private RsaSecretKeyTypeDescriptor Rsa() => new(Factory);

    private EccSecretKeyTypeDescriptor Ecc() => new(Factory, new DefaultEccCurveCatalog([]));

    private SymmetricSecretKeyTypeDescriptor Symmetric() =>
        new(Factory, new DefaultRandomNumberGenerator());

    // Imports public key material and returns a copy of the canonical DER the descriptor wrote, so a test can feed it
    // back into DeserializeKeyMaterial, mirroring the persistence path.
    private static ImportedSecretKeyMaterial Import(
        ISecretKeyTypeDescriptor descriptor,
        SecretKeyImportParameters parameters,
        out byte[] keyMaterial
    )
    {
        var buffer = BufferFactory.CreateArrayBufferWriter();
        var material = descriptor.ImportPublicKeyMaterial(parameters, ref buffer);
        keyMaterial = buffer.WrittenSpan.ToArray();
        return material;
    }

    #region RSA import

    [Fact]
    public void Rsa_ImportPem_ProducesSpkiMaterial()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportSubjectPublicKeyInfoPem();

        var material = Import(
            Rsa(),
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Pem,
                KeyMaterial = pem,
            },
            out _
        );

        Assert.Equal(SecretEncodings.Spki, material.SecretEncoding);
        Assert.Equal(2048, material.KeySizeBits);
    }

    [Fact]
    public void Rsa_ImportCertificate_ProducesX509Material()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(1)
        );
        var base64Der = BinaryTextEncoding.EncodeToString(
            certificate.Export(X509ContentType.Cert),
            BinaryTextFormat.Base64
        );

        var material = Import(
            Rsa(),
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Certificate,
                KeyMaterial = base64Der,
            },
            out _
        );

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(2048, material.KeySizeBits);
    }

    [Fact]
    public void Rsa_ImportPem_WithPrivateKey_IsRejected()
    {
        using var rsa = RSA.Create(2048);
        var privatePem = rsa.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(
                Rsa(),
                new SecretKeyImportParameters
                {
                    Format = SecretKeyImportFormats.Pem,
                    KeyMaterial = privatePem,
                },
                out _
            )
        );

        Assert.Equal("keyMaterial", exception.ParamName);
    }

    #endregion

    #region RSA deserialize + export round-trip

    [Fact]
    public void Rsa_ImportDeserializeExport_RoundTripsPublicKey()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportSubjectPublicKeyInfoPem();

        var descriptor = Rsa();
        var material = Import(
            descriptor,
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Pem,
                KeyMaterial = pem,
            },
            out var keyMaterial
        );

        var secretKey = (RsaSecretKey)
            descriptor.DeserializeKeyMaterial(Metadata, material.SecretEncoding, keyMaterial);

        var exported = descriptor.ExportPublicKey(secretKey);
        Assert.NotNull(exported);
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), exported.SubjectPublicKeyInfo.ToArray());
        Assert.Contains("-----BEGIN PUBLIC KEY-----", exported.Pem);
    }

    #endregion

    #region ECC import

    // A certificate whose key usage is key agreement alone holds a key .NET reads only as an ECDH key (#265).
    [Fact]
    public void Ecc_ImportKeyAgreementCertificate_ProducesX509Material()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        using var certificate = KeyAgreementCertificates.Create(ecdh);
        var base64Der = BinaryTextEncoding.EncodeToString(
            certificate.Export(X509ContentType.Cert),
            BinaryTextFormat.Base64
        );
        var descriptor = Ecc();

        var material = Import(
            descriptor,
            new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Certificate,
                KeyMaterial = base64Der,
            },
            out var keyMaterial
        );

        Assert.Equal(SecretEncodings.X509, material.SecretEncoding);
        Assert.Equal(384, material.KeySizeBits);
        var key = Assert.IsAssignableFrom<EccSecretKey>(
            descriptor.DeserializeKeyMaterial(Metadata, material.SecretEncoding, keyMaterial)
        );
        Assert.Equal(ecdh.ExportSubjectPublicKeyInfo(), key.ExportSubjectPublicKeyInfo());
    }

    #endregion

    #region ECC export

    // See ADR-1561: the key model exports any asymmetric key as its SubjectPublicKeyInfo, whether or not the catalog
    // names the curve; only a JSON Web Key projection needs the name.
    [Fact]
    public void Ecc_ExportPublicKey_WhenTheCatalogDoesNotHoldTheCurve_ExportsItsSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var secretKey = Factory.CreateEcc(Metadata, ecdsa);

        var exported = Ecc().ExportPublicKey(secretKey);

        Assert.NotNull(exported);
        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfo(), exported.SubjectPublicKeyInfo.ToArray());
        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfoPem(), exported.Pem);
    }

    #endregion

    #region A public key PEM that is not a valid key

    // A DER SEQUENCE that holds one INTEGER, which no SubjectPublicKeyInfo is.
    private static byte[] NotASubjectPublicKeyInfo { get; } = [0x30, 0x03, 0x02, 0x01, 0x00];

    // The import parameters of a PUBLIC KEY PEM whose contents are the given bytes.
    private static SecretKeyImportParameters PublicKeyPem(byte[] contents) =>
        new()
        {
            Format = SecretKeyImportFormats.Pem,
            KeyMaterial = PemEncoding.WriteString("PUBLIC KEY", contents),
        };

    // See ADR-1609: the descriptor refuses a PUBLIC KEY PEM that isn't a valid key of its family with the
    // ArgumentException that ISecretKeyTypeDescriptor documents, and keeps the platform's exception inside it.
    [Fact]
    public void Rsa_ImportPem_WhenTheContentsAreNotASubjectPublicKeyInfo_ThrowsArgumentException()
    {
        var parameters = PublicKeyPem(NotASubjectPublicKeyInfo);

        var exception = Assert.Throws<ArgumentException>(() => Import(Rsa(), parameters, out _));

        Assert.Equal(NotAValidRsaKey, exception.Message);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    [Fact]
    public void Rsa_ImportPem_WhenTheKeyIsAnEllipticCurveKey_ThrowsArgumentException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = PublicKeyPem(ecdsa.ExportSubjectPublicKeyInfo());

        var exception = Assert.Throws<ArgumentException>(() => Import(Rsa(), parameters, out _));

        Assert.Equal(NotAValidRsaKey, exception.Message);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    [Fact]
    public void Ecc_ImportPem_WhenTheContentsAreNotASubjectPublicKeyInfo_ThrowsArgumentException()
    {
        var parameters = PublicKeyPem(NotASubjectPublicKeyInfo);

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.Equal(NotAValidEllipticCurveKey, exception.Message);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    [Fact]
    public void Ecc_ImportPem_WhenTheKeyIsAnRsaKey_ThrowsArgumentException()
    {
        using var rsa = RSA.Create(2048);
        var parameters = PublicKeyPem(rsa.ExportSubjectPublicKeyInfo());

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.Equal(NotAValidEllipticCurveKey, exception.Message);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    [Fact]
    public void Ecc_ImportPem_WithAnUnknownCurve_ThrowsArgumentException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = UnknownCurveTestMaterial.WithAnUnknownCurve(ecdsa.ExportSubjectPublicKeyInfo());
        var parameters = PublicKeyPem(spki);

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.Equal(NotAValidEllipticCurveKey, exception.Message);
        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    // The last byte is the last byte of the public point's y coordinate, so the changed point is off the curve. The
    // platform refuses that point with a PlatformNotSupportedException on Windows and a CryptographicException on
    // Linux, so the test asks the platform's own import which exception it throws.
    [Fact]
    public void Ecc_ImportPem_WithAPointOffTheCurve_ThrowsArgumentException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        spki[^1] ^= 0x01;
        var parameters = PublicKeyPem(spki);
        using var platformKey = ECDsa.Create();
        var platformException = Record.Exception(() =>
            platformKey.ImportFromPem(parameters.KeyMaterial)
        );

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.Equal(NotAValidEllipticCurveKey, exception.Message);
        Assert.NotNull(platformException);
        Assert.IsType(platformException.GetType(), exception.InnerException);
    }

    #endregion

    #region Symmetric does not support public-key import or export

    [Fact]
    public void Symmetric_DoesNotSupportPublicKeyImportOrExport()
    {
        var descriptor = Symmetric();

        Assert.Empty(descriptor.PublicKeyImportFormats);
        Assert.False(descriptor.SupportsPublicKeyExport);
    }

    [Fact]
    public void Asymmetric_PublicKeyImportFormats_ArePemAndCertificate()
    {
        string[] expected = [SecretKeyImportFormats.Pem, SecretKeyImportFormats.Certificate];

        Assert.Equal(expected, Rsa().PublicKeyImportFormats);
        Assert.Equal(expected, Ecc().PublicKeyImportFormats);
    }

    [Theory]
    [InlineData("openssh")]
    [InlineData("JWK")]
    public void Rsa_ImportPublicKeyMaterial_WithAnUnknownFormat_IsRejected(string format)
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            Import(
                Rsa(),
                new SecretKeyImportParameters { Format = format, KeyMaterial = "{}" },
                out _
            )
        );

        Assert.Contains($"'{format}'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Symmetric_ImportPublicKeyMaterial_Throws()
    {
        Assert.Throws<NotSupportedException>(() =>
            Import(
                Symmetric(),
                new SecretKeyImportParameters
                {
                    Format = SecretKeyImportFormats.Pem,
                    KeyMaterial = "{}",
                },
                out _
            )
        );
    }

    #endregion
}
