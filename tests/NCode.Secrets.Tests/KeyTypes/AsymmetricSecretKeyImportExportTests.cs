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

    // The DER of P-256's object identifier, 1.2.840.10045.3.1.7 (RFC 5480). Its first content byte, 0x2A, changed to
    // 0x2B makes 1.3.840.10045.3.1.7, which names no curve.
    private static byte[] P256CurveOid { get; } =
    [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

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

        Assert.NotNull(exception.InnerException);
    }

    [Fact]
    public void Rsa_ImportPem_WhenTheKeyIsAnEllipticCurveKey_ThrowsArgumentException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = PublicKeyPem(ecdsa.ExportSubjectPublicKeyInfo());

        var exception = Assert.Throws<ArgumentException>(() => Import(Rsa(), parameters, out _));

        Assert.NotNull(exception.InnerException);
    }

    [Fact]
    public void Ecc_ImportPem_WhenTheContentsAreNotASubjectPublicKeyInfo_ThrowsArgumentException()
    {
        var parameters = PublicKeyPem(NotASubjectPublicKeyInfo);

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.NotNull(exception.InnerException);
    }

    [Fact]
    public void Ecc_ImportPem_WhenTheKeyIsAnRsaKey_ThrowsArgumentException()
    {
        using var rsa = RSA.Create(2048);
        var parameters = PublicKeyPem(rsa.ExportSubjectPublicKeyInfo());

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.NotNull(exception.InnerException);
    }

    [Fact]
    public void Ecc_ImportPem_WithAnUnknownCurve_ThrowsArgumentException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var index = spki.AsSpan().IndexOf(P256CurveOid);
        Assert.True(index >= 0, "The encoding holds no P-256 curve identifier.");
        spki[index + 2] = 0x2B;
        var parameters = PublicKeyPem(spki);

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.NotNull(exception.InnerException);
    }

    // The last byte is the last byte of the public point's y coordinate, so the changed point is off the curve.
    [Fact]
    public void Ecc_ImportPem_WithAPointOffTheCurve_ThrowsArgumentException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        spki[^1] ^= 0x01;
        var parameters = PublicKeyPem(spki);

        var exception = Assert.Throws<ArgumentException>(() => Import(Ecc(), parameters, out _));

        Assert.NotNull(exception.InnerException);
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
