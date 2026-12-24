// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

public class AsymmetricSecretKeyTests : BaseTests
{
    #region ExportSubjectPublicKeyInfo Tests

    [Fact]
    public void ExportSubjectPublicKeyInfo_Always_ReturnsTheSubjectPublicKeyInfoOfTheKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);

        var subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();

        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfo(), subjectPublicKeyInfo);
    }

    [Fact]
    public void ExportSubjectPublicKeyInfo_Always_MatchesThePem()
    {
        using var rsa = RSA.Create(2048);
        var key = CreateFactory().CreateRsaPublicKey(new KeyMetadata(), rsa);

        var subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();

        var expected = PublicKeyPem.ReadSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfoPem());
        Assert.Equal(expected, subjectPublicKeyInfo);
    }

    #endregion

    #region TryExportSubjectPublicKeyInfo Tests

    [Fact]
    public void TryExportSubjectPublicKeyInfo_WhenTheDestinationIsLargeEnough_WritesTheSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);
        var expected = ecdsa.ExportSubjectPublicKeyInfo();
        var destination = new byte[expected.Length + 16];

        var exported = key.TryExportSubjectPublicKeyInfo(destination, out var bytesWritten);

        Assert.True(exported);
        Assert.Equal(expected.Length, bytesWritten);
        Assert.Equal(expected, destination[..bytesWritten]);
    }

    [Fact]
    public void TryExportSubjectPublicKeyInfo_WhenTheDestinationIsTooSmall_ReturnsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);
        var destination = new byte[ecdsa.ExportSubjectPublicKeyInfo().Length - 1];

        var exported = key.TryExportSubjectPublicKeyInfo(destination, out var bytesWritten);

        Assert.False(exported);
        Assert.Equal(0, bytesWritten);
    }

    #endregion

    #region CertificateChainRawData Tests

    [Fact]
    public void CertificateChainRawData_WhenTheKeyHasACertificate_ListsItThenItsIssuers()
    {
        byte[] leaf = [0x30, 0x01];
        byte[] intermediate = [0x30, 0x02];
        byte[] root = [0x30, 0x03];
        var key = CreateRsaKey(leaf, [intermediate, root]);

        var chain = key.CertificateChainRawData.Select(rawData => rawData.ToArray()).ToList();

        Assert.Equal([leaf, intermediate, root], chain);
    }

    [Fact]
    public void CertificateChainRawData_WhenTheKeyHasNoCertificate_IsEmpty()
    {
        var key = CreateRsaKey(certificateRawData: null, issuerCertificatesRawData: null);

        Assert.Empty(key.CertificateChainRawData);
    }

    #endregion

    #region TryComputeCertificateHash Tests

    [Fact]
    public void TryComputeCertificateHash_WhenSha256_WritesTheHashOfTheExportedCertificate()
    {
        using var certificate = CreateSelfSignedCertificate();
        var key = CreateFactory().Create(new KeyMetadata(), certificate);
        using var exported = key.ExportCertificate();
        Assert.NotNull(exported);
        var expected = SHA256.HashData(exported.RawData);
        var hash = new byte[SHA256.HashSizeInBytes];

        var computed = key.TryComputeCertificateHash(
            HashAlgorithmName.SHA256,
            hash,
            out var bytesWritten
        );

        Assert.True(computed);
        Assert.Equal(SHA256.HashSizeInBytes, bytesWritten);
        Assert.Equal(expected, hash);
    }

    [Fact]
    public void TryComputeCertificateHash_WhenTheDestinationIsTooSmall_ReturnsFalse()
    {
        using var certificate = CreateSelfSignedCertificate();
        var key = CreateFactory().Create(new KeyMetadata(), certificate);
        var hash = new byte[SHA256.HashSizeInBytes - 1];

        var computed = key.TryComputeCertificateHash(
            HashAlgorithmName.SHA256,
            hash,
            out var bytesWritten
        );

        Assert.False(computed);
        Assert.Equal(0, bytesWritten);
    }

    [Fact]
    public void TryComputeCertificateHash_WhenTheKeyHasNoCertificate_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);
        var hash = new byte[SHA256.HashSizeInBytes];

        var exception = Assert.Throws<InvalidOperationException>(() =>
            key.TryComputeCertificateHash(HashAlgorithmName.SHA256, hash, out _)
        );

        Assert.Equal("The key has no certificate to hash.", exception.Message);
    }

    #endregion

    #region Scaffolding

    private static X509Certificate2 CreateSelfSignedCertificate()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256);
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        return request.CreateSelfSigned(notBefore, notBefore.AddHours(1));
    }

    private DefaultRsaSecretKey CreateRsaKey(
        ReadOnlyMemory<byte>? certificateRawData,
        IReadOnlyList<ReadOnlyMemory<byte>>? issuerCertificatesRawData
    ) =>
        new(
            SecretKeyMaterialProtector,
            new KeyMetadata(),
            modulusSizeBits: 2048,
            protectedPkcs8PrivateKey: ReadOnlyMemory<byte>.Empty,
            certificateRawData: certificateRawData,
            issuerCertificatesRawData: issuerCertificatesRawData
        );

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    #endregion
}
