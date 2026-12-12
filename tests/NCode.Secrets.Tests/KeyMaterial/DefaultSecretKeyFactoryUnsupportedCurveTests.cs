// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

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
    // The DER of P-256's object identifier, 1.2.840.10045.3.1.7 (RFC 5480). Its first content byte, 0x2A, changed to
    // 0x2B makes 1.3.840.10045.3.1.7, which names no curve.
    private static byte[] P256CurveOid { get; } =
    [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    // A copy of a P-256 key's encoding whose curve identifier names no curve.
    private static byte[] WithAnUnknownCurve(byte[] encoded)
    {
        var index = encoded.AsSpan().IndexOf(P256CurveOid);
        Assert.True(index >= 0, "The encoding holds no P-256 curve identifier.");

        var changed = encoded.ToArray();
        changed[index + 2] = 0x2B;
        return changed;
    }

    private RemoteKeyBinding CreateSigningBinding() =>
        new()
        {
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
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
        var spki = WithAnUnknownCurve(ecdsa.ExportSubjectPublicKeyInfo());

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccSpki(new KeyMetadata(), spki)
        );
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
        var sec1 = WithAnUnknownCurve(ecdsa.ExportECPrivateKey());
        var pem = PemEncoding.WriteString("EC PRIVATE KEY", sec1);

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccPem(new KeyMetadata(), pem)
        );
    }

    #endregion

    #region CreatePem Tests

    [Fact]
    public void CreatePem_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sec1 = WithAnUnknownCurve(ecdsa.ExportECPrivateKey());
        var pem = PemEncoding.WriteString("EC PRIVATE KEY", sec1);

        Assert.ThrowsAny<CryptographicException>(() => factory.CreatePem(new KeyMetadata(), pem));
    }

    #endregion

    #region CreateEccRemote Tests

    [Fact]
    public void CreateEccRemote_WithAnUnknownCurve_ThrowsCryptographicException()
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = WithAnUnknownCurve(ecdsa.ExportSubjectPublicKeyInfo());
        var binding = CreateSigningBinding();

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccRemote(new KeyMetadata(), spki, binding)
        );
    }

    #endregion
}
