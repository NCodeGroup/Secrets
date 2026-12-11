// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyMaterial;

// The imports of an elliptic-curve key that ECDsa exported, whose PKCS#8 can name a signing-only key usage (ADR-1602).
public class DefaultSecretKeyFactoryEcdsaImportTests : BaseTests
{
    private const string Password = "correct horse battery staple";

    private static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 1000);

    private static ECDsa CreateEcdsa(string curveName)
    {
        var curve = curveName switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => throw new ArgumentOutOfRangeException(nameof(curveName)),
        };
        return ECDsa.Create(curve);
    }

    // The key holds the ECDsa key's private key: it signs as that key and exports as an ECDiffieHellman key too.
    private static void AssertHoldsTheKey(ECDsa ecdsa, EccSecretKey key, string curveName)
    {
        byte[] data = [1, 2, 3, 4];
        Assert.Equal(curveName, key.CurveName);
        Assert.True(key.HasPrivateKey);

        using var exportedEcdsa = key.ExportECDsa();
        var signature = exportedEcdsa.SignData(data, HashAlgorithmName.SHA256);
        Assert.True(ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256));

        using var exportedEcdh = key.ExportECDiffieHellman();
        Assert.Equal(ecdsa.ExportSubjectPublicKeyInfo(), exportedEcdh.ExportSubjectPublicKeyInfo());
    }

    // The ECDsa key's unencrypted PKCS#8 with the attribute Windows writes into its encrypted export: a key usage
    // (2.5.29.15, RFC 5280) of digitalSignature alone, in the PrivateKeyInfo's attributes (RFC 5208).
    private static byte[] ExportPkcs8WithASigningKeyUsage(ECDsa ecdsa)
    {
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        var privateKeyInfo = new AsnReader(pkcs8, AsnEncodingRules.DER).ReadSequence();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            while (privateKeyInfo.HasData)
            {
                var field = privateKeyInfo.ReadEncodedValue();
                writer.WriteEncodedValue(field.Span);
            }

            using (writer.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0)))
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("2.5.29.15");
                using (writer.PushSetOf())
                    writer.WriteBitString([0x80], unusedBitCount: 7);
            }
        }
        return writer.Encode();
    }

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    #region CreateEccEncryptedPem Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreateEccEncryptedPem_FromAnEcdsaExport_RoundTripsTheKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var pem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEccEncryptedPem(new KeyMetadata(), pem, Password);

        AssertHoldsTheKey(ecdsa, key, curveName);
    }

    #endregion

    #region CreateEccEncryptedPkcs8 Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreateEccEncryptedPkcs8_FromAnEcdsaExport_RoundTripsTheKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var encrypted = ecdsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEccEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        AssertHoldsTheKey(ecdsa, key, curveName);
    }

    #endregion

    #region CreateEncryptedPem Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreateEncryptedPem_FromAnEcdsaExport_CreatesAnEccKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var pem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = factory.CreateEncryptedPem(new KeyMetadata(), pem, Password);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        AssertHoldsTheKey(ecdsa, eccKey, curveName);
    }

    #endregion

    #region CreateEncryptedPkcs8 Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreateEncryptedPkcs8_FromAnEcdsaExport_CreatesAnEccKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var encrypted = ecdsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = factory.CreateEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        AssertHoldsTheKey(ecdsa, eccKey, curveName);
    }

    #endregion

    #region CreateEccPkcs8 Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreateEccPkcs8_WithASigningKeyUsage_RoundTripsTheKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var pkcs8 = ExportPkcs8WithASigningKeyUsage(ecdsa);

        var key = factory.CreateEccPkcs8(new KeyMetadata(), pkcs8);

        AssertHoldsTheKey(ecdsa, key, curveName);
    }

    #endregion

    #region CreateEccPem Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreateEccPem_WithASigningKeyUsage_RoundTripsTheKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var pkcs8 = ExportPkcs8WithASigningKeyUsage(ecdsa);
        var pem = PemEncoding.WriteString("PRIVATE KEY", pkcs8);

        var key = factory.CreateEccPem(new KeyMetadata(), pem);

        AssertHoldsTheKey(ecdsa, key, curveName);
    }

    #endregion

    #region CreatePkcs8 Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreatePkcs8_WithASigningKeyUsage_CreatesAnEccKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var pkcs8 = ExportPkcs8WithASigningKeyUsage(ecdsa);

        var key = factory.CreatePkcs8(new KeyMetadata(), pkcs8);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        AssertHoldsTheKey(ecdsa, eccKey, curveName);
    }

    #endregion

    #region CreatePem Tests

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    public void CreatePem_WithASigningKeyUsage_CreatesAnEccKey(string curveName)
    {
        var factory = CreateSecretKeyFactory();
        using var ecdsa = CreateEcdsa(curveName);
        var pkcs8 = ExportPkcs8WithASigningKeyUsage(ecdsa);
        var pem = PemEncoding.WriteString("PRIVATE KEY", pkcs8);

        var key = factory.CreatePem(new KeyMetadata(), pem);

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        AssertHoldsTheKey(ecdsa, eccKey, curveName);
    }

    #endregion
}
