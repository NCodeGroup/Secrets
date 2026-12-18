// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

public class PublicRsaSecretKeyTests : BaseTests
{
    private static byte[] SignedData { get; } = "signed data"u8.ToArray();

    private static byte[] ContentKey { get; } = "a 32-byte content encryption key"u8.ToArray();

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    #region HasPrivateKey Property Tests

    // See ADR-1595 decision 1.
    [Fact]
    public void HasPrivateKey_Always_IsFalse()
    {
        using var rsa = RSA.Create(2048);
        var factory = CreateFactory();

        var key = factory.CreateRsaPublicKey(new KeyMetadata(), rsa);

        Assert.False(key.HasPrivateKey);
    }

    #endregion

    #region VerifyData Tests

    // See ADR-1702 decision 2.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrue()
    {
        using var rsa = RSA.Create(2048);
        var key = CreatePublicKey(rsa);
        var signature = Sign(rsa);

        var valid = Verify(key, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenThePaddingDiffers_ReturnsFalse()
    {
        using var rsa = RSA.Create(2048);
        var key = CreatePublicKey(rsa);
        var signature = Sign(rsa);

        var valid = key.VerifyData(
            SignedData,
            signature,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss
        );

        Assert.False(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        using var rsa = RSA.Create(2048);
        var key = CreatePublicKey(rsa);
        var signature = Sign(rsa);

        var first = Verify(key, signature);
        var second = Verify(key, signature);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(1, key.Pool.RetainedCount);
    }

    [Fact]
    public void VerifyData_WhenTheVerificationThrows_ReturnsTheVerifierToThePool()
    {
        using var rsa = RSA.Create(2048);
        var key = CreatePublicKey(rsa);
        var signature = Sign(rsa);
        Assert.Equal(0, key.Pool.RetainedCount);

        Assert.Throws<ArgumentNullException>(() =>
            key.VerifyData(SignedData, signature, default, RSASignaturePadding.Pkcs1)
        );

        Assert.Equal(1, key.Pool.RetainedCount);
    }

    // See ADR-1702 decision 1.
    [Fact]
    public void VerifyData_WhenNotOverridden_ExportsTheKeyForEachCall()
    {
        using var rsa = RSA.Create(2048);
        var key = new CountingRsaSecretKey(rsa);
        var signature = Sign(rsa);

        var first = Verify(key, signature);
        var second = Verify(key, signature);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(2, key.ExportCount);
    }

    #endregion

    #region Encrypt Tests

    // See ADR-1706 decision 2.
    [Fact]
    public void Encrypt_Always_EncryptsForThePrivateHalf()
    {
        using var rsa = RSA.Create(2048);
        var key = CreatePublicKey(rsa);
        var ciphertext = new byte[256];

        var written = key.Encrypt(ContentKey, ciphertext, RSAEncryptionPadding.OaepSHA256);

        Assert.Equal(256, written);
        Assert.Equal(ContentKey, rsa.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256));
    }

    [Fact]
    public void Encrypt_WhenCalledTwice_KeepsOneObject()
    {
        using var rsa = RSA.Create(2048);
        var key = CreatePublicKey(rsa);

        var first = Encrypt(key);
        var second = Encrypt(key);

        Assert.Equal(ContentKey, rsa.Decrypt(first, RSAEncryptionPadding.OaepSHA256));
        Assert.Equal(ContentKey, rsa.Decrypt(second, RSAEncryptionPadding.OaepSHA256));
        Assert.Equal(1, key.Pool.RetainedCount);
    }

    [Fact]
    public void Encrypt_WhenTheEncryptionThrows_ReturnsTheObjectToThePool()
    {
        using var rsa = RSA.Create(2048);
        var key = CreatePublicKey(rsa);
        Assert.Equal(0, key.Pool.RetainedCount);

        var exception = Assert.Throws<ArgumentException>(() =>
            key.Encrypt(ContentKey, new byte[16], RSAEncryptionPadding.OaepSHA256)
        );

        Assert.Equal("destination", exception.ParamName);
        Assert.Equal(1, key.Pool.RetainedCount);
    }

    // See ADR-1706 decision 1.
    [Fact]
    public void Encrypt_WhenNotOverridden_ExportsTheKeyForEachCall()
    {
        using var rsa = RSA.Create(2048);
        var key = new CountingRsaSecretKey(rsa);

        var first = Encrypt(key);
        var second = Encrypt(key);

        Assert.Equal(ContentKey, rsa.Decrypt(first, RSAEncryptionPadding.OaepSHA256));
        Assert.Equal(ContentKey, rsa.Decrypt(second, RSAEncryptionPadding.OaepSHA256));
        Assert.Equal(2, key.ExportCount);
    }

    #endregion

    #region Scaffolding

    private static PublicRsaSecretKey CreatePublicKey(RSA rsa)
    {
        var subjectPublicKeyInfo = rsa.ExportSubjectPublicKeyInfo();
        return new PublicRsaSecretKey(
            new KeyMetadata { KeyId = "kid" },
            2048,
            subjectPublicKeyInfo,
            certificateRawData: null
        );
    }

    // Signs the data as RS256 does: SHA-256 with PKCS #1 v1.5 padding.
    private static byte[] Sign(RSA rsa) =>
        rsa.SignData(SignedData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    private static bool Verify(RsaSecretKey key, byte[] signature) =>
        key.VerifyData(SignedData, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    // Encrypts the content key as RSA-OAEP-256 does: OAEP with SHA-256.
    private static byte[] Encrypt(RsaSecretKey key)
    {
        var ciphertext = new byte[256];
        var written = key.Encrypt(ContentKey, ciphertext, RSAEncryptionPadding.OaepSHA256);
        return ciphertext[..written];
    }

    private sealed class CountingRsaSecretKey(RSA rsa)
        : RsaSecretKey(new KeyMetadata { KeyId = "kid" }, 2048, certificateRawData: null)
    {
        public int ExportCount { get; private set; }

        public override bool HasPrivateKey => true;

        public override RSA ExportRSA()
        {
            ExportCount++;
            return RSA.Create(rsa.ExportParameters(includePrivateParameters: true));
        }
    }

    #endregion
}
