// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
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
}
