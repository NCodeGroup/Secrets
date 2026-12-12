// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006).
// See ADR-1605 decision 8: the suppression spans the test class, which names [Experimental] members, and ends after it.
#pragma warning disable SYSLIB5006

public sealed class Pkcs8OnlyCompositeMLDsaTests
{
    #region Algorithm Property Tests

    [Fact]
    public void Algorithm_OfACombinationThePlatformLacks_IsThatCombination()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa44WithEd25519;

        using var stub = new Pkcs8OnlyCompositeMLDsa(algorithm, [0]);

        Assert.Equal(algorithm, stub.Algorithm);
    }

    #endregion

    #region ExportEncryptedPkcs8PrivateKey Tests

    [Fact]
    public void ExportEncryptedPkcs8PrivateKey_EncryptsThePkcs8ItHolds()
    {
        using var rsa = RSA.Create(2048);
        var pkcs8 = rsa.ExportPkcs8PrivateKey();
        var expected = rsa.ExportSubjectPublicKeyInfo();
        using var stub = new Pkcs8OnlyCompositeMLDsa(
            CompositeMLDsaAlgorithm.MLDsa44WithEd25519,
            pkcs8
        );

        var encrypted = stub.ExportEncryptedPkcs8PrivateKey(
            "password",
            CompositeMlDsaTestMaterial.Pbe
        );

        using var imported = RSA.Create();
        imported.ImportEncryptedPkcs8PrivateKey("password", encrypted, out _);
        Assert.Equal(expected, imported.ExportSubjectPublicKeyInfo());
    }

    #endregion
}

#pragma warning restore SYSLIB5006
