// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

public class Pkcs8AlgorithmIdentifierTests : BaseTests
{
    [Fact]
    public void Read_OfAnRsaKey_ReturnsRsaEncryption()
    {
        using var rsa = RSA.Create(2048);
        var pkcs8 = rsa.ExportPkcs8PrivateKey();

        var algorithm = Pkcs8AlgorithmIdentifier.Read(pkcs8);

        Assert.Equal("1.2.840.113549.1.1.1", algorithm);
    }

    [Fact]
    public void Read_OfBytesThatAreNotPkcs8_Throws()
    {
        byte[] bytes = [1, 2, 3];

        var exception = Assert.Throws<CryptographicException>(() =>
            Pkcs8AlgorithmIdentifier.Read(bytes)
        );

        Assert.Equal("The PKCS#8 private key is not a valid encoding.", exception.Message);
    }
}
