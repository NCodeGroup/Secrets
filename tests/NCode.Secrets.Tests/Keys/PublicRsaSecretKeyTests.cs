// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

public class PublicRsaSecretKeyTests : BaseTests
{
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
}
