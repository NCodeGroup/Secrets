// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

public class DefaultRsaSecretKeyTests : BaseTests
{
    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    #region HasPrivateKey Property Tests

    // See ADR-1595 decision 1.
    [Fact]
    public void HasPrivateKey_Always_IsTrue()
    {
        using var rsa = RSA.Create(2048);
        var factory = CreateFactory();

        var key = factory.CreateRsa(new KeyMetadata(), rsa);

        Assert.True(key.HasPrivateKey);
    }

    #endregion

    #region IssuerCertificatesRawData Property Tests

    [Fact]
    public void IssuerCertificatesRawData_WhenTheCallersListChanges_KeepsTheIssuersItWasGiven()
    {
        byte[] issuerRawData = [0x30, 0x00];
        List<ReadOnlyMemory<byte>> issuers = [issuerRawData];
        var key = new DefaultRsaSecretKey(
            SecretKeyMaterialProtector,
            new KeyMetadata(),
            modulusSizeBits: 2048,
            protectedPkcs8PrivateKey: ReadOnlyMemory<byte>.Empty,
            certificateRawData: null,
            issuerCertificatesRawData: issuers
        );

        issuers.Clear();

        var kept = Assert.Single(key.IssuerCertificatesRawData);
        var keptRawData = kept.ToArray();
        Assert.Equal(issuerRawData, keptRawData);
    }

    #endregion
}
