// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Site;

// The sample of docs/site/guides/compare-public-keys.mdx.
public class ComparePublicKeysSamples
{
    [Fact]
    public async Task SiteComparePublicKeysSample_Runs()
    {
        await using var provider = SiteSamples.CreateServiceProvider();
        var factory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = factory.CreateEcc(new KeyMetadata { KeyId = "signing-2027" }, ecdsa);
        var publishedKey = factory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "signing-2027" },
            ecdsa
        );
        var publicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
        var expectedPin = SHA256.HashData(publicKeyInfo);

        // begin-snippet: SiteComparePublicKeys
        // The same public half, whichever key holds the private half.
        var samePublicKey = signingKey.HasSamePublicKey(publishedKey);

        // The SHA-256 of the key's SubjectPublicKeyInfo, as an RFC 7469 pin holds it.
        Span<byte> pin = stackalloc byte[SHA256.HashSizeInBytes];
        var hashed = signingKey.TryComputeSubjectPublicKeyInfoHash(
            HashAlgorithmName.SHA256,
            pin,
            out _
        );
        var pinned = pin.SequenceEqual(expectedPin);
        // end-snippet

        Assert.True(hashed);
        Assert.True(samePublicKey);
        Assert.True(pinned);
    }
}
