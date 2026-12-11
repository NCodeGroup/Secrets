// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Site;

// The sample of docs/site/guides/generate-a-key.mdx.
public class GenerateAKeySamples
{
    [Fact]
    public void SiteGenerateKeySample_Runs()
    {
        using var provider = SiteSamples.CreateServiceProvider();

        // begin-snippet: SiteGenerateKey
        var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();

        var signingKey = catalog.GenerateKey(
            SecretKeyTypes.Ecc,
            new KeyMetadata { KeyId = "signing-2027", Use = SecretKeyUses.Signature },
            new SecretKeyGenerationParameters { KeySizeBits = 256, Curve = "P-256" }
        );

        var macKey = catalog.GenerateKey(
            SecretKeyTypes.Symmetric,
            new KeyMetadata { KeyId = "mac-2027", Algorithm = "HS256" },
            new SecretKeyGenerationParameters { KeySizeBits = 256 }
        );
        // end-snippet

        Assert.Equal("P-256", Assert.IsAssignableFrom<EccSecretKey>(signingKey).CurveName);
        Assert.Equal(256, Assert.IsAssignableFrom<SymmetricSecretKey>(macKey).KeySizeBits);
    }
}
