// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Site;

// The sample of docs/site/guides/generate-a-key.mdx.
public class GenerateAKeySamples
{
    [Fact]
    public async Task SiteGenerateKeySample_Runs()
    {
        await using var provider = SiteSamples.CreateServiceProvider();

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

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(signingKey);
        var symmetricKey = Assert.IsAssignableFrom<SymmetricSecretKey>(macKey);
        Assert.Equal("P-256", eccKey.CurveName);
        Assert.Equal(256, symmetricKey.KeySizeBits);
    }
}
