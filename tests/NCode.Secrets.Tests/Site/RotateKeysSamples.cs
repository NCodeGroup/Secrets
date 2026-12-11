// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Site;

// The sample of docs/site/guides/rotate-keys.mdx.
public class RotateKeysSamples
{
    [Fact]
    public async Task SiteRotateKeysSample_Runs()
    {
        await using var provider = SiteSamples.CreateServiceProvider();

        // begin-snippet: SiteRotateKeys
        var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();
        var p256 = new SecretKeyGenerationParameters { KeySizeBits = 256, Curve = "P-256" };

        var predecessor = catalog.GenerateKey(
            SecretKeyTypes.Ecc,
            new KeyMetadata
            {
                KeyId = "signing-2027",
                ActivatesWhen = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero),
                RetiresWhen = new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero),
                ExpiresWhen = new DateTimeOffset(2028, 2, 1, 0, 0, 0, TimeSpan.Zero),
            },
            p256
        );

        var successor = catalog.GenerateKey(
            SecretKeyTypes.Ecc,
            new KeyMetadata
            {
                KeyId = "signing-2028",
                ActivatesWhen = new DateTimeOffset(2027, 12, 1, 0, 0, 0, TimeSpan.Zero),
            },
            p256
        );

        SecretKey[] keys = [predecessor, successor];
        var criteria = new SecretKeyCriteria { RequirePrivateKey = true };

        // On 15 December 2027 both keys are active: the one that activated last signs, and both verify.
        var now = new DateTimeOffset(2027, 12, 15, 0, 0, 0, TimeSpan.Zero);
        var hasCurrent = keys.TryGetCurrent(criteria, now, out var signingKey);
        var verifyingKeys = keys.GetValid(criteria with { RequirePrivateKey = false }, now);
        // end-snippet

        Assert.True(hasCurrent);
        Assert.Same(successor, signingKey);
        Assert.Equal([predecessor, successor], verifyingKeys);
    }
}
