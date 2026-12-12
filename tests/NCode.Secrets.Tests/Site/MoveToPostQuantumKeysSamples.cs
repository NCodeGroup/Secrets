// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Site;

// The samples of docs/site/guides/move-to-post-quantum-keys.mdx.
public class MoveToPostQuantumKeysSamples
{
    [Fact]
    public async Task SiteMoveToPostQuantumKeysSample_Runs()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        await using var provider = SiteSamples.CreateServiceProvider();

        // begin-snippet: SiteMoveToPostQuantumKeys
        var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();

        // The elliptic-curve key that signs today retires on 1 January 2028 and verifies until 1 February 2028.
        var predecessor = catalog.GenerateKey(
            SecretKeyTypes.Ecc,
            new KeyMetadata
            {
                KeyId = "signing-2027",
                Use = SecretKeyUses.Signature,
                ActivatesWhen = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero),
                RetiresWhen = new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero),
                ExpiresWhen = new DateTimeOffset(2028, 2, 1, 0, 0, 0, TimeSpan.Zero),
            },
            new SecretKeyGenerationParameters { KeySizeBits = 256, Curve = "P-256" }
        );

        // Its post-quantum successor, ML-DSA-65, is published now and signs from 1 December 2027.
        var successor = catalog.GenerateKey(
            SecretKeyTypes.Akp,
            new KeyMetadata
            {
                KeyId = "signing-2028",
                Use = SecretKeyUses.Signature,
                ActivatesWhen = new DateTimeOffset(2027, 12, 1, 0, 0, 0, TimeSpan.Zero),
            },
            new SecretKeyGenerationParameters { KeySizeBits = 15616, Curve = "ML-DSA-65" }
        );

        SecretKey[] keys = [predecessor, successor];
        var criteria = new SecretKeyCriteria { RequirePrivateKey = true };

        // On 15 December 2027 the ML-DSA key signs, and both keys verify.
        var now = new DateTimeOffset(2027, 12, 15, 0, 0, 0, TimeSpan.Zero);
        var hasCurrent = keys.TryGetCurrent(criteria, now, out var signingKey);
        var verifyingKeys = keys.GetValid(criteria with { RequirePrivateKey = false }, now);
        // end-snippet

        // begin-snippet: SiteListKeysNotPostQuantum
        string[] postQuantumKeyTypes =
        [
            SecretKeyTypes.Akp,
            SecretKeyTypes.MlKem,
            SecretKeyTypes.SlhDsa,
            SecretKeyTypes.CompositeMlDsa,
        ];
        var notPostQuantum = keys.Where(key => !postQuantumKeyTypes.Contains(key.KeyType)).ToList();
        // end-snippet

        Assert.True(hasCurrent);
        Assert.Same(successor, signingKey);
        Assert.Equal([predecessor, successor], verifyingKeys);
        Assert.Equal([predecessor], notPostQuantum);
    }
}
