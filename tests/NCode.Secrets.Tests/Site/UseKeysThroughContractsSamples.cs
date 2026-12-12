// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Site;

// The sample of src/NCode.Secrets.Abstractions/README.md: code that finds a key by its id and signs with it through the
// contracts of NCode.Secrets.Abstractions alone.
public class UseKeysThroughContractsSamples
{
    [Fact]
    public async Task SiteSignWithAKeyByIdSample_Runs()
    {
        await using var provider = SiteSamples.CreateServiceProvider();
        var factory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var configuredKey = factory.CreateEcc(new KeyMetadata { KeyId = "signing-2027" }, ecdsa);
        var providerFactory = provider.GetRequiredService<ISecretKeyCollectionProviderFactory>();
        using var keyProvider = providerFactory.CreateStatic([configuredKey]);
        var data = "Hello, NCode.Secrets"u8.ToArray();

        // begin-snippet: SiteSignWithAKeyById
        byte[]? signature = null;
        var keys = keyProvider.Collection;
        if (keys.TryGetByKeyId("signing-2027", out var key) && key is EccSecretKey eccKey)
        {
            using var signer = eccKey.ExportECDsa();
            signature = signer.SignData(data, HashAlgorithmName.SHA256);
        }
        // end-snippet

        Assert.NotNull(signature);
        var valid = ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
        Assert.True(valid);
    }
}
