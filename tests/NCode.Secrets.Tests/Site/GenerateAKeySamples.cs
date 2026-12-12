// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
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

    [Fact]
    public async Task SiteGeneratePostQuantumKeysSample_Runs()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        await using var provider = SiteSamples.CreateServiceProvider();

        // begin-snippet: SiteGeneratePostQuantumKeys
        var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();

        // Post-quantum signatures: ML-DSA-65, whose public key is 1952 bytes.
        var signingKey = catalog.GenerateKey(
            SecretKeyTypes.Akp,
            new KeyMetadata { KeyId = "signing-2027", Use = SecretKeyUses.Signature },
            new SecretKeyGenerationParameters { KeySizeBits = 15616, Curve = "ML-DSA-65" }
        );

        // Post-quantum key exchange: ML-KEM-768, whose public key is 1184 bytes.
        var exchangeKey = catalog.GenerateKey(
            SecretKeyTypes.MlKem,
            new KeyMetadata { KeyId = "exchange-2027", Use = SecretKeyUses.Encryption },
            new SecretKeyGenerationParameters { KeySizeBits = 9472, Curve = "ML-KEM-768" }
        );
        // end-snippet

        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(signingKey);
        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(exchangeKey);
        Assert.Equal("ML-DSA-65", akpKey.AlgorithmName);
        Assert.Equal("ML-KEM-768", mlKemKey.AlgorithmName);
        Assert.True(akpKey.HasPrivateKey);
        Assert.True(mlKemKey.HasPrivateKey);
    }

    [Fact]
    public async Task SiteGenerateCompositeKeySample_Runs()
    {
        // CompositeMLDsa is [Experimental] (SYSLIB5006) as a whole (ADR-1605 decision 8).
#pragma warning disable SYSLIB5006
        var supported = CompositeMLDsa.IsAlgorithmSupported(
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256
        );
#pragma warning restore SYSLIB5006
        Assert.SkipUnless(supported, PostQuantumSkipReasons.CompositeMLDsaCombinationMissing);

        await using var provider = SiteSamples.CreateServiceProvider();

        // begin-snippet: SiteGenerateCompositeKey
        var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();

        // Composite ML-DSA: ML-DSA-65 beside ECDSA on P-256. The size is the ML-DSA-65 public key's, 1952 bytes.
        var compositeKey = catalog.GenerateKey(
            SecretKeyTypes.CompositeMlDsa,
            new KeyMetadata { KeyId = "composite-2027", Use = SecretKeyUses.Signature },
            new SecretKeyGenerationParameters
            {
                KeySizeBits = 15616,
                Curve = "MLDSA65-ECDSA-P256-SHA512",
            }
        );
        // end-snippet

        var key = Assert.IsAssignableFrom<CompositeMlDsaSecretKey>(compositeKey);
        Assert.Equal("MLDSA65-ECDSA-P256-SHA512", key.AlgorithmName);
        Assert.True(key.HasPrivateKey);
    }
}
