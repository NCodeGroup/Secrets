// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Site;

// The sample of docs/site/start/quick-start.mdx.
public class QuickStartSamples
{
    [Fact]
    public async Task SiteQuickStartSample_Runs()
    {
        // begin-snippet: SiteQuickStart
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<ISecretKeyFactory>();

        // Create a signing key. Its private material is encrypted in memory from here on.
        EccSecretKey signingKey;
        using (var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            signingKey = factory.CreateEcc(
                new KeyMetadata { KeyId = "signing-2027", Use = "sig" },
                ecdsa
            );
        }

        // Sign: the BCL key holds the plaintext only until it is disposed.
        var data = SecureEncoding.UTF8.GetBytes("Hello, NCode.Secrets");
        byte[] signature;
        using (var signer = signingKey.ExportECDsa())
        {
            signature = signer.SignData(data, HashAlgorithmName.SHA256);
        }

        // Publish the public half, and verify with a key made from it alone.
        var publicKeyPem = signingKey.ExportSubjectPublicKeyInfoPem();
        using var publicEcdsa = ECDsa.Create();
        publicEcdsa.ImportFromPem(publicKeyPem);
        var verifyingKey = factory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "signing-2027", Use = "sig" },
            publicEcdsa
        );
        using var verifier = verifyingKey.ExportECDsa();
        var valid = verifier.VerifyData(data, signature, HashAlgorithmName.SHA256);
        // end-snippet

        Assert.True(valid);
        Assert.True(signingKey.HasPrivateKey);
        Assert.False(verifyingKey.HasPrivateKey);
    }

    [Fact]
    public async Task SitePostQuantumQuickStartSample_Runs()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        // begin-snippet: SitePostQuantumQuickStart
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<ISecretKeyFactory>();

        // Create a post-quantum signing key, ML-DSA-65. Its private material is encrypted in memory from here on.
        AkpSecretKey signingKey;
        using (var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65))
        {
            signingKey = factory.CreateAkp(
                new KeyMetadata { KeyId = "signing-2027", Use = "sig" },
                mlDsa
            );
        }

        // Sign and verify: the BCL key holds the plaintext only until it is disposed.
        var data = "Hello, NCode.Secrets"u8.ToArray();
        byte[] signature;
        bool valid;
        using (var signer = signingKey.ExportMLDsa())
        {
            signature = signer.SignData(data);
            valid = signer.VerifyData(data, signature);
        }

        Console.WriteLine(
            $"{signingKey.Metadata.KeyId}: {signingKey.AlgorithmName}, valid: {valid}"
        );
        var publicKeyPem = signingKey.ExportSubjectPublicKeyInfoPem();
        Console.WriteLine(publicKeyPem);
        // end-snippet

        Assert.True(valid);
        Assert.Equal("ML-DSA-65", signingKey.AlgorithmName);
        Assert.Equal(3309, signature.Length);
        Assert.True(signingKey.HasPrivateKey);
    }
}
