// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Site;

// The samples of docs/site/guides/extend-the-model.mdx.
public class ExtendTheModelSamples
{
    [Fact]
    public async Task SiteRegisterKeyTypeSample_Runs()
    {
        // begin-snippet: SiteRegisterKeyType
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        var otpSeedDescriptor = ServiceDescriptor.Singleton<
            ISecretKeyTypeDescriptor,
            OtpSeedKeyTypeDescriptor
        >();
        services.TryAddEnumerable(otpSeedDescriptor);
        await using var provider = services.BuildServiceProvider();

        var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();
        var seed = catalog.GenerateKey(
            OtpSeedKeyTypeDescriptor.OtpSeed,
            new KeyMetadata { KeyId = "otp-2027" },
            new SecretKeyGenerationParameters { KeySizeBits = 160 }
        );
        // end-snippet

        var otpSeed = Assert.IsType<OtpSeedKey>(seed);
        Assert.Equal(OtpSeedKeyTypeDescriptor.OtpSeed, otpSeed.KeyType);
        Assert.Equal(160, otpSeed.KeySizeBits);
    }

    [Fact]
    public async Task SiteUseRemoteKeyProviderSample_Runs()
    {
        var services = new ServiceCollection();
        // The stand-in for the key management service, which a real provider reaches through its client.
        services.AddSingleton<ExampleKmsService>();

        // begin-snippet: SiteUseRemoteKeyProvider
        services.AddSecretsLibrary();
        var providerDescriptor = ServiceDescriptor.Singleton<
            IRemoteKeyProvider,
            ExampleKmsProvider
        >();
        services.TryAddEnumerable(providerDescriptor);
        var sourceDescriptor = ServiceDescriptor.Singleton<
            IRemoteKeyDescriptorSource,
            ExampleKmsDescriptors
        >();
        services.TryAddEnumerable(sourceDescriptor);
        await using var provider = services.BuildServiceProvider();

        // Find the provider and its row, then read the key's public half from the service.
        var resolver = provider.GetRequiredService<IRemoteKeyResolver>();
        var resolution = resolver.Resolve(
            new RemoteKeyAlgorithmSelector
            {
                Provider = ExampleKmsProvider.ProviderName,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
            }
        );
        var binding = resolution.Bind(ExampleKmsService.KeyId);
        var key = await resolver.ReadKeyAsync(
            binding,
            new KeyMetadata { KeyId = "signing-2027" },
            CancellationToken.None
        );

        // Sign through the service: the private half never leaves it.
        var remoteKey = (IRemoteSecretKey)key;
        var data = SecureEncoding.UTF8.GetBytes("Hello, NCode.Secrets");
        var signature = new byte[64];
        var written = await remoteKey.SignAsync("ES256", data, signature, CancellationToken.None);
        // end-snippet

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        using var verifier = eccKey.ExportECDsa();
        var signed = signature[..written];
        var valid = verifier.VerifyData(data, signed, HashAlgorithmName.SHA256);
        Assert.True(valid);
        Assert.False(eccKey.HasPrivateKey);
    }
}
