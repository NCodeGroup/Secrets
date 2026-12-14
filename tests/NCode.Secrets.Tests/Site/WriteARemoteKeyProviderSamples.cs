// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Site;

// The samples of docs/site/guides/write-a-remote-key-provider.mdx.
public class WriteARemoteKeyProviderSamples
{
    private static IConfiguration CreateConfiguration(string endpoint) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:ExampleKms:Endpoint"] = endpoint,
                }
            )
            .Build();

    // begin-snippet: SiteTestRemoteKeyProvider
    [Fact]
    public async Task SignAsync_ThroughTheResolver_SignsWithTheServiceKey()
    {
        var configuration = CreateConfiguration("https://kms.example.com");
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddExampleKmsRemoteKeyProvider(configuration);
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

        // Sign through the service, and verify the signature with the key's public half.
        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        var data = "Hello, NCode.Secrets"u8.ToArray();
        var signature = new byte[64];
        var written = await remoteKey.SignAsync("ES256", data, signature, CancellationToken.None);
        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        using var verifier = eccKey.ExportECDsa();
        var signed = signature.AsSpan(0, written);
        var valid = verifier.VerifyData(data, signed, HashAlgorithmName.SHA256);

        Assert.True(valid);
        Assert.False(eccKey.HasPrivateKey);
    }

    // end-snippet

    [Fact]
    public async Task AddExampleKmsRemoteKeyProvider_WithAnHttpEndpoint_FailsValidation()
    {
        var configuration = CreateConfiguration("http://kms.example.com");
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddExampleKmsRemoteKeyProvider(configuration);
        await using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<ExampleKmsOptions>>();

        var exception = Assert.Throws<OptionsValidationException>(() => options.Value);
        Assert.Contains(
            "Endpoint must be an HTTPS address",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AddExampleKmsRemoteKeyProvider_WithAnUnknownSetting_FailsTheBinding()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:ExampleKms:Endpoint"] =
                        "https://kms.example.com",
                    ["SecretProtection:RemoteKeyProviders:ExampleKms:Region"] = "eu-west-1",
                }
            )
            .Build();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddExampleKmsRemoteKeyProvider(configuration);
        await using var provider = serviceCollection.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<ExampleKmsOptions>>();

        var exception = Assert.Throws<InvalidOperationException>(() => options.Value);
        Assert.Contains("Region", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("eu-west-1", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(" https://kms.example.com")]
    [InlineData("https://kms.example.com\n")]
    public async Task AddExampleKmsRemoteKeyProvider_WithAPaddedEndpoint_FailsValidation(
        string endpoint
    )
    {
        var configuration = CreateConfiguration(endpoint);
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddExampleKmsRemoteKeyProvider(configuration);
        await using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<ExampleKmsOptions>>();

        var exception = Assert.Throws<OptionsValidationException>(() => options.Value);
        Assert.Contains(
            "Endpoint must be an HTTPS address",
            exception.Message,
            StringComparison.Ordinal
        );
    }
}
