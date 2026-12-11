// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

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
}
