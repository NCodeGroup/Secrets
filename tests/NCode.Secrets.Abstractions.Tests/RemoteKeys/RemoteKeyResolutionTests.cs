// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

public class RemoteKeyResolutionTests : BaseTests
{
    private static RemoteSigningAlgorithm CreateSigningRow() =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PKCS1_V1_5_SHA_256",
        };

    private RemoteKeyServices CreateServices() =>
        RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            [new(typeof(IRemotePublicKeyReader), CreateStrictMock<IRemotePublicKeyReader>().Object)]
        );

    #region Bind Tests

    [Fact]
    public void Bind_WithAKeyId_BindsTheServicesReferenceAndRow()
    {
        var services = CreateServices();
        var row = CreateSigningRow();
        var resolution = new RemoteKeyResolution { Services = services, Algorithm = row };

        var binding = resolution.Bind("key-1");

        Assert.Same(services, binding.Services);
        Assert.Null(binding.Access);
        Assert.Equal(
            new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            binding.Reference
        );
        Assert.Same(row, binding.Algorithm);
    }

    [Fact]
    public void Bind_WithAnEmptyKeyId_Throws()
    {
        var resolution = new RemoteKeyResolution
        {
            Services = CreateServices(),
            Algorithm = CreateSigningRow(),
        };

        var exception = Assert.Throws<ArgumentException>(() => resolution.Bind(string.Empty));
        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion
}
