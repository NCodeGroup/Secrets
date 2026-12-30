// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.KeyTypes;

// SlhDsaSecretKey and its algorithm name are [Experimental] (SYSLIB5006) in .NET 10, but FIPS 205 fixes them.
#pragma warning disable SYSLIB5006

// See ADR-1604.
public class SlhDsaSecretKeyTypeDescriptorTests : BaseTests
{
    private const string SlhDsaSha2128sOid = "2.16.840.1.101.3.4.3.20";

    #region CreateRemoteKey Tests

    [Fact]
    public void CreateRemoteKey_WhenTheRowMatches_ReturnsARemoteKeyOfTheRowsParameterSet()
    {
        var descriptor = new SlhDsaSecretKeyTypeDescriptor(
            SecretKeyMaterialProtector,
            new DefaultSecretKeyFactory(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]))
        );
        var binding = new RemoteKeyBinding
        {
            Services = RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [
                    new(
                        typeof(IRemotePublicKeyReader),
                        CreateStrictMock<IRemotePublicKeyReader>().Object
                    ),
                ]
            ),
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.GoogleCloudKms, "key-1"),
            Algorithm = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.GoogleCloudKms,
                Algorithm = "SLH-DSA-SHA2-128s",
                SecretType = SecretKeyTypes.SlhDsa,
                KeySizeBits = 256,
                Curve = "SLH-DSA-SHA2-128s",
                KeySpec = "PQ_SIGN_SLH_DSA_SHA2_128S",
                SigningAlgorithm = "PQ_SIGN_SLH_DSA_SHA2_128S",
                IsExternalMu = false,
            },
        };
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            SlhDsaSha2128sOid,
            RandomNumberGenerator.GetBytes(32)
        );

        var key = descriptor.CreateRemoteKey(
            new KeyMetadata { KeyId = "kid" },
            subjectPublicKeyInfo,
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal("SLH-DSA-SHA2-128s", slhDsaKey.AlgorithmName);
    }

    #endregion
}
#pragma warning restore SYSLIB5006
