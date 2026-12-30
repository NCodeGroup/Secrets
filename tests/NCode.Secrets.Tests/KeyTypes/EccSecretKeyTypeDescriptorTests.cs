// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.KeyTypes;

// See NCodeGroup/Jose ADR-1068.
public class EccSecretKeyTypeDescriptorTests : BaseTests
{
    #region CreateRemoteKey Tests

    [Fact]
    public void CreateRemoteKey_WhenTheRowMatches_ReturnsARemoteKeyOnTheRowsCurve()
    {
        var catalog = new DefaultEccCurveCatalog([]);
        var descriptor = new EccSecretKeyTypeDescriptor(
            new DefaultSecretKeyFactory(SecretKeyMaterialProtector, catalog),
            catalog
        );
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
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
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            Algorithm = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
                KeySpec = "ECC_NIST_P256",
                SigningAlgorithm = "ECDSA_SHA_256",
                DigestAlgorithm = HashAlgorithmName.SHA256,
                IsDerEncodedSignature = true,
            },
        };

        var key = descriptor.CreateRemoteKey(
            new KeyMetadata { KeyId = "kid" },
            ecdsa.ExportSubjectPublicKeyInfo(),
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        Assert.Equal("P-256", eccKey.CurveName);
        Assert.Equal(256, eccKey.KeySizeBits);
    }

    #endregion
}
