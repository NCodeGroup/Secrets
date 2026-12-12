// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.KeyTypes;

// See ADR-1604.
public class AkpSecretKeyTypeDescriptorTests : BaseTests
{
    private const string MlDsa44Oid = "2.16.840.1.101.3.4.3.17";

    // The SubjectPublicKeyInfo of a key: a SEQUENCE of the algorithm identifier's SEQUENCE and the public key's BIT
    // STRING.
    private static byte[] CreateSubjectPublicKeyInfo(string oid, byte[] publicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
                writer.WriteObjectIdentifier(oid);

            writer.WriteBitString(publicKey);
        }
        return writer.Encode();
    }

    #region CreateRemoteKey Tests

    [Fact]
    public void CreateRemoteKey_WhenTheRowMatches_ReturnsARemoteKeyOfTheRowsParameterSet()
    {
        var descriptor = new AkpSecretKeyTypeDescriptor(
            SecretKeyMaterialProtector,
            new DefaultSecretKeyFactory(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]))
        );
        var binding = new RemoteKeyBinding
        {
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            Algorithm = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "ML-DSA-44",
                SecretType = SecretKeyTypes.Akp,
                KeySizeBits = 10496,
                Curve = "ML-DSA-44",
                KeySpec = "ML_DSA_44",
                SigningAlgorithm = "ML_DSA_SHAKE_256",
                IsExternalMu = true,
            },
        };
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa44Oid,
            RandomNumberGenerator.GetBytes(1312)
        );

        var key = descriptor.CreateRemoteKey(
            new KeyMetadata { KeyId = "kid" },
            subjectPublicKeyInfo,
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        Assert.Equal("ML-DSA-44", akpKey.AlgorithmName);
    }

    #endregion
}
