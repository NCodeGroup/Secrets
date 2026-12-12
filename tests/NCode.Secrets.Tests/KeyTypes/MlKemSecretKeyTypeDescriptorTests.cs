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
public class MlKemSecretKeyTypeDescriptorTests : BaseTests
{
    private const string MlKem512Oid = "2.16.840.1.101.3.4.4.1";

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
        var descriptor = new MlKemSecretKeyTypeDescriptor(
            SecretKeyMaterialProtector,
            new DefaultSecretKeyFactory(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]))
        );
        var binding = new RemoteKeyBinding
        {
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            Algorithm = new RemoteKeyEncapsulationAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "ML-KEM-512",
                SecretType = SecretKeyTypes.MlKem,
                KeySizeBits = 6400,
                Curve = "ML-KEM-512",
                KeySpec = "ML_KEM_512",
                KeyEncapsulationAlgorithm = "ML_KEM",
            },
        };
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlKem512Oid,
            RandomNumberGenerator.GetBytes(800)
        );

        var key = descriptor.CreateRemoteKey(
            new KeyMetadata { KeyId = "kid" },
            subjectPublicKeyInfo,
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        Assert.Equal("ML-KEM-512", mlKemKey.AlgorithmName);
    }

    #endregion
}
