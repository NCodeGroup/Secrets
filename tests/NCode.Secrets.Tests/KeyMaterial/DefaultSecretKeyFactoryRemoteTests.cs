// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Formats.Asn1;
using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.KeyMaterial;

// ML-DSA's SubjectPublicKeyInfo members are [Experimental] (SYSLIB5006) but spec-fixed (RFC 9881).
#pragma warning disable SYSLIB5006

// The remote keys the factory creates for post-quantum algorithms, from the SubjectPublicKeyInfo of the service.
// See ADR-1604.
public class DefaultSecretKeyFactoryRemoteTests : BaseTests
{
    private const string MlDsa44Oid = "2.16.840.1.101.3.4.3.17";
    private const string MlDsa65Oid = "2.16.840.1.101.3.4.3.18";
    private const string MlKem768Oid = "2.16.840.1.101.3.4.4.2";
    private const string MlKem1024Oid = "2.16.840.1.101.3.4.4.3";

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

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

    private RemoteKeyBinding CreateBinding(RemoteKeyAlgorithm row) =>
        new()
        {
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            Algorithm = row,
        };

    private static RemoteSigningAlgorithm CreateAkpRow(
        string secretType = SecretKeyTypes.Akp,
        int keySizeBits = 15616,
        bool isExternalMu = true
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-DSA-65",
            SecretType = secretType,
            KeySizeBits = keySizeBits,
            Curve = "ML-DSA-65",
            KeySpec = "ML_DSA_65",
            SigningAlgorithm = "ML_DSA_SHAKE_256",
            IsExternalMu = isExternalMu,
        };

    private static RemoteKeyEncapsulationAlgorithm CreateMlKemRow(
        string secretType = SecretKeyTypes.MlKem
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-KEM-768",
            SecretType = secretType,
            KeySizeBits = 9472,
            Curve = "ML-KEM-768",
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };

    #region CreateAkpRemote Tests

    [Fact]
    public void CreateAkpRemote_SubjectPublicKeyInfoOfTheRowsParameterSet_ReturnsRemoteKey()
    {
        var factory = CreateSecretKeyFactory();
        var publicKey = RandomNumberGenerator.GetBytes(1952);
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(MlDsa65Oid, publicKey);
        var binding = CreateBinding(CreateAkpRow());

        var key = factory.CreateAkpRemote(
            new KeyMetadata { KeyId = "akp-remote" },
            subjectPublicKeyInfo,
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        Assert.Equal("ML-DSA-65", key.AlgorithmName);
        Assert.Equal(15616, key.KeySizeBits);
        Assert.False(key.HasPrivateKey);
        var writer = new ArrayBufferWriter<byte>();
        key.ExportPublicKey(ref writer);
        Assert.Equal(publicKey, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateAkpRemote_WhereThePlatformHasMlDsa_VerifiesWithTheServicesPublicHalf()
    {
        if (!MLDsa.IsSupported)
            return;

        var factory = CreateSecretKeyFactory();
        using var localKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var binding = CreateBinding(CreateAkpRow());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);

        var key = factory.CreateAkpRemote(
            new KeyMetadata { KeyId = "akp-remote" },
            localKey.ExportSubjectPublicKeyInfo(),
            binding
        );

        using var exported = key.ExportMLDsa();
        Assert.True(exported.VerifyData(message, signature));
    }

    [Fact]
    public void CreateAkpRemote_AlgorithmIdentifierOfAnotherParameterSet_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa44Oid,
            RandomNumberGenerator.GetBytes(1952)
        );
        var binding = CreateBinding(CreateAkpRow());

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("subjectPublicKeyInfo", exception.ParamName);
        Assert.Contains(MlDsa44Oid, exception.Message);
    }

    [Fact]
    public void CreateAkpRemote_PublicKeyOfAnotherLength_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa65Oid,
            RandomNumberGenerator.GetBytes(1951)
        );
        var binding = CreateBinding(CreateAkpRow());

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("subjectPublicKeyInfo", exception.ParamName);
        Assert.Contains("1951", exception.Message);
    }

    [Fact]
    public void CreateAkpRemote_RowThatDoesNotSignTheMessageRepresentative_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa65Oid,
            RandomNumberGenerator.GetBytes(1952)
        );
        var binding = CreateBinding(CreateAkpRow(isExternalMu: false));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    [Fact]
    public void CreateAkpRemote_RowOfAnotherSecretType_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa65Oid,
            RandomNumberGenerator.GetBytes(1952)
        );
        var binding = CreateBinding(CreateAkpRow(secretType: SecretKeyTypes.Rsa));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    [Fact]
    public void CreateAkpRemote_RowOfAnotherSize_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa65Oid,
            RandomNumberGenerator.GetBytes(1952)
        );
        var binding = CreateBinding(CreateAkpRow(keySizeBits: 10496));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    #endregion

    #region CreateMlKemRemote Tests

    [Fact]
    public void CreateMlKemRemote_SubjectPublicKeyInfoOfTheRowsParameterSet_ReturnsRemoteKey()
    {
        var factory = CreateSecretKeyFactory();
        var publicKey = RandomNumberGenerator.GetBytes(1184);
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(MlKem768Oid, publicKey);
        var binding = CreateBinding(CreateMlKemRow());

        var key = factory.CreateMlKemRemote(
            new KeyMetadata { KeyId = "ml-kem-remote" },
            subjectPublicKeyInfo,
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        Assert.Equal("ML-KEM-768", key.AlgorithmName);
        Assert.Equal(9472, key.KeySizeBits);
        Assert.False(key.HasPrivateKey);
        var writer = new ArrayBufferWriter<byte>();
        key.ExportPublicKey(ref writer);
        Assert.Equal(publicKey, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateMlKemRemote_WhereThePlatformHasMlKem_EncapsulatesToTheServicesPublicHalf()
    {
        if (!MLKem.IsSupported)
            return;

        var factory = CreateSecretKeyFactory();
        using var localKey = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var binding = CreateBinding(CreateMlKemRow());

        var key = factory.CreateMlKemRemote(
            new KeyMetadata { KeyId = "ml-kem-remote" },
            localKey.ExportSubjectPublicKeyInfo(),
            binding
        );

        using var exported = key.ExportMLKem();
        exported.Encapsulate(out var ciphertext, out var sharedSecret);
        Assert.Equal(sharedSecret, localKey.Decapsulate(ciphertext));
    }

    [Fact]
    public void CreateMlKemRemote_SigningRow_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlKem768Oid,
            RandomNumberGenerator.GetBytes(1184)
        );
        var binding = CreateBinding(CreateAkpRow(secretType: SecretKeyTypes.MlKem));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateMlKemRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    [Fact]
    public void CreateMlKemRemote_RowOfAnotherSecretType_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlKem768Oid,
            RandomNumberGenerator.GetBytes(1184)
        );
        var binding = CreateBinding(CreateMlKemRow(secretType: SecretKeyTypes.Ecc));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateMlKemRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    [Fact]
    public void CreateMlKemRemote_AlgorithmIdentifierOfAnotherParameterSet_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlKem1024Oid,
            RandomNumberGenerator.GetBytes(1184)
        );
        var binding = CreateBinding(CreateMlKemRow());

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateMlKemRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("subjectPublicKeyInfo", exception.ParamName);
        Assert.Contains(MlKem1024Oid, exception.Message);
    }

    [Fact]
    public void CreateMlKemRemote_PublicKeyOfAnotherLength_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlKem768Oid,
            RandomNumberGenerator.GetBytes(1183)
        );
        var binding = CreateBinding(CreateMlKemRow());

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateMlKemRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("subjectPublicKeyInfo", exception.ParamName);
        Assert.Contains("1183", exception.Message);
    }

    #endregion
}

#pragma warning restore SYSLIB5006
