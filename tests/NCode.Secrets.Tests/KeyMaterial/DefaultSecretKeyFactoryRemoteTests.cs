// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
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
    private const string SlhDsaSha2128sOid = "2.16.840.1.101.3.4.3.20";
    private const string SlhDsaShake128sOid = "2.16.840.1.101.3.4.3.26";

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    private RemoteKeyBinding CreateBinding(RemoteKeyAlgorithm row) =>
        new()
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
            Algorithm = row,
        };

    private static RemoteSigningAlgorithm CreateAkpRow(
        string secretType = SecretKeyTypes.Akp,
        int keySizeBits = 15616,
        bool isExternalMu = true,
        string name = "ML-DSA-65"
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = name,
            SecretType = secretType,
            KeySizeBits = keySizeBits,
            Curve = name,
            KeySpec = "ML_DSA_65",
            SigningAlgorithm = "ML_DSA_SHAKE_256",
            IsExternalMu = isExternalMu,
        };

    private static RemoteKeyEncapsulationAlgorithm CreateMlKemRow(
        string secretType = SecretKeyTypes.MlKem,
        string name = "ML-KEM-768",
        int keySizeBits = 9472
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = name,
            SecretType = secretType,
            KeySizeBits = keySizeBits,
            Curve = name,
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };

    private static RemoteSigningAlgorithm CreateSlhDsaRow(
        string secretType = SecretKeyTypes.SlhDsa,
        int keySizeBits = 256,
        bool isExternalMu = false,
        string name = "SLH-DSA-SHA2-128s"
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = name,
            SecretType = secretType,
            KeySizeBits = keySizeBits,
            Curve = name,
            KeySpec = "PQ_SIGN_SLH_DSA_SHA2_128S",
            SigningAlgorithm = "PQ_SIGN_SLH_DSA_SHA2_128S",
            IsExternalMu = isExternalMu,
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
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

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

    [Fact]
    public void CreateAkpRemote_NullBinding_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa65Oid,
            RandomNumberGenerator.GetBytes(1952)
        );

        var exception = Assert.Throws<ArgumentNullException>(() =>
            factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, null!)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    [Fact]
    public void CreateAkpRemote_RowOfAnUnknownParameterSet_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlDsa65Oid,
            RandomNumberGenerator.GetBytes(1952)
        );
        var binding = CreateBinding(CreateAkpRow(name: "ML-DSA-99"));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
        Assert.Contains("'ML-DSA-99' is not an ML-DSA parameter set", exception.Message);
    }

    [Theory]
    [InlineData("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312)]
    [InlineData("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952)]
    [InlineData("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592)]
    public void CreateAkpRemote_SubjectPublicKeyInfoOfEachParameterSet_ReturnsKeyOfThatParameterSet(
        string name,
        string oid,
        int publicKeyLength
    )
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            oid,
            RandomNumberGenerator.GetBytes(publicKeyLength)
        );
        var binding = CreateBinding(CreateAkpRow(keySizeBits: publicKeyLength * 8, name: name));

        var key = factory.CreateAkpRemote(new KeyMetadata(), subjectPublicKeyInfo, binding);

        Assert.Equal(name, key.AlgorithmName);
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
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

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

    [Fact]
    public void CreateMlKemRemote_NullBinding_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlKem768Oid,
            RandomNumberGenerator.GetBytes(1184)
        );

        var exception = Assert.Throws<ArgumentNullException>(() =>
            factory.CreateMlKemRemote(new KeyMetadata(), subjectPublicKeyInfo, null!)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    [Fact]
    public void CreateMlKemRemote_RowOfAnUnknownParameterSet_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            MlKem768Oid,
            RandomNumberGenerator.GetBytes(1184)
        );
        var binding = CreateBinding(CreateMlKemRow(name: "ML-KEM-999"));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateMlKemRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
        Assert.Contains("'ML-KEM-999' is not an ML-KEM parameter set", exception.Message);
    }

    [Theory]
    [InlineData("ML-KEM-512", "2.16.840.1.101.3.4.4.1", 800)]
    [InlineData("ML-KEM-768", "2.16.840.1.101.3.4.4.2", 1184)]
    [InlineData("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", 1568)]
    public void CreateMlKemRemote_SubjectPublicKeyInfoOfEachParameterSet_ReturnsKeyOfThatParameterSet(
        string name,
        string oid,
        int publicKeyLength
    )
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            oid,
            RandomNumberGenerator.GetBytes(publicKeyLength)
        );
        var binding = CreateBinding(CreateMlKemRow(name: name, keySizeBits: publicKeyLength * 8));

        var key = factory.CreateMlKemRemote(new KeyMetadata(), subjectPublicKeyInfo, binding);

        Assert.Equal(name, key.AlgorithmName);
    }

    #endregion

    #region CreateSlhDsaRemote Tests

    [Fact]
    public void CreateSlhDsaRemote_SubjectPublicKeyInfoOfTheRowsParameterSet_ReturnsRemoteKeyWithoutTheAlgorithm()
    {
        var factory = CreateSecretKeyFactory();
        var publicKey = RandomNumberGenerator.GetBytes(32);
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(SlhDsaSha2128sOid, publicKey);
        var binding = CreateBinding(CreateSlhDsaRow());

        var key = factory.CreateSlhDsaRemote(
            new KeyMetadata { KeyId = "slh-dsa-remote" },
            subjectPublicKeyInfo,
            binding
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        Assert.Equal("SLH-DSA-SHA2-128s", key.AlgorithmName);
        Assert.Equal(256, key.KeySizeBits);
        Assert.False(key.HasPrivateKey);
        var publicKeyWriter = new ArrayBufferWriter<byte>();
        key.ExportPublicKey(ref publicKeyWriter);
        Assert.Equal(publicKey, publicKeyWriter.WrittenSpan.ToArray());
        var spkiWriter = new ArrayBufferWriter<byte>();
        key.ExportSubjectPublicKeyInfo(ref spkiWriter);
        Assert.Equal(subjectPublicKeyInfo, spkiWriter.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateSlhDsaRemote_WhereThePlatformHasSlhDsa_VerifiesWithTheServicesPublicHalf()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var factory = CreateSecretKeyFactory();
        using var localKey = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var binding = CreateBinding(CreateSlhDsaRow());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);

        var key = factory.CreateSlhDsaRemote(
            new KeyMetadata { KeyId = "slh-dsa-remote" },
            localKey.ExportSubjectPublicKeyInfo(),
            binding
        );

        using var exported = key.ExportSlhDsa();
        Assert.True(exported.VerifyData(message, signature));
    }

    [Theory]
    [InlineData(SlhDsaShake128sOid, 32, SlhDsaShake128sOid)]
    [InlineData(SlhDsaSha2128sOid, 31, "31")]
    public void CreateSlhDsaRemote_PublicKeyOfAnotherParameterSet_Throws(
        string oid,
        int publicKeyLength,
        string named
    )
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            oid,
            RandomNumberGenerator.GetBytes(publicKeyLength)
        );
        var binding = CreateBinding(CreateSlhDsaRow());

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateSlhDsaRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("subjectPublicKeyInfo", exception.ParamName);
        Assert.Contains(named, exception.Message);
    }

    [Theory]
    [InlineData(true, SecretKeyTypes.SlhDsa, 256, "must sign the whole signing input")]
    [InlineData(false, SecretKeyTypes.Akp, 256, "secret type 'akp' is not 'slh-dsa'")]
    [InlineData(
        false,
        SecretKeyTypes.SlhDsa,
        384,
        "size '256' bits differs from the size '384' bits"
    )]
    public void CreateSlhDsaRemote_RowThatDoesNotFitTheKey_Throws(
        bool isExternalMu,
        string secretType,
        int keySizeBits,
        string named
    )
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            SlhDsaSha2128sOid,
            RandomNumberGenerator.GetBytes(32)
        );
        var binding = CreateBinding(
            CreateSlhDsaRow(
                secretType: secretType,
                keySizeBits: keySizeBits,
                isExternalMu: isExternalMu
            )
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateSlhDsaRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
        Assert.Contains(named, exception.Message);
    }

    [Fact]
    public void CreateSlhDsaRemote_NullBinding_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            SlhDsaSha2128sOid,
            RandomNumberGenerator.GetBytes(32)
        );

        var exception = Assert.Throws<ArgumentNullException>(() =>
            factory.CreateSlhDsaRemote(new KeyMetadata(), subjectPublicKeyInfo, null!)
        );

        Assert.Equal("binding", exception.ParamName);
    }

    [Fact]
    public void CreateSlhDsaRemote_RowOfAnUnknownParameterSet_Throws()
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            SlhDsaSha2128sOid,
            RandomNumberGenerator.GetBytes(32)
        );
        var binding = CreateBinding(CreateSlhDsaRow(name: "SLH-DSA-SHA2-999s"));

        var exception = Assert.Throws<ArgumentException>(() =>
            factory.CreateSlhDsaRemote(new KeyMetadata(), subjectPublicKeyInfo, binding)
        );

        Assert.Equal("binding", exception.ParamName);
        Assert.Contains("'SLH-DSA-SHA2-999s' is not an SLH-DSA parameter set", exception.Message);
    }

    [Theory]
    [InlineData("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", 32)]
    [InlineData("SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", 32)]
    [InlineData("SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22", 48)]
    [InlineData("SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", 48)]
    [InlineData("SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", 64)]
    [InlineData("SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25", 64)]
    [InlineData("SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26", 32)]
    [InlineData("SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27", 32)]
    [InlineData("SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.28", 48)]
    [InlineData("SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", 48)]
    [InlineData("SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30", 64)]
    [InlineData("SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31", 64)]
    public void CreateSlhDsaRemote_SubjectPublicKeyInfoOfEachParameterSet_ReturnsKeyOfThatParameterSet(
        string name,
        string oid,
        int publicKeyLength
    )
    {
        var factory = CreateSecretKeyFactory();
        var subjectPublicKeyInfo = CreateSubjectPublicKeyInfo(
            oid,
            RandomNumberGenerator.GetBytes(publicKeyLength)
        );
        var binding = CreateBinding(CreateSlhDsaRow(keySizeBits: publicKeyLength * 8, name: name));

        var key = factory.CreateSlhDsaRemote(new KeyMetadata(), subjectPublicKeyInfo, binding);

        Assert.Equal(name, key.AlgorithmName);
    }

    #endregion
}

#pragma warning restore SYSLIB5006
