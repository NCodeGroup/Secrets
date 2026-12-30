// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Keys;

// See ADR-1604 decisions 1, 4 and 8.
public class RemoteAkpSecretKeyTests : BaseTests
{
    private const string KeyId = "key-1";

    private static RemoteSigningAlgorithm Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-DSA-44",
            SecretType = "akp",
            KeySizeBits = 10496,
            Curve = "ML-DSA-44",
            KeySpec = "ML_DSA_44",
            SigningAlgorithm = "ML_DSA_SHAKE_256",
            IsExternalMu = true,
        };

    private static RemoteSigningAlgorithm NoMuRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-DSA-44",
            SecretType = "akp",
            KeySizeBits = 10496,
            Curve = "ML-DSA-44",
            KeySpec = "ML_DSA_44",
            SigningAlgorithm = "ML_DSA_SHAKE_256",
            IsExternalMu = false,
        };

    private Mock<IRemotePublicKeyReader> PublicKeyReader { get; }

    private Mock<IRemoteKeySigner> Signer { get; }

    private byte[] PublicKey { get; } = RandomNumberGenerator.GetBytes(1312);

    private byte[] SubjectPublicKeyInfo { get; } = RandomNumberGenerator.GetBytes(1334);

    public RemoteAkpSecretKeyTests()
    {
        PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>();
        Signer = PublicKeyReader.As<IRemoteKeySigner>();
    }

    private RemoteAkpSecretKey CreateKey() => CreateKey(Row, PublicKey);

    private RemoteAkpSecretKey CreateKey(RemoteKeyAlgorithm row, byte[] publicKey) =>
        new(
            new KeyMetadata { KeyId = "kid" },
            MLDsaAlgorithm.MLDsa44,
            publicKey,
            SubjectPublicKeyInfo,
            new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.AwsKms,
                    isDescribed: true,
                    [
                        new(typeof(IRemotePublicKeyReader), PublicKeyReader.Object),
                        new(typeof(IRemoteKeySigner), Signer.Object),
                    ]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, KeyId),
                Algorithm = row,
            }
        );

    #region ExportSubjectPublicKeyInfo Tests

    [Fact]
    public void ExportSubjectPublicKeyInfo_Always_WritesTheServicesSubjectPublicKeyInfo()
    {
        var key = CreateKey();
        var writer = new ArrayBufferWriter<byte>();

        key.ExportSubjectPublicKeyInfo(ref writer);

        Assert.Equal(SubjectPublicKeyInfo, writer.WrittenSpan.ToArray());
    }

    #endregion

    #region ExportMLDsa Tests

    [Fact]
    public void ExportMLDsa_WhereThePlatformHasMlDsa_VerifiesTheKeysSignatures()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        using var localKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreateKey(Row, localKey.ExportMLDsaPublicKey());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);

        using var exported = key.ExportMLDsa();

        Assert.True(exported.VerifyData(message, signature));
    }

    #endregion

    #region VerifyData Tests

    // See ADR-1702 decision 2. The provider is a strict mock, which throws on any call, so these tests also prove that
    // a verification never calls the service.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrueWithoutCallingTheProvider()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var localKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreateKey(Row, localKey.ExportMLDsaPublicKey());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);

        var valid = key.VerifyData(message, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var localKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreateKey(Row, localKey.ExportMLDsaPublicKey());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);

        var first = key.VerifyData(message, signature);
        var second = key.VerifyData(message, signature);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    [Fact]
    public void VerifyData_WhenTheVerificationThrows_ReturnsTheVerifierToThePool()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);
        using var localKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var key = CreateKey(Row, localKey.ExportMLDsaPublicKey());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);
        var tooLongContext = new byte[256];
        Assert.Equal(0, key.Verifiers.RetainedCount);

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            key.VerifyData(message, signature, tooLongContext)
        );

        Assert.Equal(1, key.Verifiers.RetainedCount);
    }

    #endregion

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_SigningInputLongerThan4096Bytes_SendsItsMessageRepresentative()
    {
        Assert.SkipUnless(Shake256.IsSupported, PostQuantumSkipReasons.Shake256Missing);

        var signingInput = RandomNumberGenerator.GetBytes(5000);
        var mu = new byte[MlDsaExternalMu.SizeInBytes];
        MlDsaExternalMu.Compute(PublicKey, signingInput, mu);
        var providerSignature = RandomNumberGenerator.GetBytes(2420);
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, Row)
                        && r.Data.ToArray().SequenceEqual(mu)
                    ),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerSignature.CopyTo(destination);
                    return ValueTask.FromResult(providerSignature.Length);
                }
            )
            .Verifiable();
        var key = CreateKey();
        var signature = new byte[2420];

        var written = await key.SignAsync(
            Row.Algorithm,
            signingInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(2420, written);
        Assert.Equal(providerSignature, signature);
    }

    [Fact]
    public async Task SignAsync_WhenAlgorithmDiffersFromTheRows_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.SignAsync("ML-DSA-65", new byte[4], new byte[2420], CancellationToken.None)
        );
    }

    [Fact]
    public async Task SignAsync_WhenTheRowDoesNotSignTheMessageRepresentative_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey(NoMuRow, PublicKey);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.SignAsync(
                NoMuRow.Algorithm,
                new byte[4],
                new byte[2420],
                CancellationToken.None
            )
        );
    }

    #endregion

    #region DecryptAsync Tests

    [Fact]
    public async Task DecryptAsync_Always_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.DecryptAsync("RSA-OAEP", new byte[4], new byte[8], CancellationToken.None)
        );
    }

    #endregion

    #region DeriveSharedSecretAsync Tests

    [Fact]
    public async Task DeriveSharedSecretAsync_Always_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.DeriveSharedSecretAsync(
                "ECDH-ES",
                new byte[4],
                new byte[32],
                CancellationToken.None
            )
        );
    }

    #endregion

    #region DecapsulateAsync Tests

    [Fact]
    public async Task DecapsulateAsync_Always_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.DecapsulateAsync(
                "ML-KEM-768",
                new byte[4],
                new byte[32],
                CancellationToken.None
            )
        );
    }

    #endregion

    #region HasPrivateKey Property Tests

    [Fact]
    public void HasPrivateKey_Always_IsFalse()
    {
        var key = CreateKey();

        Assert.False(key.HasPrivateKey);
    }

    #endregion
}
