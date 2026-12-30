// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Keys;

// .NET 10's SlhDsa and SlhDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but FIPS 205 fixes the
// algorithm and RFC 9909 its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1597). The type names them throughout, so
// the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

// See ADR-1604 decisions 1, 5 and 8.
public class RemoteSlhDsaSecretKeyTests : BaseTests
{
    private const string KeyId = "key-1";

    private static RemoteSigningAlgorithm Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "SLH-DSA-SHA2-128s",
            SecretType = "slh-dsa",
            KeySizeBits = 256,
            Curve = "SLH-DSA-SHA2-128s",
            KeySpec = "PQ_SIGN_SLH_DSA_SHA2_128S",
            SigningAlgorithm = "PQ_SIGN_SLH_DSA_SHA2_128S",
            IsExternalMu = false,
        };

    private Mock<IRemotePublicKeyReader> PublicKeyReader { get; }

    private Mock<IRemoteKeySigner> Signer { get; }

    private byte[] PublicKey { get; } = RandomNumberGenerator.GetBytes(32);

    private byte[] SubjectPublicKeyInfo { get; } = RandomNumberGenerator.GetBytes(50);

    public RemoteSlhDsaSecretKeyTests()
    {
        PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>();
        Signer = PublicKeyReader.As<IRemoteKeySigner>();
    }

    private RemoteSlhDsaSecretKey CreateKey() => CreateKey(PublicKey);

    private RemoteSlhDsaSecretKey CreateKey(byte[] publicKey) =>
        new(
            new KeyMetadata { KeyId = "kid" },
            SlhDsaAlgorithm.SlhDsaSha2_128s,
            publicKey,
            SubjectPublicKeyInfo,
            new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.GoogleCloudKms,
                    isDescribed: true,
                    [
                        new(typeof(IRemotePublicKeyReader), PublicKeyReader.Object),
                        new(typeof(IRemoteKeySigner), Signer.Object),
                    ]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.GoogleCloudKms, KeyId),
                Algorithm = Row,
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

    #region ExportSlhDsa Tests

    [Fact]
    public void ExportSlhDsa_WhereThePlatformHasSlhDsa_VerifiesTheKeysSignature()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var localKey = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var key = CreateKey(localKey.ExportSlhDsaPublicKey());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);

        using var exported = key.ExportSlhDsa();

        Assert.True(exported.VerifyData(message, signature));
    }

    #endregion

    #region VerifyData Tests

    // See ADR-1702 decision 2. The provider is a strict mock, which throws on any call, so these tests also prove that
    // a verification never calls the service.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrueWithoutCallingTheProvider()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var localKey = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var key = CreateKey(localKey.ExportSlhDsaPublicKey());
        byte[] message = [1, 2, 3, 4];
        var signature = localKey.SignData(message);

        var valid = key.VerifyData(message, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var localKey = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var key = CreateKey(localKey.ExportSlhDsaPublicKey());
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
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);
        using var localKey = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var key = CreateKey(localKey.ExportSlhDsaPublicKey());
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
    public async Task SignAsync_WhenAlgorithmIsTheRows_SendsTheWholeSigningInputToTheProvider()
    {
        var signingInput = RandomNumberGenerator.GetBytes(5000);
        var providerSignature = RandomNumberGenerator.GetBytes(7856);
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, Row)
                        && r.Data.ToArray().SequenceEqual(signingInput)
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
        var signature = new byte[7856];

        var written = await key.SignAsync(
            Row.Algorithm,
            signingInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(7856, written);
        Assert.Equal(providerSignature, signature);
    }

    [Fact]
    public async Task SignAsync_WhenAlgorithmDiffersFromTheRows_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.SignAsync(
                "SLH-DSA-SHAKE-128s",
                new byte[4],
                new byte[7856],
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
#pragma warning restore SYSLIB5006
