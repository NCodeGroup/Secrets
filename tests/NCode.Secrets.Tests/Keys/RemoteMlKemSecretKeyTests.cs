// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Keys;

// See ADR-1604 decisions 1, 6 and 8.
public class RemoteMlKemSecretKeyTests : BaseTests
{
    private const string KeyId = "key-1";

    private static RemoteKeyEncapsulationAlgorithm Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-KEM-768",
            SecretType = "ml-kem",
            KeySizeBits = 9472,
            Curve = "ML-KEM-768",
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };

    private Mock<IRemotePublicKeyReader> PublicKeyReader { get; }

    private Mock<IRemoteKeyDecapsulator> Decapsulator { get; }

    private byte[] PublicKey { get; } = RandomNumberGenerator.GetBytes(1184);

    private byte[] SubjectPublicKeyInfo { get; } = RandomNumberGenerator.GetBytes(1206);

    private byte[] Ciphertext { get; } = RandomNumberGenerator.GetBytes(1088);

    public RemoteMlKemSecretKeyTests()
    {
        PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>();
        Decapsulator = PublicKeyReader.As<IRemoteKeyDecapsulator>();
    }

    private RemoteMlKemSecretKey CreateKey() => CreateKey(PublicKey);

    private RemoteMlKemSecretKey CreateKey(byte[] publicKey) =>
        new(
            new KeyMetadata { KeyId = "kid" },
            MLKemAlgorithm.MLKem768,
            publicKey,
            SubjectPublicKeyInfo,
            new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.AwsKms,
                    isDescribed: true,
                    [
                        new(typeof(IRemotePublicKeyReader), PublicKeyReader.Object),
                        new(typeof(IRemoteKeyDecapsulator), Decapsulator.Object),
                    ]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, KeyId),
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

    #region ExportMLKem Tests

    [Fact]
    public void ExportMLKem_WhereThePlatformHasMlKem_EncapsulatesToTheKey()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var localKey = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var key = CreateKey(localKey.ExportEncapsulationKey());

        using var exported = key.ExportMLKem();
        exported.Encapsulate(out var ciphertext, out var sharedSecret);
        var decapsulated = localKey.Decapsulate(ciphertext);

        Assert.Equal(sharedSecret, decapsulated);
    }

    #endregion

    #region DecapsulateAsync Tests

    [Fact]
    public async Task DecapsulateAsync_WhenAlgorithmIsTheRows_DecapsulatesThroughTheProvider()
    {
        var providerSecret = RandomNumberGenerator.GetBytes(32);
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.Is<RemoteDecapsulationRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, Row)
                        && r.Ciphertext.ToArray().SequenceEqual(Ciphertext)
                    ),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecapsulationRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerSecret.CopyTo(destination);
                    return ValueTask.FromResult(providerSecret.Length);
                }
            )
            .Verifiable();
        var key = CreateKey();
        var sharedSecret = new byte[32];

        var written = await key.DecapsulateAsync(
            Row.Algorithm,
            Ciphertext,
            sharedSecret,
            CancellationToken.None
        );

        Assert.Equal(32, written);
        Assert.Equal(providerSecret, sharedSecret);
    }

    [Fact]
    public async Task DecapsulateAsync_WhenAlgorithmDiffersFromTheRows_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.DecapsulateAsync(
                "ML-KEM-1024",
                Ciphertext,
                new byte[32],
                CancellationToken.None
            )
        );
    }

    #endregion

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_Always_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.SignAsync("ML-DSA-44", new byte[4], new byte[2420], CancellationToken.None)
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

    #region HasPrivateKey Property Tests

    [Fact]
    public void HasPrivateKey_Always_IsFalse()
    {
        var key = CreateKey();

        Assert.False(key.HasPrivateKey);
    }

    #endregion
}
