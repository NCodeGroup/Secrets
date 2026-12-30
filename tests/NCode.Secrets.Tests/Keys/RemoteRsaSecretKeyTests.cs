// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Keys;

// See ADR-1575.
public class RemoteRsaSecretKeyTests : BaseTests
{
    private const string KeyId = "key-1";

    private static byte[] SigningInput { get; } = "signing input"u8.ToArray();

    private static byte[] ContentKey { get; } = "a 32-byte content encryption key"u8.ToArray();

    private static RemoteSigningAlgorithm Row { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "PS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PSS_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    private static RemoteDecryptionAlgorithm DecryptionRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RSA-OAEP-256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
        };

    private Mock<IRemotePublicKeyReader> PublicKeyReader { get; }

    private Mock<IRemoteKeySigner> Signer { get; }

    private Mock<IRemoteKeyDecryptor> Decryptor { get; }

    private RSA LocalKey { get; } = RSA.Create(2048);

    public RemoteRsaSecretKeyTests()
    {
        PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>();
        Signer = PublicKeyReader.As<IRemoteKeySigner>();
        Decryptor = PublicKeyReader.As<IRemoteKeyDecryptor>();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            LocalKey.Dispose();

        base.Dispose(disposing);
    }

    private RemoteRsaSecretKey CreateKey() => CreateKey(Row);

    private RemoteRsaSecretKey CreateKey(RemoteKeyAlgorithm row) =>
        new(
            new KeyMetadata { KeyId = "kid" },
            2048,
            LocalKey.ExportSubjectPublicKeyInfo(),
            new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.AwsKms,
                    isDescribed: true,
                    [
                        new(typeof(IRemotePublicKeyReader), PublicKeyReader.Object),
                        new(typeof(IRemoteKeySigner), Signer.Object),
                        new(typeof(IRemoteKeyDecryptor), Decryptor.Object),
                    ]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, KeyId),
                Algorithm = row,
            }
        );

    #region ExportRSA Tests

    [Fact]
    public void ExportRSA_Always_ExportsOnlyPublicParameters()
    {
        var key = CreateKey();

        using var rsa = key.ExportRSA();

        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        Assert.Equal(LocalKey.ExportParameters(false).Modulus, parameters.Modulus);
        Assert.Null(parameters.D);
        Assert.Throws<CryptographicException>(() =>
            rsa.ExportParameters(includePrivateParameters: true)
        );
    }

    #endregion

    #region VerifyData Tests

    // See ADR-1702 decision 2. The provider is a strict mock, which throws on any call, so these tests also prove that
    // a verification never calls the service.
    [Fact]
    public void VerifyData_WhenTheSignatureIsValid_ReturnsTrueWithoutCallingTheProvider()
    {
        var key = CreateKey();
        var signature = Sign();

        var valid = Verify(key, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WhenCalledTwice_KeepsOneVerifier()
    {
        var key = CreateKey();
        var signature = Sign();

        var first = Verify(key, signature);
        var second = Verify(key, signature);

        Assert.True(first);
        Assert.True(second);
        Assert.Equal(1, key.Pool.RetainedCount);
    }

    [Fact]
    public void VerifyData_WhenTheVerificationThrows_ReturnsTheVerifierToThePool()
    {
        var key = CreateKey();
        var signature = Sign();
        Assert.Equal(0, key.Pool.RetainedCount);

        Assert.Throws<ArgumentNullException>(() =>
            key.VerifyData(SigningInput, signature, default, RSASignaturePadding.Pss)
        );

        Assert.Equal(1, key.Pool.RetainedCount);
    }

    // Signs the signing input as the PS256 row does: SHA-256 with PSS padding.
    private byte[] Sign() =>
        LocalKey.SignData(SigningInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    private static bool Verify(RemoteRsaSecretKey key, byte[] signature) =>
        key.VerifyData(SigningInput, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    #endregion

    #region Encrypt Tests

    // See ADR-1706 decision 2. The provider is a strict mock, which throws on any call, so these tests also prove that
    // an encryption never calls the service.
    [Fact]
    public void Encrypt_Always_EncryptsForThePrivateHalfWithoutCallingTheProvider()
    {
        var key = CreateKey(DecryptionRow);
        var ciphertext = new byte[256];

        var written = key.Encrypt(ContentKey, ciphertext, RSAEncryptionPadding.OaepSHA256);

        Assert.Equal(256, written);
        Assert.Equal(ContentKey, LocalKey.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256));
    }

    [Fact]
    public void Encrypt_WhenCalledTwice_KeepsOneObject()
    {
        var key = CreateKey(DecryptionRow);
        var first = new byte[256];
        var second = new byte[256];

        var firstWritten = key.Encrypt(ContentKey, first, RSAEncryptionPadding.OaepSHA256);
        var secondWritten = key.Encrypt(ContentKey, second, RSAEncryptionPadding.OaepSHA256);

        Assert.Equal(256, firstWritten);
        Assert.Equal(256, secondWritten);
        Assert.Equal(1, key.Pool.RetainedCount);
    }

    [Fact]
    public void Encrypt_WhenTheEncryptionThrows_ReturnsTheObjectToThePool()
    {
        var key = CreateKey(DecryptionRow);
        Assert.Equal(0, key.Pool.RetainedCount);

        var exception = Assert.Throws<ArgumentException>(() =>
            key.Encrypt(ContentKey, new byte[16], RSAEncryptionPadding.OaepSHA256)
        );

        Assert.Equal("destination", exception.ParamName);
        Assert.Equal(1, key.Pool.RetainedCount);
    }

    #endregion

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_WhenAlgorithmIsTheRows_SignsThroughTheProvider()
    {
        var digest = SHA256.HashData(SigningInput);
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, Row)
                        && r.Data.ToArray().SequenceEqual(digest)
                    ),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    var bytes = LocalKey.SignHash(
                        digest,
                        HashAlgorithmName.SHA256,
                        RSASignaturePadding.Pss
                    );
                    bytes.CopyTo(destination);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable();
        var key = CreateKey();
        var signature = new byte[256];

        var written = await key.SignAsync(
            Row.Algorithm,
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(256, written);
        Assert.True(
            LocalKey.VerifyData(
                SigningInput,
                signature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenAlgorithmDiffersFromTheRows_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.SignAsync("RS256", SigningInput, new byte[256], CancellationToken.None)
        );
    }

    #endregion

    #region DecryptAsync Tests

    [Fact]
    public async Task DecryptAsync_WhenAlgorithmIsTheRows_DecryptsThroughTheProvider()
    {
        byte[] ciphertext = [1, 2, 3, 4];
        byte[] providerPlaintext = [9, 8, 7];
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.Is<RemoteDecryptionRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, DecryptionRow)
                        && r.Ciphertext.ToArray().SequenceEqual(ciphertext)
                    ),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecryptionRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerPlaintext.CopyTo(destination);
                    return ValueTask.FromResult(providerPlaintext.Length);
                }
            )
            .Verifiable();
        var key = CreateKey(DecryptionRow);
        var plaintext = new byte[8];

        var written = await key.DecryptAsync(
            DecryptionRow.Algorithm,
            ciphertext,
            plaintext,
            CancellationToken.None
        );

        Assert.Equal(3, written);
        Assert.Equal([9, 8, 7, 0, 0, 0, 0, 0], plaintext);
    }

    [Fact]
    public async Task DecryptAsync_WhenAlgorithmDiffersFromTheRows_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey(DecryptionRow);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await key.DecryptAsync("RSA-OAEP", new byte[4], new byte[8], CancellationToken.None)
        );
    }

    #endregion

    #region DeriveSharedSecretAsync Tests

    [Fact]
    public async Task DeriveSharedSecretAsync_Always_ThrowsWithoutCallingTheProvider()
    {
        var key = CreateKey(DecryptionRow);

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
        var key = CreateKey(DecryptionRow);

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

    // See ADR-1595 decision 1.
    [Fact]
    public void HasPrivateKey_Always_IsFalse()
    {
        var key = CreateKey();

        Assert.False(key.HasPrivateKey);
    }

    #endregion

    #region ToString Tests

    [Fact]
    public void ToString_Always_AppendsTheProviderName()
    {
        var key = CreateKey();

        var text = key.ToString();

        Assert.Equal("rsa { KeyId = 'kid', Size = 2048, Provider = 'aws-kms' }", text);
    }

    #endregion
}
