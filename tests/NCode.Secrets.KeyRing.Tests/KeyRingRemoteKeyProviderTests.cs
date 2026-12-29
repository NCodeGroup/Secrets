// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Secrets.KeyRing.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

public class KeyRingRemoteKeyProviderTests : IDisposable
{
    private const string KeyId = "tpm/k";

    private const string PeerKeyRefusedMessage =
        "The peer's public key is not a key on the curve of the requested row.";

    private const string KeyNotOnRowCurveMessage =
        "The key is not a key on the curve of the requested row.";

    private static byte[] SigningInput { get; } = "the signing input"u8.ToArray();

    // The rows the tests use, declared here rather than read from the provider's own table.
    private static RemoteKeyAlgorithm[] Rows { get; } =
    [
        RsaSigningRow("RS256", 2048, HashAlgorithmName.SHA256),
        RsaSigningRow("RS256", 3072, HashAlgorithmName.SHA256),
        RsaSigningRow("RS384", 2048, HashAlgorithmName.SHA384),
        RsaSigningRow("RS512", 2048, HashAlgorithmName.SHA512),
        RsaSigningRow("PS256", 2048, HashAlgorithmName.SHA256),
        RsaSigningRow("PS384", 2048, HashAlgorithmName.SHA384),
        RsaSigningRow("PS512", 2048, HashAlgorithmName.SHA512),
        new RemoteSigningAlgorithm
        {
            Provider = RemoteKeyProviderNames.KeyRing,
            Algorithm = "ES256",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECDSA_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        },
        OaepRow("RSA-OAEP"),
        OaepRow("RSA-OAEP-256"),
        new RemoteKeyAgreementAlgorithm
        {
            Provider = RemoteKeyProviderNames.KeyRing,
            Algorithm = "ECDH-ES",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECDH_P256",
            KeyAgreementAlgorithm = "ECDH",
        },
    ];

    private InMemoryKeyOpener Opener { get; } = new();

    private List<KeyRingRemoteKeyProvider> Providers { get; } = [];

    public void Dispose()
    {
        foreach (var provider in Providers)
        {
            provider.Dispose();
        }

        Opener.Dispose();
    }

    private KeyRingRemoteKeyProvider CreateProvider(
        int maxConcurrency = 1,
        InMemoryKeyOpener? opener = null
    )
    {
        var providerOptions = new KeyRingRemoteKeyProviderOptions
        {
            Stores = new Dictionary<string, KeyRingStoreOptions>
            {
                ["tpm"] = new()
                {
                    Provider = "tpm2",
                    KeyUriTemplate = "handle:{key}",
                    MaxConcurrency = maxConcurrency,
                },
            },
        };

        var provider = new KeyRingRemoteKeyProvider(
            Microsoft.Extensions.Options.Options.Create(providerOptions),
            opener ?? Opener
        );
        Providers.Add(provider);
        return provider;
    }

    private static T Row<T>(string algorithm, int keySizeBits)
        where T : RemoteKeyAlgorithm =>
        Rows.OfType<T>().Single(x => x.Algorithm == algorithm && x.KeySizeBits == keySizeBits);

    private static RemoteSigningAlgorithm RsaSigningRow(
        string algorithm,
        int keySizeBits,
        HashAlgorithmName digest
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.KeyRing,
            Algorithm = algorithm,
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = keySizeBits,
            KeySpec = $"RSA_{keySizeBits}",
            SigningAlgorithm = algorithm,
            DigestAlgorithm = digest,
        };

    private static RemoteDecryptionAlgorithm OaepRow(string algorithm) =>
        new()
        {
            Provider = RemoteKeyProviderNames.KeyRing,
            Algorithm = algorithm,
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = algorithm,
        };

    private static byte[] Digest(HashAlgorithmName hash, byte[] data)
    {
        using var incremental = IncrementalHash.CreateHash(hash);
        incremental.AppendData(data);
        return incremental.GetHashAndReset();
    }

    private static RemotePublicKeyRequest CreatePublicKeyRequest(
        string keyId,
        RemoteKeyAlgorithm row
    ) => new() { KeyId = keyId, Algorithm = row };

    private static RemoteSignatureRequest CreateSignatureRequest(
        string algorithm,
        int keySizeBits,
        HashAlgorithmName hash
    ) =>
        new()
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteSigningAlgorithm>(algorithm, keySizeBits),
            Data = Digest(hash, SigningInput),
        };

    private static RemoteKeyAccess CreateAccess() =>
        new() { Identity = "an-identity", SessionName = "session-1" };

    #region GetPublicKeyAsync Tests

    [Fact]
    public async Task GetPublicKeyAsync_RsaRow_WritesTheKeysSubjectPublicKeyInfo()
    {
        IRemotePublicKeyReader provider = CreateProvider();
        var row = Row<RemoteSigningAlgorithm>("RS256", 2048);
        var writer = new ArrayBufferWriter<byte>();

        await provider.GetPublicKeyAsync(
            CreatePublicKeyRequest(KeyId, row),
            writer,
            CancellationToken.None
        );

        Assert.Equal(Opener.Rsa.ExportSubjectPublicKeyInfo(), writer.WrittenSpan.ToArray());
        Assert.Equal(1, Opener.PublicKeyOpens);
    }

    [Fact]
    public async Task GetPublicKeyAsync_EccSigningRow_WritesTheKeysSubjectPublicKeyInfo()
    {
        IRemotePublicKeyReader provider = CreateProvider();
        var row = Row<RemoteSigningAlgorithm>("ES256", 256);
        var writer = new ArrayBufferWriter<byte>();

        await provider.GetPublicKeyAsync(
            CreatePublicKeyRequest(KeyId, row),
            writer,
            CancellationToken.None
        );

        Assert.Equal(Opener.Ecdsa.ExportSubjectPublicKeyInfo(), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task GetPublicKeyAsync_EccAgreementRow_WritesTheKeysSubjectPublicKeyInfo()
    {
        IRemotePublicKeyReader provider = CreateProvider();
        var row = Row<RemoteKeyAgreementAlgorithm>("ECDH-ES", 256);
        var writer = new ArrayBufferWriter<byte>();

        await provider.GetPublicKeyAsync(
            CreatePublicKeyRequest(KeyId, row),
            writer,
            CancellationToken.None
        );

        Assert.Equal(Opener.Ecdh.ExportSubjectPublicKeyInfo(), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task GetPublicKeyAsync_RowOfAnotherSize_Throws()
    {
        IRemotePublicKeyReader provider = CreateProvider();
        var row = Row<RemoteSigningAlgorithm>("RS256", 3072);
        var writer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.GetPublicKeyAsync(
                CreatePublicKeyRequest(KeyId, row),
                writer,
                CancellationToken.None
            )
        );

        Assert.Equal(
            "The key is 2048 bits, not the 3072 bits of the requested row.",
            exception.Message
        );
    }

    [Theory]
    [InlineData("ES256")]
    [InlineData("ECDH-ES")]
    public async Task GetPublicKeyAsync_KeyOnAnotherCurveOfTheSameSize_ThrowsCryptographicException(
        string algorithm
    )
    {
        using var opener = new InMemoryKeyOpener(ECCurve.NamedCurves.brainpoolP256r1);
        IRemotePublicKeyReader provider = CreateProvider(opener: opener);
        var row = Rows.Single(x => x.Algorithm == algorithm);
        var writer = new ArrayBufferWriter<byte>();
        Assert.Equal(256, opener.Ecdsa.KeySize);
        Assert.Equal(256, opener.Ecdh.KeySize);

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.GetPublicKeyAsync(
                CreatePublicKeyRequest(KeyId, row),
                writer,
                CancellationToken.None
            )
        );

        Assert.Equal(KeyNotOnRowCurveMessage, exception.Message);
        Assert.Equal(0, writer.WrittenCount);
    }

    [Theory]
    [InlineData("tpm", "The key identifier is not a key-ring identifier, <store>/<key>.")]
    [InlineData("tpm/", "The key identifier is not a key-ring identifier, <store>/<key>.")]
    [InlineData("unknown/k", "The key-ring provider has no store named 'unknown'.")]
    public async Task GetPublicKeyAsync_KeyIdThatNamesNoStoreKey_ThrowsArgumentException(
        string keyId,
        string expectedMessage
    )
    {
        IRemotePublicKeyReader provider = CreateProvider();
        var row = Row<RemoteSigningAlgorithm>("RS256", 2048);
        var writer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await provider.GetPublicKeyAsync(
                CreatePublicKeyRequest(keyId, row),
                writer,
                CancellationToken.None
            )
        );

        Assert.Equal("request", exception.ParamName);
        Assert.StartsWith(expectedMessage, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GetPublicKeyAsync_MissingKey_Throws()
    {
        IRemotePublicKeyReader provider = CreateProvider();
        var row = Row<RemoteSigningAlgorithm>("RS256", 2048);
        var writer = new ArrayBufferWriter<byte>();

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.GetPublicKeyAsync(
                CreatePublicKeyRequest("tpm/missing", row),
                writer,
                CancellationToken.None
            )
        );

        Assert.Equal("The store holds no such key.", exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_WithAnAccess_ThrowsArgumentException()
    {
        IRemotePublicKeyReader reader = CreateProvider();
        var request = new RemotePublicKeyRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteSigningAlgorithm>("RS256", 2048),
            Access = CreateAccess(),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await reader.GetPublicKeyAsync(
                request,
                new ArrayBufferWriter<byte>(),
                CancellationToken.None
            )
        );

        Assert.Equal("request", exception.ParamName);
        Assert.Contains("no access", exception.Message);
        Assert.Equal(0, Opener.PublicKeyOpens);
    }

    #endregion

    #region SignAsync Tests

    [Theory]
    [InlineData("RS256", "SHA256", false)]
    [InlineData("RS384", "SHA384", false)]
    [InlineData("RS512", "SHA512", false)]
    [InlineData("PS256", "SHA256", true)]
    [InlineData("PS384", "SHA384", true)]
    [InlineData("PS512", "SHA512", true)]
    public async Task SignAsync_RsaRow_WritesASignatureThatVerifies(
        string algorithm,
        string hashName,
        bool isPss
    )
    {
        IRemoteKeySigner provider = CreateProvider();
        var hash = new HashAlgorithmName(hashName);
        var request = CreateSignatureRequest(algorithm, 2048, hash);
        var signature = new byte[256];
        var padding = isPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;

        var written = await provider.SignAsync(request, signature, CancellationToken.None);

        Assert.Equal(256, written);
        Assert.True(Opener.Rsa.VerifyData(SigningInput, signature, hash, padding));
    }

    [Fact]
    public async Task SignAsync_EccRow_WritesAFixedSizeSignatureThatVerifies()
    {
        IRemoteKeySigner provider = CreateProvider();
        var request = CreateSignatureRequest("ES256", 256, HashAlgorithmName.SHA256);
        var signature = new byte[64];

        var written = await provider.SignAsync(request, signature, CancellationToken.None);

        Assert.Equal(64, written);
        Assert.True(Opener.Ecdsa.VerifyData(SigningInput, signature, HashAlgorithmName.SHA256));
    }

    [Theory]
    [InlineData("RS256", 2048)]
    [InlineData("ES256", 256)]
    public async Task SignAsync_BufferTooSmall_Throws(string algorithm, int keySizeBits)
    {
        IRemoteKeySigner provider = CreateProvider();
        var request = CreateSignatureRequest(algorithm, keySizeBits, HashAlgorithmName.SHA256);
        var signature = new byte[16];

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.SignAsync(request, signature, CancellationToken.None)
        );

        Assert.Equal("The signature does not fit in the buffer.", exception.Message);
    }

    [Fact]
    public async Task SignAsync_ConcurrentCalls_OpenNoMoreObjectsThanTheStoresPermits()
    {
        IRemoteKeySigner provider = CreateProvider(maxConcurrency: 2);
        var request = CreateSignatureRequest("ES256", 256, HashAlgorithmName.SHA256);
        var tasks = new List<Task<int>>();
        for (var i = 0; i < 16; i++)
        {
            var signature = new byte[64];
            var task = provider.SignAsync(request, signature, CancellationToken.None).AsTask();
            tasks.Add(task);
        }

        var results = await Task.WhenAll(tasks);

        Assert.All(results, written => Assert.Equal(64, written));
        Assert.InRange(Opener.Opens, 1, 2);
    }

    [Fact]
    public async Task SignAsync_CanceledToken_ThrowsAndOpensNothing()
    {
        IRemoteKeySigner provider = CreateProvider();
        var request = CreateSignatureRequest("ES256", 256, HashAlgorithmName.SHA256);
        var signature = new byte[64];
        using var source = new CancellationTokenSource();
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await provider.SignAsync(request, signature, source.Token)
        );

        Assert.Equal(0, Opener.Opens);
    }

    [Fact]
    public async Task SignAsync_ProviderDisposed_ThrowsObjectDisposedExceptionAndOpensNothing()
    {
        var disposable = CreateProvider();
        IRemoteKeySigner provider = disposable;
        var request = CreateSignatureRequest("ES256", 256, HashAlgorithmName.SHA256);
        var signature = new byte[64];
        disposable.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await provider.SignAsync(request, signature, CancellationToken.None)
        );

        Assert.Equal(0, Opener.Opens);
    }

    [Fact]
    public async Task SignAsync_WithAnAccess_ThrowsArgumentException()
    {
        IRemoteKeySigner signer = CreateProvider();
        var request = new RemoteSignatureRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteSigningAlgorithm>("RS256", 2048),
            Data = new byte[32],
            Access = CreateAccess(),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await signer.SignAsync(request, new byte[256], CancellationToken.None)
        );

        Assert.Equal("request", exception.ParamName);
        Assert.Contains("no access", exception.Message);
    }

    #endregion

    #region DecryptAsync Tests

    [Theory]
    [InlineData("RSA-OAEP", false)]
    [InlineData("RSA-OAEP-256", true)]
    public async Task DecryptAsync_OaepRow_WritesThePlaintextIntoTheBuffer(
        string algorithm,
        bool isSha256
    )
    {
        IRemoteKeyDecryptor provider = CreateProvider();
        var padding = isSha256 ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1;
        var plaintext = "a content key"u8.ToArray();
        var request = new RemoteDecryptionRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteDecryptionAlgorithm>(algorithm, 2048),
            Ciphertext = Opener.Rsa.Encrypt(plaintext, padding),
        };
        var buffer = new byte[190];

        var written = await provider.DecryptAsync(request, buffer, CancellationToken.None);

        Assert.Equal(plaintext, buffer.AsSpan(0, written).ToArray());
    }

    [Fact]
    public async Task DecryptAsync_BufferTooSmall_Throws()
    {
        IRemoteKeyDecryptor provider = CreateProvider();
        var plaintext = "a content key"u8.ToArray();
        var request = new RemoteDecryptionRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteDecryptionAlgorithm>("RSA-OAEP-256", 2048),
            Ciphertext = Opener.Rsa.Encrypt(plaintext, RSAEncryptionPadding.OaepSHA256),
        };
        var buffer = new byte[4];

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.DecryptAsync(request, buffer, CancellationToken.None)
        );

        Assert.Equal("The plaintext does not fit in the buffer.", exception.Message);
    }

    [Fact]
    public async Task DecryptAsync_WithAnAccess_ThrowsArgumentException()
    {
        IRemoteKeyDecryptor decryptor = CreateProvider();
        var request = new RemoteDecryptionRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteDecryptionAlgorithm>("RSA-OAEP-256", 2048),
            Ciphertext = new byte[256],
            Access = CreateAccess(),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await decryptor.DecryptAsync(request, new byte[32], CancellationToken.None)
        );

        Assert.Equal("request", exception.ParamName);
        Assert.Contains("no access", exception.Message);
    }

    #endregion

    #region DeriveSharedSecretAsync Tests

    [Fact]
    public async Task DeriveSharedSecretAsync_EcdhRow_WritesTheRawSecretThatThePeerDerives()
    {
        IRemoteKeyAgreement provider = CreateProvider();
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var publicHalf = Opener.Ecdh.PublicKey;
        var expected = peer.DeriveRawSecretAgreement(publicHalf);
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteKeyAgreementAlgorithm>("ECDH-ES", 256),
            PeerSubjectPublicKeyInfo = peer.ExportSubjectPublicKeyInfo(),
        };
        var buffer = new byte[64];

        var written = await provider.DeriveSharedSecretAsync(
            request,
            buffer,
            CancellationToken.None
        );

        Assert.Equal(32, written);
        Assert.Equal(expected, buffer.AsSpan(0, written).ToArray());
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_BufferTooSmall_Throws()
    {
        IRemoteKeyAgreement provider = CreateProvider();
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteKeyAgreementAlgorithm>("ECDH-ES", 256),
            PeerSubjectPublicKeyInfo = peer.ExportSubjectPublicKeyInfo(),
        };
        var buffer = new byte[8];

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.DeriveSharedSecretAsync(request, buffer, CancellationToken.None)
        );

        Assert.Equal("The shared secret does not fit in the buffer.", exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_PeerOnACurveOfAnotherSize_ThrowsCryptographicException()
    {
        IRemoteKeyAgreement provider = CreateProvider();
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteKeyAgreementAlgorithm>("ECDH-ES", 256),
            PeerSubjectPublicKeyInfo = peer.ExportSubjectPublicKeyInfo(),
        };
        var buffer = new byte[64];

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.DeriveSharedSecretAsync(request, buffer, CancellationToken.None)
        );

        Assert.Equal(PeerKeyRefusedMessage, exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_PeerPointOffTheCurve_ThrowsCryptographicException()
    {
        IRemoteKeyAgreement provider = CreateProvider();
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var peerSubjectPublicKeyInfo = peer.ExportSubjectPublicKeyInfo();
        // The last byte belongs to the point's y coordinate, so changing it moves the point off the curve.
        peerSubjectPublicKeyInfo[^1] ^= 1;
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteKeyAgreementAlgorithm>("ECDH-ES", 256),
            PeerSubjectPublicKeyInfo = peerSubjectPublicKeyInfo,
        };
        var buffer = new byte[64];

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.DeriveSharedSecretAsync(request, buffer, CancellationToken.None)
        );

        Assert.Equal(PeerKeyRefusedMessage, exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_PeerOnAnotherCurveOfTheSameSize_ThrowsCryptographicException()
    {
        IRemoteKeyAgreement provider = CreateProvider();
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteKeyAgreementAlgorithm>("ECDH-ES", 256),
            PeerSubjectPublicKeyInfo = peer.ExportSubjectPublicKeyInfo(),
        };
        var buffer = new byte[64];
        Assert.Equal(256, peer.KeySize);

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.DeriveSharedSecretAsync(request, buffer, CancellationToken.None)
        );

        Assert.Equal(PeerKeyRefusedMessage, exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WithAnAccess_ThrowsArgumentException()
    {
        IRemoteKeyAgreement agreement = CreateProvider();
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyId,
            Algorithm = Row<RemoteKeyAgreementAlgorithm>("ECDH-ES", 256),
            PeerSubjectPublicKeyInfo = new byte[91],
            Access = CreateAccess(),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await agreement.DeriveSharedSecretAsync(request, new byte[32], CancellationToken.None)
        );

        Assert.Equal("request", exception.ParamName);
        Assert.Contains("no access", exception.Message);
    }

    #endregion

    #region Contracts Tests

    [Fact]
    public void Contracts_Always_AreTheServicesOperations()
    {
        IRemoteKeyService provider = CreateProvider();

        Assert.IsAssignableFrom<IRemotePublicKeyReader>(provider);
        Assert.IsAssignableFrom<IRemoteKeySigner>(provider);
        Assert.IsAssignableFrom<IRemoteKeyDecryptor>(provider);
        Assert.IsAssignableFrom<IRemoteKeyAgreement>(provider);
        Assert.IsNotAssignableFrom<IRemoteKeyDecapsulator>(provider);
        Assert.IsNotAssignableFrom<IRemoteKeyManager>(provider);
    }

    #endregion

    #region TryValidateKeyId Tests

    [Fact]
    public void TryValidateKeyId_StoreAndKey_ReturnsTrue()
    {
        IRemoteKeyService provider = CreateProvider();

        var result = provider.TryValidateKeyId(KeyId, out var failure);

        Assert.True(result);
        Assert.Null(failure);
    }

    [Fact]
    public void TryValidateKeyId_NotStoreAndKey_ReturnsFalseWithoutTheRefusedValue()
    {
        IRemoteKeyService provider = CreateProvider();
        const string refused = "secret-key-name";

        var result = provider.TryValidateKeyId(refused, out var failure);

        Assert.False(result);
        Assert.NotNull(failure);
        Assert.DoesNotContain(refused, failure);
    }

    [Fact]
    public void TryValidateKeyId_NullKeyId_ThrowsArgumentNullException()
    {
        IRemoteKeyService provider = CreateProvider();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            provider.TryValidateKeyId(null!, out _)
        );

        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region TryValidateIdentity Tests

    [Fact]
    public void TryValidateIdentity_AnyIdentity_ReturnsFalseWithoutTheRefusedValue()
    {
        IRemoteKeyService provider = CreateProvider();
        const string refused = "an-identity";

        var result = provider.TryValidateIdentity(refused, out var failure);

        Assert.False(result);
        Assert.Equal("The key-ring service takes on no identity.", failure);
        Assert.DoesNotContain(refused, failure);
    }

    [Fact]
    public void TryValidateIdentity_NullIdentity_ThrowsArgumentNullException()
    {
        IRemoteKeyService provider = CreateProvider();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            provider.TryValidateIdentity(null!, out _)
        );

        Assert.Equal("identity", exception.ParamName);
    }

    #endregion

    #region TryGetLocation Tests

    [Fact]
    public void TryGetLocation_AnyKey_ReturnsFalse()
    {
        IRemoteKeyService provider = CreateProvider();

        var result = provider.TryGetLocation(KeyId, out var location);

        Assert.False(result);
        Assert.Null(location);
    }

    [Fact]
    public void TryGetLocation_NullKeyId_ThrowsArgumentNullException()
    {
        IRemoteKeyService provider = CreateProvider();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            provider.TryGetLocation(null!, out _)
        );

        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region Name Property Tests

    [Fact]
    public void Name_AnyProvider_IsKeyRing()
    {
        IRemoteKeyService provider = CreateProvider();

        Assert.Equal("key-ring", provider.Name);
    }

    #endregion
}
