// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Moq;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.AwsKms.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests;

public class AwsKmsRemoteKeyProviderTests : BaseTests
{
    private const string KeyArn =
        "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    private const string OtherRegionKeyArn =
        "arn:aws:kms:eu-central-1:111122223333:key/abcd1234-34cd-12ab-56ef-0987654321ba";

    private const string OtherKeyArn =
        "arn:aws:kms:us-west-2:111122223333:key/abcd1234-34cd-12ab-56ef-0987654321ba";

    private const string TagPrefix = "test-app";
    private const string OwnerTag = "test-app:owner";
    private const string SecretTag = "test-app:secret";
    private const string AlgorithmTag = "test-app:algorithm";
    private const string GroupTag = "test-app:group";
    private const string DeploymentTag = "test-app:deployment";

    private static RemoteSigningAlgorithm Rs256 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RS256",
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 3072,
            KeySpec = "RSA_3072",
            SigningAlgorithm = "RSASSA_PKCS1_V1_5_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    private static RemoteSigningAlgorithm Es256 { get; } =
        new()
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
        };

    private static RemoteDecryptionAlgorithm RsaOaep256 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RSA-OAEP-256",
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
        };

    private static RemoteKeyAgreementAlgorithm EcdhEs { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ECDH-ES",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            KeyAgreementAlgorithm = "ECDH",
        };

    private static RemoteSigningAlgorithm MlDsa65 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-DSA-65",
            SecretType = SecretKeyTypes.Akp,
            KeySizeBits = 15616,
            Curve = "ML-DSA-65",
            KeySpec = "ML_DSA_65",
            SigningAlgorithm = "ML_DSA_SHAKE_256",
            IsExternalMu = true,
        };

    private static RemoteKeyEncapsulationAlgorithm MlKem768 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-KEM-768",
            SecretType = SecretKeyTypes.MlKem,
            KeySizeBits = 9472,
            Curve = "ML-KEM-768",
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };

    private Mock<IAwsKmsClientFactory> ClientFactory { get; }

    private Mock<IAmazonKeyManagementService> Client { get; }

    public AwsKmsRemoteKeyProviderTests()
    {
        ClientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        Client = CreateStrictMock<IAmazonKeyManagementService>();
    }

    private AwsKmsRemoteKeyProvider CreateProvider(
        string? region = "us-west-2",
        string? tagPrefix = TagPrefix,
        int pendingWindowInDays = 30
    ) =>
        new(
            ClientFactory.Object,
            Microsoft.Extensions.Options.Options.Create(
                new AwsKmsRemoteKeyProviderOptions
                {
                    Region = region,
                    TagPrefix = tagPrefix,
                    PendingWindowInDays = pendingWindowInDays,
                }
            )
        );

    private static RemoteKeyCreationRequest CreateCreationRequest(RemoteKeyAlgorithm row) =>
        new()
        {
            OwnerId = "tenant-1",
            SecretId = "secret-1",
            Algorithm = row,
            GroupName = "group-1",
            Deployment = "deployment-1",
        };

    // The factory runs the operation of the provider with the client mock, as it runs it with a client of the region.
    private void SetupClient<TResult>(string region) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    region,
                    It.IsAny<
                        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    Func<
                        IAmazonKeyManagementService,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    private void SetupClientWithoutRetry<TResult>(string region) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteWithoutRetryAsync(
                    region,
                    It.IsAny<
                        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    Func<
                        IAmazonKeyManagementService,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    private void SetupCreateKey(string? arn, Action<CreateKeyRequest>? capture = null) =>
        Client
            .Setup(x =>
                x.CreateKeyAsync(It.IsAny<CreateKeyRequest>(), It.IsAny<CancellationToken>())
            )
            .Callback<CreateKeyRequest, CancellationToken>((request, _) => capture?.Invoke(request))
            .ReturnsAsync(new CreateKeyResponse { KeyMetadata = new KeyMetadata { Arn = arn } })
            .Verifiable();

    private void SetupGetPublicKey(GetPublicKeyResponse response, string expectedKeyId) =>
        Client
            .Setup(x =>
                x.GetPublicKeyAsync(
                    It.Is<GetPublicKeyRequest>(r => r.KeyId == expectedKeyId),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(response)
            .Verifiable();

    private static GetPublicKeyResponse CreatePublicKey(
        RemoteKeyAlgorithm row,
        byte[]? publicKey,
        string keyId = KeyArn,
        KeyUsageType? usage = null,
        string? keySpec = null,
        List<string>? signingAlgorithms = null,
        List<string>? encryptionAlgorithms = null,
        List<string>? keyAgreementAlgorithms = null,
        List<string>? encapsulationAlgorithms = null
    ) =>
        row switch
        {
            RemoteKeyEncapsulationAlgorithm encapsulation => new GetPublicKeyResponse
            {
                KeyId = keyId,
                PublicKey = publicKey is null ? null : new MemoryStream(publicKey),
                KeyUsage = usage ?? KeyUsageType.ENCAPSULATE_DECAPSULATE,
                KeySpec = KeySpec.FindValue(keySpec ?? row.KeySpec),
                EncapsulationAlgorithms = encapsulationAlgorithms
                    ?? [encapsulation.KeyEncapsulationAlgorithm],
            },
            RemoteDecryptionAlgorithm decryption => new GetPublicKeyResponse
            {
                KeyId = keyId,
                PublicKey = publicKey is null ? null : new MemoryStream(publicKey),
                KeyUsage = usage ?? KeyUsageType.ENCRYPT_DECRYPT,
                KeySpec = KeySpec.FindValue(keySpec ?? row.KeySpec),
                EncryptionAlgorithms = encryptionAlgorithms ?? [decryption.EncryptionAlgorithm],
            },
            RemoteKeyAgreementAlgorithm agreement => new GetPublicKeyResponse
            {
                KeyId = keyId,
                PublicKey = publicKey is null ? null : new MemoryStream(publicKey),
                KeyUsage = usage ?? KeyUsageType.KEY_AGREEMENT,
                KeySpec = KeySpec.FindValue(keySpec ?? row.KeySpec),
                KeyAgreementAlgorithms = keyAgreementAlgorithms
                    ?? [agreement.KeyAgreementAlgorithm],
            },
            RemoteSigningAlgorithm signing => new GetPublicKeyResponse
            {
                KeyId = keyId,
                PublicKey = publicKey is null ? null : new MemoryStream(publicKey),
                KeyUsage = usage ?? KeyUsageType.SIGN_VERIFY,
                KeySpec = KeySpec.FindValue(keySpec ?? row.KeySpec),
                SigningAlgorithms = signingAlgorithms ?? [signing.SigningAlgorithm],
            },
            _ => throw new ArgumentException("Unknown row kind.", nameof(row)),
        };

    private static RemotePublicKeyRequest CreatePublicKeyRequest(
        RemoteKeyAlgorithm row,
        string keyId = KeyArn
    ) => new() { KeyId = keyId, Algorithm = row };

    private static RemoteKeyAccess CreateAccess() =>
        new()
        {
            Identity = "arn:aws:iam::111122223333:role/my-role",
            Binding = "tenant-1",
            SessionName = "session-1",
        };

    // The factory runs the operation of the provider with the client mock, as it runs it with the client of the IAM
    // role that the access names.
    private void SetupAccessClient<TResult>(string region, RemoteKeyAccess access) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    region,
                    access,
                    It.IsAny<
                        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    string _,
                    RemoteKeyAccess _,
                    Func<
                        IAmazonKeyManagementService,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    #region Contracts Tests

    [Fact]
    public void Contracts_Always_AreTheServicesOperations()
    {
        IRemoteKeyService provider = CreateProvider();

        Assert.IsAssignableFrom<IRemotePublicKeyReader>(provider);
        Assert.IsAssignableFrom<IRemoteKeySigner>(provider);
        Assert.IsAssignableFrom<IRemoteKeyDecryptor>(provider);
        Assert.IsAssignableFrom<IRemoteKeyAgreement>(provider);
        Assert.IsAssignableFrom<IRemoteKeyDecapsulator>(provider);
        Assert.IsAssignableFrom<IRemoteKeyManager>(provider);
    }

    #endregion

    #region CreateKeyAsync Tests

    [Fact]
    public async Task CreateKeyAsync_SendsSpecUsageTagsAndDescription_ReturnsArn()
    {
        var request = CreateCreationRequest(Rs256);
        CreateKeyRequest? sent = null;
        SetupClientWithoutRetry<CreateKeyResponse>("us-west-2");
        SetupCreateKey(KeyArn, captured => sent = captured);
        IRemoteKeyManager provider = CreateProvider();

        var result = await provider.CreateKeyAsync(request, CancellationToken.None);

        Assert.Equal(KeyArn, result.KeyId);
        var createRequest = Assert.IsType<CreateKeyRequest>(sent);
        Assert.Equal(KeySpec.RSA_3072, createRequest.KeySpec);
        Assert.Equal(KeyUsageType.SIGN_VERIFY, createRequest.KeyUsage);
        Assert.Equal("test-app key secret-1 of tenant-1", createRequest.Description);
        Assert.Equal(5, createRequest.Tags.Count);
        Assert.Equal("tenant-1", Tag(createRequest, OwnerTag));
        Assert.Equal("secret-1", Tag(createRequest, SecretTag));
        Assert.Equal("RS256", Tag(createRequest, AlgorithmTag));
        Assert.Equal(request.GroupName, Tag(createRequest, GroupTag));
        Assert.Equal("deployment-1", Tag(createRequest, DeploymentTag));
    }

    [Fact]
    public async Task CreateKeyAsync_EllipticCurveRow_SendsCurveSpec()
    {
        var request = CreateCreationRequest(Es256);
        CreateKeyRequest? sent = null;
        SetupClientWithoutRetry<CreateKeyResponse>("us-west-2");
        SetupCreateKey(KeyArn, captured => sent = captured);
        IRemoteKeyManager provider = CreateProvider();

        await provider.CreateKeyAsync(request, CancellationToken.None);

        var createRequest = Assert.IsType<CreateKeyRequest>(sent);
        Assert.Equal(KeySpec.ECC_NIST_P256, createRequest.KeySpec);
    }

    [Fact]
    public async Task CreateKeyAsync_DecryptionRow_SendsEncryptDecryptUsage()
    {
        var request = CreateCreationRequest(RsaOaep256);
        CreateKeyRequest? sent = null;
        SetupClientWithoutRetry<CreateKeyResponse>("us-west-2");
        SetupCreateKey(KeyArn, captured => sent = captured);
        IRemoteKeyManager provider = CreateProvider();

        await provider.CreateKeyAsync(request, CancellationToken.None);

        var createRequest = Assert.IsType<CreateKeyRequest>(sent);
        Assert.Equal(KeySpec.RSA_2048, createRequest.KeySpec);
        Assert.Equal(KeyUsageType.ENCRYPT_DECRYPT, createRequest.KeyUsage);
        Assert.Equal("RSA-OAEP-256", Tag(createRequest, AlgorithmTag));
    }

    [Fact]
    public async Task CreateKeyAsync_KeyAgreementRow_SendsKeyAgreementUsage()
    {
        var request = CreateCreationRequest(EcdhEs);
        CreateKeyRequest? sent = null;
        SetupClientWithoutRetry<CreateKeyResponse>("us-west-2");
        SetupCreateKey(KeyArn, captured => sent = captured);
        IRemoteKeyManager provider = CreateProvider();

        await provider.CreateKeyAsync(request, CancellationToken.None);

        var createRequest = Assert.IsType<CreateKeyRequest>(sent);
        Assert.Equal(KeySpec.ECC_NIST_P256, createRequest.KeySpec);
        Assert.Equal(KeyUsageType.KEY_AGREEMENT, createRequest.KeyUsage);
        Assert.Equal("ECDH-ES", Tag(createRequest, AlgorithmTag));
    }

    [Fact]
    public async Task CreateKeyAsync_KeyEncapsulationRow_SendsEncapsulateDecapsulateUsage()
    {
        var request = CreateCreationRequest(MlKem768);
        CreateKeyRequest? sent = null;
        SetupClientWithoutRetry<CreateKeyResponse>("us-west-2");
        SetupCreateKey(KeyArn, captured => sent = captured);
        IRemoteKeyManager provider = CreateProvider();

        await provider.CreateKeyAsync(request, CancellationToken.None);

        var createRequest = Assert.IsType<CreateKeyRequest>(sent);
        Assert.Equal(KeySpec.ML_KEM_768, createRequest.KeySpec);
        Assert.Equal(KeyUsageType.ENCAPSULATE_DECAPSULATE, createRequest.KeyUsage);
        Assert.Equal("ML-KEM-768", Tag(createRequest, AlgorithmTag));
    }

    [Fact]
    public async Task CreateKeyAsync_MlDsaRow_SendsMlDsaSpecAndSigningUsage()
    {
        var request = CreateCreationRequest(MlDsa65);
        CreateKeyRequest? sent = null;
        SetupClientWithoutRetry<CreateKeyResponse>("us-west-2");
        SetupCreateKey(KeyArn, captured => sent = captured);
        IRemoteKeyManager provider = CreateProvider();

        await provider.CreateKeyAsync(request, CancellationToken.None);

        var createRequest = Assert.IsType<CreateKeyRequest>(sent);
        Assert.Equal(KeySpec.ML_DSA_65, createRequest.KeySpec);
        Assert.Equal(KeyUsageType.SIGN_VERIFY, createRequest.KeyUsage);
        Assert.Equal("ML-DSA-65", Tag(createRequest, AlgorithmTag));
    }

    [Fact]
    public async Task CreateKeyAsync_RegionUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(region: null);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.CreateKeyAsync(CreateCreationRequest(Rs256), CancellationToken.None).AsTask()
        );
    }

    [Fact]
    public async Task CreateKeyAsync_TagPrefixUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(tagPrefix: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.CreateKeyAsync(CreateCreationRequest(Rs256), CancellationToken.None).AsTask()
        );

        Assert.Contains("TagPrefix", exception.Message);
    }

    [Fact]
    public async Task CreateKeyAsync_ServiceReturnsNoArn_Throws()
    {
        SetupClientWithoutRetry<CreateKeyResponse>("us-west-2");
        SetupCreateKey("not-an-arn");
        IRemoteKeyManager provider = CreateProvider();

        await Assert.ThrowsAsync<CryptographicException>(() =>
            provider.CreateKeyAsync(CreateCreationRequest(Rs256), CancellationToken.None).AsTask()
        );
    }

    private static string? Tag(CreateKeyRequest request, string key) =>
        request.Tags.Single(x => x.TagKey == key).TagValue;

    #endregion

    #region GetPublicKeyAsync Tests

    [Fact]
    public async Task GetPublicKeyAsync_WritesThePublicKeyUsingTheClientOfTheArnRegion()
    {
        var spki = RandomNumberGenerator.GetBytes(91);
        SetupClient<GetPublicKeyResponse>("eu-central-1");
        SetupGetPublicKey(CreatePublicKey(Es256, spki, OtherRegionKeyArn), OtherRegionKeyArn);
        IRemotePublicKeyReader provider = CreateProvider(region: "us-west-2");
        var writer = new ArrayBufferWriter<byte>();

        await provider.GetPublicKeyAsync(
            CreatePublicKeyRequest(Es256, OtherRegionKeyArn),
            writer,
            CancellationToken.None
        );

        Assert.Equal(spki, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task GetPublicKeyAsync_KeyIdIsNotAnArn_Throws()
    {
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(Rs256, "not-an-arn"),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task GetPublicKeyAsync_ResponseNamesAnotherKey_ThrowsIOException()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(CreatePublicKey(Rs256, [1, 2, 3], OtherKeyArn), KeyArn);
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(Rs256),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_PublicKeyOfAnotherSpec_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(CreatePublicKey(Rs256, [1, 2, 3], keySpec: "RSA_2048"), KeyArn);
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(Rs256),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_PublicKeyOfAnotherUsage_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(Rs256, [1, 2, 3], usage: KeyUsageType.ENCRYPT_DECRYPT),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(Rs256),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_PublicKeyWithoutTheAlgorithm_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(Rs256, [1, 2, 3], signingAlgorithms: ["RSASSA_PSS_SHA_256"]),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(Rs256),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(Rs256.SigningAlgorithm, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_DecryptionRow_WritesThePublicKey()
    {
        var spki = RandomNumberGenerator.GetBytes(294);
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(CreatePublicKey(RsaOaep256, spki), KeyArn);
        IRemotePublicKeyReader provider = CreateProvider();
        var writer = new ArrayBufferWriter<byte>();

        await provider.GetPublicKeyAsync(
            CreatePublicKeyRequest(RsaOaep256),
            writer,
            CancellationToken.None
        );

        Assert.Equal(spki, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task GetPublicKeyAsync_DecryptionRowWithSigningUsage_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(RsaOaep256, [1, 2, 3], usage: KeyUsageType.SIGN_VERIFY),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(RsaOaep256),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains("is not a decryption key", exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_DecryptionRowWithoutTheEncryptionAlgorithm_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(RsaOaep256, [1, 2, 3], encryptionAlgorithms: ["RSAES_OAEP_SHA_1"]),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(RsaOaep256),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(RsaOaep256.EncryptionAlgorithm, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_KeyEncapsulationRow_WritesThePublicKey()
    {
        var spki = RandomNumberGenerator.GetBytes(1206);
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(CreatePublicKey(MlKem768, spki), KeyArn);
        IRemotePublicKeyReader provider = CreateProvider();
        var writer = new ArrayBufferWriter<byte>();

        await provider.GetPublicKeyAsync(
            CreatePublicKeyRequest(MlKem768),
            writer,
            CancellationToken.None
        );

        Assert.Equal(spki, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task GetPublicKeyAsync_KeyEncapsulationRowWithEncryptionUsage_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(MlKem768, [1, 2, 3], usage: KeyUsageType.ENCRYPT_DECRYPT),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(MlKem768),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains("is not a key encapsulation key", exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_KeyEncapsulationRowWithoutMlKem_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(MlKem768, [1, 2, 3], encapsulationAlgorithms: []),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(MlKem768),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(MlKem768.KeyEncapsulationAlgorithm, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_MlDsaRowWithoutMlDsaShake256_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(MlDsa65, [1, 2, 3], signingAlgorithms: ["ECDSA_SHA_256"]),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(MlDsa65),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(MlDsa65.SigningAlgorithm, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_KeyAgreementRowWithEncryptionUsage_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(EcdhEs, [1, 2, 3], usage: KeyUsageType.ENCRYPT_DECRYPT),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(EcdhEs),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains("is not a key agreement key", exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_KeyAgreementRowWithoutTheAgreementAlgorithm_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(
            CreatePublicKey(EcdhEs, [1, 2, 3], keyAgreementAlgorithms: ["OTHER"]),
            KeyArn
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(EcdhEs),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(EcdhEs.KeyAgreementAlgorithm, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_ResponseWithoutPublicKey_Throws()
    {
        SetupClient<GetPublicKeyResponse>("us-west-2");
        SetupGetPublicKey(CreatePublicKey(Rs256, publicKey: null), KeyArn);
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .GetPublicKeyAsync(
                    CreatePublicKeyRequest(Rs256),
                    new ArrayBufferWriter<byte>(),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var spki = RandomNumberGenerator.GetBytes(91);
        var access = CreateAccess();
        SetupAccessClient<GetPublicKeyResponse>("us-west-2", access);
        SetupGetPublicKey(CreatePublicKey(Es256, spki), KeyArn);
        IRemotePublicKeyReader reader = CreateProvider();
        var request = new RemotePublicKeyRequest
        {
            KeyId = KeyArn,
            Algorithm = Es256,
            Access = access,
        };
        var writer = new ArrayBufferWriter<byte>();

        await reader.GetPublicKeyAsync(request, writer, CancellationToken.None);

        Assert.Equal(spki, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task GetPublicKeyAsync_WithAnAccessWithoutABinding_ThrowsArgumentException()
    {
        IRemotePublicKeyReader reader = CreateProvider();
        var request = new RemotePublicKeyRequest
        {
            KeyId = KeyArn,
            Algorithm = Rs256,
            Access = new RemoteKeyAccess
            {
                Identity = "arn:aws:iam::111122223333:role/my-role",
                SessionName = "session-1",
            },
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await reader.GetPublicKeyAsync(
                request,
                new ArrayBufferWriter<byte>(),
                CancellationToken.None
            )
        );
        Assert.Equal("request", exception.ParamName);
        Assert.Contains("no binding", exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_WithAnAccessWhoseIdentityIsNotARole_ThrowsArgumentException()
    {
        IRemotePublicKeyReader reader = CreateProvider();
        var request = new RemotePublicKeyRequest
        {
            KeyId = KeyArn,
            Algorithm = Rs256,
            Access = new RemoteKeyAccess
            {
                Identity = "arn:aws:iam::111122223333:user/my-user",
                Binding = "tenant-1",
                SessionName = "session-1",
            },
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await reader.GetPublicKeyAsync(
                request,
                new ArrayBufferWriter<byte>(),
                CancellationToken.None
            )
        );
        Assert.Equal("request", exception.ParamName);
        Assert.Contains("IAM role", exception.Message);
    }

    #endregion

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_DigestRow_SendsDigestToTheClientOfTheArnRegion()
    {
        var digest = RandomNumberGenerator.GetBytes(32);
        var signature = RandomNumberGenerator.GetBytes(384);
        SetupClient<SignResponse>("eu-central-1");
        SignRequest? sent = null;
        byte[]? sentMessage = null;
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .Callback<SignRequest, CancellationToken>(
                (request, _) =>
                {
                    sent = request;
                    sentMessage = request.Message.ToArray();
                }
            )
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = OtherRegionKeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256,
                    Signature = new MemoryStream(signature),
                }
            )
            .Verifiable();
        IRemoteKeySigner provider = CreateProvider(region: "us-west-2");
        var buffer = new byte[512];

        var written = await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = OtherRegionKeyArn,
                Algorithm = Rs256,
                Data = digest,
            },
            buffer,
            CancellationToken.None
        );

        Assert.Equal(signature, buffer[..written]);
        var request = Assert.IsType<SignRequest>(sent);
        Assert.Equal(OtherRegionKeyArn, request.KeyId);
        Assert.Equal(MessageType.DIGEST, request.MessageType);
        Assert.Equal(SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256, request.SigningAlgorithm);
        Assert.Equal(digest, sentMessage);
    }

    [Fact]
    public async Task SignAsync_RowWithoutDigest_SendsRawMessage()
    {
        var row = Rs256 with { DigestAlgorithm = null };
        var input = "signing input"u8.ToArray();
        var signature = RandomNumberGenerator.GetBytes(384);
        SetupClient<SignResponse>("us-west-2");
        SignRequest? sent = null;
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .Callback<SignRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = KeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256,
                    Signature = new MemoryStream(signature),
                }
            )
            .Verifiable();
        IRemoteKeySigner provider = CreateProvider();
        var buffer = new byte[512];

        var written = await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = KeyArn,
                Algorithm = row,
                Data = input,
            },
            buffer,
            CancellationToken.None
        );

        Assert.Equal(signature, buffer[..written]);
        Assert.Equal(MessageType.RAW, Assert.IsType<SignRequest>(sent).MessageType);
    }

    [Fact]
    public async Task SignAsync_ExternalMuRow_SendsTheMessageRepresentative()
    {
        var mu = RandomNumberGenerator.GetBytes(64);
        var signature = RandomNumberGenerator.GetBytes(3309);
        SetupClient<SignResponse>("us-west-2");
        SignRequest? sent = null;
        byte[]? sentMessage = null;
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .Callback<SignRequest, CancellationToken>(
                (request, _) =>
                {
                    sent = request;
                    sentMessage = request.Message.ToArray();
                }
            )
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = KeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.ML_DSA_SHAKE_256,
                    Signature = new MemoryStream(signature),
                }
            )
            .Verifiable();
        IRemoteKeySigner provider = CreateProvider();
        var buffer = new byte[4096];

        var written = await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = KeyArn,
                Algorithm = MlDsa65,
                Data = mu,
            },
            buffer,
            CancellationToken.None
        );

        Assert.Equal(signature, buffer[..written]);
        var request = Assert.IsType<SignRequest>(sent);
        Assert.Equal(MessageType.EXTERNAL_MU, request.MessageType);
        Assert.Equal(SigningAlgorithmSpec.ML_DSA_SHAKE_256, request.SigningAlgorithm);
        Assert.Equal(mu, sentMessage);
    }

    [Fact]
    public async Task SignAsync_ArrayBackedData_SendsTheCallersMemoryWithoutCopying()
    {
        var data = RandomNumberGenerator.GetBytes(40);
        var original = data[4];
        var signature = RandomNumberGenerator.GetBytes(384);
        SetupClient<SignResponse>("us-west-2");
        byte[]? sentMessage = null;
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .Callback<SignRequest, CancellationToken>(
                (request, _) =>
                {
                    data[4] ^= 0xFF;
                    sentMessage = request.Message.ToArray();
                }
            )
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = KeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256,
                    Signature = new MemoryStream(signature),
                }
            )
            .Verifiable();
        IRemoteKeySigner provider = CreateProvider();

        await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = KeyArn,
                Algorithm = Rs256,
                Data = data.AsMemory(4, 32),
            },
            new byte[512],
            CancellationToken.None
        );

        var message = Assert.IsType<byte[]>(sentMessage);
        Assert.Equal(32, message.Length);
        Assert.Equal((byte)(original ^ 0xFF), message[0]);
    }

    [Fact]
    public async Task SignAsync_SignatureLongerThanTheBuffer_Throws()
    {
        SetupClient<SignResponse>("us-west-2");
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = KeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256,
                    Signature = new MemoryStream(RandomNumberGenerator.GetBytes(384)),
                }
            )
            .Verifiable();
        IRemoteKeySigner provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = KeyArn,
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[383],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task SignAsync_ResponseNamesAnotherKey_ThrowsIOException()
    {
        SetupClient<SignResponse>("us-west-2");
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = OtherKeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256,
                    Signature = new MemoryStream([1, 2, 3]),
                }
            )
            .Verifiable();
        IRemoteKeySigner provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = KeyArn,
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task SignAsync_ResponseNamesAnotherAlgorithm_ThrowsIOException()
    {
        SetupClient<SignResponse>("us-west-2");
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = KeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PSS_SHA_256,
                    Signature = new MemoryStream([1, 2, 3]),
                }
            )
            .Verifiable();
        IRemoteKeySigner provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = KeyArn,
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(Rs256.SigningAlgorithm, exception.Message);
    }

    [Fact]
    public async Task SignAsync_KeyIdIsNotAnArn_Throws()
    {
        IRemoteKeySigner provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = "not-an-arn",
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task SignAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var signature = RandomNumberGenerator.GetBytes(384);
        var access = CreateAccess();
        SetupAccessClient<SignResponse>("us-west-2", access);
        Client
            .Setup(x => x.SignAsync(It.IsAny<SignRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new SignResponse
                {
                    KeyId = KeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256,
                    Signature = new MemoryStream(signature),
                }
            )
            .Verifiable();
        IRemoteKeySigner signer = CreateProvider();
        var request = new RemoteSignatureRequest
        {
            KeyId = KeyArn,
            Algorithm = Rs256,
            Data = new byte[32],
            Access = access,
        };
        var buffer = new byte[512];

        var written = await signer.SignAsync(request, buffer, CancellationToken.None);

        Assert.Equal(signature, buffer[..written]);
    }

    #endregion

    #region DecryptAsync Tests

    private void SetupDecrypt(DecryptResponse response, Action<DecryptRequest>? capture = null) =>
        Client
            .Setup(x => x.DecryptAsync(It.IsAny<DecryptRequest>(), It.IsAny<CancellationToken>()))
            .Callback<DecryptRequest, CancellationToken>((request, _) => capture?.Invoke(request))
            .ReturnsAsync(response)
            .Verifiable();

    private static RemoteDecryptionRequest CreateDecryptionRequest(
        ReadOnlyMemory<byte> ciphertext,
        string keyId = KeyArn
    ) =>
        new()
        {
            KeyId = keyId,
            Algorithm = RsaOaep256,
            Ciphertext = ciphertext,
        };

    [Fact]
    public async Task DecryptAsync_SendsCiphertextAndAlgorithm_WritesPlaintext()
    {
        var ciphertext = RandomNumberGenerator.GetBytes(256);
        var plaintext = RandomNumberGenerator.GetBytes(32);
        SetupClient<DecryptResponse>("eu-central-1");
        DecryptRequest? sent = null;
        byte[]? sentCiphertext = null;
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = OtherRegionKeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256,
                Plaintext = new MemoryStream(plaintext),
            },
            request =>
            {
                sent = request;
                sentCiphertext = request.CiphertextBlob.ToArray();
            }
        );
        IRemoteKeyDecryptor provider = CreateProvider(region: "us-west-2");
        var buffer = new byte[64];

        var written = await provider.DecryptAsync(
            CreateDecryptionRequest(ciphertext, OtherRegionKeyArn),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(plaintext, buffer[..written]);
        var request = Assert.IsType<DecryptRequest>(sent);
        Assert.Equal(OtherRegionKeyArn, request.KeyId);
        Assert.Equal(EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256, request.EncryptionAlgorithm);
        Assert.Equal(ciphertext, sentCiphertext);
    }

    [Fact]
    public async Task DecryptAsync_ArrayBackedCiphertext_SendsTheCallersMemoryWithoutCopying()
    {
        var data = RandomNumberGenerator.GetBytes(40);
        var original = data[4];
        SetupClient<DecryptResponse>("us-west-2");
        byte[]? sentCiphertext = null;
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = KeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256,
                Plaintext = new MemoryStream([1, 2, 3]),
            },
            request =>
            {
                data[4] ^= 0xFF;
                sentCiphertext = request.CiphertextBlob.ToArray();
            }
        );
        IRemoteKeyDecryptor provider = CreateProvider();

        await provider.DecryptAsync(
            CreateDecryptionRequest(data.AsMemory(4, 32)),
            new byte[64],
            CancellationToken.None
        );

        var ciphertext = Assert.IsType<byte[]>(sentCiphertext);
        Assert.Equal(32, ciphertext.Length);
        Assert.Equal((byte)(original ^ 0xFF), ciphertext[0]);
    }

    [Fact]
    public async Task DecryptAsync_ResponsePlaintext_IsZeroedAfterTheCopy()
    {
        var plaintext = RandomNumberGenerator.GetBytes(32);
        var responseBuffer = (byte[])plaintext.Clone();
        SetupClient<DecryptResponse>("us-west-2");
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = KeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256,
                Plaintext = new MemoryStream(
                    responseBuffer,
                    0,
                    responseBuffer.Length,
                    writable: true,
                    publiclyVisible: true
                ),
            }
        );
        IRemoteKeyDecryptor provider = CreateProvider();
        var buffer = new byte[64];

        var written = await provider.DecryptAsync(
            CreateDecryptionRequest(new byte[256]),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(plaintext, buffer[..written]);
        Assert.All(responseBuffer, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task DecryptAsync_InvalidCiphertext_ThrowsCryptographicException()
    {
        SetupClient<DecryptResponse>("us-west-2");
        Client
            .Setup(x => x.DecryptAsync(It.IsAny<DecryptRequest>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidCiphertextException("invalid"))
            .Verifiable();
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[256]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
        Assert.IsType<InvalidCiphertextException>(exception.InnerException);
    }

    [Fact]
    public async Task DecryptAsync_ResponseNamesAnotherKey_ThrowsIOException()
    {
        SetupClient<DecryptResponse>("us-west-2");
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = OtherKeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256,
                Plaintext = new MemoryStream([1, 2, 3]),
            }
        );
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[256]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DecryptAsync_ResponseNamesAnotherAlgorithm_ThrowsIOException()
    {
        SetupClient<DecryptResponse>("us-west-2");
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = KeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_1,
                Plaintext = new MemoryStream([1, 2, 3]),
            }
        );
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[256]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(RsaOaep256.EncryptionAlgorithm, exception.Message);
    }

    [Fact]
    public async Task DecryptAsync_PlaintextLongerThanTheBuffer_Throws()
    {
        SetupClient<DecryptResponse>("us-west-2");
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = KeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256,
                Plaintext = new MemoryStream(RandomNumberGenerator.GetBytes(32)),
            }
        );
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[256]),
                    new byte[31],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DecryptAsync_ResponseWithoutPlaintext_Throws()
    {
        SetupClient<DecryptResponse>("us-west-2");
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = KeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256,
            }
        );
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[256]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DecryptAsync_KeyIdIsNotAnArn_Throws()
    {
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[256], "not-an-arn"),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task DecryptAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var plaintext = RandomNumberGenerator.GetBytes(32);
        var access = CreateAccess();
        SetupAccessClient<DecryptResponse>("us-west-2", access);
        SetupDecrypt(
            new DecryptResponse
            {
                KeyId = KeyArn,
                EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256,
                Plaintext = new MemoryStream(plaintext),
            }
        );
        IRemoteKeyDecryptor decryptor = CreateProvider();
        var request = new RemoteDecryptionRequest
        {
            KeyId = KeyArn,
            Algorithm = RsaOaep256,
            Ciphertext = new byte[256],
            Access = access,
        };
        var buffer = new byte[64];

        var written = await decryptor.DecryptAsync(request, buffer, CancellationToken.None);

        Assert.Equal(plaintext, buffer[..written]);
    }

    #endregion

    #region DeriveSharedSecretAsync Tests

    private void SetupDeriveSharedSecret(
        DeriveSharedSecretResponse response,
        Action<DeriveSharedSecretRequest>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.IsAny<DeriveSharedSecretRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback<DeriveSharedSecretRequest, CancellationToken>(
                (request, _) => capture?.Invoke(request)
            )
            .ReturnsAsync(response)
            .Verifiable();

    private static RemoteKeyAgreementRequest CreateAgreementRequest(
        ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
        string keyId = KeyArn
    ) =>
        new()
        {
            KeyId = keyId,
            Algorithm = EcdhEs,
            PeerSubjectPublicKeyInfo = peerSubjectPublicKeyInfo,
        };

    [Fact]
    public async Task DeriveSharedSecretAsync_SendsPeerKeyAndEcdh_WritesSecret()
    {
        var peerKey = RandomNumberGenerator.GetBytes(91);
        var secret = RandomNumberGenerator.GetBytes(32);
        SetupClient<DeriveSharedSecretResponse>("eu-central-1");
        DeriveSharedSecretRequest? sent = null;
        byte[]? sentPeerKey = null;
        SetupDeriveSharedSecret(
            new DeriveSharedSecretResponse
            {
                KeyId = OtherRegionKeyArn,
                KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.ECDH,
                SharedSecret = new MemoryStream(secret),
            },
            request =>
            {
                sent = request;
                sentPeerKey = request.PublicKey.ToArray();
            }
        );
        IRemoteKeyAgreement provider = CreateProvider(region: "us-west-2");
        var buffer = new byte[64];

        var written = await provider.DeriveSharedSecretAsync(
            CreateAgreementRequest(peerKey, OtherRegionKeyArn),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(secret, buffer[..written]);
        var request = Assert.IsType<DeriveSharedSecretRequest>(sent);
        Assert.Equal(OtherRegionKeyArn, request.KeyId);
        Assert.Equal(KeyAgreementAlgorithmSpec.ECDH, request.KeyAgreementAlgorithm);
        Assert.Equal(peerKey, sentPeerKey);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_ResponseSharedSecret_IsZeroedAfterTheCopy()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var responseBuffer = (byte[])secret.Clone();
        SetupClient<DeriveSharedSecretResponse>("us-west-2");
        SetupDeriveSharedSecret(
            new DeriveSharedSecretResponse
            {
                KeyId = KeyArn,
                KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.ECDH,
                SharedSecret = new MemoryStream(
                    responseBuffer,
                    0,
                    responseBuffer.Length,
                    writable: true,
                    publiclyVisible: true
                ),
            }
        );
        IRemoteKeyAgreement provider = CreateProvider();
        var buffer = new byte[64];

        var written = await provider.DeriveSharedSecretAsync(
            CreateAgreementRequest(new byte[91]),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(secret, buffer[..written]);
        Assert.All(responseBuffer, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_InvalidKeyUsage_ThrowsCryptographicException()
    {
        SetupClient<DeriveSharedSecretResponse>("us-west-2");
        Client
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.IsAny<DeriveSharedSecretRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new InvalidKeyUsageException("invalid"))
            .Verifiable();
        IRemoteKeyAgreement provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DeriveSharedSecretAsync(
                    CreateAgreementRequest(new byte[91]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
        Assert.IsType<InvalidKeyUsageException>(exception.InnerException);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_ResponseNamesAnotherKey_ThrowsIOException()
    {
        SetupClient<DeriveSharedSecretResponse>("us-west-2");
        SetupDeriveSharedSecret(
            new DeriveSharedSecretResponse
            {
                KeyId = OtherKeyArn,
                KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.ECDH,
                SharedSecret = new MemoryStream([1, 2, 3]),
            }
        );
        IRemoteKeyAgreement provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DeriveSharedSecretAsync(
                    CreateAgreementRequest(new byte[91]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_ResponseNamesAnotherAlgorithm_ThrowsIOException()
    {
        SetupClient<DeriveSharedSecretResponse>("us-west-2");
        SetupDeriveSharedSecret(
            new DeriveSharedSecretResponse
            {
                KeyId = KeyArn,
                KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.FindValue("OTHER"),
                SharedSecret = new MemoryStream([1, 2, 3]),
            }
        );
        IRemoteKeyAgreement provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DeriveSharedSecretAsync(
                    CreateAgreementRequest(new byte[91]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(EcdhEs.KeyAgreementAlgorithm, exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_SecretLongerThanTheBuffer_Throws()
    {
        SetupClient<DeriveSharedSecretResponse>("us-west-2");
        SetupDeriveSharedSecret(
            new DeriveSharedSecretResponse
            {
                KeyId = KeyArn,
                KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.ECDH,
                SharedSecret = new MemoryStream(RandomNumberGenerator.GetBytes(32)),
            }
        );
        IRemoteKeyAgreement provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DeriveSharedSecretAsync(
                    CreateAgreementRequest(new byte[91]),
                    new byte[31],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_ResponseWithoutSharedSecret_Throws()
    {
        SetupClient<DeriveSharedSecretResponse>("us-west-2");
        SetupDeriveSharedSecret(
            new DeriveSharedSecretResponse
            {
                KeyId = KeyArn,
                KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.ECDH,
            }
        );
        IRemoteKeyAgreement provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DeriveSharedSecretAsync(
                    CreateAgreementRequest(new byte[91]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_KeyIdIsNotAnArn_Throws()
    {
        IRemoteKeyAgreement provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .DeriveSharedSecretAsync(
                    CreateAgreementRequest(new byte[91], "not-an-arn"),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var access = CreateAccess();
        SetupAccessClient<DeriveSharedSecretResponse>("us-west-2", access);
        SetupDeriveSharedSecret(
            new DeriveSharedSecretResponse
            {
                KeyId = KeyArn,
                KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.ECDH,
                SharedSecret = new MemoryStream(secret),
            }
        );
        IRemoteKeyAgreement agreement = CreateProvider();
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyArn,
            Algorithm = EcdhEs,
            PeerSubjectPublicKeyInfo = new byte[91],
            Access = access,
        };
        var buffer = new byte[64];

        var written = await agreement.DeriveSharedSecretAsync(
            request,
            buffer,
            CancellationToken.None
        );

        Assert.Equal(secret, buffer[..written]);
    }

    #endregion

    #region DecapsulateAsync Tests

    private void SetupDecapsulate(
        DecapsulateResponse response,
        Action<DecapsulateRequest>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.DecapsulateAsync(It.IsAny<DecapsulateRequest>(), It.IsAny<CancellationToken>())
            )
            .Callback<DecapsulateRequest, CancellationToken>(
                (request, _) => capture?.Invoke(request)
            )
            .ReturnsAsync(response)
            .Verifiable();

    private static RemoteDecapsulationRequest CreateDecapsulationRequest(
        ReadOnlyMemory<byte> ciphertext,
        string keyId = KeyArn
    ) =>
        new()
        {
            KeyId = keyId,
            Algorithm = MlKem768,
            Ciphertext = ciphertext,
        };

    [Fact]
    public async Task DecapsulateAsync_SendsCiphertextAndMlKem_WritesSecret()
    {
        var ciphertext = RandomNumberGenerator.GetBytes(1088);
        var secret = RandomNumberGenerator.GetBytes(32);
        SetupClient<DecapsulateResponse>("eu-central-1");
        DecapsulateRequest? sent = null;
        byte[]? sentCiphertext = null;
        SetupDecapsulate(
            new DecapsulateResponse
            {
                KeyId = OtherRegionKeyArn,
                EncapsulationAlgorithm = EncapsulationAlgorithmSpec.ML_KEM,
                SharedSecret = new MemoryStream(secret),
            },
            request =>
            {
                sent = request;
                sentCiphertext = request.SharedSecretCiphertextBlob.ToArray();
            }
        );
        IRemoteKeyDecapsulator provider = CreateProvider(region: "us-west-2");
        var buffer = new byte[64];

        var written = await provider.DecapsulateAsync(
            CreateDecapsulationRequest(ciphertext, OtherRegionKeyArn),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(secret, buffer[..written]);
        var request = Assert.IsType<DecapsulateRequest>(sent);
        Assert.Equal(OtherRegionKeyArn, request.KeyId);
        Assert.Equal(EncapsulationAlgorithmSpec.ML_KEM, request.EncapsulationAlgorithm);
        Assert.Equal(ciphertext, sentCiphertext);
    }

    [Fact]
    public async Task DecapsulateAsync_ResponseSharedSecret_IsZeroedAfterTheCopy()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var responseBuffer = (byte[])secret.Clone();
        SetupClient<DecapsulateResponse>("us-west-2");
        SetupDecapsulate(
            new DecapsulateResponse
            {
                KeyId = KeyArn,
                EncapsulationAlgorithm = EncapsulationAlgorithmSpec.ML_KEM,
                SharedSecret = new MemoryStream(
                    responseBuffer,
                    0,
                    responseBuffer.Length,
                    writable: true,
                    publiclyVisible: true
                ),
            }
        );
        IRemoteKeyDecapsulator provider = CreateProvider();
        var buffer = new byte[64];

        var written = await provider.DecapsulateAsync(
            CreateDecapsulationRequest(new byte[1088]),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(secret, buffer[..written]);
        Assert.All(responseBuffer, x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task DecapsulateAsync_InvalidCiphertext_ThrowsCryptographicException()
    {
        SetupClient<DecapsulateResponse>("us-west-2");
        Client
            .Setup(x =>
                x.DecapsulateAsync(It.IsAny<DecapsulateRequest>(), It.IsAny<CancellationToken>())
            )
            .ThrowsAsync(new InvalidCiphertextException("invalid"))
            .Verifiable();
        IRemoteKeyDecapsulator provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
        Assert.IsType<InvalidCiphertextException>(exception.InnerException);
    }

    [Fact]
    public async Task DecapsulateAsync_ResponseNamesAnotherKey_ThrowsIOException()
    {
        SetupClient<DecapsulateResponse>("us-west-2");
        SetupDecapsulate(
            new DecapsulateResponse
            {
                KeyId = OtherKeyArn,
                EncapsulationAlgorithm = EncapsulationAlgorithmSpec.ML_KEM,
                SharedSecret = new MemoryStream([1, 2, 3]),
            }
        );
        IRemoteKeyDecapsulator provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DecapsulateAsync_ResponseNamesAnotherAlgorithm_ThrowsIOException()
    {
        SetupClient<DecapsulateResponse>("us-west-2");
        SetupDecapsulate(
            new DecapsulateResponse
            {
                KeyId = KeyArn,
                EncapsulationAlgorithm = EncapsulationAlgorithmSpec.FindValue("OTHER"),
                SharedSecret = new MemoryStream([1, 2, 3]),
            }
        );
        IRemoteKeyDecapsulator provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(MlKem768.KeyEncapsulationAlgorithm, exception.Message);
    }

    [Fact]
    public async Task DecapsulateAsync_SecretLongerThanTheBuffer_Throws()
    {
        SetupClient<DecapsulateResponse>("us-west-2");
        SetupDecapsulate(
            new DecapsulateResponse
            {
                KeyId = KeyArn,
                EncapsulationAlgorithm = EncapsulationAlgorithmSpec.ML_KEM,
                SharedSecret = new MemoryStream(RandomNumberGenerator.GetBytes(32)),
            }
        );
        IRemoteKeyDecapsulator provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088]),
                    new byte[31],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DecapsulateAsync_ResponseWithoutSharedSecret_Throws()
    {
        SetupClient<DecapsulateResponse>("us-west-2");
        SetupDecapsulate(
            new DecapsulateResponse
            {
                KeyId = KeyArn,
                EncapsulationAlgorithm = EncapsulationAlgorithmSpec.ML_KEM,
            }
        );
        IRemoteKeyDecapsulator provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(KeyArn, exception.Message);
    }

    [Fact]
    public async Task DecapsulateAsync_KeyIdIsNotAnArn_Throws()
    {
        IRemoteKeyDecapsulator provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088], "not-an-arn"),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task DecapsulateAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var access = CreateAccess();
        SetupAccessClient<DecapsulateResponse>("us-west-2", access);
        SetupDecapsulate(
            new DecapsulateResponse
            {
                KeyId = KeyArn,
                EncapsulationAlgorithm = EncapsulationAlgorithmSpec.ML_KEM,
                SharedSecret = new MemoryStream(secret),
            }
        );
        IRemoteKeyDecapsulator decapsulator = CreateProvider();
        var request = new RemoteDecapsulationRequest
        {
            KeyId = KeyArn,
            Algorithm = MlKem768,
            Ciphertext = new byte[1088],
            Access = access,
        };
        var buffer = new byte[64];

        var written = await decapsulator.DecapsulateAsync(request, buffer, CancellationToken.None);

        Assert.Equal(secret, buffer[..written]);
    }

    #endregion

    #region DestroyKeyAsync Tests

    [Fact]
    public async Task DestroyKeyAsync_SchedulesDeletionWithTheWindowInTheArnRegion()
    {
        SetupClient<ScheduleKeyDeletionResponse>("eu-central-1");
        ScheduleKeyDeletionRequest? sent = null;
        Client
            .Setup(x =>
                x.ScheduleKeyDeletionAsync(
                    It.IsAny<ScheduleKeyDeletionRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback<ScheduleKeyDeletionRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new ScheduleKeyDeletionResponse())
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider(pendingWindowInDays: 14);

        await provider.DestroyKeyAsync(OtherRegionKeyArn, CancellationToken.None);

        var request = Assert.IsType<ScheduleKeyDeletionRequest>(sent);
        Assert.Equal(OtherRegionKeyArn, request.KeyId);
        Assert.Equal(14, request.PendingWindowInDays);
    }

    [Fact]
    public async Task DestroyKeyAsync_KeyNotFound_Completes()
    {
        SetupClient<ScheduleKeyDeletionResponse>("us-west-2");
        Client
            .Setup(x =>
                x.ScheduleKeyDeletionAsync(
                    It.IsAny<ScheduleKeyDeletionRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new NotFoundException("missing"))
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        await provider.DestroyKeyAsync(KeyArn, CancellationToken.None);
    }

    [Fact]
    public async Task DestroyKeyAsync_KeyPendingDeletion_Completes()
    {
        SetupClient<ScheduleKeyDeletionResponse>("us-west-2");
        SetupClient<DescribeKeyResponse>("us-west-2");
        Client
            .Setup(x =>
                x.ScheduleKeyDeletionAsync(
                    It.IsAny<ScheduleKeyDeletionRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new KMSInvalidStateException("pending deletion"))
            .Verifiable();
        Client
            .Setup(x =>
                x.DescribeKeyAsync(
                    It.Is<DescribeKeyRequest>(r => r.KeyId == KeyArn),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                new DescribeKeyResponse
                {
                    KeyMetadata = new KeyMetadata { KeyState = KeyState.PendingDeletion },
                }
            )
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        await provider.DestroyKeyAsync(KeyArn, CancellationToken.None);
    }

    [Fact]
    public async Task DestroyKeyAsync_KeyInAnotherState_Rethrows()
    {
        SetupClient<ScheduleKeyDeletionResponse>("us-west-2");
        SetupClient<DescribeKeyResponse>("us-west-2");
        var failure = new KMSInvalidStateException("invalid state");
        Client
            .Setup(x =>
                x.ScheduleKeyDeletionAsync(
                    It.IsAny<ScheduleKeyDeletionRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(failure)
            .Verifiable();
        Client
            .Setup(x =>
                x.DescribeKeyAsync(
                    It.Is<DescribeKeyRequest>(r => r.KeyId == KeyArn),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                new DescribeKeyResponse
                {
                    KeyMetadata = new KeyMetadata { KeyState = KeyState.Disabled },
                }
            )
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<KMSInvalidStateException>(() =>
            provider.DestroyKeyAsync(KeyArn, CancellationToken.None).AsTask()
        );

        Assert.Same(failure, exception);
    }

    [Fact]
    public async Task DestroyKeyAsync_OtherFailure_Propagates()
    {
        SetupClient<ScheduleKeyDeletionResponse>("us-west-2");
        Client
            .Setup(x =>
                x.ScheduleKeyDeletionAsync(
                    It.IsAny<ScheduleKeyDeletionRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new KMSInternalException("outage"))
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        await Assert.ThrowsAsync<KMSInternalException>(() =>
            provider.DestroyKeyAsync(KeyArn, CancellationToken.None).AsTask()
        );
    }

    [Fact]
    public async Task DestroyKeyAsync_KeyIdIsNotAnArn_Throws()
    {
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider.DestroyKeyAsync("not-an-arn", CancellationToken.None).AsTask()
        );

        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region RetagKeyAsync Tests

    [Fact]
    public async Task RetagKeyAsync_TagsTheKeyWithTheDeploymentInTheArnRegion()
    {
        SetupClient<TagResourceResponse>("eu-central-1");
        TagResourceRequest? sent = null;
        Client
            .Setup(x =>
                x.TagResourceAsync(It.IsAny<TagResourceRequest>(), It.IsAny<CancellationToken>())
            )
            .Callback<TagResourceRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new TagResourceResponse())
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        await provider.RetagKeyAsync(OtherRegionKeyArn, "deployment-2", CancellationToken.None);

        var request = Assert.IsType<TagResourceRequest>(sent);
        Assert.Equal(OtherRegionKeyArn, request.KeyId);
        var tag = Assert.Single(request.Tags);
        Assert.Equal(DeploymentTag, tag.TagKey);
        Assert.Equal("deployment-2", tag.TagValue);
    }

    [Fact]
    public async Task RetagKeyAsync_KeyNotFound_Completes()
    {
        SetupClient<TagResourceResponse>("us-west-2");
        Client
            .Setup(x =>
                x.TagResourceAsync(It.IsAny<TagResourceRequest>(), It.IsAny<CancellationToken>())
            )
            .ThrowsAsync(new NotFoundException("missing"))
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        await provider.RetagKeyAsync(KeyArn, "deployment-2", CancellationToken.None);
    }

    [Fact]
    public async Task RetagKeyAsync_OtherFailure_Propagates()
    {
        SetupClient<TagResourceResponse>("us-west-2");
        Client
            .Setup(x =>
                x.TagResourceAsync(It.IsAny<TagResourceRequest>(), It.IsAny<CancellationToken>())
            )
            .ThrowsAsync(new KMSInternalException("outage"))
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        await Assert.ThrowsAsync<KMSInternalException>(() =>
            provider.RetagKeyAsync(KeyArn, "deployment-2", CancellationToken.None).AsTask()
        );
    }

    [Fact]
    public async Task RetagKeyAsync_KeyIdIsNotAnArn_Throws()
    {
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider.RetagKeyAsync("not-an-arn", "deployment-2", CancellationToken.None).AsTask()
        );

        Assert.Equal("keyId", exception.ParamName);
    }

    [Fact]
    public async Task RetagKeyAsync_TagPrefixUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(tagPrefix: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.RetagKeyAsync(KeyArn, "deployment-2", CancellationToken.None).AsTask()
        );

        Assert.Contains("TagPrefix", exception.Message);
    }

    #endregion

    #region IsInLocation Tests

    [Theory]
    [InlineData(KeyArn, true)]
    [InlineData(OtherRegionKeyArn, false)]
    [InlineData("not-an-arn", false)]
    public void IsInLocation_ByTheKeysRegion_IsTrueOnlyInTheConfiguredRegion(
        string keyId,
        bool expected
    )
    {
        IRemoteKeyManager provider = CreateProvider();

        Assert.Equal(expected, provider.IsInLocation(keyId));
    }

    [Fact]
    public void IsInLocation_WhenNoRegionIsConfigured_IsFalse()
    {
        IRemoteKeyManager provider = CreateProvider(region: null);

        Assert.False(provider.IsInLocation(KeyArn));
    }

    #endregion

    #region ListKeysAsync Tests

    private static DateTime CreationDate { get; } = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);

    private static async ValueTask<List<RemoteKeyListing>> ListAsync(
        IRemoteKeyManager provider,
        CancellationToken cancellationToken
    )
    {
        var listings = new List<RemoteKeyListing>();
        await foreach (
            var listing in provider.ListKeysAsync(
                new RemoteKeyListRequest { Deployment = "deployment-1" },
                cancellationToken
            )
        )
        {
            listings.Add(listing);
        }

        return listings;
    }

    private void SetupListKeys(string? marker, ListKeysResponse response) =>
        Client
            .Setup(x =>
                x.ListKeysAsync(
                    It.Is<ListKeysRequest>(r => r.Limit == 1000 && r.Marker == marker),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(response)
            .Verifiable();

    private void SetupListTags(string arn, params (string Key, string Value)[] tags) =>
        Client
            .Setup(x =>
                x.ListResourceTagsAsync(
                    It.Is<ListResourceTagsRequest>(r => r.KeyId == arn && r.Limit == 50),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                new ListResourceTagsResponse
                {
                    Tags = tags.Select(x => new Tag { TagKey = x.Key, TagValue = x.Value })
                        .ToList(),
                }
            )
            .Verifiable();

    private void SetupDescribe(string arn, KeyManagerType manager, KeyState state) =>
        Client
            .Setup(x =>
                x.DescribeKeyAsync(
                    It.Is<DescribeKeyRequest>(r => r.KeyId == arn),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                new DescribeKeyResponse
                {
                    KeyMetadata = new KeyMetadata
                    {
                        KeyManager = manager,
                        KeyState = state,
                        CreationDate = CreationDate,
                    },
                }
            )
            .Verifiable();

    private static ListKeysResponse CreateKeysPage(string? nextMarker, params string[] arns) =>
        new()
        {
            Keys = arns.Select(x => new KeyListEntry { KeyArn = x }).ToList(),
            Truncated = nextMarker is not null,
            NextMarker = nextMarker,
        };

    [Fact]
    public async Task ListKeysAsync_MatchingKey_ListsItWithItsTagsAndCreationDate()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupClient<DescribeKeyResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        SetupListTags(
            KeyArn,
            (GroupTag, "group-1"),
            (DeploymentTag, "deployment-1"),
            (OwnerTag, "tenant-1"),
            (SecretTag, "secret-1")
        );
        SetupDescribe(KeyArn, KeyManagerType.CUSTOMER, KeyState.Enabled);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        var listing = Assert.Single(listings);
        Assert.Equal(KeyArn, listing.KeyId);
        Assert.Equal("group-1", listing.GroupName);
        Assert.Equal(new DateTimeOffset(CreationDate), listing.CreatedWhen);
        Assert.Equal("tenant-1", listing.OwnerId);
        Assert.Equal("secret-1", listing.SecretId);
    }

    [Fact]
    public async Task ListKeysAsync_KeyOfAnotherDeployment_SkipsIt()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        SetupListTags(KeyArn, (GroupTag, "group-1"), (DeploymentTag, "deployment-2"));
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_KeyOfAnotherTagPrefix_SkipsIt()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        SetupListTags(
            KeyArn,
            ("other-app:group", "group-1"),
            ("other-app:deployment", "deployment-1")
        );
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_KeyWithoutTags_SkipsIt()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        SetupListTags(KeyArn);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_KeyPendingDeletion_SkipsIt()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupClient<DescribeKeyResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        SetupListTags(KeyArn, (GroupTag, "group-1"), (DeploymentTag, "deployment-1"));
        SetupDescribe(KeyArn, KeyManagerType.CUSTOMER, KeyState.PendingDeletion);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_AwsManagedKey_SkipsIt()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupClient<DescribeKeyResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        SetupListTags(KeyArn, (GroupTag, "group-1"), (DeploymentTag, "deployment-1"));
        SetupDescribe(KeyArn, KeyManagerType.AWS, KeyState.Enabled);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_TagsAccessDenied_SkipsIt()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        Client
            .Setup(x =>
                x.ListResourceTagsAsync(
                    It.Is<ListResourceTagsRequest>(r => r.KeyId == KeyArn),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(
                new AmazonKeyManagementServiceException("denied")
                {
                    ErrorCode = "AccessDeniedException",
                }
            )
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_KeyDeletedBeforeItsTagsAreRead_SkipsIt()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupListKeys(null, CreateKeysPage(null, KeyArn));
        Client
            .Setup(x =>
                x.ListResourceTagsAsync(
                    It.Is<ListResourceTagsRequest>(r => r.KeyId == KeyArn),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new NotFoundException("missing"))
            .Verifiable();
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_TruncatedPage_FollowsNextMarker()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupClient<ListResourceTagsResponse>("us-west-2");
        SetupClient<DescribeKeyResponse>("us-west-2");
        SetupListKeys("marker-1", CreateKeysPage(null, OtherKeyArn));
        SetupListKeys(null, CreateKeysPage("marker-1", KeyArn));
        foreach (var arn in new[] { KeyArn, OtherKeyArn })
        {
            SetupListTags(arn, (GroupTag, "group-1"), (DeploymentTag, "deployment-1"));
            SetupDescribe(arn, KeyManagerType.CUSTOMER, KeyState.Enabled);
        }
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Equal([KeyArn, OtherKeyArn], listings.Select(x => x.KeyId));
    }

    [Fact]
    public async Task ListKeysAsync_ServiceReturnsNoKeys_ListsNothing()
    {
        SetupClient<ListKeysResponse>("us-west-2");
        SetupListKeys(null, new ListKeysResponse { Keys = null, Truncated = null });
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_RegionUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(region: null);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ListAsync(provider, CancellationToken.None).AsTask()
        );
    }

    [Fact]
    public async Task ListKeysAsync_TagPrefixUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(tagPrefix: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ListAsync(provider, CancellationToken.None).AsTask()
        );

        Assert.Contains("TagPrefix", exception.Message);
    }

    #endregion

    #region TryValidateKeyId Tests

    [Fact]
    public void TryValidateKeyId_KeyArn_ReturnsTrue()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateKeyId(KeyArn, out var failure);

        Assert.True(result);
        Assert.Null(failure);
    }

    [Fact]
    public void TryValidateKeyId_NotAnArn_ReturnsFalseWithoutTheValue()
    {
        IRemoteKeyService service = CreateProvider();
        const string keyId = "not-an-arn-secret-value";

        var result = service.TryValidateKeyId(keyId, out var failure);

        Assert.False(result);
        Assert.NotNull(failure);
        Assert.DoesNotContain(keyId, failure);
    }

    [Fact]
    public void TryValidateKeyId_NullKeyId_Throws()
    {
        IRemoteKeyService service = CreateProvider();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            service.TryValidateKeyId(null!, out _)
        );
        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region TryValidateIdentity Tests

    [Theory]
    [InlineData("arn:aws:iam::111122223333:role/my-role")]
    [InlineData("arn:aws:iam::111122223333:role/path/to/my-role")]
    [InlineData("arn:aws-cn:iam::111122223333:role/my_role+=,.@-")]
    public void TryValidateIdentity_RoleArn_ReturnsTrue(string identity)
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateIdentity(identity, out var failure);

        Assert.True(result);
        Assert.Null(failure);
    }

    [Theory]
    [InlineData("arn:aws:iam::111122223333:user/my-user")]
    [InlineData("arn:aws:iam::1111:role/my-role")]
    [InlineData("arn:aws:iam::111122223333:role/")]
    [InlineData("arn:azure:iam::111122223333:role/my-role")]
    [InlineData("arn:aws:iam::111122223333:role/my-role\n")]
    public void TryValidateIdentity_NotARoleArn_ReturnsFalseWithoutTheValue(string identity)
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateIdentity(identity, out var failure);

        Assert.False(result);
        Assert.Equal("The identity is not the ARN of an IAM role.", failure);
        Assert.DoesNotContain(identity, failure);
    }

    [Fact]
    public void TryValidateIdentity_EmptyIdentity_ReturnsFalse()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateIdentity(string.Empty, out var failure);

        Assert.False(result);
        Assert.Equal("The identity is not the ARN of an IAM role.", failure);
    }

    [Fact]
    public void TryValidateIdentity_NullIdentity_Throws()
    {
        IRemoteKeyService service = CreateProvider();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            service.TryValidateIdentity(null!, out _)
        );
        Assert.Equal("identity", exception.ParamName);
    }

    #endregion

    #region TryGetLocation Tests

    [Fact]
    public void TryGetLocation_KeyArn_ReturnsTheRegion()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryGetLocation(OtherRegionKeyArn, out var location);

        Assert.True(result);
        Assert.Equal("eu-central-1", location);
    }

    [Fact]
    public void TryGetLocation_NotAnArn_ReturnsFalse()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryGetLocation("not-an-arn", out var location);

        Assert.False(result);
        Assert.Null(location);
    }

    [Fact]
    public void TryGetLocation_NullKeyId_Throws()
    {
        IRemoteKeyService service = CreateProvider();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            service.TryGetLocation(null!, out _)
        );
        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region Name Tests

    [Fact]
    public void Name_IsAwsKms()
    {
        IRemoteKeyService provider = CreateProvider();

        Assert.Equal(RemoteKeyProviderNames.AwsKms, provider.Name);
    }

    #endregion
}
