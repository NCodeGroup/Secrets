// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Moq;
using NCode.Buffers;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.GoogleCloudKms.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

public class GoogleCloudKmsRemoteKeyProviderTests : BaseTests
{
    private const string KeyRing =
        "projects/my-project/locations/us-central1/keyRings/ncode-identity";

    private const string OtherCryptoKeyVersionName =
        KeyRing + "/cryptoKeys/other/cryptoKeyVersions/1";

    private const string SignKeyName = KeyRing + "/cryptoKeys/signing/cryptoKeyVersions/7";

    private const string LabelPrefix = "test-app";

    private const string GroupLabel = "test-app-group";

    private const string AlgorithmLabel = "test-app-algorithm";

    private const string DeploymentLabel = "test-app-deployment";

    private static TimeSpan WaitTimeout { get; } = TimeSpan.FromSeconds(30);

    private static TimeSpan PollInterval { get; } = TimeSpan.FromMilliseconds(1);

    private static TimeSpan FakeTimeStep { get; } = TimeSpan.FromSeconds(1);

    private static RemoteSigningAlgorithm Rs256 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "RS256",
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 3072,
            KeySpec = "RSA_SIGN_PKCS1_3072_SHA256",
            SigningAlgorithm = "RSA_SIGN_PKCS1_3072_SHA256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    private static RemoteSigningAlgorithm Es256 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "ES256",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "EC_SIGN_P256_SHA256",
            SigningAlgorithm = "EC_SIGN_P256_SHA256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
            IsDerEncodedSignature = true,
        };

    private static RemoteDecryptionAlgorithm RsaOaep256 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "RSA-OAEP-256",
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 3072,
            KeySpec = "RSA_DECRYPT_OAEP_3072_SHA256",
            EncryptionAlgorithm = "RSA_DECRYPT_OAEP_3072_SHA256",
        };

    private static RemoteSigningAlgorithm MlDsa65 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "ML-DSA-65",
            SecretType = SecretKeyTypes.Akp,
            KeySizeBits = 15616,
            Curve = "ML-DSA-65",
            KeySpec = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU",
            SigningAlgorithm = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU",
            IsExternalMu = true,
        };

    private static RemoteSigningAlgorithm SlhDsaSha2128s { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "SLH-DSA-SHA2-128s",
            SecretType = SecretKeyTypes.SlhDsa,
            KeySizeBits = 256,
            Curve = "SLH-DSA-SHA2-128s",
            KeySpec = "PQ_SIGN_SLH_DSA_SHA2_128S",
            SigningAlgorithm = "PQ_SIGN_SLH_DSA_SHA2_128S",
        };

    private static RemoteKeyEncapsulationAlgorithm MlKem768 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "ML-KEM-768",
            SecretType = SecretKeyTypes.MlKem,
            KeySizeBits = 9472,
            Curve = "ML-KEM-768",
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM_768",
        };

    private static RemoteKeyEncapsulationAlgorithm MlKem1024 { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "ML-KEM-1024",
            SecretType = SecretKeyTypes.MlKem,
            KeySizeBits = 12544,
            Curve = "ML-KEM-1024",
            KeySpec = "ML_KEM_1024",
            KeyEncapsulationAlgorithm = "ML_KEM_1024",
        };

    private static string PublicKeyPem { get; }

    private static byte[] PublicKeySpki { get; }

    static GoogleCloudKmsRemoteKeyProviderTests()
    {
        using var keyPair = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        PublicKeyPem = keyPair.ExportSubjectPublicKeyInfoPem();
        PublicKeySpki = keyPair.ExportSubjectPublicKeyInfo();
    }

    private Mock<IGoogleCloudKmsClientFactory> ClientFactory { get; }

    private Mock<KeyManagementServiceClient> Client { get; }

    private RecordingTimeProvider TimeProvider { get; } = new();

    private int VersionGets { get; set; }

    public GoogleCloudKmsRemoteKeyProviderTests()
    {
        ClientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        Client = CreateStrictMock<KeyManagementServiceClient>();
    }

    private GoogleCloudKmsRemoteKeyProvider CreateProvider(
        string? keyRing = KeyRing,
        string? labelPrefix = LabelPrefix,
        bool hardwareProtected = true
    ) =>
        new(
            ClientFactory.Object,
            Microsoft.Extensions.Options.Options.Create(
                new GoogleCloudKmsRemoteKeyProviderOptions
                {
                    KeyRing = keyRing,
                    LabelPrefix = labelPrefix,
                    HardwareProtected = hardwareProtected,
                }
            ),
            TimeProvider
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

    private static RemotePublicKeyRequest CreatePublicKeyRequest(
        RemoteKeyAlgorithm row,
        string keyId
    ) => new() { KeyId = keyId, Algorithm = row };

    private static string CryptoKeyName(RemoteKeyCreationRequest request, char suffix = 'h') =>
        $"{KeyRing}/cryptoKeys/{request.GroupName}-{suffix}";

    private static string VersionName(RemoteKeyCreationRequest request, char suffix = 'h') =>
        $"{CryptoKeyName(request, suffix)}/cryptoKeyVersions/1";

    private static RpcException CreateRpcException(StatusCode statusCode) =>
        new(new Status(statusCode, "x"));

    private static void AssertSettings(
        CallSettings? settings,
        CallSettings expected,
        CancellationToken cancellationToken
    )
    {
        var actual = Assert.IsType<CallSettings>(settings);
        Assert.Same(expected.Retry, actual.Retry);
        Assert.Equal(cancellationToken, actual.CancellationToken);
    }

    // The factory runs the operation of the provider with the client mock, as it runs it with the deployment's client.
    private void SetupClient<TResult>() =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    It.IsAny<
                        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    Func<
                        KeyManagementServiceClient,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    // The factory runs the operation with the client mock, as it runs it with the client of the access.
    private void SetupAccessClient<TResult>(RemoteKeyAccess access) =>
        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    access,
                    It.IsAny<
                        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>>
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (
                    RemoteKeyAccess _,
                    Func<
                        KeyManagementServiceClient,
                        CancellationToken,
                        ValueTask<TResult>
                    > operation,
                    CancellationToken token
                ) => operation(Client.Object, token)
            )
            .Verifiable();

    private void SetupCreateVersion(
        Func<int, Task<CryptoKeyVersion>> respond,
        Action<CreateCryptoKeyVersionRequest, CallSettings?>? capture = null
    )
    {
        var calls = 0;
        Client
            .Setup(x =>
                x.CreateCryptoKeyVersionAsync(
                    It.IsAny<CreateCryptoKeyVersionRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .Callback<CreateCryptoKeyVersionRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(() => respond(calls++))
            .Verifiable();
    }

    private void SetupCreateCryptoKey(
        Func<Task<CryptoKey>> respond,
        Action<CreateCryptoKeyRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.CreateCryptoKeyAsync(It.IsAny<CreateCryptoKeyRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<CreateCryptoKeyRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(respond)
            .Verifiable();

    private void SetupGetVersion(
        Func<int, CryptoKeyVersion.Types.CryptoKeyVersionState> stateAt,
        Action<GetCryptoKeyVersionRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.GetCryptoKeyVersionAsync(
                    It.IsAny<GetCryptoKeyVersionRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .Callback<GetCryptoKeyVersionRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(
                (GetCryptoKeyVersionRequest request, CallSettings? _) =>
                    Task.FromResult(
                        new CryptoKeyVersion { Name = request.Name, State = stateAt(VersionGets++) }
                    )
            )
            .Verifiable();

    private void SetupGetPublicKey(
        PublicKey response,
        Action<GetPublicKeyRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.GetPublicKeyAsync(It.IsAny<GetPublicKeyRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<GetPublicKeyRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(Task.FromResult(response))
            .Verifiable();

    private static PublicKey CreatePublicKey(
        string versionName,
        string? pem = null,
        long? pemCrc32C = null,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm? algorithm = null,
        string? name = null
    )
    {
        pem ??= PublicKeyPem;
        return new PublicKey
        {
            Name = name ?? versionName,
            Pem = pem,
            PemCrc32C = pemCrc32C
                ?? GoogleCloudKmsChecksum.Compute(SecureEncoding.UTF8.GetBytes(pem)),
            Algorithm = algorithm
                ?? CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.EcSignP256Sha256,
        };
    }

    // The provider waits on the fake time, so the test moves it forward until the call completes.
    private ValueTask AdvanceUntilCompletedAsync(Task task, CancellationToken cancellationToken) =>
        WaitUntilAsync(
            () => task.IsCompleted,
            () => TimeProvider.Advance(FakeTimeStep),
            cancellationToken
        );

    private static async ValueTask WaitUntilAsync(
        Func<bool> condition,
        Action? betweenPolls,
        CancellationToken cancellationToken
    )
    {
        var deadline =
            Stopwatch.GetTimestamp() + (long)(WaitTimeout.TotalSeconds * Stopwatch.Frequency);
        while (!condition())
        {
            if (Stopwatch.GetTimestamp() > deadline)
            {
                Assert.Fail(
                    $"The provider did not reach the awaited state within {WaitTimeout.TotalSeconds} seconds."
                );
            }

            await Task.Delay(PollInterval, cancellationToken);

            if (!condition())
            {
                betweenPolls?.Invoke();
            }
        }
    }

    private void SetupReadOfAnEnabledVersion(PublicKey publicKey)
    {
        SetupClient<CryptoKeyVersion>();
        SetupClient<PublicKey>();
        SetupGetVersion(_ => CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled);
        SetupGetPublicKey(publicKey);
    }

    private static async ValueTask<byte[]> ReadPublicKeyAsync(
        IRemotePublicKeyReader provider,
        RemotePublicKeyRequest request,
        CancellationToken cancellationToken
    )
    {
        var writer = new ArrayBufferWriter<byte>();
        await provider.GetPublicKeyAsync(request, writer, cancellationToken);
        return writer.WrittenSpan.ToArray();
    }

    private static RemoteKeyAccess CreateAccess() =>
        new() { Identity = "signer@my-project.iam.gserviceaccount.com", SessionName = "session-1" };

    #region CreateKeyAsync Tests

    [Fact]
    public async Task CreateKeyAsync_ExistingCryptoKey_CreatesAVersionAndReturnsItsName()
    {
        var request = CreateCreationRequest(Es256);
        using var cancellationSource = new CancellationTokenSource();
        CreateCryptoKeyVersionRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<CryptoKeyVersion>();
        SetupCreateVersion(
            _ => Task.FromResult(new CryptoKeyVersion { Name = VersionName(request) }),
            (versionRequest, settings) =>
            {
                sent = versionRequest;
                sentSettings = settings;
            }
        );
        IRemoteKeyManager provider = CreateProvider();

        var result = await provider.CreateKeyAsync(request, cancellationSource.Token);

        Assert.Equal(VersionName(request), result.KeyId);
        var versionRequest = Assert.IsType<CreateCryptoKeyVersionRequest>(sent);
        Assert.Equal(CryptoKeyName(request), versionRequest.Parent);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Creating, cancellationSource.Token);
    }

    [Fact]
    public async Task CreateKeyAsync_SoftwareProtection_UsesTheSoftwareCryptoKey()
    {
        var request = CreateCreationRequest(Es256);
        CreateCryptoKeyVersionRequest? sent = null;
        SetupClient<CryptoKeyVersion>();
        SetupCreateVersion(
            _ => Task.FromResult(new CryptoKeyVersion { Name = VersionName(request, 's') }),
            (versionRequest, _) => sent = versionRequest
        );
        IRemoteKeyManager provider = CreateProvider(hardwareProtected: false);

        var result = await provider.CreateKeyAsync(request, CancellationToken.None);

        Assert.Equal(VersionName(request, 's'), result.KeyId);
        Assert.Equal(
            CryptoKeyName(request, 's'),
            Assert.IsType<CreateCryptoKeyVersionRequest>(sent).Parent
        );
    }

    [Theory]
    [InlineData(true, 'h', ProtectionLevel.Hsm)]
    [InlineData(false, 's', ProtectionLevel.Software)]
    public async Task CreateKeyAsync_CryptoKeyNotFound_CreatesTheCryptoKeyAndTheVersion(
        bool hardwareProtected,
        char suffix,
        ProtectionLevel protectionLevel
    )
    {
        var request = CreateCreationRequest(Es256);
        using var cancellationSource = new CancellationTokenSource();
        CreateCryptoKeyRequest? sentCryptoKey = null;
        CallSettings? sentSettings = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<CryptoKey>();
        SetupCreateVersion(call =>
            call == 0
                ? Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.NotFound))
                : Task.FromResult(new CryptoKeyVersion { Name = VersionName(request, suffix) })
        );
        SetupCreateCryptoKey(
            () => Task.FromResult(new CryptoKey()),
            (cryptoKeyRequest, settings) =>
            {
                sentCryptoKey = cryptoKeyRequest;
                sentSettings = settings;
            }
        );
        IRemoteKeyManager provider = CreateProvider(hardwareProtected: hardwareProtected);

        var result = await provider.CreateKeyAsync(request, cancellationSource.Token);

        Assert.Equal(VersionName(request, suffix), result.KeyId);
        var cryptoKeyRequest = Assert.IsType<CreateCryptoKeyRequest>(sentCryptoKey);
        Assert.Equal(KeyRing, cryptoKeyRequest.Parent);
        Assert.Equal($"{request.GroupName}-{suffix}", cryptoKeyRequest.CryptoKeyId);
        Assert.True(cryptoKeyRequest.SkipInitialVersionCreation);
        var cryptoKey = cryptoKeyRequest.CryptoKey;
        Assert.Equal(CryptoKey.Types.CryptoKeyPurpose.AsymmetricSign, cryptoKey.Purpose);
        Assert.Equal(
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.EcSignP256Sha256,
            cryptoKey.VersionTemplate.Algorithm
        );
        Assert.Equal(protectionLevel, cryptoKey.VersionTemplate.ProtectionLevel);
        Assert.Equal(3, cryptoKey.Labels.Count);
        Assert.Equal(request.GroupName, cryptoKey.Labels[GroupLabel]);
        Assert.Equal("es256", cryptoKey.Labels[AlgorithmLabel]);
        Assert.Equal("deployment-1", cryptoKey.Labels[DeploymentLabel]);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Creating, cancellationSource.Token);
    }

    [Fact]
    public async Task CreateKeyAsync_DecryptionRow_CreatesTheCryptoKeyForDecryption()
    {
        var request = CreateCreationRequest(RsaOaep256);
        CreateCryptoKeyRequest? sentCryptoKey = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<CryptoKey>();
        SetupCreateVersion(call =>
            call == 0
                ? Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.NotFound))
                : Task.FromResult(new CryptoKeyVersion { Name = VersionName(request) })
        );
        SetupCreateCryptoKey(
            () => Task.FromResult(new CryptoKey()),
            (cryptoKeyRequest, _) => sentCryptoKey = cryptoKeyRequest
        );
        IRemoteKeyManager provider = CreateProvider();

        var result = await provider.CreateKeyAsync(request, CancellationToken.None);

        Assert.Equal(VersionName(request), result.KeyId);
        var cryptoKey = Assert.IsType<CreateCryptoKeyRequest>(sentCryptoKey).CryptoKey;
        Assert.Equal(CryptoKey.Types.CryptoKeyPurpose.AsymmetricDecrypt, cryptoKey.Purpose);
        Assert.Equal(
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.RsaDecryptOaep3072Sha256,
            cryptoKey.VersionTemplate.Algorithm
        );
        Assert.Equal("rsa-oaep-256", cryptoKey.Labels[AlgorithmLabel]);
    }

    [Fact]
    public async Task CreateKeyAsync_CryptoKeyAlreadyExists_Continues()
    {
        var request = CreateCreationRequest(Es256);
        SetupClient<CryptoKeyVersion>();
        SetupClient<CryptoKey>();
        SetupCreateVersion(call =>
            call == 0
                ? Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.NotFound))
                : Task.FromResult(new CryptoKeyVersion { Name = VersionName(request) })
        );
        SetupCreateCryptoKey(() =>
            Task.FromException<CryptoKey>(CreateRpcException(StatusCode.AlreadyExists))
        );
        IRemoteKeyManager provider = CreateProvider();

        var result = await provider.CreateKeyAsync(request, CancellationToken.None);

        Assert.Equal(VersionName(request), result.KeyId);
    }

    [Fact]
    public async Task CreateKeyAsync_CryptoKeyCreationFails_Propagates()
    {
        var request = CreateCreationRequest(Es256);
        SetupClient<CryptoKeyVersion>();
        SetupClient<CryptoKey>();
        SetupCreateVersion(_ =>
            Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.NotFound))
        );
        SetupCreateCryptoKey(() =>
            Task.FromException<CryptoKey>(CreateRpcException(StatusCode.PermissionDenied))
        );
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<RpcException>(() =>
            provider.CreateKeyAsync(request, CancellationToken.None).AsTask()
        );

        Assert.Equal(StatusCode.PermissionDenied, exception.StatusCode);
    }

    [Fact]
    public async Task CreateKeyAsync_VersionCreationFails_Propagates()
    {
        var request = CreateCreationRequest(Es256);
        SetupClient<CryptoKeyVersion>();
        SetupCreateVersion(_ =>
            Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.PermissionDenied))
        );
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<RpcException>(() =>
            provider.CreateKeyAsync(request, CancellationToken.None).AsTask()
        );

        Assert.Equal(StatusCode.PermissionDenied, exception.StatusCode);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("projects/my-project/locations/us-central1")]
    public async Task CreateKeyAsync_InvalidKeyRing_Throws(string? keyRing)
    {
        IRemoteKeyManager provider = CreateProvider(keyRing: keyRing);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.CreateKeyAsync(CreateCreationRequest(Es256), CancellationToken.None).AsTask()
        );

        Assert.Contains("KeyRing", exception.Message);
    }

    [Fact]
    public async Task CreateKeyAsync_LabelPrefixUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(labelPrefix: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.CreateKeyAsync(CreateCreationRequest(Es256), CancellationToken.None).AsTask()
        );

        Assert.Contains("LabelPrefix", exception.Message);
    }

    [Fact]
    public async Task CreateKeyAsync_UnknownKeySpec_Throws()
    {
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .CreateKeyAsync(
                    CreateCreationRequest(Es256 with { KeySpec = "NOT_AN_ALGORITHM" }),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task CreateKeyAsync_VersionOfAnotherCryptoKey_Throws()
    {
        SetupClient<CryptoKeyVersion>();
        SetupCreateVersion(_ =>
            Task.FromResult(new CryptoKeyVersion { Name = OtherCryptoKeyVersionName })
        );
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider.CreateKeyAsync(CreateCreationRequest(Es256), CancellationToken.None).AsTask()
        );

        Assert.Contains(OtherCryptoKeyVersionName, exception.Message);
    }

    [Theory]
    [InlineData(SecretKeyTypes.Akp)]
    [InlineData(SecretKeyTypes.SlhDsa)]
    [InlineData(SecretKeyTypes.MlKem)]
    public async Task CreateKeyAsync_PostQuantumRowWhileHardwareProtected_ThrowsBeforeAnyCall(
        string secretType
    )
    {
        RemoteKeyAlgorithm row = secretType switch
        {
            SecretKeyTypes.Akp => MlDsa65,
            SecretKeyTypes.SlhDsa => SlhDsaSha2128s,
            _ => MlKem768,
        };
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.CreateKeyAsync(CreateCreationRequest(row), CancellationToken.None).AsTask()
        );

        Assert.Contains("HardwareProtected", exception.Message);
    }

    [Theory]
    [InlineData(
        SecretKeyTypes.Akp,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignMlDsa65ExternalMu,
        "ml-dsa-65"
    )]
    [InlineData(
        SecretKeyTypes.SlhDsa,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignSlhDsaSha2128S,
        "slh-dsa-sha2-128s"
    )]
    public async Task CreateKeyAsync_PostQuantumRowOfSoftwareKeys_CreatesASoftwareSigningCryptoKey(
        string secretType,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm algorithm,
        string algorithmLabel
    )
    {
        var row = secretType == SecretKeyTypes.Akp ? MlDsa65 : SlhDsaSha2128s;
        var request = CreateCreationRequest(row);
        CreateCryptoKeyRequest? sentCryptoKey = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<CryptoKey>();
        SetupCreateVersion(call =>
            call == 0
                ? Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.NotFound))
                : Task.FromResult(new CryptoKeyVersion { Name = VersionName(request, 's') })
        );
        SetupCreateCryptoKey(
            () => Task.FromResult(new CryptoKey()),
            (cryptoKeyRequest, _) => sentCryptoKey = cryptoKeyRequest
        );
        IRemoteKeyManager provider = CreateProvider(hardwareProtected: false);

        var result = await provider.CreateKeyAsync(request, CancellationToken.None);

        Assert.Equal(VersionName(request, 's'), result.KeyId);
        var cryptoKey = Assert.IsType<CreateCryptoKeyRequest>(sentCryptoKey).CryptoKey;
        Assert.Equal(CryptoKey.Types.CryptoKeyPurpose.AsymmetricSign, cryptoKey.Purpose);
        Assert.Equal(algorithm, cryptoKey.VersionTemplate.Algorithm);
        Assert.Equal(ProtectionLevel.Software, cryptoKey.VersionTemplate.ProtectionLevel);
        Assert.Equal(algorithmLabel, cryptoKey.Labels[AlgorithmLabel]);
    }

    [Theory]
    [InlineData(
        "ML-KEM-768",
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.MlKem768,
        "ml-kem-768"
    )]
    [InlineData(
        "ML-KEM-1024",
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.MlKem1024,
        "ml-kem-1024"
    )]
    public async Task CreateKeyAsync_MlKemRowOfSoftwareKeys_CreatesASoftwareKeyEncapsulationCryptoKey(
        string name,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm algorithm,
        string algorithmLabel
    )
    {
        var row = name == "ML-KEM-768" ? MlKem768 : MlKem1024;
        var request = CreateCreationRequest(row);
        CreateCryptoKeyRequest? sentCryptoKey = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<CryptoKey>();
        SetupCreateVersion(call =>
            call == 0
                ? Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.NotFound))
                : Task.FromResult(new CryptoKeyVersion { Name = VersionName(request, 's') })
        );
        SetupCreateCryptoKey(
            () => Task.FromResult(new CryptoKey()),
            (cryptoKeyRequest, _) => sentCryptoKey = cryptoKeyRequest
        );
        IRemoteKeyManager provider = CreateProvider(hardwareProtected: false);

        var result = await provider.CreateKeyAsync(request, CancellationToken.None);

        Assert.Equal(VersionName(request, 's'), result.KeyId);
        var cryptoKey = Assert.IsType<CreateCryptoKeyRequest>(sentCryptoKey).CryptoKey;
        Assert.Equal(CryptoKey.Types.CryptoKeyPurpose.KeyEncapsulation, cryptoKey.Purpose);
        Assert.Equal(algorithm, cryptoKey.VersionTemplate.Algorithm);
        Assert.Equal(ProtectionLevel.Software, cryptoKey.VersionTemplate.ProtectionLevel);
        Assert.Equal(algorithmLabel, cryptoKey.Labels[AlgorithmLabel]);
    }

    #endregion

    #region GetPublicKeyAsync Tests

    [Fact]
    public async Task GetPublicKeyAsync_EnabledVersion_WritesTheSubjectPublicKeyInfo()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupReadOfAnEnabledVersion(CreatePublicKey(versionName));
        IRemotePublicKeyReader provider = CreateProvider();

        var written = await ReadPublicKeyAsync(
            provider,
            CreatePublicKeyRequest(Es256, versionName),
            CancellationToken.None
        );

        Assert.Equal(PublicKeySpki, written);
    }

    [Fact]
    public async Task GetPublicKeyAsync_VersionPendingGeneration_PollsWithADoublingDelayUntilEnabled()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        CallSettings? sentSettings = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<PublicKey>();
        SetupGetVersion(
            call =>
                call < 3
                    ? CryptoKeyVersion.Types.CryptoKeyVersionState.PendingGeneration
                    : CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled,
            (_, settings) => sentSettings = settings
        );
        SetupGetPublicKey(CreatePublicKey(versionName));
        IRemotePublicKeyReader provider = CreateProvider();

        var task = ReadPublicKeyAsync(
                provider,
                CreatePublicKeyRequest(Es256, versionName),
                CancellationToken.None
            )
            .AsTask();

        // The provider counts a read before it starts its delay, so the test waits for the delay itself
        // before it moves the time.
        await WaitUntilAsync(
            () => TimeProvider.DueTimes.Count == 1,
            betweenPolls: null,
            CancellationToken.None
        );
        TimeProvider.Advance(TimeSpan.FromMilliseconds(249));
        await Task.Yield();
        Assert.Equal(1, VersionGets);
        TimeProvider.Advance(TimeSpan.FromMilliseconds(1));
        await WaitUntilAsync(
            () => TimeProvider.DueTimes.Count == 2,
            betweenPolls: null,
            CancellationToken.None
        );
        TimeProvider.Advance(TimeSpan.FromMilliseconds(499));
        await Task.Yield();
        Assert.Equal(2, VersionGets);
        TimeProvider.Advance(TimeSpan.FromMilliseconds(1));
        await WaitUntilAsync(
            () => TimeProvider.DueTimes.Count == 3,
            betweenPolls: null,
            CancellationToken.None
        );
        TimeProvider.Advance(TimeSpan.FromMilliseconds(999));
        await Task.Yield();
        Assert.Equal(3, VersionGets);
        TimeProvider.Advance(TimeSpan.FromMilliseconds(1));
        var written = await task;

        Assert.Equal(4, VersionGets);
        Assert.Equal(
            [
                TimeSpan.FromMilliseconds(250),
                TimeSpan.FromMilliseconds(500),
                TimeSpan.FromSeconds(1),
            ],
            TimeProvider.DueTimes
        );
        Assert.Equal(PublicKeySpki, written);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, CancellationToken.None);
    }

    [Fact]
    public async Task GetPublicKeyAsync_GenerationFailed_Throws()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupClient<CryptoKeyVersion>();
        SetupGetVersion(_ => CryptoKeyVersion.Types.CryptoKeyVersionState.GenerationFailed);
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(Es256, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(versionName, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_VersionNeverEnabled_ThrowsAtTheBound()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupClient<CryptoKeyVersion>();
        SetupGetVersion(_ => CryptoKeyVersion.Types.CryptoKeyVersionState.PendingGeneration);
        IRemotePublicKeyReader provider = CreateProvider();
        var started = TimeProvider.GetUtcNow();

        var task = ReadPublicKeyAsync(
                provider,
                CreatePublicKeyRequest(Es256, versionName),
                CancellationToken.None
            )
            .AsTask();
        await AdvanceUntilCompletedAsync(task, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => task);
        Assert.Contains(versionName, exception.Message);
        Assert.Equal(20, VersionGets);
        Assert.True(TimeProvider.GetUtcNow() - started >= TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task GetPublicKeyAsync_PublicKey_IsReadWithTheRetryingSettings()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        using var cancellationSource = new CancellationTokenSource();
        GetPublicKeyRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<PublicKey>();
        SetupGetVersion(_ => CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled);
        SetupGetPublicKey(CreatePublicKey(versionName), (publicKeyRequest, settings) =>
        {
            sent = publicKeyRequest;
            sentSettings = settings;
        });
        IRemotePublicKeyReader provider = CreateProvider();

        await ReadPublicKeyAsync(
            provider,
            CreatePublicKeyRequest(Es256, versionName),
            cancellationSource.Token
        );

        Assert.Equal(versionName, Assert.IsType<GetPublicKeyRequest>(sent).Name);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
    }

    [Fact]
    public async Task GetPublicKeyAsync_PublicKeyNamesAnotherVersion_Throws()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupReadOfAnEnabledVersion(CreatePublicKey(versionName, name: OtherCryptoKeyVersionName));
        IRemotePublicKeyReader provider = CreateProvider();

        await Assert.ThrowsAsync<IOException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(Es256, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task GetPublicKeyAsync_PublicKeyFailsItsChecksum_Throws()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupReadOfAnEnabledVersion(CreatePublicKey(versionName, pemCrc32C: 1));
        IRemotePublicKeyReader provider = CreateProvider();

        await Assert.ThrowsAsync<IOException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(Es256, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task GetPublicKeyAsync_PublicKeyOfAnotherAlgorithm_Throws()
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupReadOfAnEnabledVersion(
            CreatePublicKey(
                versionName,
                algorithm: CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.EcSignP384Sha384
            )
        );
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(Es256, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(versionName, exception.Message);
    }

    [Theory]
    [InlineData("not a pem")]
    [InlineData("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")]
    [InlineData("-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n")]
    public async Task GetPublicKeyAsync_PublicKeyIsNotAPemSubjectPublicKeyInfo_Throws(string pem)
    {
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupReadOfAnEnabledVersion(CreatePublicKey(versionName, pem: pem));
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(Es256, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal(
            $"Google Cloud KMS key version '{versionName}' reported a public key that is not a PEM-encoded SubjectPublicKeyInfo.",
            exception.Message
        );
        Assert.IsType<ArgumentException>(exception.InnerException);
    }

    [Fact]
    public async Task GetPublicKeyAsync_KeyIdIsNotAVersionName_Throws()
    {
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(Es256, KeyRing + "/cryptoKeys/signing"),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task GetPublicKeyAsync_UnknownKeySpec_Throws()
    {
        IRemotePublicKeyReader provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(
                        Es256 with
                        {
                            KeySpec = "NOT_AN_ALGORITHM",
                        },
                        SignKeyName
                    ),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    private static PublicKey CreatePostQuantumPublicKey(
        string versionName,
        byte[] rawPublicKey,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm algorithm,
        long? crc32C = null,
        PublicKey.Types.PublicKeyFormat format = PublicKey.Types.PublicKeyFormat.NistPqc
    ) =>
        new()
        {
            Name = versionName,
            Algorithm = algorithm,
            PublicKeyFormat = format,
            PublicKey_ = new ChecksummedData
            {
                Data = ByteString.CopyFrom(rawPublicKey),
                Crc32CChecksum = crc32C ?? GoogleCloudKmsChecksum.Compute(rawPublicKey),
            },
        };

    [Theory]
    [InlineData(SecretKeyTypes.Akp, 1952, "2.16.840.1.101.3.4.3.18")]
    [InlineData(SecretKeyTypes.SlhDsa, 32, "2.16.840.1.101.3.4.3.20")]
    public async Task GetPublicKeyAsync_PostQuantumVersion_ReadsNistPqcAndWritesTheSubjectPublicKeyInfo(
        string secretType,
        int publicKeyLength,
        string oid
    )
    {
        var row = secretType == SecretKeyTypes.Akp ? MlDsa65 : SlhDsaSha2128s;
        var algorithm =
            secretType == SecretKeyTypes.Akp
                ? CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignMlDsa65ExternalMu
                : CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignSlhDsaSha2128S;
        var versionName = VersionName(CreateCreationRequest(row), 's');
        var rawPublicKey = RandomNumberGenerator.GetBytes(publicKeyLength);
        GetPublicKeyRequest? sent = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<PublicKey>();
        SetupGetVersion(_ => CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled);
        SetupGetPublicKey(
            CreatePostQuantumPublicKey(versionName, rawPublicKey, algorithm),
            (publicKeyRequest, _) => sent = publicKeyRequest
        );
        IRemotePublicKeyReader provider = CreateProvider(hardwareProtected: false);

        var written = await ReadPublicKeyAsync(
            provider,
            CreatePublicKeyRequest(row, versionName),
            CancellationToken.None
        );

        var request = Assert.IsType<GetPublicKeyRequest>(sent);
        Assert.Equal(PublicKey.Types.PublicKeyFormat.NistPqc, request.PublicKeyFormat);
        var publicKey =
            System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(
                written,
                out var bytesRead
            );
        Assert.Equal(written.Length, bytesRead);
        Assert.Equal(oid, publicKey.Oid.Value);
        Assert.Equal(rawPublicKey, publicKey.EncodedKeyValue.RawData);
    }

    [Theory]
    [InlineData("ML-KEM-768", 1184, "2.16.840.1.101.3.4.4.2")]
    [InlineData("ML-KEM-1024", 1568, "2.16.840.1.101.3.4.4.3")]
    public async Task GetPublicKeyAsync_MlKemVersion_ReadsNistPqcAndWritesTheSubjectPublicKeyInfo(
        string name,
        int publicKeyLength,
        string oid
    )
    {
        var row = name == "ML-KEM-768" ? MlKem768 : MlKem1024;
        Assert.True(
            GoogleCloudKmsRemoteKeyProvider.TryGetAlgorithm(row.KeySpec, out var algorithm)
        );
        var versionName = VersionName(CreateCreationRequest(row), 's');
        var rawPublicKey = RandomNumberGenerator.GetBytes(publicKeyLength);
        GetPublicKeyRequest? sent = null;
        SetupClient<CryptoKeyVersion>();
        SetupClient<PublicKey>();
        SetupGetVersion(_ => CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled);
        SetupGetPublicKey(
            CreatePostQuantumPublicKey(versionName, rawPublicKey, algorithm),
            (publicKeyRequest, _) => sent = publicKeyRequest
        );
        IRemotePublicKeyReader provider = CreateProvider(hardwareProtected: false);

        var written = await ReadPublicKeyAsync(
            provider,
            CreatePublicKeyRequest(row, versionName),
            CancellationToken.None
        );

        var request = Assert.IsType<GetPublicKeyRequest>(sent);
        Assert.Equal(PublicKey.Types.PublicKeyFormat.NistPqc, request.PublicKeyFormat);
        var publicKey =
            System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(
                written,
                out var bytesRead
            );
        Assert.Equal(written.Length, bytesRead);
        Assert.Equal(oid, publicKey.Oid.Value);
        Assert.Equal(rawPublicKey, publicKey.EncodedKeyValue.RawData);
    }

    [Fact]
    public async Task GetPublicKeyAsync_PostQuantumPublicKeyFailsItsChecksum_Throws()
    {
        var versionName = VersionName(CreateCreationRequest(SlhDsaSha2128s), 's');
        var rawPublicKey = RandomNumberGenerator.GetBytes(32);
        SetupReadOfAnEnabledVersion(
            CreatePostQuantumPublicKey(
                versionName,
                rawPublicKey,
                CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignSlhDsaSha2128S,
                crc32C: 1
            )
        );
        IRemotePublicKeyReader provider = CreateProvider(hardwareProtected: false);

        await Assert.ThrowsAsync<IOException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(SlhDsaSha2128s, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task GetPublicKeyAsync_PostQuantumPublicKeyOfAnotherAlgorithm_Throws()
    {
        var versionName = VersionName(CreateCreationRequest(MlDsa65), 's');
        var rawPublicKey = RandomNumberGenerator.GetBytes(1952);
        SetupReadOfAnEnabledVersion(
            CreatePostQuantumPublicKey(
                versionName,
                rawPublicKey,
                CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignMlDsa65
            )
        );
        IRemotePublicKeyReader provider = CreateProvider(hardwareProtected: false);

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(MlDsa65, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(versionName, exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_PostQuantumPublicKeyInAnotherFormat_Throws()
    {
        var versionName = VersionName(CreateCreationRequest(SlhDsaSha2128s), 's');
        var rawPublicKey = RandomNumberGenerator.GetBytes(32);
        SetupReadOfAnEnabledVersion(
            CreatePostQuantumPublicKey(
                versionName,
                rawPublicKey,
                CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignSlhDsaSha2128S,
                format: PublicKey.Types.PublicKeyFormat.Pem
            )
        );
        IRemotePublicKeyReader provider = CreateProvider(hardwareProtected: false);

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            ReadPublicKeyAsync(
                    provider,
                    CreatePublicKeyRequest(SlhDsaSha2128s, versionName),
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(versionName, exception.Message);
        Assert.Contains("NIST_PQC", exception.Message);
    }

    [Fact]
    public async Task GetPublicKeyAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess();
        var versionName = VersionName(CreateCreationRequest(Es256));
        SetupAccessClient<CryptoKeyVersion>(access);
        SetupAccessClient<PublicKey>(access);
        SetupGetVersion(_ => CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled);
        SetupGetPublicKey(CreatePublicKey(versionName));
        IRemotePublicKeyReader provider = CreateProvider();

        var written = await ReadPublicKeyAsync(
            provider,
            new RemotePublicKeyRequest
            {
                KeyId = versionName,
                Algorithm = Es256,
                Access = access,
            },
            CancellationToken.None
        );

        Assert.Equal(PublicKeySpki, written);
    }

    [Fact]
    public async Task GetPublicKeyAsync_WithAnAccessThatIsNotAServiceAccount_ThrowsArgumentException()
    {
        IRemotePublicKeyReader reader = CreateProvider();
        var request = new RemotePublicKeyRequest
        {
            KeyId = SignKeyName,
            Algorithm = Rs256,
            Access = new RemoteKeyAccess
            {
                Identity = "arn:aws:iam::123456789012:role/signer",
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
        Assert.StartsWith(GoogleCloudKmsCalls.NotServiceAccountMessage, exception.Message);
    }

    #endregion

    #region SignAsync Tests

    private void SetupSign(
        AsymmetricSignResponse response,
        Action<AsymmetricSignRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.AsymmetricSignAsync(It.IsAny<AsymmetricSignRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<AsymmetricSignRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(Task.FromResult(response))
            .Verifiable();

    private static AsymmetricSignResponse CreateDigestSignResponse(
        byte[] signature,
        string name = SignKeyName,
        bool verifiedDigest = true,
        long? signatureCrc32C = null
    ) =>
        new()
        {
            Name = name,
            Signature = ByteString.CopyFrom(signature),
            SignatureCrc32C = signatureCrc32C ?? GoogleCloudKmsChecksum.Compute(signature),
            VerifiedDigestCrc32C = verifiedDigest,
        };

    [Theory]
    [InlineData("SHA256", Digest.DigestOneofCase.Sha256, 32)]
    [InlineData("SHA384", Digest.DigestOneofCase.Sha384, 48)]
    [InlineData("SHA512", Digest.DigestOneofCase.Sha512, 64)]
    public async Task SignAsync_DigestRow_SendsTheDigestInItsFieldWithItsChecksum(
        string hashName,
        Digest.DigestOneofCase digestCase,
        int digestLength
    )
    {
        var row = Rs256 with { DigestAlgorithm = new HashAlgorithmName(hashName) };
        var digest = RandomNumberGenerator.GetBytes(digestLength);
        var signature = RandomNumberGenerator.GetBytes(384);
        using var cancellationSource = new CancellationTokenSource();
        AsymmetricSignRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<AsymmetricSignResponse>();
        SetupSign(CreateDigestSignResponse(signature), (request, settings) =>
        {
            sent = request;
            sentSettings = settings;
        });
        IRemoteKeySigner provider = CreateProvider();
        var buffer = new byte[512];

        var written = await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = SignKeyName,
                Algorithm = row,
                Data = digest,
            },
            buffer,
            cancellationSource.Token
        );

        Assert.Equal(signature, buffer[..written]);
        var request = Assert.IsType<AsymmetricSignRequest>(sent);
        Assert.Equal(SignKeyName, request.Name);
        Assert.Equal(digestCase, request.Digest.DigestCase);
        Assert.Equal(GoogleCloudKmsChecksum.Compute(digest), request.DigestCrc32C);
        Assert.Equal(0, request.Data.Length);
        Assert.Null(request.DataCrc32C);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
    }

    [Fact]
    public async Task SignAsync_DigestRow_SendsTheDigestBytes()
    {
        var digest = RandomNumberGenerator.GetBytes(32);
        byte[]? sentDigest = null;
        SetupClient<AsymmetricSignResponse>();
        SetupSign(CreateDigestSignResponse([1, 2, 3]), (request, _) =>
            sentDigest = request.Digest.Sha256.ToByteArray()
        );
        IRemoteKeySigner provider = CreateProvider();

        await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = SignKeyName,
                Algorithm = Rs256,
                Data = digest,
            },
            new byte[16],
            CancellationToken.None
        );

        Assert.Equal(digest, sentDigest);
    }

    [Fact]
    public async Task SignAsync_SignatureLongerThanTheBuffer_Throws()
    {
        SetupClient<AsymmetricSignResponse>();
        SetupSign(CreateDigestSignResponse([1, 2, 3, 4]));
        IRemoteKeySigner provider = CreateProvider();

        await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = SignKeyName,
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[3],
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task SignAsync_RowWithoutDigest_SendsTheDataWithItsChecksum()
    {
        var row = Rs256 with { DigestAlgorithm = null };
        var input = "signing input"u8.ToArray();
        var signature = RandomNumberGenerator.GetBytes(384);
        AsymmetricSignRequest? sent = null;
        byte[]? sentData = null;
        SetupClient<AsymmetricSignResponse>();
        SetupSign(
            new AsymmetricSignResponse
            {
                Name = SignKeyName,
                Signature = ByteString.CopyFrom(signature),
                SignatureCrc32C = GoogleCloudKmsChecksum.Compute(signature),
                VerifiedDataCrc32C = true,
            },
            (request, _) =>
            {
                sent = request;
                sentData = request.Data.ToByteArray();
            }
        );
        IRemoteKeySigner provider = CreateProvider();
        var buffer = new byte[512];

        var written = await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = SignKeyName,
                Algorithm = row,
                Data = input,
            },
            buffer,
            CancellationToken.None
        );

        Assert.Equal(signature, buffer[..written]);
        var request = Assert.IsType<AsymmetricSignRequest>(sent);
        Assert.Equal(input, sentData);
        Assert.Equal(GoogleCloudKmsChecksum.Compute(input), request.DataCrc32C);
        Assert.Null(request.Digest);
        Assert.Null(request.DigestCrc32C);
    }

    [Fact]
    public async Task SignAsync_RequestChecksumNotVerified_Throws()
    {
        SetupClient<AsymmetricSignResponse>();
        SetupSign(CreateDigestSignResponse([1, 2, 3], verifiedDigest: false));
        IRemoteKeySigner provider = CreateProvider();

        await Assert.ThrowsAsync<IOException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = SignKeyName,
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task SignAsync_DataChecksumNotVerified_Throws()
    {
        var row = Rs256 with { DigestAlgorithm = null };
        SetupClient<AsymmetricSignResponse>();
        SetupSign(
            new AsymmetricSignResponse
            {
                Name = SignKeyName,
                Signature = ByteString.CopyFrom([1, 2, 3]),
                SignatureCrc32C = GoogleCloudKmsChecksum.Compute([1, 2, 3]),
                VerifiedDigestCrc32C = true,
                VerifiedDataCrc32C = false,
            }
        );
        IRemoteKeySigner provider = CreateProvider();

        await Assert.ThrowsAsync<IOException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = SignKeyName,
                        Algorithm = row,
                        Data = new byte[32],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task SignAsync_SignatureFailsItsChecksum_Throws()
    {
        SetupClient<AsymmetricSignResponse>();
        SetupSign(CreateDigestSignResponse([1, 2, 3], signatureCrc32C: 1));
        IRemoteKeySigner provider = CreateProvider();

        await Assert.ThrowsAsync<IOException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = SignKeyName,
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task SignAsync_ResponseNamesAnotherVersion_Throws()
    {
        SetupClient<AsymmetricSignResponse>();
        SetupSign(CreateDigestSignResponse([1, 2, 3], name: OtherCryptoKeyVersionName));
        IRemoteKeySigner provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<IOException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = SignKeyName,
                        Algorithm = Rs256,
                        Data = new byte[32],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(SignKeyName, exception.Message);
    }

    [Fact]
    public async Task SignAsync_KeyIdIsNotAVersionName_Throws()
    {
        IRemoteKeySigner provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = KeyRing + "/cryptoKeys/signing",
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
    public async Task SignAsync_DigestOfAnotherHashAlgorithm_Throws()
    {
        IRemoteKeySigner provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .SignAsync(
                    new RemoteSignatureRequest
                    {
                        KeyId = SignKeyName,
                        Algorithm = Rs256 with { DigestAlgorithm = HashAlgorithmName.SHA1 },
                        Data = new byte[20],
                    },
                    new byte[512],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("digestAlgorithm", exception.ParamName);
    }

    [Fact]
    public async Task SignAsync_ExternalMuRow_SendsTheMessageRepresentativeAsTheExternalMuDigest()
    {
        var mu = RandomNumberGenerator.GetBytes(64);
        var signature = RandomNumberGenerator.GetBytes(3309);
        using var cancellationSource = new CancellationTokenSource();
        AsymmetricSignRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<AsymmetricSignResponse>();
        SetupSign(CreateDigestSignResponse(signature), (request, settings) =>
        {
            sent = request;
            sentSettings = settings;
        });
        IRemoteKeySigner provider = CreateProvider();
        var buffer = new byte[3400];

        var written = await provider.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = SignKeyName,
                Algorithm = MlDsa65,
                Data = mu,
            },
            buffer,
            cancellationSource.Token
        );

        Assert.Equal(signature, buffer[..written]);
        var request = Assert.IsType<AsymmetricSignRequest>(sent);
        Assert.Equal(SignKeyName, request.Name);
        Assert.Equal(Digest.DigestOneofCase.ExternalMu, request.Digest.DigestCase);
        Assert.Equal(mu, request.Digest.ExternalMu.ToByteArray());
        Assert.Equal(GoogleCloudKmsChecksum.Compute(mu), request.DigestCrc32C);
        Assert.Equal(0, request.Data.Length);
        Assert.Null(request.DataCrc32C);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
    }

    [Fact]
    public async Task SignAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess();
        var signature = RandomNumberGenerator.GetBytes(384);
        SetupAccessClient<AsymmetricSignResponse>(access);
        SetupSign(CreateDigestSignResponse(signature));
        IRemoteKeySigner signer = CreateProvider();
        var buffer = new byte[512];

        var written = await signer.SignAsync(
            new RemoteSignatureRequest
            {
                KeyId = SignKeyName,
                Algorithm = Rs256,
                Data = new byte[32],
                Access = access,
            },
            buffer,
            CancellationToken.None
        );

        Assert.Equal(signature, buffer[..written]);
    }

    #endregion

    #region DecryptAsync Tests

    private void SetupDecrypt(
        AsymmetricDecryptResponse response,
        Action<AsymmetricDecryptRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.AsymmetricDecryptAsync(
                    It.IsAny<AsymmetricDecryptRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .Callback<AsymmetricDecryptRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(Task.FromResult(response))
            .Verifiable();

    private static AsymmetricDecryptResponse CreateDecryptResponse(
        byte[] plaintext,
        bool verifiedCiphertext = true,
        long? plaintextCrc32C = null
    ) =>
        new()
        {
            Plaintext = ByteString.CopyFrom(plaintext),
            PlaintextCrc32C = plaintextCrc32C ?? GoogleCloudKmsChecksum.Compute(plaintext),
            VerifiedCiphertextCrc32C = verifiedCiphertext,
        };

    private static RemoteDecryptionRequest CreateDecryptionRequest(byte[] ciphertext) =>
        new()
        {
            KeyId = SignKeyName,
            Algorithm = RsaOaep256,
            Ciphertext = ciphertext,
        };

    [Fact]
    public async Task DecryptAsync_SendsCiphertextWithChecksum_WritesPlaintext()
    {
        var ciphertext = RandomNumberGenerator.GetBytes(384);
        var plaintext = RandomNumberGenerator.GetBytes(32);
        using var cancellationSource = new CancellationTokenSource();
        AsymmetricDecryptRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<AsymmetricDecryptResponse>();
        SetupDecrypt(CreateDecryptResponse(plaintext), (request, settings) =>
        {
            sent = request;
            sentSettings = settings;
        });
        IRemoteKeyDecryptor provider = CreateProvider();
        var buffer = new byte[64];

        var written = await provider.DecryptAsync(
            CreateDecryptionRequest(ciphertext),
            buffer,
            cancellationSource.Token
        );

        Assert.Equal(plaintext, buffer[..written]);
        var request = Assert.IsType<AsymmetricDecryptRequest>(sent);
        Assert.Equal(SignKeyName, request.Name);
        Assert.Equal(ciphertext, request.Ciphertext.ToByteArray());
        Assert.Equal(GoogleCloudKmsChecksum.Compute(ciphertext), request.CiphertextCrc32C);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
    }

    [Fact]
    public async Task DecryptAsync_CiphertextChecksumNotVerified_ThrowsIOException()
    {
        SetupClient<AsymmetricDecryptResponse>();
        SetupDecrypt(CreateDecryptResponse([1, 2, 3], verifiedCiphertext: false));
        IRemoteKeyDecryptor provider = CreateProvider();

        await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[384]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task DecryptAsync_PlaintextChecksumMismatch_ThrowsIOException()
    {
        SetupClient<AsymmetricDecryptResponse>();
        SetupDecrypt(CreateDecryptResponse([1, 2, 3], plaintextCrc32C: 1));
        IRemoteKeyDecryptor provider = CreateProvider();

        await Assert.ThrowsAsync<IOException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[384]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task DecryptAsync_WhenOnlyTheFirstAttemptAnswersInvalidArgument_WritesThePlaintext()
    {
        var plaintext = RandomNumberGenerator.GetBytes(32);
        var attempts = 0;
        SetupClient<AsymmetricDecryptResponse>();
        Client
            .Setup(x =>
                x.AsymmetricDecryptAsync(
                    It.IsAny<AsymmetricDecryptRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .Returns(() =>
                ++attempts == 1
                    ? Task.FromException<AsymmetricDecryptResponse>(
                        CreateRpcException(StatusCode.InvalidArgument)
                    )
                    : Task.FromResult(CreateDecryptResponse(plaintext))
            )
            .Verifiable();
        IRemoteKeyDecryptor provider = CreateProvider();
        var buffer = new byte[64];

        var written = await provider.DecryptAsync(
            CreateDecryptionRequest(new byte[384]),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(plaintext, buffer[..written]);
        Client.Verify(
            x =>
                x.AsymmetricDecryptAsync(
                    It.IsAny<AsymmetricDecryptRequest>(),
                    It.IsAny<CallSettings>()
                ),
            Times.Exactly(2)
        );
    }

    [Fact]
    public async Task DecryptAsync_WhenBothAttemptsAnswerInvalidArgument_ThrowsCryptographicException()
    {
        SetupClient<AsymmetricDecryptResponse>();
        Client
            .Setup(x =>
                x.AsymmetricDecryptAsync(
                    It.IsAny<AsymmetricDecryptRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .Returns(
                Task.FromException<AsymmetricDecryptResponse>(
                    CreateRpcException(StatusCode.InvalidArgument)
                )
            )
            .Verifiable();
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[384]),
                    new byte[64],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(SignKeyName, exception.Message);
        Assert.IsType<RpcException>(exception.InnerException);
        Client.Verify(
            x =>
                x.AsymmetricDecryptAsync(
                    It.IsAny<AsymmetricDecryptRequest>(),
                    It.IsAny<CallSettings>()
                ),
            Times.Exactly(2)
        );
    }

    [Fact]
    public async Task DecryptAsync_PlaintextLongerThanTheBuffer_ThrowsCryptographicException()
    {
        SetupClient<AsymmetricDecryptResponse>();
        SetupDecrypt(CreateDecryptResponse([1, 2, 3, 4]));
        IRemoteKeyDecryptor provider = CreateProvider();

        await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[384]),
                    new byte[3],
                    CancellationToken.None
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task DecryptAsync_WritesPlaintext_ZeroesTheResponsePlaintext()
    {
        var response = CreateDecryptResponse([1, 2, 3]);
        SetupClient<AsymmetricDecryptResponse>();
        SetupDecrypt(response);
        IRemoteKeyDecryptor provider = CreateProvider();

        await provider.DecryptAsync(
            CreateDecryptionRequest(new byte[384]),
            new byte[64],
            CancellationToken.None
        );

        Assert.All(response.Plaintext.ToByteArray(), x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task DecryptAsync_PlaintextLongerThanTheBuffer_ZeroesTheResponsePlaintext()
    {
        var response = CreateDecryptResponse([1, 2, 3, 4]);
        SetupClient<AsymmetricDecryptResponse>();
        SetupDecrypt(response);
        IRemoteKeyDecryptor provider = CreateProvider();

        await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecryptAsync(
                    CreateDecryptionRequest(new byte[384]),
                    new byte[3],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.All(response.Plaintext.ToByteArray(), x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task DecryptAsync_KeyIdIsNotAVersionName_Throws()
    {
        IRemoteKeyDecryptor provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .DecryptAsync(
                    new RemoteDecryptionRequest
                    {
                        KeyId = KeyRing + "/cryptoKeys/signing",
                        Algorithm = RsaOaep256,
                        Ciphertext = new byte[384],
                    },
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
        var access = CreateAccess();
        var plaintext = RandomNumberGenerator.GetBytes(32);
        SetupAccessClient<AsymmetricDecryptResponse>(access);
        SetupDecrypt(CreateDecryptResponse(plaintext));
        IRemoteKeyDecryptor decryptor = CreateProvider();
        var buffer = new byte[64];

        var written = await decryptor.DecryptAsync(
            new RemoteDecryptionRequest
            {
                KeyId = SignKeyName,
                Algorithm = RsaOaep256,
                Ciphertext = new byte[384],
                Access = access,
            },
            buffer,
            CancellationToken.None
        );

        Assert.Equal(plaintext, buffer[..written]);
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
        Assert.IsAssignableFrom<IRemoteKeyDecapsulator>(provider);
        Assert.IsAssignableFrom<IRemoteKeyManager>(provider);
        Assert.IsNotAssignableFrom<IRemoteKeyAgreement>(provider);
    }

    #endregion

    #region DecapsulateAsync Tests

    private void SetupDecapsulate(
        DecapsulateResponse response,
        Action<DecapsulateRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.DecapsulateAsync(It.IsAny<DecapsulateRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<DecapsulateRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .ReturnsAsync(response)
            .Verifiable();

    private static DecapsulateResponse CreateDecapsulateResponse(
        byte[] secret,
        bool verifiedCiphertext = true,
        bool hasSecretCrc32C = true,
        long? secretCrc32C = null,
        string? name = null
    )
    {
        var response = new DecapsulateResponse
        {
            Name = name ?? SignKeyName,
            SharedSecret = ByteString.CopyFrom(secret),
            VerifiedCiphertextCrc32C = verifiedCiphertext,
        };
        if (hasSecretCrc32C)
        {
            response.SharedSecretCrc32C = secretCrc32C ?? GoogleCloudKmsChecksum.Compute(secret);
        }

        return response;
    }

    private static RemoteDecapsulationRequest CreateDecapsulationRequest(byte[] ciphertext) =>
        new()
        {
            KeyId = SignKeyName,
            Algorithm = MlKem768,
            Ciphertext = ciphertext,
        };

    [Fact]
    public async Task DecapsulateAsync_SendsCiphertextWithChecksum_WritesTheSharedSecret()
    {
        var ciphertext = RandomNumberGenerator.GetBytes(1088);
        var secret = RandomNumberGenerator.GetBytes(32);
        using var cancellationSource = new CancellationTokenSource();
        DecapsulateRequest? sent = null;
        CallSettings? sentSettings = null;
        var response = CreateDecapsulateResponse(secret);
        SetupClient<DecapsulateResponse>();
        SetupDecapsulate(response, (request, settings) =>
        {
            sent = request;
            sentSettings = settings;
        });
        IRemoteKeyDecapsulator provider = CreateProvider();
        var buffer = new byte[32];

        var written = await provider.DecapsulateAsync(
            CreateDecapsulationRequest(ciphertext),
            buffer,
            cancellationSource.Token
        );

        Assert.Equal(secret, buffer[..written]);
        var request = Assert.IsType<DecapsulateRequest>(sent);
        Assert.Equal(SignKeyName, request.Name);
        Assert.Equal(ciphertext, request.Ciphertext.ToByteArray());
        Assert.Equal(GoogleCloudKmsChecksum.Compute(ciphertext), request.CiphertextCrc32C);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
        Assert.All(response.SharedSecret.ToByteArray(), x => Assert.Equal(0, x));
    }

    private async ValueTask<TException> AssertDecapsulateThrowsAsync<TException>(
        DecapsulateResponse response,
        int bufferLength,
        CancellationToken cancellationToken
    )
        where TException : Exception
    {
        SetupClient<DecapsulateResponse>();
        SetupDecapsulate(response);
        IRemoteKeyDecapsulator provider = CreateProvider(hardwareProtected: false);

        return await Assert.ThrowsAsync<TException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088]),
                    new byte[bufferLength],
                    cancellationToken
                )
                .AsTask()
        );
    }

    [Fact]
    public async Task DecapsulateAsync_CiphertextChecksumNotVerified_ThrowsIOException()
    {
        var response = CreateDecapsulateResponse(new byte[32], verifiedCiphertext: false);

        await AssertDecapsulateThrowsAsync<IOException>(response, 32, CancellationToken.None);
    }

    [Fact]
    public async Task DecapsulateAsync_SharedSecretChecksumMismatch_ThrowsIOException()
    {
        var response = CreateDecapsulateResponse(new byte[32], secretCrc32C: 1);

        await AssertDecapsulateThrowsAsync<IOException>(response, 32, CancellationToken.None);
    }

    [Fact]
    public async Task DecapsulateAsync_SharedSecretChecksumMissing_ThrowsIOException()
    {
        var response = CreateDecapsulateResponse([], hasSecretCrc32C: false);

        Assert.Equal(GoogleCloudKmsChecksum.Compute([]), response.SharedSecretCrc32C);

        var exception = await AssertDecapsulateThrowsAsync<IOException>(
            response,
            32,
            CancellationToken.None
        );

        Assert.Contains("did not confirm the integrity of the decapsulation", exception.Message);
    }

    [Fact]
    public async Task DecapsulateAsync_ResponseNamesAnotherVersion_ThrowsIOException()
    {
        var response = CreateDecapsulateResponse(new byte[32], name: OtherCryptoKeyVersionName);

        var exception = await AssertDecapsulateThrowsAsync<IOException>(
            response,
            32,
            CancellationToken.None
        );

        Assert.Contains(OtherCryptoKeyVersionName, exception.Message);
    }

    [Fact]
    public async Task DecapsulateAsync_SharedSecretLongerThanTheBuffer_ThrowsCryptographicException()
    {
        var response = CreateDecapsulateResponse(RandomNumberGenerator.GetBytes(32));

        await AssertDecapsulateThrowsAsync<CryptographicException>(
            response,
            31,
            CancellationToken.None
        );

        Assert.All(response.SharedSecret.ToByteArray(), x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task DecapsulateAsync_WhenOnlyTheFirstAttemptAnswersInvalidArgument_WritesTheSharedSecret()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var attempts = 0;
        SetupClient<DecapsulateResponse>();
        Client
            .Setup(x =>
                x.DecapsulateAsync(It.IsAny<DecapsulateRequest>(), It.IsAny<CallSettings>())
            )
            .Returns(() =>
                ++attempts == 1
                    ? Task.FromException<DecapsulateResponse>(
                        CreateRpcException(StatusCode.InvalidArgument)
                    )
                    : Task.FromResult(CreateDecapsulateResponse(secret))
            )
            .Verifiable();
        IRemoteKeyDecapsulator provider = CreateProvider(hardwareProtected: false);
        var buffer = new byte[32];

        var written = await provider.DecapsulateAsync(
            CreateDecapsulationRequest(new byte[1088]),
            buffer,
            CancellationToken.None
        );

        Assert.Equal(secret, buffer[..written]);
        Client.Verify(
            x => x.DecapsulateAsync(It.IsAny<DecapsulateRequest>(), It.IsAny<CallSettings>()),
            Times.Exactly(2)
        );
    }

    [Fact]
    public async Task DecapsulateAsync_WhenBothAttemptsAnswerInvalidArgument_ThrowsCryptographicException()
    {
        SetupClient<DecapsulateResponse>();
        Client
            .Setup(x =>
                x.DecapsulateAsync(It.IsAny<DecapsulateRequest>(), It.IsAny<CallSettings>())
            )
            .Returns(
                Task.FromException<DecapsulateResponse>(
                    CreateRpcException(StatusCode.InvalidArgument)
                )
            )
            .Verifiable();
        IRemoteKeyDecapsulator provider = CreateProvider(hardwareProtected: false);

        var exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            provider
                .DecapsulateAsync(
                    CreateDecapsulationRequest(new byte[1088]),
                    new byte[32],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Contains(SignKeyName, exception.Message);
        Assert.IsType<RpcException>(exception.InnerException);
        Client.Verify(
            x => x.DecapsulateAsync(It.IsAny<DecapsulateRequest>(), It.IsAny<CallSettings>()),
            Times.Exactly(2)
        );
    }

    [Fact]
    public async Task DecapsulateAsync_KeyIdIsNotAVersionName_Throws()
    {
        IRemoteKeyDecapsulator provider = CreateProvider(hardwareProtected: false);

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider
                .DecapsulateAsync(
                    new RemoteDecapsulationRequest
                    {
                        KeyId = KeyRing + "/cryptoKeys/signing",
                        Algorithm = MlKem768,
                        Ciphertext = new byte[1088],
                    },
                    new byte[32],
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task DecapsulateAsync_WithAnAccess_UsesTheClientOfTheAccess()
    {
        var access = CreateAccess();
        var secret = RandomNumberGenerator.GetBytes(32);
        SetupAccessClient<DecapsulateResponse>(access);
        SetupDecapsulate(CreateDecapsulateResponse(secret));
        IRemoteKeyDecapsulator decapsulator = CreateProvider();
        var buffer = new byte[32];

        var written = await decapsulator.DecapsulateAsync(
            new RemoteDecapsulationRequest
            {
                KeyId = SignKeyName,
                Algorithm = MlKem768,
                Ciphertext = new byte[1088],
                Access = access,
            },
            buffer,
            CancellationToken.None
        );

        Assert.Equal(secret, buffer[..written]);
    }

    #endregion

    #region DestroyKeyAsync Tests

    private void SetupDestroy(
        Func<Task<CryptoKeyVersion>> respond,
        Action<DestroyCryptoKeyVersionRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.DestroyCryptoKeyVersionAsync(
                    It.IsAny<DestroyCryptoKeyVersionRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .Callback<DestroyCryptoKeyVersionRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(respond)
            .Verifiable();

    [Fact]
    public async Task DestroyKeyAsync_Version_IsDestroyedWithTheRetryingSettings()
    {
        using var cancellationSource = new CancellationTokenSource();
        DestroyCryptoKeyVersionRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<CryptoKeyVersion>();
        SetupDestroy(
            () => Task.FromResult(new CryptoKeyVersion()),
            (request, settings) =>
            {
                sent = request;
                sentSettings = settings;
            }
        );
        IRemoteKeyManager provider = CreateProvider();

        await provider.DestroyKeyAsync(SignKeyName, cancellationSource.Token);

        Assert.Equal(SignKeyName, Assert.IsType<DestroyCryptoKeyVersionRequest>(sent).Name);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
    }

    [Theory]
    [InlineData(StatusCode.NotFound)]
    [InlineData(StatusCode.FailedPrecondition)]
    public async Task DestroyKeyAsync_VersionMissingOrAlreadyDestroyed_Completes(
        StatusCode statusCode
    )
    {
        SetupClient<CryptoKeyVersion>();
        SetupDestroy(() => Task.FromException<CryptoKeyVersion>(CreateRpcException(statusCode)));
        IRemoteKeyManager provider = CreateProvider();

        await provider.DestroyKeyAsync(SignKeyName, CancellationToken.None);
    }

    [Fact]
    public async Task DestroyKeyAsync_OtherFailure_Propagates()
    {
        SetupClient<CryptoKeyVersion>();
        SetupDestroy(() =>
            Task.FromException<CryptoKeyVersion>(CreateRpcException(StatusCode.PermissionDenied))
        );
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<RpcException>(() =>
            provider.DestroyKeyAsync(SignKeyName, CancellationToken.None).AsTask()
        );

        Assert.Equal(StatusCode.PermissionDenied, exception.StatusCode);
    }

    [Fact]
    public async Task DestroyKeyAsync_KeyIdIsNotAVersionName_Throws()
    {
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider.DestroyKeyAsync("not-a-version", CancellationToken.None).AsTask()
        );

        Assert.Equal("keyId", exception.ParamName);
    }

    #endregion

    #region RetagKeyAsync Tests

    private const string SignCryptoKeyName = KeyRing + "/cryptoKeys/signing";

    private void SetupGetCryptoKey(
        Func<Task<CryptoKey>> respond,
        Action<GetCryptoKeyRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.GetCryptoKeyAsync(It.IsAny<GetCryptoKeyRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<GetCryptoKeyRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(respond)
            .Verifiable();

    private void SetupUpdateCryptoKey(
        Func<Task<CryptoKey>> respond,
        Action<UpdateCryptoKeyRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.UpdateCryptoKeyAsync(It.IsAny<UpdateCryptoKeyRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<UpdateCryptoKeyRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(respond)
            .Verifiable();

    [Fact]
    public async Task RetagKeyAsync_Version_UpdatesTheLabelOfTheCryptoKeyWithTheRetryingSettings()
    {
        using var cancellationSource = new CancellationTokenSource();
        GetCryptoKeyRequest? read = null;
        CallSettings? readSettings = null;
        UpdateCryptoKeyRequest? sent = null;
        CallSettings? sentSettings = null;
        SetupClient<CryptoKey>();
        SetupGetCryptoKey(
            () => Task.FromResult(new CryptoKey { Name = SignCryptoKeyName }),
            (request, settings) =>
            {
                read = request;
                readSettings = settings;
            }
        );
        SetupUpdateCryptoKey(
            () => Task.FromResult(new CryptoKey()),
            (request, settings) =>
            {
                sent = request;
                sentSettings = settings;
            }
        );
        IRemoteKeyManager provider = CreateProvider();

        await provider.RetagKeyAsync(SignKeyName, "deployment-2", cancellationSource.Token);

        Assert.Equal(SignCryptoKeyName, Assert.IsType<GetCryptoKeyRequest>(read).Name);
        AssertSettings(readSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
        var request = Assert.IsType<UpdateCryptoKeyRequest>(sent);
        Assert.Equal(SignCryptoKeyName, request.CryptoKey.Name);
        Assert.Equal("deployment-2", request.CryptoKey.Labels[DeploymentLabel]);
        Assert.Equal(["labels"], request.UpdateMask.Paths);
        AssertSettings(sentSettings, GoogleCloudKmsCallSettings.Retrying, cancellationSource.Token);
    }

    [Fact]
    public async Task RetagKeyAsync_CryptoKeyWithOtherLabels_KeepsTheOtherLabels()
    {
        UpdateCryptoKeyRequest? sent = null;
        var cryptoKey = new CryptoKey
        {
            Name = SignCryptoKeyName,
            Labels = { { DeploymentLabel, "deployment-1" }, { "team", "identity" } },
        };
        SetupClient<CryptoKey>();
        SetupGetCryptoKey(() => Task.FromResult(cryptoKey));
        SetupUpdateCryptoKey(
            () => Task.FromResult(new CryptoKey()),
            (request, _) => sent = request
        );
        IRemoteKeyManager provider = CreateProvider();

        await provider.RetagKeyAsync(SignKeyName, "deployment-2", CancellationToken.None);

        var labels = Assert.IsType<UpdateCryptoKeyRequest>(sent).CryptoKey.Labels;
        Assert.Equal(2, labels.Count);
        Assert.Equal("deployment-2", labels[DeploymentLabel]);
        Assert.Equal("identity", labels["team"]);
    }

    [Fact]
    public async Task RetagKeyAsync_CryptoKeyNotFound_Completes()
    {
        SetupClient<CryptoKey>();
        SetupGetCryptoKey(() =>
            Task.FromException<CryptoKey>(CreateRpcException(StatusCode.NotFound))
        );
        IRemoteKeyManager provider = CreateProvider();

        await provider.RetagKeyAsync(SignKeyName, "deployment-2", CancellationToken.None);
    }

    [Fact]
    public async Task RetagKeyAsync_CryptoKeyRemovedBeforeTheUpdate_Completes()
    {
        SetupClient<CryptoKey>();
        SetupGetCryptoKey(() => Task.FromResult(new CryptoKey { Name = SignCryptoKeyName }));
        SetupUpdateCryptoKey(() =>
            Task.FromException<CryptoKey>(CreateRpcException(StatusCode.NotFound))
        );
        IRemoteKeyManager provider = CreateProvider();

        await provider.RetagKeyAsync(SignKeyName, "deployment-2", CancellationToken.None);
    }

    [Fact]
    public async Task RetagKeyAsync_OtherFailure_Propagates()
    {
        SetupClient<CryptoKey>();
        SetupGetCryptoKey(() =>
            Task.FromException<CryptoKey>(CreateRpcException(StatusCode.PermissionDenied))
        );
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<RpcException>(() =>
            provider.RetagKeyAsync(SignKeyName, "deployment-2", CancellationToken.None).AsTask()
        );

        Assert.Equal(StatusCode.PermissionDenied, exception.StatusCode);
    }

    [Fact]
    public async Task RetagKeyAsync_KeyIdIsNotAVersionName_Throws()
    {
        IRemoteKeyManager provider = CreateProvider();

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            provider.RetagKeyAsync("not-a-version", "deployment-2", CancellationToken.None).AsTask()
        );

        Assert.Equal("keyId", exception.ParamName);
    }

    [Fact]
    public async Task RetagKeyAsync_LabelPrefixUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(labelPrefix: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.RetagKeyAsync(SignKeyName, "deployment-2", CancellationToken.None).AsTask()
        );

        Assert.Contains("LabelPrefix", exception.Message);
    }

    #endregion

    #region IsInLocation Tests

    [Theory]
    [InlineData(SignKeyName, true)]
    [InlineData(
        "projects/my-project/locations/us-central1/keyRings/other/cryptoKeys/signing/cryptoKeyVersions/7",
        false
    )]
    [InlineData(
        "projects/my-project/locations/us-central1/keyRings/ncode-identity-2/cryptoKeys/signing/cryptoKeyVersions/7",
        false
    )]
    [InlineData(KeyRing + "/cryptoKeys/signing", false)]
    public void IsInLocation_ByTheKeysKeyRing_IsTrueOnlyInTheConfiguredKeyRing(
        string keyId,
        bool expected
    )
    {
        IRemoteKeyManager provider = CreateProvider();

        Assert.Equal(expected, provider.IsInLocation(keyId));
    }

    [Fact]
    public void IsInLocation_WhenNoKeyRingIsConfigured_IsFalse()
    {
        IRemoteKeyManager provider = CreateProvider(keyRing: null);

        Assert.False(provider.IsInLocation(SignKeyName));
    }

    #endregion

    #region ListKeysAsync Tests

    private static DateTimeOffset CreatedWhen { get; } = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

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

    private static CryptoKey CreateCryptoKey(
        string id,
        string deployment = "deployment-1",
        string group = "group-1"
    ) =>
        new()
        {
            Name = $"{KeyRing}/cryptoKeys/{id}",
            Labels = { { GroupLabel, group }, { DeploymentLabel, deployment } },
        };

    private static CryptoKeyVersion CreateEnabledVersion(CryptoKey cryptoKey) =>
        new()
        {
            Name = $"{cryptoKey.Name}/cryptoKeyVersions/1",
            State = CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled,
            CreateTime = Timestamp.FromDateTimeOffset(CreatedWhen),
        };

    private void SetupListCryptoKeys(
        CryptoKey[] cryptoKeys,
        Action<ListCryptoKeysRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.ListCryptoKeysAsync(It.IsAny<ListCryptoKeysRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<ListCryptoKeysRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(new FakePagedAsyncEnumerable<ListCryptoKeysResponse, CryptoKey>(cryptoKeys))
            .Verifiable();

    private void SetupListCryptoKeyVersions(
        CryptoKeyVersion[] versions,
        Action<ListCryptoKeyVersionsRequest, CallSettings?>? capture = null
    ) =>
        Client
            .Setup(x =>
                x.ListCryptoKeyVersionsAsync(
                    It.IsAny<ListCryptoKeyVersionsRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .Callback<ListCryptoKeyVersionsRequest, CallSettings?>(
                (request, settings) => capture?.Invoke(request, settings)
            )
            .Returns(
                new FakePagedAsyncEnumerable<ListCryptoKeyVersionsResponse, CryptoKeyVersion>(
                    versions
                )
            )
            .Verifiable();

    [Fact]
    public async Task ListKeysAsync_EnabledVersion_ListsIt()
    {
        var cryptoKey = CreateCryptoKey("group-1-h");
        var version = CreateEnabledVersion(cryptoKey);
        SetupClient<List<CryptoKey>>();
        SetupClient<List<CryptoKeyVersion>>();
        SetupListCryptoKeys([cryptoKey]);
        SetupListCryptoKeyVersions([version]);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        var listing = Assert.Single(listings);
        Assert.Equal(version.Name, listing.KeyId);
        Assert.Equal("group-1", listing.GroupName);
        Assert.Equal(CreatedWhen, listing.CreatedWhen);
        Assert.Null(listing.OwnerId);
        Assert.Null(listing.SecretId);
    }

    [Fact]
    public async Task ListKeysAsync_Version_IsListedWithTheStateFilterAndTheRetryingSettings()
    {
        var cryptoKey = CreateCryptoKey("group-1-h");
        ListCryptoKeysRequest? sentCryptoKeys = null;
        CallSettings? sentCryptoKeySettings = null;
        ListCryptoKeyVersionsRequest? sentVersions = null;
        CallSettings? sentVersionSettings = null;
        SetupClient<List<CryptoKey>>();
        SetupClient<List<CryptoKeyVersion>>();
        SetupListCryptoKeys([cryptoKey], (request, settings) =>
        {
            sentCryptoKeys = request;
            sentCryptoKeySettings = settings;
        });
        SetupListCryptoKeyVersions([CreateEnabledVersion(cryptoKey)], (request, settings) =>
        {
            sentVersions = request;
            sentVersionSettings = settings;
        });
        IRemoteKeyManager provider = CreateProvider();

        await ListAsync(provider, CancellationToken.None);

        Assert.Equal(KeyRing, Assert.IsType<ListCryptoKeysRequest>(sentCryptoKeys).Parent);
        var versionsRequest = Assert.IsType<ListCryptoKeyVersionsRequest>(sentVersions);
        Assert.Equal(cryptoKey.Name, versionsRequest.Parent);
        Assert.Equal("state=ENABLED", versionsRequest.Filter);
        AssertSettings(
            sentCryptoKeySettings,
            GoogleCloudKmsCallSettings.Retrying,
            CancellationToken.None
        );
        AssertSettings(
            sentVersionSettings,
            GoogleCloudKmsCallSettings.Retrying,
            CancellationToken.None
        );
    }

    [Fact]
    public async Task ListKeysAsync_VersionThatIsNotEnabled_SkipsIt()
    {
        var cryptoKey = CreateCryptoKey("group-1-h");
        var version = CreateEnabledVersion(cryptoKey);
        version.State = CryptoKeyVersion.Types.CryptoKeyVersionState.DestroyScheduled;
        SetupClient<List<CryptoKey>>();
        SetupClient<List<CryptoKeyVersion>>();
        SetupListCryptoKeys([cryptoKey]);
        SetupListCryptoKeyVersions([version]);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_CryptoKeyOfAnotherDeployment_SkipsIt()
    {
        SetupClient<List<CryptoKey>>();
        SetupListCryptoKeys([CreateCryptoKey("group-1-h", deployment: "deployment-2")]);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Fact]
    public async Task ListKeysAsync_CryptoKeyOfAnotherLabelPrefix_SkipsIt()
    {
        var cryptoKey = new CryptoKey
        {
            Name = $"{KeyRing}/cryptoKeys/other-key",
            Labels =
            {
                { "other-app-group", "group-1" },
                { "other-app-deployment", "deployment-1" },
            },
        };
        SetupClient<List<CryptoKey>>();
        SetupListCryptoKeys([cryptoKey]);
        IRemoteKeyManager provider = CreateProvider();

        var listings = await ListAsync(provider, CancellationToken.None);

        Assert.Empty(listings);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("projects/my-project/locations/us-central1")]
    public async Task ListKeysAsync_InvalidKeyRing_Throws(string? keyRing)
    {
        IRemoteKeyManager provider = CreateProvider(keyRing: keyRing);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ListAsync(provider, CancellationToken.None).AsTask()
        );
    }

    [Fact]
    public async Task ListKeysAsync_LabelPrefixUnset_Throws()
    {
        IRemoteKeyManager provider = CreateProvider(labelPrefix: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ListAsync(provider, CancellationToken.None).AsTask()
        );

        Assert.Contains("LabelPrefix", exception.Message);
    }

    private sealed class FakePagedAsyncEnumerable<TResponse, TResource>(
        IReadOnlyList<TResource> items
    ) : PagedAsyncEnumerable<TResponse, TResource>
        where TResponse : class, IPageResponse<TResource>
    {
        public override async IAsyncEnumerator<TResource> GetAsyncEnumerator(
            CancellationToken cancellationToken = default
        )
        {
            foreach (var item in items)
            {
                yield return item;
            }

            await Task.CompletedTask;
        }

        public override IAsyncEnumerable<TResponse> AsRawResponses() =>
            throw new NotSupportedException();

        public override Task<Page<TResource>> ReadPageAsync(
            int pageSize,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    #endregion

    #region TryGetAlgorithm Tests

    [Fact]
    public void TryGetAlgorithm_UnknownName_ReturnsFalse()
    {
        Assert.False(GoogleCloudKmsRemoteKeyProvider.TryGetAlgorithm("RSA_2048", out _));
    }

    [Fact]
    public void TryGetAlgorithm_WireName_ReturnsTheMember()
    {
        Assert.True(
            GoogleCloudKmsRemoteKeyProvider.TryGetAlgorithm(
                "RSA_SIGN_PSS_3072_SHA256",
                out var algorithm
            )
        );
        Assert.Equal(
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.RsaSignPss3072Sha256,
            algorithm
        );
    }

    #endregion

    #region TryValidateKeyId Tests

    [Fact]
    public void TryValidateKeyId_CryptoKeyVersionName_ReturnsTrue()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateKeyId(SignKeyName, out var failure);

        Assert.True(result);
        Assert.Null(failure);
    }

    [Fact]
    public void TryValidateKeyId_CryptoKeyNameWithoutVersion_ReturnsFalseWithoutTheValue()
    {
        IRemoteKeyService service = CreateProvider();
        const string keyId = KeyRing + "/cryptoKeys/signing";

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
    [InlineData("signer@my-project.iam.gserviceaccount.com")]
    [InlineData("1234-compute@developer.gserviceaccount.com")]
    [InlineData("a.b_c-d@proj.gserviceaccount.com")]
    public void TryValidateIdentity_ServiceAccount_ReturnsTrue(string identity)
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateIdentity(identity, out var failure);

        Assert.True(result);
        Assert.Null(failure);
    }

    [Theory]
    [InlineData("user@example.com")]
    [InlineData("Signer@my-project.iam.gserviceaccount.com")]
    [InlineData("-signer@my-project.iam.gserviceaccount.com")]
    [InlineData("signer@gserviceaccount.com")]
    [InlineData("signer@my-project.iam.gserviceaccount.com\n")]
    public void TryValidateIdentity_NotAServiceAccount_ReturnsFalseWithoutTheValue(string identity)
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateIdentity(identity, out var failure);

        Assert.False(result);
        Assert.Equal(
            "The identity is not the e-mail address of a Google Cloud service account.",
            failure
        );
        Assert.DoesNotContain(identity, failure);
    }

    [Fact]
    public void TryValidateIdentity_EmptyIdentity_ReturnsFalse()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryValidateIdentity(string.Empty, out var failure);

        Assert.False(result);
        Assert.Equal(
            "The identity is not the e-mail address of a Google Cloud service account.",
            failure
        );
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
    public void TryGetLocation_CryptoKeyVersionName_ReturnsTheLocation()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryGetLocation(SignKeyName, out var location);

        Assert.True(result);
        Assert.Equal("us-central1", location);
    }

    [Fact]
    public void TryGetLocation_NotACryptoKeyVersionName_ReturnsFalse()
    {
        IRemoteKeyService service = CreateProvider();

        var result = service.TryGetLocation("not-a-key", out var location);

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
    public void Name_IsGoogleCloudKms()
    {
        IRemoteKeyService provider = CreateProvider();

        Assert.Equal(RemoteKeyProviderNames.GoogleCloudKms, provider.Name);
    }

    #endregion
}
