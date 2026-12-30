// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests;

// The ML-DSA and ML-KEM keys of AWS KMS, created and read through the resolver; see ADR-1604.
// The BCL's ML-DSA and ML-KEM SPKI members are [Experimental] (SYSLIB5006); see NCodeGroup/Jose ADR-1118.
#pragma warning disable SYSLIB5006
public class AwsKmsPostQuantumKeyTests : BaseTests
{
    private const string KeyArn =
        "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    // The skip reasons of PostQuantumSkipReasons in NCode.Secrets.Tests, which this project doesn't reference
    // (ADR-1606).
    private const string MLDsaMissing =
        "Needs ML-DSA, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and so do Windows 11 24H2 or later and Windows Server 2025 with the November 2025 update.";

    private const string MLKemMissing =
        "Needs ML-KEM, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and so do Windows 11 24H2 or later and Windows Server 2025 with the November 2025 update.";

    private const string Shake256Missing =
        "Needs SHAKE256, which the platform's cryptography lacks, to compute ML-DSA's message representative μ.";

    private Mock<IAwsKmsClientFactory> ClientFactory { get; }

    private Mock<IAmazonKeyManagementService> Client { get; }

    public AwsKmsPostQuantumKeyTests()
    {
        ClientFactory = CreateStrictMock<IAwsKmsClientFactory>();
        Client = CreateStrictMock<IAmazonKeyManagementService>();
    }

    private ServiceProvider CreateServiceProvider()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:AwsKms:Region"] = "us-west-2",
                    ["SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix"] = "my-app",
                }
            )
            .Build();

        var services = new ServiceCollection();
        services.AddSingleton(ClientFactory.Object);
        services.AddSecretsLibrary().AddAwsKmsRemoteKeyProvider(configuration);
        return services.BuildServiceProvider();
    }

    // The factory runs the operation of the provider with the client mock, as it runs it with a client of the region.
    private void SetupClient<TResult>(bool withoutRetry = false)
    {
        if (withoutRetry)
        {
            ClientFactory
                .Setup(x =>
                    x.ExecuteWithoutRetryAsync(
                        "us-west-2",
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
            return;
        }

        ClientFactory
            .Setup(x =>
                x.ExecuteAsync(
                    "us-west-2",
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
    }

    private async ValueTask<SecretKey> CreateAndReadKeyAsync(
        IRemoteKeyResolver resolver,
        RemoteKeyAlgorithmSelector selector,
        KeyUsageType usage,
        GetPublicKeyResponse publicKey,
        CancellationToken cancellationToken
    )
    {
        var resolution = resolver.Resolve(selector);
        var keySpec = KeySpec.FindValue(resolution.Algorithm.KeySpec);

        SetupClient<CreateKeyResponse>(withoutRetry: true);
        Client
            .Setup(x =>
                x.CreateKeyAsync(
                    It.Is<CreateKeyRequest>(r => r.KeySpec == keySpec && r.KeyUsage == usage),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                new CreateKeyResponse
                {
                    KeyMetadata = new Amazon.KeyManagementService.Model.KeyMetadata
                    {
                        Arn = KeyArn,
                    },
                }
            )
            .Verifiable();

        SetupClient<GetPublicKeyResponse>();
        Client
            .Setup(x =>
                x.GetPublicKeyAsync(
                    It.Is<GetPublicKeyRequest>(r => r.KeyId == KeyArn),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(publicKey)
            .Verifiable();
        Assert.True(resolution.Services.TryGet<IRemoteKeyManager>(out var manager));

        var created = await manager.CreateKeyAsync(
            new RemoteKeyCreationRequest
            {
                OwnerId = "tenant-1",
                SecretId = "secret-1",
                Algorithm = resolution.Algorithm,
                GroupName = "group-1",
                Deployment = "deployment-1",
            },
            cancellationToken
        );

        var binding = resolution.Bind(created.KeyId);
        return await resolver.ReadKeyAsync(
            binding,
            new NCode.Secrets.Keys.KeyMetadata { KeyId = "kid" },
            cancellationToken
        );
    }

    private static MLDsaAlgorithm GetMlDsaAlgorithm(string name) =>
        name switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            _ => MLDsaAlgorithm.MLDsa87,
        };

    private static MLKemAlgorithm GetMlKemAlgorithm(string name) =>
        name switch
        {
            "ML-KEM-512" => MLKemAlgorithm.MLKem512,
            "ML-KEM-768" => MLKemAlgorithm.MLKem768,
            _ => MLKemAlgorithm.MLKem1024,
        };

    // The message representative of FIPS 204 section 6.2 for the empty context:
    // SHAKE256(SHAKE256(pk, 64) || 0 || 0 || M, 64).
    private static byte[] ComputeMu(byte[] publicKey, byte[] message)
    {
        var publicKeyHash = Shake256.HashData(publicKey, 64);

        using var shake = new Shake256();
        shake.AppendData(publicKeyHash);
        shake.AppendData(new byte[] { 0x00, 0x00 });
        shake.AppendData(message);
        return shake.GetHashAndReset(64);
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public async Task MlDsaKey_CreatedAndReadThroughTheResolver_SignsAnInputLongerThan4096Bytes(
        string name
    )
    {
        Assert.SkipUnless(MLDsa.IsSupported, MLDsaMissing);
        Assert.SkipUnless(Shake256.IsSupported, Shake256Missing);

        var algorithm = GetMlDsaAlgorithm(name);
        using var generated = MLDsa.GenerateKey(algorithm);
        await using var serviceProvider = CreateServiceProvider();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();
        var selector = new RemoteKeyAlgorithmSelector
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = name,
            SecretType = SecretKeyTypes.Akp,
            KeySizeBits = algorithm.PublicKeySizeInBytes * 8,
            Curve = name,
        };
        var publicKeyResponse = new GetPublicKeyResponse
        {
            KeyId = KeyArn,
            PublicKey = new MemoryStream(generated.ExportSubjectPublicKeyInfo()),
            KeyUsage = KeyUsageType.SIGN_VERIFY,
            KeySpec = KeySpec.FindValue(name.Replace('-', '_')),
            SigningAlgorithms = ["ML_DSA_SHAKE_256"],
        };
        var signingInput = RandomNumberGenerator.GetBytes(5000);

        var key = await CreateAndReadKeyAsync(
            resolver,
            selector,
            KeyUsageType.SIGN_VERIFY,
            publicKeyResponse,
            CancellationToken.None
        );

        // AWS KMS returns the signature that pure ML-DSA makes over the message for its representative μ, and Windows
        // signs no external μ, so the mock signs the signing input.
        byte[]? sentMessage = null;
        SetupClient<SignResponse>();
        Client
            .Setup(x =>
                x.SignAsync(
                    It.Is<SignRequest>(r =>
                        r.KeyId == KeyArn
                        && r.MessageType == MessageType.EXTERNAL_MU
                        && r.SigningAlgorithm == SigningAlgorithmSpec.ML_DSA_SHAKE_256
                    ),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback<SignRequest, CancellationToken>(
                (request, _) => sentMessage = request.Message.ToArray()
            )
            .ReturnsAsync(() =>
                new SignResponse
                {
                    KeyId = KeyArn,
                    SigningAlgorithm = SigningAlgorithmSpec.ML_DSA_SHAKE_256,
                    Signature = new MemoryStream(generated.SignData(signingInput)),
                }
            )
            .Verifiable();

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        var signature = new byte[algorithm.SignatureSizeInBytes];
        var written = await remoteKey.SignAsync(
            name,
            signingInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(signature.Length, written);
        Assert.Equal(ComputeMu(generated.ExportMLDsaPublicKey(), signingInput), sentMessage);
        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        using var publicKey = akpKey.ExportMLDsa();
        Assert.True(publicKey.VerifyData(signingInput, signature));
    }

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public async Task MlKemKey_CreatedAndReadThroughTheResolver_DecapsulatesWhatItsPublicHalfEncapsulated(
        string name
    )
    {
        Assert.SkipUnless(MLKem.IsSupported, MLKemMissing);

        var algorithm = GetMlKemAlgorithm(name);
        using var generated = MLKem.GenerateKey(algorithm);
        await using var serviceProvider = CreateServiceProvider();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();
        var selector = new RemoteKeyAlgorithmSelector
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = name,
            SecretType = SecretKeyTypes.MlKem,
            KeySizeBits = algorithm.EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };
        var publicKeyResponse = new GetPublicKeyResponse
        {
            KeyId = KeyArn,
            PublicKey = new MemoryStream(generated.ExportSubjectPublicKeyInfo()),
            KeyUsage = KeyUsageType.ENCAPSULATE_DECAPSULATE,
            KeySpec = KeySpec.FindValue(name.Replace('-', '_')),
            EncapsulationAlgorithms = ["ML_KEM"],
        };

        var key = await CreateAndReadKeyAsync(
            resolver,
            selector,
            KeyUsageType.ENCAPSULATE_DECAPSULATE,
            publicKeyResponse,
            CancellationToken.None
        );

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        using var publicKey = mlKemKey.ExportMLKem();
        publicKey.Encapsulate(out var ciphertext, out var expectedSecret);

        SetupClient<DecapsulateResponse>();
        Client
            .Setup(x =>
                x.DecapsulateAsync(
                    It.Is<DecapsulateRequest>(r =>
                        r.KeyId == KeyArn
                        && r.EncapsulationAlgorithm == EncapsulationAlgorithmSpec.ML_KEM
                        && r.SharedSecretCiphertextBlob.ToArray().SequenceEqual(ciphertext)
                    ),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(() =>
                new DecapsulateResponse
                {
                    KeyId = KeyArn,
                    EncapsulationAlgorithm = EncapsulationAlgorithmSpec.ML_KEM,
                    SharedSecret = new MemoryStream(generated.Decapsulate(ciphertext)),
                }
            )
            .Verifiable();

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        var sharedSecret = new byte[32];
        var written = await remoteKey.DecapsulateAsync(
            name,
            ciphertext,
            sharedSecret,
            CancellationToken.None
        );

        Assert.Equal(32, written);
        Assert.Equal(expectedSecret, sharedSecret);
    }
}
#pragma warning restore SYSLIB5006
