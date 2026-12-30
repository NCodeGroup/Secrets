// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

// The ML-DSA, SLH-DSA and ML-KEM keys of Google Cloud KMS, created and read through the resolver; see ADR-1604 and
// ADR-1655.
// The BCL's ML-DSA SPKI members and its SLH-DSA types are [Experimental] (SYSLIB5006); see NCodeGroup/Jose ADR-1118.
#pragma warning disable SYSLIB5006
public class GoogleCloudKmsPostQuantumKeyTests : BaseTests
{
    private const string KeyRing = "projects/my-project/locations/us-central1/keyRings/my-key-ring";

    private const string VersionName = KeyRing + "/cryptoKeys/group-1-s/cryptoKeyVersions/1";

    // The skip reasons of PostQuantumSkipReasons in NCode.Secrets.Tests, which this project doesn't reference
    // (ADR-1606).
    private const string MLDsaMissing =
        "Needs ML-DSA, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and so do Windows 11 24H2 or later and Windows Server 2025 with the November 2025 update.";

    private const string Shake256Missing =
        "Needs SHAKE256, which the platform's cryptography lacks, to compute ML-DSA's message representative μ.";

    private const string SlhDsaMissing =
        "Needs SLH-DSA, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and Windows has none.";

    private const string MLKemMissing =
        "Needs ML-KEM, which the platform's cryptography lacks: OpenSSL 3.5 or later has it, and so do Windows 11 24H2 or later and Windows Server 2025 with the November 2025 update.";

    private Mock<IGoogleCloudKmsClientFactory> ClientFactory { get; }

    private Mock<KeyManagementServiceClient> Client { get; }

    public GoogleCloudKmsPostQuantumKeyTests()
    {
        ClientFactory = CreateStrictMock<IGoogleCloudKmsClientFactory>();
        Client = CreateStrictMock<KeyManagementServiceClient>();
    }

    private ServiceProvider CreateServiceProvider()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing"] = KeyRing,
                    ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix"] = "my-app",
                    ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:HardwareProtected"] =
                        "false",
                }
            )
            .Build();

        var services = new ServiceCollection();
        services.AddSingleton(ClientFactory.Object);
        services.AddSecretsLibrary().AddGoogleCloudKmsRemoteKeyProvider(configuration);
        return services.BuildServiceProvider();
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

    private async ValueTask<SecretKey> CreateAndReadKeyAsync(
        IRemoteKeyResolver resolver,
        string name,
        string secretType,
        byte[] rawPublicKey,
        CancellationToken cancellationToken
    )
    {
        var selector = new RemoteKeyAlgorithmSelector
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = name,
            SecretType = secretType,
            KeySizeBits = rawPublicKey.Length * 8,
            Curve = name,
        };
        var resolution = resolver.Resolve(selector);
        Assert.True(
            GoogleCloudKmsRemoteKeyProvider.TryGetAlgorithm(
                resolution.Algorithm.KeySpec,
                out var algorithm
            )
        );

        SetupClient<CryptoKeyVersion>();
        Client
            .Setup(x =>
                x.CreateCryptoKeyVersionAsync(
                    It.IsAny<CreateCryptoKeyVersionRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .ReturnsAsync(
                new CryptoKeyVersion
                {
                    Name = VersionName,
                    State = CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled,
                }
            )
            .Verifiable();
        Client
            .Setup(x =>
                x.GetCryptoKeyVersionAsync(
                    It.IsAny<GetCryptoKeyVersionRequest>(),
                    It.IsAny<CallSettings>()
                )
            )
            .ReturnsAsync(
                new CryptoKeyVersion
                {
                    Name = VersionName,
                    State = CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled,
                }
            )
            .Verifiable();

        SetupClient<PublicKey>();
        var publicKey = new PublicKey
        {
            Name = VersionName,
            Algorithm = algorithm,
            PublicKeyFormat = PublicKey.Types.PublicKeyFormat.NistPqc,
            PublicKey_ = new ChecksummedData
            {
                Data = ByteString.CopyFrom(rawPublicKey),
                Crc32CChecksum = GoogleCloudKmsChecksum.Compute(rawPublicKey),
            },
        };
        Client
            .Setup(x =>
                x.GetPublicKeyAsync(
                    It.Is<GetPublicKeyRequest>(r =>
                        r.PublicKeyFormat == PublicKey.Types.PublicKeyFormat.NistPqc
                    ),
                    It.IsAny<CallSettings>()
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
            new KeyMetadata { KeyId = "kid" },
            cancellationToken
        );
    }

    // Answers the sign call with the signature, and returns a copy of the request that the call carried: the
    // provider's request wraps the caller's buffer, which the key returns to its pool after the call.
    private Func<AsymmetricSignRequest?> SetupSign(byte[] signature)
    {
        AsymmetricSignRequest? sent = null;
        SetupClient<AsymmetricSignResponse>();
        Client
            .Setup(x =>
                x.AsymmetricSignAsync(It.IsAny<AsymmetricSignRequest>(), It.IsAny<CallSettings>())
            )
            .Callback<AsymmetricSignRequest, CallSettings?>(
                (request, _) =>
                {
                    sent = new AsymmetricSignRequest
                    {
                        Name = request.Name,
                        Data = ByteString.CopyFrom(request.Data.Span),
                    };
                    if (request.Digest is { DigestCase: Digest.DigestOneofCase.ExternalMu } digest)
                    {
                        sent.Digest = new Digest
                        {
                            ExternalMu = ByteString.CopyFrom(digest.ExternalMu.Span),
                        };
                    }
                }
            )
            .ReturnsAsync(
                new AsymmetricSignResponse
                {
                    Name = VersionName,
                    Signature = ByteString.CopyFrom(signature),
                    SignatureCrc32C = GoogleCloudKmsChecksum.Compute(signature),
                    VerifiedDataCrc32C = true,
                    VerifiedDigestCrc32C = true,
                }
            )
            .Verifiable();
        return () => sent;
    }

    private static MLDsaAlgorithm GetMlDsaAlgorithm(string name) =>
        name switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            _ => MLDsaAlgorithm.MLDsa87,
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

    #region MlDsaKey Tests

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public async Task MlDsaKey_CreatedAndReadThroughTheResolver_SignsTheMessageRepresentative(
        string name
    )
    {
        Assert.SkipUnless(MLDsa.IsSupported, MLDsaMissing);
        Assert.SkipUnless(Shake256.IsSupported, Shake256Missing);

        var algorithm = GetMlDsaAlgorithm(name);
        using var generated = MLDsa.GenerateKey(algorithm);
        var rawPublicKey = generated.ExportMLDsaPublicKey();
        await using var serviceProvider = CreateServiceProvider();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();

        var key = await CreateAndReadKeyAsync(
            resolver,
            name,
            SecretKeyTypes.Akp,
            rawPublicKey,
            CancellationToken.None
        );

        // Cloud KMS returns the signature that pure ML-DSA makes over the message for its representative μ, and
        // Windows signs no external μ, so the mock signs the signing input.
        var signingInput = RandomNumberGenerator.GetBytes(5000);
        var mockSignature = generated.SignData(signingInput);
        var getSent = SetupSign(mockSignature);

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        var signature = new byte[algorithm.SignatureSizeInBytes];
        var written = await remoteKey.SignAsync(
            name,
            signingInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(signature.Length, written);
        var sent = Assert.IsType<AsymmetricSignRequest>(getSent());
        Assert.Equal(Digest.DigestOneofCase.ExternalMu, sent.Digest.DigestCase);
        Assert.Equal(ComputeMu(rawPublicKey, signingInput), sent.Digest.ExternalMu.ToByteArray());
        var akpKey = Assert.IsAssignableFrom<AkpSecretKey>(key);
        using var publicKey = akpKey.ExportMLDsa();
        Assert.True(publicKey.VerifyData(signingInput, signature));
    }

    #endregion

    #region SlhDsaKey Tests

    [Fact]
    public async Task SlhDsaKey_CreatedAndReadThroughTheResolver_SignsTheWholeSigningInput()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, SlhDsaMissing);

        var algorithm = SlhDsaAlgorithm.SlhDsaSha2_128s;
        using var generated = SlhDsa.GenerateKey(algorithm);
        var rawPublicKey = generated.ExportSlhDsaPublicKey();
        await using var serviceProvider = CreateServiceProvider();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();

        var key = await CreateAndReadKeyAsync(
            resolver,
            "SLH-DSA-SHA2-128s",
            SecretKeyTypes.SlhDsa,
            rawPublicKey,
            CancellationToken.None
        );

        var signingInput = RandomNumberGenerator.GetBytes(5000);
        var mockSignature = generated.SignData(signingInput);
        var getSent = SetupSign(mockSignature);

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        var signature = new byte[algorithm.SignatureSizeInBytes];
        var written = await remoteKey.SignAsync(
            "SLH-DSA-SHA2-128s",
            signingInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(signature.Length, written);
        var sent = Assert.IsType<AsymmetricSignRequest>(getSent());
        Assert.Equal(signingInput, sent.Data.ToByteArray());
        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        using var publicKey = slhDsaKey.ExportSlhDsa();
        Assert.True(publicKey.VerifyData(signingInput, signature));
    }

    [Fact]
    public async Task SlhDsaKey_ReadWithoutThePlatformsSlhDsa_HoldsThePublicHalf()
    {
        var rawPublicKey = RandomNumberGenerator.GetBytes(32);
        await using var serviceProvider = CreateServiceProvider();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();

        var key = await CreateAndReadKeyAsync(
            resolver,
            "SLH-DSA-SHA2-128s",
            SecretKeyTypes.SlhDsa,
            rawPublicKey,
            CancellationToken.None
        );

        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal("SLH-DSA-SHA2-128s", slhDsaKey.AlgorithmName);
        var exported = new ArrayBufferWriter<byte>();
        slhDsaKey.ExportPublicKey(ref exported);
        Assert.Equal(rawPublicKey, exported.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task SlhDsaKey_ReadWithoutThePlatformsSlhDsa_SignsThroughTheService()
    {
        var rawPublicKey = RandomNumberGenerator.GetBytes(32);
        await using var serviceProvider = CreateServiceProvider();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();
        var key = await CreateAndReadKeyAsync(
            resolver,
            "SLH-DSA-SHA2-128s",
            SecretKeyTypes.SlhDsa,
            rawPublicKey,
            CancellationToken.None
        );
        var mockSignature = RandomNumberGenerator.GetBytes(7856);
        SetupSign(mockSignature);
        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        var signature = new byte[7856];

        var written = await remoteKey.SignAsync(
            "SLH-DSA-SHA2-128s",
            RandomNumberGenerator.GetBytes(100),
            signature,
            CancellationToken.None
        );

        Assert.Equal(mockSignature.Length, written);
        Assert.Equal(mockSignature, signature);
    }

    #endregion

    #region MlKemKey Tests

    [Theory]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public async Task MlKemKey_CreatedAndReadThroughTheResolver_DecapsulatesWhatItsPublicHalfEncapsulated(
        string name
    )
    {
        Assert.SkipUnless(MLKem.IsSupported, MLKemMissing);

        var algorithm = name == "ML-KEM-768" ? MLKemAlgorithm.MLKem768 : MLKemAlgorithm.MLKem1024;
        using var generated = MLKem.GenerateKey(algorithm);
        var rawPublicKey = generated.ExportEncapsulationKey();
        await using var serviceProvider = CreateServiceProvider();
        var resolver = serviceProvider.GetRequiredService<IRemoteKeyResolver>();

        var key = await CreateAndReadKeyAsync(
            resolver,
            name,
            SecretKeyTypes.MlKem,
            rawPublicKey,
            CancellationToken.None
        );

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        using var publicKey = mlKemKey.ExportMLKem();
        publicKey.Encapsulate(out var ciphertext, out var expectedSecret);
        var secret = generated.Decapsulate(ciphertext);
        SetupClient<DecapsulateResponse>();
        Client
            .Setup(x =>
                x.DecapsulateAsync(
                    It.Is<DecapsulateRequest>(r =>
                        r.Name == VersionName
                        && r.Ciphertext.ToByteArray().SequenceEqual(ciphertext)
                    ),
                    It.IsAny<CallSettings>()
                )
            )
            .ReturnsAsync(
                new DecapsulateResponse
                {
                    Name = VersionName,
                    SharedSecret = ByteString.CopyFrom(secret),
                    SharedSecretCrc32C = GoogleCloudKmsChecksum.Compute(secret),
                    VerifiedCiphertextCrc32C = true,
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

    #endregion
}
#pragma warning restore SYSLIB5006
