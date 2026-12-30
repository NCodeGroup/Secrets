// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1578 decisions 1 and 2.
public class DefaultRemoteKeyResolverTests : BaseTests
{
    private const string KeyId = "key-1";

    private static RemoteSigningAlgorithm RsaRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RS256",
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PKCS1_V1_5_SHA_256",
        };

    // Asks for a larger key than the 2048-bit key the tests make the provider return.
    private static RemoteSigningAlgorithm LargeRsaRow { get; } =
        RsaRow with
        {
            KeySizeBits = 4096,
            KeySpec = "RSA_4096",
        };

    private static RemoteSigningAlgorithm EccRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ES256",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            IsDerEncodedSignature = true,
        };

    // Asks for a curve other than the P-256 curve of the key the tests make the provider return.
    private static RemoteSigningAlgorithm OtherCurveEccRow { get; } =
        EccRow with
        {
            Curve = "secp256k1",
            KeySpec = "ECC_SECG_P256K1",
        };

    private static RemoteDecryptionAlgorithm OaepRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RSA-OAEP-256",
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
        };

    private Mock<IRemotePublicKeyReader> PublicKeyReader { get; }

    private DefaultSecretKeyTypeCatalog SecretKeyTypeCatalog { get; }

    private DefaultRemoteKeyDescriptorCatalog DescriptorCatalog { get; }

    private DefaultRemoteKeyResolver Resolver { get; }

    public DefaultRemoteKeyResolverTests()
    {
        var eccCurveCatalog = new DefaultEccCurveCatalog([]);
        var secretKeyFactory = new DefaultSecretKeyFactory(
            SecretKeyMaterialProtector,
            eccCurveCatalog
        );
        SecretKeyTypeCatalog = new DefaultSecretKeyTypeCatalog([
            new SymmetricSecretKeyTypeDescriptor(
                secretKeyFactory,
                new DefaultRandomNumberGenerator()
            ),
            new RsaSecretKeyTypeDescriptor(secretKeyFactory),
            new EccSecretKeyTypeDescriptor(secretKeyFactory, eccCurveCatalog),
        ]);

        PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>();
        PublicKeyReader.Setup(x => x.Name).Returns(RemoteKeyProviderNames.AwsKms).Verifiable();

        var source = CreateStrictMock<IRemoteKeyDescriptorSource>();
        source
            .Setup(x => x.Providers)
            .Returns([new RemoteKeyProviderDescriptor { Name = RemoteKeyProviderNames.AwsKms }])
            .Verifiable();
        source
            .Setup(x => x.Algorithms)
            .Returns([RsaRow, LargeRsaRow, EccRow, OtherCurveEccRow, OaepRow])
            .Verifiable();
        DescriptorCatalog = new DefaultRemoteKeyDescriptorCatalog([source.Object]);
        var serviceCatalog = new DefaultRemoteKeyServiceCatalog(
            [PublicKeyReader.Object],
            RemoteKeyContracts.All,
            DescriptorCatalog
        );

        Resolver = new DefaultRemoteKeyResolver(
            SecretKeyTypeCatalog,
            serviceCatalog,
            DescriptorCatalog
        );
    }

    private static RemoteKeyAlgorithmSelector CreateSelector(
        string secretType = SecretKeyTypes.Rsa,
        int keySizeBits = 2048,
        string? curve = null,
        string algorithm = "RS256",
        string provider = RemoteKeyProviderNames.AwsKms
    ) =>
        new()
        {
            Provider = provider,
            Algorithm = algorithm,
            SecretType = secretType,
            KeySizeBits = keySizeBits,
            Curve = curve,
        };

    private static byte[] CreateRsaSubjectPublicKeyInfo()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportSubjectPublicKeyInfo();
    }

    private static byte[] CreateEccSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.ExportSubjectPublicKeyInfo();
    }

    private RemoteKeyServices CreateServices(string name) =>
        RemoteKeyServices.Create(
            name,
            isDescribed: true,
            [new(typeof(IRemotePublicKeyReader), PublicKeyReader.Object)]
        );

    private RemoteKeyBinding CreateBinding(
        RemoteKeyAlgorithm row,
        RemoteKeyAccess? access = null
    ) =>
        new()
        {
            Services = CreateServices(RemoteKeyProviderNames.AwsKms),
            Access = access,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, KeyId),
            Algorithm = row,
        };

    // A provider name of its own keeps the calls of tests that run at the same time out of the recorder.
    private RemoteKeyBinding CreateTelemetryBinding(RemoteKeyAlgorithm row) =>
        new()
        {
            Services = CreateServices("resolver-telemetry-kms"),
            Reference = new RemoteKeyReference("resolver-telemetry-kms", KeyId),
            Algorithm = row,
        };

    private Moq.Language.Flow.ISetup<IRemotePublicKeyReader, ValueTask> SetupGetPublicKeyCall(
        RemoteKeyAlgorithm row
    ) =>
        PublicKeyReader.Setup(x =>
            x.GetPublicKeyAsync(
                It.Is<RemotePublicKeyRequest>(request =>
                    request.KeyId == KeyId && ReferenceEquals(request.Algorithm, row)
                ),
                It.IsAny<IBufferWriter<byte>>(),
                CancellationToken.None
            )
        );

    private void SetupGetPublicKey(RemoteKeyAlgorithm row, byte[] subjectPublicKeyInfo) =>
        SetupGetPublicKeyCall(row)
            .Callback(
                (RemotePublicKeyRequest _, IBufferWriter<byte> writer, CancellationToken _) =>
                    writer.Write(subjectPublicKeyInfo)
            )
            .Returns(ValueTask.CompletedTask)
            .Verifiable();

    #region Resolve Tests

    [Theory]
    [InlineData("unknown")]
    [InlineData(SecretKeyTypes.Symmetric)]
    public void Resolve_WhenTheSecretTypeCannotBeHeldRemotely_Throws(string secretType)
    {
        var selector = CreateSelector(secretType);

        var exception = Assert.Throws<RemoteKeyRefusedException>(() => Resolver.Resolve(selector));

        Assert.Equal(
            $"The '{secretType}' secret type cannot be held in a key management service.",
            exception.Message
        );
    }

    [Fact]
    public void Resolve_WhenTheProviderIsNotRegistered_Throws()
    {
        var selector = CreateSelector(provider: "unregistered-kms");

        var exception = Assert.Throws<RemoteKeyRefusedException>(() => Resolver.Resolve(selector));

        Assert.Equal(
            "The remote key provider 'unregistered-kms' is not registered.",
            exception.Message
        );
    }

    [Fact]
    public void Resolve_WhenTheServiceIsNotDescribed_Throws()
    {
        const string WrapOnly = "wrap-only-kms";
        var wrapper = CreateStrictMock<IRemoteKeyWrapper>();
        var services = RemoteKeyServices.Create(
            WrapOnly,
            isDescribed: false,
            [new(typeof(IRemoteKeyWrapper), wrapper.Object)]
        );
        var serviceCatalog = CreateStrictMock<IRemoteKeyServiceCatalog>();
        serviceCatalog
            .Setup(x => x.TryGetServices(WrapOnly, out services))
            .Returns(true)
            .Verifiable();
        var resolver = new DefaultRemoteKeyResolver(
            SecretKeyTypeCatalog,
            serviceCatalog.Object,
            DescriptorCatalog
        );
        var selector = CreateSelector(provider: WrapOnly);

        var exception = Assert.Throws<RemoteKeyRefusedException>(() => resolver.Resolve(selector));

        Assert.Equal(
            "The remote key provider 'wrap-only-kms' is not described, so it resolves no keys.",
            exception.Message
        );
    }

    [Fact]
    public void Resolve_WhenNoRowMatches_Throws()
    {
        var selector = CreateSelector(algorithm: "RS384");

        var exception = Assert.Throws<RemoteKeyRefusedException>(() => Resolver.Resolve(selector));

        Assert.Equal(
            "The remote key provider 'aws-kms' has no algorithm 'RS384' for the 'rsa' secret type, key size 2048 and curve ''.",
            exception.Message
        );
    }

    [Fact]
    public void Resolve_WhenARowMatches_ReturnsTheServicesAndRow()
    {
        var selector = CreateSelector(SecretKeyTypes.Ecc, 256, "P-256", "ES256");

        var resolution = Resolver.Resolve(selector);

        Assert.Equal(RemoteKeyProviderNames.AwsKms, resolution.Services.Name);
        Assert.Same(
            PublicKeyReader.Object,
            resolution.Services.GetRequired<IRemotePublicKeyReader>()
        );
        Assert.Same(EccRow, resolution.Algorithm);
    }

    #endregion

    #region ReadKeyAsync Tests

    [Fact]
    public async Task ReadKeyAsync_WhenRsa_ReturnsARemoteKeyWithTheRowsUseAndAlgorithm()
    {
        var spki = CreateRsaSubjectPublicKeyInfo();
        SetupGetPublicKey(RsaRow, spki);
        var binding = CreateBinding(RsaRow);

        var key = await Resolver.ReadKeyAsync(
            binding,
            new KeyMetadata { KeyId = "secret-1" },
            CancellationToken.None
        );

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        Assert.Equal(SecretKeyTypes.Rsa, key.KeyType);
        Assert.Equal(2048, key.KeySizeBits);
        Assert.Equal("secret-1", key.KeyId);
        Assert.Equal(SecretKeyUses.Signature, key.Metadata.Use);
        Assert.Equal("RS256", key.Metadata.Algorithm);
    }

    [Fact]
    public async Task ReadKeyAsync_WhenADecryptionRow_ReturnsAnEncryptionKey()
    {
        SetupGetPublicKey(OaepRow, CreateRsaSubjectPublicKeyInfo());

        var key = await Resolver.ReadKeyAsync(
            CreateBinding(OaepRow),
            new KeyMetadata { KeyId = "secret-1" },
            CancellationToken.None
        );

        Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Equal(SecretKeyUses.Encryption, key.Metadata.Use);
        Assert.Equal("RSA-OAEP-256", key.Metadata.Algorithm);
    }

    [Fact]
    public async Task ReadKeyAsync_WhenTheKeySizeDiffers_Throws()
    {
        SetupGetPublicKey(LargeRsaRow, CreateRsaSubjectPublicKeyInfo());
        var binding = CreateBinding(LargeRsaRow);

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Resolver.ReadKeyAsync(binding, new KeyMetadata(), CancellationToken.None)
        );

        Assert.Contains("key size 4096", exception.Message, StringComparison.Ordinal);
        Assert.Contains("'key-1'", exception.Message, StringComparison.Ordinal);
        Assert.IsType<ArgumentException>(exception.InnerException);
    }

    [Fact]
    public async Task ReadKeyAsync_WhenTheCurveDiffers_Throws()
    {
        SetupGetPublicKey(OtherCurveEccRow, CreateEccSubjectPublicKeyInfo());
        var binding = CreateBinding(OtherCurveEccRow);

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Resolver.ReadKeyAsync(binding, new KeyMetadata(), CancellationToken.None)
        );

        Assert.Contains("curve 'secp256k1'", exception.Message, StringComparison.Ordinal);
        Assert.IsType<ArgumentException>(exception.InnerException);
    }

    [Fact]
    public async Task ReadKeyAsync_WhenThePublicKeyIsNotValidDer_ThrowsWithTheReadFailure()
    {
        SetupGetPublicKey(RsaRow, [1, 2, 3]);
        var binding = CreateBinding(RsaRow);

        var exception = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Resolver.ReadKeyAsync(binding, new KeyMetadata(), CancellationToken.None)
        );

        Assert.Contains("'key-1'", exception.Message, StringComparison.Ordinal);
        Assert.Contains("'rsa' key", exception.Message, StringComparison.Ordinal);
        Assert.NotNull(exception.InnerException);
    }

    [Fact]
    public async Task ReadKeyAsync_WhenTheProviderRefusesTheKey_PropagatesItsException()
    {
        SetupGetPublicKeyCall(RsaRow)
            .ThrowsAsync(new CryptographicException("refused"))
            .Verifiable();
        var binding = CreateBinding(RsaRow);

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await Resolver.ReadKeyAsync(binding, new KeyMetadata(), CancellationToken.None)
        );
    }

    [Fact]
    public async Task ReadKeyAsync_RecordsTheCallWithTheSuccessOutcome()
    {
        SetupGetPublicKey(RsaRow, CreateRsaSubjectPublicKeyInfo());
        var binding = CreateTelemetryBinding(RsaRow);
        using var recorder = new RemoteKeyTelemetryRecorder("resolver-telemetry-kms");

        await Resolver.ReadKeyAsync(binding, new KeyMetadata(), CancellationToken.None);

        var tags = recorder.CreateTags("get_public_key", "RS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task ReadKeyAsync_WhenThePublicKeyIsRefused_RecordsTheRefusal()
    {
        SetupGetPublicKey(RsaRow, [1, 2, 3]);
        var binding = CreateTelemetryBinding(RsaRow);
        using var recorder = new RemoteKeyTelemetryRecorder("resolver-telemetry-kms");

        await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await Resolver.ReadKeyAsync(binding, new KeyMetadata(), CancellationToken.None)
        );

        var tags = recorder.CreateTags("get_public_key", "RS256", "refused");
        tags["error.type"] = "NCode.Secrets.RemoteKeys.RemoteKeyRefusedException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task ReadKeyAsync_WhenTheProviderFails_RecordsTheFailure()
    {
        SetupGetPublicKeyCall(RsaRow).ThrowsAsync(new IOException("unavailable")).Verifiable();
        var binding = CreateTelemetryBinding(RsaRow);
        using var recorder = new RemoteKeyTelemetryRecorder("resolver-telemetry-kms");

        await Assert.ThrowsAsync<IOException>(async () =>
            await Resolver.ReadKeyAsync(binding, new KeyMetadata(), CancellationToken.None)
        );

        var tags = recorder.CreateTags("get_public_key", "RS256", "failure");
        tags["error.type"] = "System.IO.IOException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task ReadKeyAsync_BindingWithAnAccess_PassesTheAccessToTheRequest()
    {
        var access = new RemoteKeyAccess
        {
            Identity = "arn:aws:iam::123456789012:role/reader",
            SessionName = "reader",
        };
        var spki = CreateRsaSubjectPublicKeyInfo();
        PublicKeyReader
            .Setup(x =>
                x.GetPublicKeyAsync(
                    It.Is<RemotePublicKeyRequest>(request =>
                        ReferenceEquals(request.Access, access)
                    ),
                    It.IsAny<IBufferWriter<byte>>(),
                    CancellationToken.None
                )
            )
            .Callback(
                (RemotePublicKeyRequest _, IBufferWriter<byte> writer, CancellationToken _) =>
                    writer.Write(spki)
            )
            .Returns(ValueTask.CompletedTask)
            .Verifiable();

        var key = await Resolver.ReadKeyAsync(
            CreateBinding(RsaRow, access),
            new KeyMetadata { KeyId = "secret-1" },
            CancellationToken.None
        );

        Assert.Equal(SecretKeyTypes.Rsa, key.KeyType);
    }

    #endregion

    #region CreateKey Tests

    [Fact]
    public void CreateKey_WithAStoredHalf_ReturnsARemoteKeyWithTheMetadataId()
    {
        var spki = CreateEccSubjectPublicKeyInfo();
        var binding = CreateBinding(EccRow);

        var key = Resolver.CreateKey(binding, new KeyMetadata { KeyId = "secret-1" }, spki);

        var remoteKey = Assert.IsAssignableFrom<IRemoteSecretKey>(key);
        Assert.Same(binding, remoteKey.Binding);
        Assert.Equal(SecretKeyTypes.Ecc, key.KeyType);
        Assert.Equal("secret-1", key.KeyId);
        Assert.Equal(SecretKeyUses.Signature, key.Metadata.Use);
        Assert.Equal("ES256", key.Metadata.Algorithm);
    }

    #endregion
}
